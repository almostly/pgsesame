"""Redshift row-level security: read the policies and plan who sees which rows.

The spec's ``rls`` section declares policies (the columns a predicate reads, an
optional alias, the predicate) and, per table, whether RLS is on, how the
policies reaching one user combine (``and``, ``or``) and which users and roles
each policy reaches. On Redshift that is CREATE RLS POLICY, ATTACH RLS POLICY per
table and grantee, and ALTER TABLE ... ROW LEVEL SECURITY ON CONJUNCTION TYPE.

Managed: the policies the spec declares, every attachment on the tables it lists,
and those tables' RLS setting. Other policies and tables are left alone.

Redshift may store a predicate and column types in its own form, so the spec's
text can't be compared with the catalog's. ``normalize`` creates each policy
under a probe name, inside a transaction that is always rolled back, and reads
Redshift's form back, as masking does. ALTER RLS POLICY changes only the
predicate: a policy whose columns or alias change is replaced (detached, dropped,
created and attached again), which takes --allow-drop.
"""

from __future__ import annotations

import json
import secrets
from typing import Any

import psycopg

from pgsesame import redshift
from pgsesame.db import Connection, Database
from pgsesame.masking import CAN_MANAGE
from pgsesame.ops import (
    AlterRlsPolicy,
    AttachRlsPolicy,
    CreateRlsPolicy,
    DetachRlsPolicy,
    DropRlsPolicy,
    Operation,
    SetRowLevelSecurity,
)
from pgsesame.spec import Spec
from pgsesame.state import RsRlsAttachment, RsRlsPolicy, State, qualify

DEFAULT_ALIAS = "rls_table"
NO_VIEWS = (
    "rls: this database has no RLS views (svv_rls_policy); on oblako's "
    "redshift-local, use an image with row-level security"
)
POLICIES = "select polname, polalias, polatts, polqual from svv_rls_policy"
ATTACHED = (
    "select relschema, relname, polname, grantee, granteekind "
    "from svv_rls_attached_policy"
)
RELATIONS = (
    "select relschema, relname, is_rls_on, rls_conjunction_type from svv_rls_relation"
)

Normalized = dict[str, RsRlsPolicy]


class RlsError(Exception):
    """The connection can't see RLS policies, so it can't plan them."""


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------
def _policy(name: str, alias: Any, columns: Any, predicate: Any) -> RsRlsPolicy:
    """Return an RLS policy from svv_rls_policy's columns (polatts is JSON).

    A policy created without AS has the alias ``rls_table``, Redshift's default: read
    as no alias, so a spec need not name it.
    """
    atts = json.loads(columns) if isinstance(columns, str) else columns
    return RsRlsPolicy(
        name=name,
        alias=None if alias in (None, "", DEFAULT_ALIAS) else alias,
        columns=tuple((c["colname"], c["type"]) for c in atts or []),
        predicate=predicate or "",
    )


def _on(value: Any) -> bool:
    """Return svv_rls_relation's is_rls_on, a char(1) 't' or 'f' on Redshift."""
    if isinstance(value, str):
        return value.strip().lower() in ("t", "true")
    return bool(value)


def _grantee(grantee: str, kind: str) -> tuple[str, str]:
    """Return (grantee, user | role | public), PUBLIC however the view spells it."""
    if grantee.lower() == "public" and kind != "user":
        return "public", "public"
    return grantee, kind


def read(db: Connection, state: State) -> None:
    """Add every RLS policy, attachment and protected table to ``state``.

    Without superuser or ``sys:secadmin`` Redshift shows no attachments, which
    would read as "nothing is attached", so that is checked first.
    """
    visible = read_policies(db, state)
    if visible is None:
        raise RlsError(NO_VIEWS)
    if not visible:
        raise RlsError(
            "rls: this user can't see RLS policies' attachments (Redshift shows "
            "them to superusers and the sys:secadmin role only), so it can't plan them"
        )


def read_policies(db: Connection, state: State) -> bool | None:
    """Add every RLS policy, attachment and table to ``state`` (for sesame import).

    Return whether this user can see them: without superuser or sys:secadmin
    Redshift shows no attachments, which must not read as "nothing is attached".
    None if the database has no RLS views (oblako's redshift-local before RLS).
    """
    try:
        rows = redshift.fetch(
            db,
            {
                "can_manage": CAN_MANAGE,
                "policies": POLICIES,
                "attached": ATTACHED,
                "relations": RELATIONS,
            },
        )
    except Exception as e:
        if _no_views(e):
            return None
        raise
    return _store(rows, state)


def _no_views(e: Exception) -> bool:
    """Return whether ``e`` says an RLS view doesn't exist, over either connection."""
    text = str(e)
    return "svv_rls_" in text and "does not exist" in text


def _store(rows: dict[str, list[tuple[Any, ...]]], state: State) -> bool:
    """Keep the policies, attachments and tables read; return whether they could be seen."""
    allowed = rows["can_manage"]
    if not (allowed and allowed[0][0]):
        return False
    for name, alias, columns, predicate in rows["policies"]:
        state.rs_rls_policies[name] = _policy(name, alias, columns, predicate)
    for schema, table, policy, grantee, kind in rows["attached"]:
        who, gtype = _grantee(grantee, kind)
        state.rs_rls_attachments.add(
            RsRlsAttachment(
                policy=policy,
                table=qualify(schema, table),
                grantee=who,
                grantee_type=gtype,
            )
        )
    for schema, table, on, conjunction in rows["relations"]:
        state.rs_rls_tables[qualify(schema, table)] = (
            _on(on),
            (conjunction or "and").strip().lower(),
        )
    return True


def wanted_policies(spec: Spec) -> dict[str, CreateRlsPolicy]:
    """Return the CREATE RLS POLICY of every policy the spec declares."""
    assert spec.rls is not None
    return {
        name: CreateRlsPolicy(
            name=name,
            columns=tuple(p.columns.items()),
            alias=p.alias,
            using=p.using,
        )
        for name, p in spec.rls.policies.items()
    }


def normalize(db: Connection, spec: Spec) -> Normalized | None:
    """Return each declared policy as Redshift stores it, or None if it can't be had.

    Each policy is created under a probe name and read back from svv_rls_policy.
    Over a direct connection that happens in a transaction that is always rolled
    back. Over the Data API the probes are created in one batch, read, and
    dropped (also when the read fails); never attached. If they can't be created,
    None: the predicates aren't compared. So too when a probe can't be read back:
    a policy left out would go uncompared without a word.
    """
    wanted = sorted(wanted_policies(spec).items())
    # a random stem: no probe takes the name of a policy already there
    stem = f"pgsesame_rls_probe_{secrets.token_hex(4)}_"
    probes = {f"{stem}{i}": name for i, (name, _) in enumerate(wanted)}
    if isinstance(db, Database):
        out: Normalized = {}
        try:
            with db.conn.transaction(force_rollback=True), db.conn.cursor() as cur:
                for probe, (name, create) in zip(probes, wanted):
                    cur.execute(create.model_copy(update={"name": probe}).statement())
                    row = cur.execute(
                        "select polalias, polatts, polqual from svv_rls_policy "
                        "where polname = %s",
                        (probe,),
                    ).fetchone()
                    if row:
                        out[name] = _policy(name, *row)
        except psycopg.Error:  # can't create them here: compare nothing
            return None
        return out if len(out) == len(wanted) else None
    if not wanted or not hasattr(db, "rows_many"):  # the Redshift Data API
        return None
    creates = [
        create.model_copy(update={"name": probe}).statement()
        for probe, (_, create) in zip(probes, wanted)
    ]
    try:
        db.run(creates)  # one batch: all of them or none
    except Exception:  # can't create them here: compare nothing
        return None
    try:
        rows = db.rows(
            "select polname, polalias, polatts, polqual from svv_rls_policy "
            f"where polname like '{stem}%'"
        )
    finally:
        db.run([DropRlsPolicy(name=probe).statement() for probe in probes])
    out = {probes[p]: _policy(probes[p], a, c, q) for p, a, c, q in rows if p in probes}
    return out if len(out) == len(wanted) else None


# ---------------------------------------------------------------------------
# Planning
# ---------------------------------------------------------------------------
def _wanted_attachments(spec: Spec, grantee_type) -> set[RsRlsAttachment]:
    """Return the attachments the spec's tables ask for.

    ``grantee_type`` gives user, role, or group (a built-in name the database has
    as a group), which plan refuses.
    """
    assert spec.rls is not None
    return {
        RsRlsAttachment(
            policy=policy,
            table=table,
            grantee=grantee,
            grantee_type="public" if grantee == "public" else grantee_type(grantee),
        )
        for table, t in spec.rls.tables.items()
        for policy, grantees in t.attach.items()
        for grantee in grantees
    }


def plan(
    spec: Spec,
    state: State,
    normalized: Normalized | None,
    grantee_type,
    problems: list[str],
    notes: list[str],
) -> list[Operation]:
    """Return the operations that make the spec's tables show the rows it says."""
    assert spec.rls is not None
    tables = state.objects.get("tables", set())
    for table in sorted(spec.rls.tables):
        if table not in tables:
            problems.append(f"rls.tables.{table}: the table does not exist")
    want = _wanted_attachments(spec, grantee_type)
    for a in sorted(want):
        if a.grantee_type == "group":
            problems.append(
                f"rls.tables.{a.table}.attach.{a.policy}: {a.grantee} is a group; "
                "Redshift attaches RLS policies to users and roles only"
            )
    if problems:
        return []
    ops: list[Operation] = []
    wanted = wanted_policies(spec)
    replaced: set[str] = set()
    for name, create in sorted(wanted.items()):
        current = state.rs_rls_policies.get(name)
        if current is None:
            ops.append(create)
            continue
        target = (normalized or {}).get(name)
        if target is None:
            continue
        if current.columns != target.columns or current.alias != target.alias:
            # ALTER changes only the predicate: detach everywhere, drop, create, attach
            replaced.add(name)
            ops += [
                DropRlsPolicy(name=name),
                create.model_copy(update={"replacing": True}),
            ]
        elif current.predicate not in (target.predicate, create.using):
            # the spec's text may be Redshift's stored form already (sesame import
            # writes it), and storing that again needn't give the same text back
            ops.append(AlterRlsPolicy(name=name, using=create.using))
    if normalized is None and any(n in state.rs_rls_policies for n in wanted):
        notes.append(
            "rls: existing policies aren't compared (predicate, columns or alias): "
            "Redshift stores its own form, read back from probe policies this user "
            "couldn't create (over the Data API that needs "
            "redshift-data:BatchExecuteStatement)"
        )

    managed = set(spec.rls.tables)
    have = {a for a in state.rs_rls_attachments if a.table in managed}
    for a in sorted(a for a in state.rs_rls_attachments if a.policy in replaced):
        ops.append(_detach(a, replacing=True))
        if a.table not in managed:  # someone else's table: put it back as it was
            ops.append(_attach(a, replacing=True))
    for a in sorted(want):
        if a.policy in replaced:
            ops.append(_attach(a, replacing=True))
        elif a not in have:
            ops.append(_attach(a))
    ops += [_detach(a) for a in sorted(have - want) if a.policy not in replaced]

    for table, t in sorted(spec.rls.tables.items()):
        on, conjunction = state.rs_rls_tables.get(table, (False, "and"))
        if t.enabled != on or (t.enabled and t.conjunction != conjunction):
            ops.append(
                SetRowLevelSecurity(
                    table=table, enabled=t.enabled, conjunction=t.conjunction
                )
            )

    for name in sorted(set(state.rs_rls_policies) - set(wanted)):
        notes.append(f"rls: policy {name} isn't in the spec; left alone")
    return ops


def _attach(a: RsRlsAttachment, replacing: bool = False) -> AttachRlsPolicy:
    """Return the ATTACH operation for an attachment."""
    return AttachRlsPolicy(
        policy=a.policy,
        table=a.table,
        grantee=a.grantee,
        grantee_type=a.grantee_type,
        replacing=replacing,
    )


def _detach(a: RsRlsAttachment, replacing: bool = False) -> DetachRlsPolicy:
    """Return the DETACH operation for an attachment."""
    return DetachRlsPolicy(
        policy=a.policy,
        table=a.table,
        grantee=a.grantee,
        grantee_type=a.grantee_type,
        replacing=replacing,
    )

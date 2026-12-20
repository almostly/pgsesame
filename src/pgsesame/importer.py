"""Write a spec from what a database grants today (``sesame import``).

Adopting pgsesame on a database that already has roles and grants would make a
first plan full of drift: every grant the spec doesn't list yet. ``build`` reads
the database and writes the spec that reproduces it, so the first plan is empty
and the spec is edited from there.

Each selected principal gets the objects it owns (``owns``). Which principals:
every role but superusers and the platform's system roles, or,
with ``prefixes``, those named so. A role one of them refers to (a membership)
but that isn't selected is written as ``type: builtin``: referred to, never
managed. With ``schemas``, only grants on objects in those schemas are written,
and the spec says ``manage: {schemas: ...}``, so grants elsewhere stay out of
its plans. Passwords are never written. On Redshift masking is written in
pgsesame's model (see ``_masking``), and row-level security as the database has
it (see ``_redshift_rls``); PostgreSQL's row-level security is not imported yet.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from typing import Any

import yaml

from pgsesame.planner import _system_role, public_create_notes, unmanaged_notes
from pgsesame.masking import (
    passes_through,
    role_priorities,
    same_order,
    unmasked_policy,
)
from pgsesame.state import Attachment
from pgsesame.spec import (
    DEFAULT_PRIVILEGE_TYPES,
    OWNABLE,
    PRIVILEGES,
    UNMASKED_PREFIX,
    UNQUALIFIED,
)
from pgsesame.state import Privilege, State, qualify, schema_of, split


# Supabase's roles besides its supabase_* ones: the Data API's, and its tools'
SUPABASE_ROLES = (
    "anon",
    "authenticated",
    "service_role",
    "authenticator",
    "dashboard_user",
    "pgbouncer",
)
# the ones the Data API acts as, whose grants outside the platform are the app's
SUPABASE_API_ROLES = ("anon", "authenticated", "service_role")


def _schema(p: Privilege) -> str | None:
    """Return the schema a grant is in; None for a database or a foreign server."""
    if p.object_type in UNQUALIFIED:
        return None
    if p.object_type == "schemas":
        return p.object_name
    return schema_of(p.object_name)


def _in_schemas(p: Privilege, schemas: set[str]) -> bool:
    """Return whether a grant is on one of ``schemas`` (every grant when none)."""
    schema = _schema(p)
    return not schemas or schema is None or schema in schemas


def _platform(state: State) -> tuple[set[str], set[str]]:
    """Return a platform's own roles and schemas: Supabase's, when it is one.

    Its schemas are those its own roles own (auth, storage, realtime ...; public
    is pg_database_owner's, so the app's), and extensions, which postgres owns but
    the platform fills.
    """
    if "supabase_admin" not in state.roles:
        return set(), set()
    roles = {n for n in state.roles if n in SUPABASE_ROLES or _system_role(n)}
    owners = {n for n in roles if n in SUPABASE_ROLES or n.startswith("supabase")}
    schemas = {
        name
        for (kind, name), owner in state.owners.items()
        if kind == "schemas" and owner in owners
    }
    return roles, schemas | {"extensions"}


def _privileges(grants: set[Privilege]) -> dict[str, dict[str, list[str]]]:
    """Return grants as a principal's privileges: type -> privilege -> objects."""
    by: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for p in grants:
        by[p.object_type][p.privilege].add(p.object_name)
    return {
        kind: {priv: sorted(objects) for priv, objects in sorted(privs.items())}
        for kind, privs in sorted(by.items())
    }


def build(
    state: State,
    engine: str,
    schemas: list[str] | None = None,
    prefixes: list[str] | None = None,
    me: str | None = None,
    masking_visible: bool | None = None,
    external: set[str] | None = None,
    rls_visible: bool | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Return the spec (as data) that reproduces ``state``, and notes on what was left out.

    Masking policies named in ``external`` are written as ``external: true``,
    without their expressions.
    """
    redshift = engine == "redshift"
    in_scope = set(schemas or [])
    notes: list[str] = []
    known = PRIVILEGES[engine]
    # the platform's roles are never managed, and its schemas are its own, unless
    # asked for by name
    platform_roles, platform_schemas = _platform(state)
    if in_scope:
        platform_schemas = set()

    def kept(p: Privilege) -> bool:
        """Return whether a grant is the app's: in scope, not in the platform's schemas."""
        return _in_schemas(p, in_scope) and _schema(p) not in platform_schemas

    def selectable(name: str) -> bool:
        """Return whether import writes this role: not a superuser, system role or the importer."""
        role = state.roles[name]
        if role.superuser or _system_role(name) or name == me:
            return False
        if name in platform_roles:
            return False
        return not prefixes or name.startswith(tuple(prefixes))

    selected = sorted(name for name in state.roles if selectable(name))
    principals: dict[str, dict[str, Any]] = {}
    referred: set[str] = set()
    unmanaged: set[Privilege] = set()
    imported: set[Privilege] = set()  # the selected roles' grants

    for name in selected:
        role = state.roles[name]
        entry: dict[str, Any] = {}
        if redshift:
            entry["type"] = role.identity if role.identity != "pg" else "user"
        else:
            entry["type"] = "user" if role.login else "role"
        if role.attributes and engine == "postgres":
            entry["attributes"] = sorted(role.attributes)
        if (
            role.connection_limit is not None
            and engine != "dsql"
            and state.reads_connection_limits
        ):
            entry["connection_limit"] = role.connection_limit
        system = sorted(s for r, s in state.system_privileges or () if r == name)
        if system and redshift and entry["type"] == "role":
            entry["system"] = system
        member_of = sorted(
            m.role
            for m in state.memberships
            if m.member == name
            and not (
                redshift
                and state.roles.get(m.role)
                and state.roles[m.role].identity == "group"
            )
        )
        groups = sorted(
            m.role
            for m in state.memberships
            if m.member == name
            and redshift
            and state.roles.get(m.role)
            and state.roles[m.role].identity == "group"
        )
        if member_of:
            entry["member_of"] = member_of
        if groups:
            entry["groups"] = groups
        referred |= set(member_of) | set(groups)

        grants: set[Privilege] = set()
        for p in state.privileges:
            if p.grantee != name or not kept(p):
                continue
            if p.privilege not in known.get(p.object_type, ()):
                unmanaged.add(p)  # one note per privilege and type, after the loop
                continue
            grants.add(p)
        imported |= grants
        owned: dict[str, list[str]] = defaultdict(list)
        for (kind, obj), owner in sorted(state.owners.items()):
            if owner != name or kind not in OWNABLE[engine]:
                continue
            schema = obj if kind in ("schemas", *UNQUALIFIED) else schema_of(obj)
            if kind in UNQUALIFIED or (
                (not in_scope or schema in in_scope) and schema not in platform_schemas
            ):
                owned[kind].append(obj)
        if owned:
            entry["owns"] = dict(sorted(owned.items()))
        links = sorted(arn for role, arn in state.iam_links if role == name)
        if links:  # Aurora DSQL: the IAM identities that sign in as it
            entry["iam"] = links
        if grants:
            entry["privileges"] = _privileges(grants)
        principals[name] = entry

    builtins = _builtins(state, selected, imported, platform_roles, kept)
    for name, grants in sorted(builtins.items()):
        unmanaged |= {
            p for p in grants if p.privilege not in known.get(p.object_type, ())
        }
        grants = {p for p in grants if p.privilege in known.get(p.object_type, ())}
        principals[name] = {"type": "builtin"}
        if grants:
            principals[name]["privileges"] = _privileges(grants)
    for name in sorted(referred - set(principals)):
        principals[name] = {"type": "builtin"}  # referred to, not managed
    # a built-in role's memberships in the spec's own roles are managed (Supabase's
    # authenticator joins the roles JWTs name), so they're written for each
    for name in sorted(
        (set(principals) - set(selected)) | (platform_roles & set(SUPABASE_ROLES))
    ):
        joined = sorted(
            m.role for m in state.memberships if m.member == name and m.role in selected
        )
        if joined:
            principals.setdefault(name, {"type": "builtin"})["member_of"] = joined
    notes += unmanaged_notes(unmanaged, "left out")

    defaults: dict[tuple[str, str, str], dict[str, set[str]]] = defaultdict(
        lambda: defaultdict(set)
    )
    allowed = DEFAULT_PRIVILEGE_TYPES[engine]
    for d in state.default_privileges:
        if d.grantee not in selected and d.grantee not in builtins:
            continue
        if (in_scope and d.schema not in in_scope) or d.schema in platform_schemas:
            continue
        if state.acts_as is not None and d.owner not in state.acts_as:
            continue  # another's (Supabase's supabase_admin): the plan leaves it
        if d.object_type not in allowed:
            notes.append(
                f"default privileges of {d.owner} on {d.object_type} for {d.grantee}: "
                "not a type pgsesame manages; left out"
            )
            continue
        # a privilege the spec can't name (Redshift's P in a default ACL, say):
        # noted and left out, as for grants, so the spec stays valid
        if d.privilege not in PRIVILEGES[engine].get(d.object_type, ()):
            notes.append(
                f"{d.grantee}: default {d.privilege.upper()} on {d.object_type} from "
                f"{d.owner} isn't a privilege pgsesame manages; left out"
            )
            continue
        defaults[(d.owner, d.schema, d.grantee)][d.object_type].add(d.privilege)
    default_privileges = []
    for (owner, schema, grantee), kinds in sorted(defaults.items()):
        rule: dict[str, Any] = {"owner": owner}
        if schema:
            rule["schema"] = schema
        rule["grantee"] = grantee
        for kind, privileges in sorted(kinds.items()):
            rule[kind] = sorted(privileges)
        default_privileges.append(rule)

    spec: dict[str, Any] = {"version": 1, "engine": engine}
    manage: dict[str, list[str]] = {}
    if schemas:
        manage["schemas"] = sorted(schemas)
    if prefixes:
        manage["prefixes"] = sorted(prefixes)
    if manage:
        spec["manage"] = manage
    spec["principals"] = principals
    if default_privileges:
        spec["default_privileges"] = default_privileges
    if masking_visible is False:
        notes.append(
            "masking: this user can't see masking policies (needs superuser or "
            "sys:secadmin), so none were imported; that says nothing about whether "
            "there are any"
        )
    elif masking_visible:
        section = _masking(state, in_scope, notes, external or set())
        if section["columns"]:
            spec["masking"] = section
            for column in section["columns"].values():
                for name in [*column.get("unmasked", []), *column.get("roles", {})]:
                    if name not in principals:
                        principals[name] = {"type": "builtin"}  # referred to
    if rls_visible is False:
        notes.append(
            "rls: this user can't see RLS policies' attachments (needs superuser or "
            "sys:secadmin), so none were imported; that says nothing about whether "
            "there are any"
        )
    elif rls_visible:
        section = _redshift_rls(state, in_scope)
        if section["policies"] or section["tables"]:
            spec["rls"] = section
            for table in section["tables"].values():
                for grantees in table.get("attach", {}).values():
                    for name in grantees:
                        if name != "public" and name not in principals:
                            principals[name] = {"type": "builtin"}  # referred to
    if any(schema_of(t) not in platform_schemas for t, _ in state.policies):
        notes.append("row-level security isn't imported yet; add it by hand")
    if not state.reads_connection_limits:
        notes.append(
            "connection limits weren't written: not every user's could be read "
            "(svv_user_info)"
        )
    notes += public_create_notes(state, schemas)
    return spec, sorted(set(notes))


def _redshift_rls(state: State, in_scope: set[str]) -> dict[str, Any]:
    """Return the rls section: the policies, and each protected table as it is.

    With schemas, only the tables in them, and the policies attached there.
    """
    tables: dict[str, Any] = {}
    names = set(state.rs_rls_tables) | {a.table for a in state.rs_rls_attachments}
    for table in sorted(names):
        if in_scope and schema_of(table) not in in_scope:
            continue
        on, conjunction = state.rs_rls_tables.get(table, (False, "and"))
        entry: dict[str, Any] = {}
        if not on:
            entry["enabled"] = False
        if conjunction != "and":
            entry["conjunction"] = conjunction
        attach: dict[str, list[str]] = defaultdict(list)
        for a in sorted(state.rs_rls_attachments):
            if a.table == table:
                attach[a.policy].append(a.grantee)
        if attach:
            entry["attach"] = {p: sorted(g) for p, g in sorted(attach.items())}
        tables[table] = entry
    used = {p for t in tables.values() for p in t.get("attach", {})}
    policies: dict[str, Any] = {}
    for name, p in sorted(state.rs_rls_policies.items()):
        if in_scope and name not in used:
            continue
        policy: dict[str, Any] = {}
        if p.columns:
            policy["columns"] = dict(p.columns)
            if p.alias:
                policy["alias"] = p.alias
        policy["using"] = p.predicate
        policies[name] = policy
    return {"policies": policies, "tables": tables}


def _masking(
    state: State, in_scope: set[str], notes: list[str], external: set[str]
) -> dict[str, Any]:
    """Return the masking section pgsesame's model gives what the database has.

    Per column: the PUBLIC attachment is ``mask``; a role or user whose winning
    attachment passes the value through is ``unmasked``; any other is in
    ``roles``, ordered by its priority so the same one wins. pgsesame's own
    priorities (10, 20 ..., 1000) and pass-through policies replace the
    database's, so where those differ the first plan shows the correction.
    Anything the model can't say is noted, not guessed.
    """
    policies = state.mask_policies

    def raw(name: str) -> bool:
        """Return whether ``name`` is a policy that passes its value through."""
        return name in policies and passes_through(policies[name])

    by_column: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for a in state.attachments:
        if in_scope and schema_of(a.table) not in in_scope:
            continue
        if len(a.columns) != 1 or a.inputs != a.columns:
            notes.append(
                f"masking: {a.policy} on {a.table} ({', '.join(a.columns)}) reads "
                "other columns than it masks; not imported"
            )
            continue
        by_column[(a.table, a.columns[0])].append(a)

    columns: dict[str, dict[str, Any]] = {}
    used: set[str] = set()
    for (table, column), attached in sorted(by_column.items()):
        where = f"masking: {table}.{column}"
        public = sorted(
            (a for a in attached if a.grantee_type == "public"),
            key=lambda a: a.priority,
        )
        if len({a.policy for a in public}) > 1:
            notes.append(f"{where}: several policies for PUBLIC; the highest kept")
        entry: dict[str, Any] = {}
        if public:
            if raw(public[-1].policy):
                notes.append(f"{where}: PUBLIC sees the raw value; no mask imported")
            else:
                entry["mask"] = public[-1].policy
                used.add(public[-1].policy)
        # each grantee's highest-priority attachment decides what it sees
        winning: dict[str, Any] = {}
        others = (a for a in attached if a.grantee_type != "public")
        for a in sorted(others, key=lambda a: (a.priority, a.grantee)):
            winning[a.grantee] = a
        unmasked = sorted(g for g, a in winning.items() if raw(a.policy))
        # by priority, then name: a tie is one policy (Redshift refuses two at a
        # priority), so the roles that share it stay together and in one order
        roles = {
            g: a.policy
            for g, a in sorted(winning.items(), key=lambda kv: (kv[1].priority, kv[0]))
            if g not in unmasked
        }
        if unmasked and "mask" not in entry:
            notes.append(
                f"{where}: {', '.join(unmasked)} see the raw value, but there's no "
                "mask to see past; left out"
            )
            unmasked = []
        if unmasked:
            entry["unmasked"] = unmasked
        if roles:
            entry["roles"] = roles
            used |= set(roles.values())
        if not entry:
            continue
        # pgsesame's attachments for this entry; where the database ranks the
        # same attachments the same way, the plan keeps its numbers
        then = []
        if "mask" in entry:
            then.append(
                Attachment(
                    entry["mask"], table, (column,), (column,), "public", "public", 10
                )
            )
        roles = entry.get("roles", {})
        ranks = role_priorities(list(roles.values()))
        for (grantee, policy), priority in zip(roles.items(), ranks):
            gtype = winning[grantee].grantee_type
            then.append(
                Attachment(
                    policy, table, (column,), (column,), grantee, gtype, priority
                )
            )
        for grantee in entry.get("unmasked", []):
            then.append(
                Attachment(
                    unmasked_policy(policies[winning[grantee].policy].inputs[0][1]),
                    table,
                    (column,),
                    (column,),
                    grantee,
                    winning[grantee].grantee_type,
                    1000,
                )
            )
        if not same_order(attached, then):
            notes.append(
                f"{where}: attached another way than pgsesame's model (priorities "
                f"{sorted({a.priority for a in attached})}); the plan re-attaches them"
            )
        columns[qualify(*split(table), column)] = entry

    written: dict[str, dict[str, Any]] = {}
    for name in sorted(used):
        policy = policies.get(name)
        if policy is None or name.startswith(UNMASKED_PREFIX):
            continue
        if name in external:
            written[name] = {"external": True}
        elif len(policy.inputs) == 1 and policy.inputs[0][0] == "value":
            written[name] = {"type": policy.inputs[0][1], "using": policy.expression}
        else:
            written[name] = {"input": dict(policy.inputs), "using": policy.expression}
    attached_names = {a.policy for a in state.attachments}
    for name in sorted(policies):
        if (
            raw(name)
            and name in attached_names
            and not name.startswith(UNMASKED_PREFIX)
        ):
            notes.append(
                f"masking: {name} passes values through; its grantees are written as "
                "unmasked, where pgsesame uses its own sesame_unmasked_* policies"
            )
    return {"policies": written, "columns": columns}


def _builtins(
    state: State,
    selected: list[str],
    imported: set[Privilege],
    platform_roles: set[str],
    kept: Callable[[Privilege], bool],
) -> dict[str, set[Privilege]]:
    """Return the roles written as built-in for their grants, and those grants.

    Supabase's Data API roles, for their grants outside its schemas; and whoever
    else may execute a function the selected roles may, PUBLIC included, as a plan
    takes every grant on a function the spec names as declared. A built-in role's
    grants are managed in the schemas its privileges name, so all of its grants
    there are written, which may name more functions: repeated until nothing grows.
    """
    out: dict[str, set[Privilege]] = {
        name: {p for p in state.privileges if p.grantee == name and kept(p)}
        for name in SUPABASE_API_ROLES
        if name in platform_roles
    }
    while True:
        named = {
            p.object_name
            for p in imported.union(*out.values())
            if p.object_type == "functions"
        }
        before = sum(len(grants) for grants in out.values())
        for p in state.privileges:
            role = state.roles.get(p.grantee)
            if (
                p.object_type == "functions"
                and p.object_name in named
                and p.grantee not in selected
                and not (role and role.superuser)
                and kept(p)
            ):
                out.setdefault(p.grantee, set()).add(p)
        for name, grants in out.items():
            schemas = {_schema(p) for p in grants} - {None}
            databases = {
                (p.object_type, p.object_name)
                for p in grants
                if p.object_type in UNQUALIFIED
            }
            grants |= {
                p
                for p in state.privileges
                if p.grantee == name
                and kept(p)
                and (
                    _schema(p) in schemas or (p.object_type, p.object_name) in databases
                )
            }
        if sum(len(grants) for grants in out.values()) == before:
            return out


def dump(spec: dict[str, Any], source: str) -> str:
    """Return the spec as YAML, with a header saying where it came from."""
    header = (
        f"# Written by sesame import from {source}: what the database grants today.\n"
        "# Edit from here; sesame plan against the same database shows nothing to do.\n"
    )
    return header + yaml.safe_dump(spec, sort_keys=False, default_flow_style=False)

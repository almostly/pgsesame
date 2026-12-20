"""Turn a spec and the database's current state into an ordered plan.

The spec's principals are managed; every other role is left alone. For a managed
principal, its login attribute, its memberships and every privilege it holds on
the object types pgsesame reads are compared with the spec, and each difference
becomes one operation. ``schema.*`` expands to the objects of that type the schema
has now; future objects are for default privileges.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from pgsesame.ops import (
    ActAs,
    AddMember,
    AddToPublication,
    RemoveFromPublication,
    AlterOwner,
    AlterPolicy,
    CreatePolicy,
    DisableRowSecurity,
    DropPolicy,
    EnableRowSecurity,
    ForceRowSecurity,
    AlterLogin,
    CreateRole,
    Grant,
    GrantDefault,
    Operation,
    AlterPassword,
    LinkIam,
    RemoveMember,
    RevokeGrantOption,
    UnlinkIam,
    Revoke,
    RevokeDefault,
    RevokeSystem,
    SetAttribute,
    SetConnectionLimit,
    SetSuperuser,
    GrantSystem,
    Gate,
)
from pgsesame import masking, redshift_rls
from pgsesame.spec import ATTRIBUTES, PRIVILEGES, UNQUALIFIED, Spec, provider_managed
from pgsesame.state import DefaultGrant, Identity, Membership, Privilege, State
from pgsesame.state import parent, schema_of

# object types this milestone reads and plans
PLANNED_TYPES = (
    "databases",
    "schemas",
    "tables",
    "views",
    "sequences",
    "columns",
    "functions",
    "foreign_tables",
    "foreign_servers",
)


class PlanError(Exception):
    """The spec names something the database doesn't have."""

    def __init__(self, problems: list[str]):
        """Keep the problems; the message lists them one per line."""
        super().__init__("\n".join(problems))
        self.problems = problems


@dataclass
class Plan:
    """The operations that make the database match the spec, in run order."""

    operations: list[Operation] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    partial: bool = False  # read by a user the catalog shows only part of
    # objects the spec names that the database doesn't have: their grants are
    # skipped, so a dropped table (a dbt model removed) doesn't block every apply
    warnings: list[str] = field(default_factory=list)

    def allowed(
        self,
        allow_revoke: bool,
        allow_drop: bool,
        allow_owner: bool = False,
        allow_superuser: bool = False,
    ) -> list[Operation]:
        """Return the operations apply may run with these flags."""
        gates = {
            "revoke": allow_revoke,
            "drop": allow_drop,
            "owner": allow_owner,
            "superuser": allow_superuser,
        }
        return [op for op in self.operations if op.needs is None or gates[op.needs]]


def desired(
    spec: Spec, current: State
) -> tuple[set[Membership], set[Privilege], list[str]]:
    """Return the memberships and privileges the spec asks for, patterns expanded.

    And what it names that doesn't exist, whose grants are left out of the plan.
    """
    missing: list[str] = []
    memberships = {
        Membership(name, parent)
        for name, p in spec.principals.items()
        for parent in [*p.member_of, *p.groups]
    }
    privileges: set[Privilege] = set()
    for name, p in spec.principals.items():
        for kind, grants in p.privileges.items():
            if kind not in PLANNED_TYPES:
                continue
            existing = current.objects.get(kind, set())
            for privilege, patterns in grants.items():
                for pattern in patterns:
                    matched = _expand(pattern, existing, kind)
                    if not matched and not pattern.endswith(".*"):
                        missing.append(
                            f"principals.{name}.privileges.{kind}.{privilege}: "
                            f"{pattern} does not exist; skipped"
                        )
                    # one spelling for TEMP and TEMPORARY, as the readers report it
                    spelt = "temporary" if privilege == "temp" else privilege
                    privileges |= {Privilege(name, kind, obj, spelt) for obj in matched}
    return memberships, privileges, missing


def _expand(pattern: str, existing: set[str], kind: str = "") -> set[str]:
    """Return the objects a pattern names: ``schema.*`` or one name, if it exists.

    A function is ``schema.name(types)``: ``schema.name`` names every overload,
    and the types compare with spaces ignored.
    """
    if pattern.endswith(".*"):
        schema = schema_of(pattern)
        return {obj for obj in existing if schema_of(obj) == schema}
    if kind != "functions":
        return {pattern} & existing
    if "(" in pattern:
        spaced = pattern.replace(" ", "")
        return {obj for obj in existing if obj.replace(" ", "") == spaced}
    return {obj for obj in existing if obj.split("(", 1)[0] == pattern}


Normalized = dict[tuple[str, str], tuple[str | None, str | None]]


def make(
    spec: Spec,
    current: State,
    normalized: Normalized | None = None,
    masks: masking.Normalized | None = None,
    rls: redshift_rls.Normalized | None = None,
) -> Plan:
    """Compare the spec with the current state and return the plan.

    ``normalized`` holds each declared policy's USING / WITH CHECK in the server's
    own form (see ``postgres.normalize_policies``); without it the spec's text is
    compared as written. ``masks`` does the same for Redshift masking policies
    (see ``masking.normalize``); without it their expressions aren't compared.
    ``rls`` does the same for Redshift RLS policies (``redshift_rls.normalize``).
    """
    plan = Plan(partial=not current.sees_everything)
    redshift = spec.engine == "redshift"
    managed = set(spec.principals)
    # a superuser's memberships and privileges are left alone (it bypasses them),
    # but who owns an object still decides what its old owner keeps: planned
    superusers: set[str] = set()
    want_members, want_privileges, missing = desired(spec, current)
    plan.warnings += missing

    def identity(name: str) -> Identity:
        """Return the kind of identity a name is: the spec's word, else the database's."""
        if not redshift:
            return "pg"
        declared = spec.principals[name].type if name in spec.principals else None
        if declared == "user" or declared == "group" or declared == "role":
            return declared
        role = current.roles.get(
            name
        )  # undeclared, or built-in: as the database has it
        if role is not None and role.identity != "pg":
            return role.identity
        return "user"

    problems: list[str] = []
    for name, p in sorted(spec.principals.items()):
        joined = [g for g in p.member_of if spec.principals[g].type == "group"]
        if joined:
            plan.notes.append(
                f"principals.{name}.member_of: {', '.join(joined)} is a group; "
                "planned as groups (groups: [...] says so in the spec)"
            )
    # where the spec declares PUBLIC's grants, it manages them: no warning there
    managed_public = (
        _scope(spec.principals["public"])[0] if "public" in spec.principals else set()
    )
    plan.notes += [
        note
        for note in public_create_notes(current, spec.manage.schemas)
        if note.split(":", 1)[0].removeprefix("schema ") not in managed_public
    ]
    builtins = {name for name, p in spec.principals.items() if p.type == "builtin"}
    for name, p in sorted(spec.principals.items()):
        role = current.roles.get(name)
        if p.type == "builtin":
            if name == "public":  # PUBLIC isn't a role: nothing to find
                continue
            if role is None:
                problems.append(
                    f"principals.{name}: the built-in role doesn't exist on this server"
                )
            elif role.superuser:
                plan.notes.append(f"{name} is a superuser; pgsesame leaves it alone")
                managed.discard(name)
            continue
        if role is None and redshift and provider_managed(name):
            _check_provider(name, p.type, current, problems, plan.warnings)
        if role is None:
            password = os.environ.get(p.password_env) if p.password_env else None
            if p.password_env and password is None:
                plan.notes.append(
                    f"{name}: {p.password_env} is not set; it is created without a password"
                )
            elif redshift and p.type == "user" and provider_managed(name):
                plan.notes.append(
                    f"{name}: created with PASSWORD DISABLE (signs in through its "
                    "identity provider)"
                )
            elif redshift and p.type == "user" and not p.password_env:
                plan.notes.append(
                    f"{name}: created with PASSWORD DISABLE (IAM sign-in)"
                )
            plan.operations.append(
                CreateRole(
                    name=name,
                    identity=identity(name),
                    login=p.can_login,
                    password=password,
                    password_env=p.password_env,
                    password_disabled=p.password == "disabled",
                    connection_limit=(
                        None
                        if p.connection_limit == "unlimited"
                        else p.connection_limit
                    ),
                )
            )
            plan.operations += [
                SetAttribute(name=name, attribute=a, enabled=True)
                for a in sorted(set(p.attributes or ()))
            ]
            plan.operations += [
                GrantSystem(role=name, permission=permission)
                for permission in sorted(set(p.system or ()))
            ]
            continue
        if role.superuser:
            plan.notes.append(
                f"{name} is a superuser; pgsesame manages only what it owns"
                if p.owns
                else f"{name} is a superuser; pgsesame leaves it alone"
            )
            managed.discard(name)
            superusers.add(name)
            continue
        if redshift and role.identity != p.type:
            problems.append(
                f"principals.{name}: the database has it as a {role.identity}, "
                f"the spec declares a {p.type}"
            )
        elif not redshift and role.login != p.can_login:
            plan.operations.append(AlterLogin(name=name, login=p.can_login))
        if p.attributes is not None:  # not given: left as they are
            want = set(p.attributes)
            plan.operations += [
                SetAttribute(name=name, attribute=a, enabled=a in want)
                for a in sorted(want ^ role.attributes)
            ]
        if p.connection_limit is not None and not current.reads_connection_limits:
            problems.append(
                f"principals.{name}.connection_limit: the connected user can't read "
                "every user's connection limit (svv_user_info), so none are planned"
            )
        elif p.connection_limit is not None:  # not given: left as it is
            want = None if p.connection_limit == "unlimited" else p.connection_limit
            if role.connection_limit != want:
                plan.operations.append(
                    SetConnectionLimit(name=name, limit=want, identity=role.identity)
                )
        if p.system is not None and current.system_privileges is None:
            problems.append(
                f"principals.{name}.system: this Redshift has no "
                "svv_system_privileges, so its system permissions can't be read"
            )
        elif p.system is not None:  # not given: left as they are
            want = set(p.system)
            have = {s for r, s in current.system_privileges or () if r == name}
            plan.operations += [
                GrantSystem(role=name, permission=s) for s in sorted(want - have)
            ]
            plan.operations += [
                RevokeSystem(role=name, permission=s) for s in sorted(have - want)
            ]
        if p.password_env and name in (current.passwords_refused or ()):
            # the password in the environment doesn't sign it in: disabled or
            # changed by hand since; set it again
            plan.notes.append(
                f"{name}: doesn't sign in with {p.password_env} (its password was "
                "disabled or changed); setting it again"
            )
            password = os.environ.get(p.password_env)
            plan.operations.append(
                AlterPassword(
                    name=name,
                    identity=identity(name),
                    password=password,
                    password_env=p.password_env,
                )
            )
    if current.passwords_refused is None and any(
        p.password_env and name in current.roles for name, p in spec.principals.items()
    ):
        plan.notes.append(
            "passwords aren't checked over the Data API (no connection to sign in "
            "on): one disabled or changed by hand isn't seen"
        )
    if problems:
        raise PlanError(problems)

    # manage.prefixes: undeclared roles named so are managed as if declared with
    # nothing, so what they hold is drift (revoked only with --allow-revoke);
    # never dropped, and never a superuser or a platform's system role
    for name, role in sorted(current.roles.items()):
        if (
            name not in spec.principals
            and any(name.startswith(prefix) for prefix in spec.manage.prefixes)
            and not role.superuser
            and not _system_role(name)
        ):
            managed.add(name)
            plan.notes.append(
                f"{name}: not in the spec, managed by manage.prefixes; what it holds "
                "is revoked with --allow-revoke"
            )

    # a built-in role's memberships are the platform's, but for those in the
    # spec's own roles (Supabase's authenticator joins the roles JWTs name)
    members = managed - builtins
    own = set(spec.principals) - builtins
    want_members = {m for m in want_members if m.member in managed}
    have_members = {
        m
        for m in current.memberships
        if m.member in members or (m.member in managed and m.role in own)
    }
    powerful = _powerful(current, want_members)
    for m in sorted(want_members - have_members):
        plan.operations.append(
            AddMember(
                member=m.member,
                role=m.role,
                member_identity=identity(m.member),
                role_identity=identity(m.role),
                gated="superuser" if m.role in powerful else None,
            )
        )
    for m in sorted(have_members - want_members):
        plan.operations.append(
            RemoveMember(
                member=m.member,
                role=m.role,
                member_identity=identity(m.member),
                role_identity=identity(m.role),
            )
        )

    # a built-in role's privileges are managed only where the spec speaks for it:
    # the schemas (and databases) its privileges name. Elsewhere they are the
    # platform's (Supabase grants anon and authenticated a lot in public), and
    # left alone without a word
    scope = {name: _scope(spec.principals[name]) for name in builtins}
    # a function the spec grants on is declared in full: who may execute it is
    # what the spec says, whether the grantee is declared or not, so the EXECUTE
    # PostgreSQL gives PUBLIC by default, and Supabase gives anon and
    # authenticated, is drift there
    named = {p.object_name for p in want_privileges if p.object_type == "functions"}
    held = {
        p
        for p in current.privileges
        if (
            p.grantee in managed
            and p.object_type in PLANNED_TYPES
            and (p.grantee not in scope or _in_scope(p, scope[p.grantee]))
        )
        or (
            p.object_type == "functions"
            and p.object_name in named
            and not _superuser(current, p.grantee)  # it executes anything anyway
        )
    }
    # a privilege pgsesame doesn't model (a newer PostgreSQL's, a Redshift extra)
    # is reported and left in place: never planned, never revoked, never fatal
    known = PRIVILEGES[spec.engine]
    unknown = {p for p in held if p.privilege not in known.get(p.object_type, ())}
    plan.notes += unmanaged_notes(unknown, "left as they are")
    have_privileges = {p for p in held - unknown if _in_managed_schemas(p, spec)}
    want_privileges = {p for p in want_privileges if p.grantee in managed}

    # ownership: each object a principal owns goes to it; an owner's privileges
    # on its own object are implied, so they are neither granted nor revoked
    owner_of = dict(current.owners)
    for name, p in sorted(spec.principals.items()):
        if p.type == "builtin" or (name not in managed and name not in superusers):
            continue
        for kind, patterns in sorted(p.owns.items()):
            existing = current.objects.get(kind, set())
            for pattern in patterns:
                matched = _expand(pattern, existing)
                if not matched and not pattern.endswith(".*"):
                    plan.warnings.append(
                        f"principals.{name}.owns.{kind}: {pattern} does not exist; "
                        "skipped"
                    )
                for obj in sorted(matched):
                    owner_of[(kind, obj)] = name
                    if current.owners.get((kind, obj)) != name:
                        plan.operations.append(
                            AlterOwner(
                                object_type=kind,
                                object_name=obj,
                                owner=name,
                                owner_identity=identity(name),
                            )
                        )

    def implied(p: Privilege) -> bool:
        """Return whether the grantee holds this by owning the object."""
        if p.object_type == "columns":
            table = parent(p.object_name)
            return p.grantee in (
                owner_of.get(("tables", table)),
                owner_of.get(("views", table)),
                owner_of.get(("foreign_tables", table)),
            )
        return owner_of.get((p.object_type, p.object_name)) == p.grantee

    # what the spec's own default privileges give an object its owner made later
    # (owner, schema, grantee, privilege): granted by the database, so not drift
    defaulted: set[tuple[str, str, str, str, str]] = set()
    for rule in spec.default_privileges:
        for kind, names in rule.grants().items():
            for privilege in names:
                defaulted.add(
                    (kind, rule.owner, rule.in_schema or "", rule.grantee, privilege)
                )

    def explained(p: Privilege) -> bool:
        """Return whether one of the spec's default privileges gave this grant."""
        # ON TABLES covers views and foreign tables too
        kind = (
            "tables" if p.object_type in ("views", "foreign_tables") else p.object_type
        )
        if kind not in ("tables", "sequences", "functions", "schemas"):
            return False
        schema = schema_of(p.object_name)
        owner = owner_of.get((p.object_type, p.object_name))
        if owner is None:
            return False
        anywhere = (kind, owner, "", p.grantee, p.privilege) in defaulted
        here = kind != "schemas" and (
            (kind, owner, schema, p.grantee, p.privilege) in defaulted
        )
        return anywhere or here

    want_privileges = {p for p in want_privileges if not implied(p)}
    have_privileges = {p for p in have_privileges if not implied(p)}
    for p in sorted(want_privileges - have_privileges):
        plan.operations.append(
            Grant(
                grantee=p.grantee,
                object_type=p.object_type,
                object_name=p.object_name,
                privilege=p.privilege,
                grantee_identity=identity(p.grantee),
            )
        )
    # explained grants only escape a revoke: one the spec also names is still
    # compared, or it would look missing and be granted again
    for p in sorted(p for p in have_privileges - want_privileges if not explained(p)):
        plan.operations.append(
            Revoke(
                grantee=p.grantee,
                object_type=p.object_type,
                object_name=p.object_name,
                privilege=p.privilege,
                grantee_identity=identity(p.grantee),
            )
        )
    # a spec never gives the right to grant on: where a privilege it keeps is held
    # WITH GRANT OPTION, the option is drift (a privilege revoked takes it along)
    for p in sorted(current.grant_options & have_privileges & want_privileges):
        plan.operations.append(
            RevokeGrantOption(
                grantee=p.grantee,
                object_type=p.object_type,
                object_name=p.object_name,
                privilege=p.privilege,
                grantee_identity=identity(p.grantee),
            )
        )

    if spec.engine == "dsql":
        plan.operations += _plan_iam(spec, current, managed - builtins)
    defaults = _plan_defaults(
        spec, current, identity, problems, managed, scope, plan.notes
    )
    if redshift:
        defaults = _owners_can_create(
            defaults,
            current,
            owner_of,
            current.memberships | want_members,
            current.privileges | want_privileges,
            plan.warnings,
        )
    plan.operations += defaults
    plan.operations += _plan_rls(
        spec, current, normalized or {}, problems, plan.warnings
    )
    plan.operations += _plan_publications(spec, current, problems, plan.warnings)
    if spec.masking is not None:
        plan.operations += masking.plan(
            spec,
            current,
            masks,
            lambda name: "user" if identity(name) == "user" else "role",
            problems,
            plan.notes,
        )
    if spec.rls is not None:
        plan.operations += redshift_rls.plan(
            spec,
            current,
            rls,
            lambda name: (
                identity(name) if identity(name) in ("user", "group") else "role"
            ),
            problems,
            plan.notes,
        )
    if problems:
        raise PlanError(problems)

    plan.operations += _plan_superusers(spec, current, plan, identity)
    plan.operations = _within_reach(plan, current)
    plan.operations = _acting_as(plan, current, managed)
    plan.operations.sort(key=lambda op: op.order)  # stable: keeps the sorted order
    if spec.engine == "postgres":
        plan.warnings += _exposed(spec, current, plan.operations)
    return plan


# the role Supabase's Data API signs in as, and what reads or writes a table's rows
API_ROLE = "authenticator"
_ROW_PRIVILEGES = ("select", "insert", "update", "delete")


def _exposed(spec: Spec, current: State, operations: list[Operation]) -> list[str]:
    """Warn where the Data API reaches rows past row-level security.

    Supabase's Data API (PostgREST) signs in as ``authenticator`` and switches to
    one of its roles: anon, authenticated, a custom JWT role. Anyone with the
    project's anon key acts as one, so, once the plan has run, a table with
    row-level security off, or a view that runs with its owner's rights, that such
    a role can read or write in a schema it can use is said. A role that bypasses
    row-level security (service_role) is the server's, and the platform's own
    tables are its business: only what the connected user can change, outside a
    schema the platform owns, is said (Supabase's supabase_functions belongs to
    supabase_admin, though postgres can act as its tables' owner).
    """
    joins = {m for m in current.memberships if m.member == API_ROLE}
    joins |= {
        Membership(op.member, op.role)
        for op in operations
        if isinstance(op, AddMember) and op.member == API_ROLE
    }
    api = {
        m.role
        for m in joins
        if not (
            (role := current.roles.get(m.role))
            and (role.superuser or "bypassrls" in role.attributes)
        )
    }
    held = {p for p in current.privileges if p.grantee in api or p.grantee == "public"}
    rls = {table: enabled for table, (enabled, _) in current.rls.items()}
    defaults = set(current.default_privileges)
    for op in operations:
        if isinstance(op, (Grant, Revoke)):
            p = Privilege(op.grantee, op.object_type, op.object_name, op.privilege)
            if isinstance(op, Grant):
                held.add(p)
            else:
                held.discard(p)
        elif isinstance(op, (GrantDefault, RevokeDefault)):
            d = DefaultGrant(
                op.owner, op.in_schema, op.object_type, op.grantee, op.privilege
            )
            if isinstance(op, GrantDefault):
                defaults.add(d)
            else:
                defaults.discard(d)
        elif isinstance(op, (EnableRowSecurity, DisableRowSecurity)):
            rls[op.table] = isinstance(op, EnableRowSecurity)
    usable = {
        (p.grantee, p.object_name)
        for p in held
        if p.object_type == "schemas" and p.privilege == "usage"
    }
    reach: dict[str, dict[str, set[str]]] = {}
    for p in held:
        if p.object_type not in ("tables", "views", "foreign_tables", "columns"):
            continue
        if p.privilege not in _ROW_PRIVILEGES:
            continue
        relation = (
            parent(p.object_name) if p.object_type == "columns" else p.object_name
        )
        schema = schema_of(relation)
        if _platforms(schema, current):
            continue
        # what PUBLIC holds, every API role holds, as it does PUBLIC's USAGE
        if p.grantee == "public":
            who = "PUBLIC"
            users = api | {"public"}
        elif p.grantee in api:
            who = p.grantee
            users = {p.grantee, "public"}
        else:
            continue
        if any((user, schema) in usable for user in users):
            reach.setdefault(relation, {}).setdefault(who, set()).add(p.privilege)
    warnings = []
    for relation, by in sorted(reach.items()):
        who = ", ".join(
            f"{name} ({', '.join(sorted(privileges)).upper()})"
            for name, privileges in sorted(by.items())
        )
        switchable = (
            current.rls_switchable is None or relation in current.rls_switchable
        )
        if relation in current.objects.get("foreign_tables", ()):
            warnings.append(
                f"{relation}: a foreign table, and {who} can reach it: every row "
                "its server returns is open to them"
            )
        elif rls.get(relation) is False and switchable:
            warnings.append(
                f"{relation}: row-level security is off, and {who} can reach it: "
                "every row is open to them"
            )
        elif relation in current.definer_views:
            warnings.append(
                f"{relation}: {who} can reach this view, which runs with its owner's "
                "rights, past the row-level security of the tables it reads "
                "(security_invoker = true makes it run with theirs)"
            )
    return warnings + _exposed_by_default(defaults, api, usable, current)


def _exposed_by_default(
    defaults: set[DefaultGrant],
    api: set[str],
    usable: set[tuple[str, str]],
    current: State,
) -> list[str]:
    """Warn where default privileges give the Data API's roles each new table.

    PostgreSQL makes a table with row-level security off, so its rows are open to
    them until it is turned on. Supabase's own defaults in public did this until
    it stopped them; a spec imported before then still lists them. Only defaults
    of an owner the connected user can act as, outside a schema the platform owns,
    are said: the others (Supabase's storage, say) are the platform's.
    """
    acts_as = current.acts_as
    given: dict[tuple[str, str], dict[str, set[str]]] = {}
    for d in defaults:
        if d.object_type != "tables" or d.privilege not in _ROW_PRIVILEGES:
            continue
        if acts_as is not None and d.owner not in acts_as:
            continue
        if d.schema and _platforms(d.schema, current):
            continue
        if d.grantee == "public":
            who, users = "PUBLIC", api | {"public"}
        elif d.grantee in api:
            who, users = d.grantee, {d.grantee, "public"}
        else:
            continue
        if d.schema and not any((user, d.schema) in usable for user in users):
            continue
        given.setdefault((d.owner, d.schema), {}).setdefault(who, set()).add(
            d.privilege
        )
    warnings = []
    for (owner, schema), by in sorted(given.items()):
        who = ", ".join(
            f"{name} ({', '.join(sorted(privileges)).upper()})"
            for name, privileges in sorted(by.items())
        )
        where = f"in {schema}" if schema else "in every schema"
        warnings.append(
            f"each table {owner} creates {where} is given to {who} by default "
            "privileges: its rows are open to them until its row-level security is "
            "turned on"
        )
    return warnings


def _scope(principal) -> tuple[set[str], set[tuple[str, str]]]:
    """Return the schemas, databases and foreign servers a built-in role's grants name.

    Databases and foreign servers are (type, name), so one of each with the same
    name stay apart.
    """
    schemas: set[str] = set()
    unqualified: set[tuple[str, str]] = set()
    for kind, grants in principal.privileges.items():
        for patterns in grants.values():
            for pattern in patterns:
                if kind in UNQUALIFIED:
                    unqualified.add((kind, pattern))
                elif kind == "schemas":
                    schemas.add(pattern)
                else:
                    schemas.add(schema_of(pattern))
    return schemas, unqualified


def _in_scope(p: Privilege, scope: tuple[set[str], set[tuple[str, str]]]) -> bool:
    """Return whether a grant is on an object the spec's scope covers."""
    schemas, unqualified = scope
    if p.object_type in UNQUALIFIED:
        return (p.object_type, p.object_name) in unqualified
    if p.object_type == "schemas":
        return p.object_name in schemas
    return schema_of(p.object_name) in schemas


def _plan_rls(
    spec: Spec,
    current: State,
    normalized: Normalized,
    problems: list[str],
    warnings: list[str],
) -> list[Operation]:
    """Plan row-level security for the tables the spec lists; others are left alone.

    Only a table's owner switches its row-level security; on a table the connected
    user can't act as the owner of (a platform's, such as Supabase's
    storage.objects) a switch is warned about and skipped, and its policies are
    still planned.
    """
    ops: list[Operation] = []
    for table, rls in sorted(spec.row_level_security.items()):
        if table not in current.rls:
            problems.append(f"row_level_security.{table}: the table does not exist")
            continue
        enabled, forced = current.rls[table]
        switches: list[Operation] = []
        if rls.enabled and not enabled:
            switches.append(EnableRowSecurity(table=table))
        elif enabled and not rls.enabled:
            switches.append(DisableRowSecurity(table=table))
        if rls.force != forced:
            switches.append(ForceRowSecurity(table=table, force=rls.force))
        if switches and not (
            current.rls_switchable is None or table in current.rls_switchable
        ):
            owner = current.owners.get(("tables", table), "another role")
            warnings.append(
                f"row_level_security.{table}: owned by {owner}, which the connected "
                "user can't act as, so only it switches row-level security "
                f"(enabled: {str(enabled).lower()}, force: {str(forced).lower()}); "
                "skipped, its policies are still planned"
            )
            switches = []
        ops += switches
        for name, p in sorted(rls.policies.items()):
            roles = tuple(sorted(p.to))
            using, check = normalized.get((table, name), (p.using, p.with_check))
            create = CreatePolicy(
                table=table,
                name=name,
                command=p.command,
                permissive=p.permissive,
                roles=roles,
                using=p.using,
                with_check=p.with_check,
            )
            have = current.policies.get((table, name))
            if have is None:
                ops.append(create)
            elif (
                have.command != p.command
                or have.permissive != p.permissive
                or (have.using and not using)
                or (have.with_check and not check)
            ):
                # ALTER POLICY can't change these, or remove a clause: replace it
                ops += [DropPolicy(table=table, name=name), create]
            elif have.roles != roles or have.using != using or have.with_check != check:
                ops.append(
                    AlterPolicy(
                        table=table,
                        name=name,
                        roles=roles,
                        using=p.using,
                        with_check=p.with_check,
                    )
                )
        for (policy_table, name), _ in sorted(current.policies.items()):
            if policy_table == table and name not in rls.policies:
                ops.append(DropPolicy(table=table, name=name))
    return ops


def _plan_superusers(
    spec: Spec, current: State, plan: Plan, identity
) -> list[Operation]:
    """Plan who is a superuser, when manage.superusers lists who may be one.

    Any other superuser is warned about on every plan, and made an ordinary role
    behind --allow-superuser; a listed role that isn't one is made one, behind the
    same flag. Never changed: the connected user (the apply would cut itself
    off), the platform's own (rdsadmin, supabase_admin ...) and PostgreSQL's
    bootstrap superuser. Only a superuser changes superusers: for anyone else, as
    on RDS, Aurora or Supabase, the plan is an audit.
    """
    listed = spec.manage.superusers
    if listed is None:
        return []
    me = current.current_user
    able = me is not None and _superuser(current, me)
    superusers = {name for name, role in current.roles.items() if role.superuser}
    kept = {name for name in superusers if _system_role(name)} | {current.bootstrap}
    created = {op.name for op in plan.operations if isinstance(op, CreateRole)}
    ops: list[Operation] = []
    for name in sorted(superusers - set(listed) - kept):
        warning = f"{name} is a superuser, which manage.superusers doesn't list"
        if name == me:
            warning += "; it's the connected user, so it stays one"
        plan.warnings.append(warning)
        if able and name != me:
            ops.append(SetSuperuser(name=name, enabled=False, identity=identity(name)))
    for name in sorted(set(listed) - superusers):
        if name not in current.roles and name not in created:
            plan.warnings.append(f"manage.superusers: {name} does not exist; skipped")
        elif able:
            ops.append(SetSuperuser(name=name, enabled=True, identity=identity(name)))
            # Redshift doesn't show whose password is disabled, only refuses them
            principal = spec.principals.get(name)
            password_env = principal.password_env if principal else None
            if spec.engine == "redshift" and not (
                password_env and os.environ.get(password_env)
            ):
                plan.notes.append(
                    f"{name}: Redshift refuses a superuser without a password; if "
                    "its password is disabled (an IAM user's), give it a password_env "
                    "that is set, or apply fails and changes nothing"
                )
    if ops == [] and not able and plan.warnings and me is not None:
        plan.notes.append(
            f"superusers: {me} isn't one, so only a superuser can change them; "
            "this plan is an audit"
        )
    return ops


def _plan_publications(
    spec: Spec, current: State, problems: list[str], warnings: list[str]
) -> list[Operation]:
    """Plan the tables of the publications the spec lists; others are left alone.

    pgsesame never creates or drops a publication. One FOR ALL TABLES has no list
    to manage; one the connected user can't act as the owner of is warned about
    and skipped, as only its owner changes it.
    """
    ops: list[Operation] = []
    tables = current.objects.get("tables", set())
    for name, publication in sorted(spec.publications.items()):
        where = f"publications.{name}"
        if name not in current.publications:
            problems.append(f"{where}: the publication does not exist")
            continue
        owner, all_tables = current.publications[name]
        if all_tables:
            problems.append(f"{where}: FOR ALL TABLES, so it has no tables to list")
            continue
        want: set[str] = set()
        for pattern in publication.tables:
            matched = _expand(pattern, tables)
            if not matched and not pattern.endswith(".*"):
                warnings.append(f"{where}.tables: {pattern} does not exist; skipped")
            want |= matched
        have = {table for pub, table in current.publication_tables if pub == name}
        changes: list[Operation] = [
            AddToPublication(publication=name, table=table)
            for table in sorted(want - have)
        ]
        changes += [
            RemoveFromPublication(publication=name, table=table)
            for table in sorted(have - want)
        ]
        if changes and current.acts_as is not None and owner not in current.acts_as:
            warnings.append(
                f"{where}: owned by {owner}, which the connected user can't act as, "
                "so only it changes the tables; skipped"
            )
            continue
        ops += changes
    return ops


def _within_reach(plan: Plan, current: State) -> list[Operation]:
    """Drop the role changes the connected user can't make; note each one.

    An RDS or Aurora admin user (or Supabase's postgres) is not a superuser: from
    PostgreSQL 16 on it alters and grants only the roles it has ADMIN OPTION on,
    so a role someone else created is reported rather than failing the apply.
    A role the plan creates is the user's own.
    """
    administers = current.administers
    settable = (
        set(ATTRIBUTES) if current.sets_attributes is None else current.sets_attributes
    )
    created = {op.name for op in plan.operations if isinstance(op, CreateRole)}

    def reachable(role: str) -> bool:
        """Return whether the plan may alter this role: it creates or administers it."""
        return administers is None or role in created or role in administers

    kept: list[Operation] = []
    for op in plan.operations:
        if isinstance(op, AlterLogin) and not reachable(op.name):
            plan.notes.append(
                f"{op.name}: can't change its login as this user: needs ADMIN "
                "OPTION on it (or a superuser)"
            )
        elif isinstance(op, SetConnectionLimit) and not reachable(op.name):
            plan.notes.append(
                f"{op.name}: can't change its connection limit as this user: needs "
                "ADMIN OPTION on it (or a superuser)"
            )
        elif isinstance(op, SetAttribute) and not reachable(op.name):
            plan.notes.append(
                f"{op.name}: can't change its {op.attribute.upper()} as this user: "
                "needs ADMIN OPTION on it (or a superuser)"
            )
        elif isinstance(op, SetAttribute) and op.attribute not in settable:
            plan.notes.append(
                f"{op.name}: can't change its {op.attribute.upper()} as this user: "
                "needs it itself, with CREATEROLE (PostgreSQL 16+), or a superuser"
            )
        elif isinstance(op, (AddMember, RemoveMember)) and not reachable(op.role):
            verb = "grant" if isinstance(op, AddMember) else "revoke"
            plan.notes.append(
                f"{op.member}: can't {verb} {op.role} as this user: needs ADMIN "
                f"OPTION on {op.role} (or a superuser)"
            )
        else:
            kept.append(op)
    return kept


def _plan_defaults(
    spec: Spec,
    current: State,
    identity,
    problems: list[str],
    managed: set[str],
    scope: dict[str, tuple[set[str], set[tuple[str, str]]]],
    notes: list[str],
) -> list[Operation]:
    """Plan default privileges: what the spec's principals get on future objects.

    Managed: every entry whose grantee the spec declares, whoever the owner is.
    An entry for another grantee is someone else's and left alone. A built-in
    role's entries are managed only in the schemas the spec names for it: those
    its privileges name, and those of its own rules ("" for every schema).
    """
    want: set[DefaultGrant] = set()
    for i, rule in enumerate(spec.default_privileges):
        if rule.owner not in current.roles and rule.owner not in spec.principals:
            problems.append(
                f"default_privileges[{i}].owner: {rule.owner} does not exist"
            )
            continue
        if _superuser(current, rule.grantee):  # it reads anything anyway
            notes.append(
                f"default_privileges[{i}]: {rule.grantee} is a superuser; left alone"
            )
            continue
        for kind, privileges in rule.grants().items():
            for privilege in privileges:
                spelt = "temporary" if privilege == "temp" else privilege
                want.add(
                    DefaultGrant(
                        rule.owner, rule.in_schema or "", kind, rule.grantee, spelt
                    )
                )
    schemas = set(spec.manage.schemas)
    builtin_schemas = {name: set(s) for name, (s, _) in scope.items()}
    for rule in spec.default_privileges:
        if rule.grantee in builtin_schemas:
            builtin_schemas[rule.grantee].add(rule.in_schema or "")
    # only an owner, or a role acting as it, changes its default privileges: those
    # of another (Supabase's supabase_admin) are left alone
    have = {
        d
        for d in current.default_privileges
        if d.grantee in managed
        and (not schemas or d.schema in schemas)
        and (d.grantee not in scope or d.schema in builtin_schemas[d.grantee])
        and (current.acts_as is None or d.owner in current.acts_as)
    }
    have = {
        d
        for d in have
        if d.object_type in ("tables", "sequences", "functions", "schemas")
    }
    # a default privilege pgsesame doesn't model is reported and left in place,
    # never revoked (there's no keyword for it), as for grants
    known = PRIVILEGES[spec.engine]
    for d in sorted(d for d in have if d.privilege not in known.get(d.object_type, ())):
        notes.append(
            f"{d.grantee} gets {d.privilege.upper()} on {d.object_type} {d.owner} "
            "creates, which pgsesame doesn't manage; left as it is"
        )
    have = {d for d in have if d.privilege in known.get(d.object_type, ())}

    def op(cls, d: DefaultGrant) -> Operation:
        """Return the operation (``cls``) for a default privilege."""
        return cls(
            owner=d.owner,
            in_schema=d.schema,
            object_type=d.object_type,
            privilege=d.privilege,
            grantee=d.grantee,
            grantee_identity=identity(d.grantee),
            owner_identity=identity(d.owner),
        )

    return [op(GrantDefault, d) for d in sorted(want - have)] + [
        op(RevokeDefault, d) for d in sorted(have - want)
    ]


def _acting_as(plan: Plan, current: State, managed: set[str]) -> list[Operation]:
    """Make the connected user a member of the roles it acts for; note the rest.

    Changing a role's default privileges needs its rights (membership with
    INHERIT), and giving it an object needs SET ROLE to it. A CREATEROLE user that
    isn't a superuser gets neither on the roles it creates from PostgreSQL 16 on,
    only ADMIN OPTION: with that it grants itself the role first. A role it
    neither creates nor administers is noted and its changes dropped, rather than
    failing the apply. So is every one when the spec manages the user itself: its
    memberships are then the spec's to give.
    """
    me, acts = current.current_user, current.acts_as
    if acts is None or me is None or _superuser(current, me):
        return plan.operations
    sets = current.sets_role if current.sets_role is not None else acts
    created = {op.name for op in plan.operations if isinstance(op, CreateRole)}
    administers = current.administers

    def needed(op: Operation) -> list[str]:
        """Return the roles the user must be a member of to run ``op``."""
        if isinstance(op, (GrantDefault, RevokeDefault)):
            return [op.owner] if op.owner not in acts else []
        if isinstance(op, AlterOwner):
            return [op.owner] if op.owner not in sets else []
        return []

    gates: dict[str, set[Gate | None]] = {}
    kept: list[Operation] = []
    for op in plan.operations:
        roles = needed(op)
        out = [
            r
            for r in roles
            if me in managed
            or (r not in created and administers is not None and r not in administers)
        ]
        if out:
            plan.notes.append(
                f"{out[0]}: can't act as it as this user, to run "
                f"{op.statement().as_string(None)}: needs to be a member of it (or "
                "a superuser)"
            )
            continue
        for role in roles:
            gates.setdefault(role, set()).add(op.needs)
        kept.append(op)
    # a grant per role, ungated if a statement that needs it is; else one per flag,
    # so it runs only with a statement that needs it
    options = (current.server_version or 0) >= 160000
    for role, g in sorted(gates.items()):
        flags = [None] if None in g else sorted(f for f in g if f is not None)
        kept += [ActAs(role=role, gated=f, options=options) for f in flags]
    return kept


def _check_provider(
    name: str, kind: str, current: State, problems: list[str], warnings: list[str]
) -> None:
    """Check an identity provider's user or role before Redshift is asked to create it.

    Redshift links it to the provider's user or group of that name, and refuses
    one the provider doesn't have. Identity Center names a user by email.
    """
    if current.identity_providers is None:
        return
    namespace, rest = name.split(":", 1)
    provider = current.identity_providers.get(namespace)
    if provider is None:
        warnings.append(
            f"principals.{name}: no identity provider on this database has the "
            f"namespace {namespace} (svv_identity_providers), so Redshift has no "
            "user or group to link it to"
        )
    elif provider == "awsidc" and kind == "user" and "@" not in rest:
        problems.append(
            f"principals.{name}: Redshift names an Identity Center user by its "
            f"email ({namespace}:jane@example.com), and refuses any other name"
        )


def _owners_can_create(
    defaults: list[Operation],
    current: State,
    owner_of: dict[tuple[str, str], str],
    memberships: set[Membership],
    privileges: set[Privilege],
    warnings: list[str],
) -> list[Operation]:
    """Return the default privileges Redshift will take; warn about the rest.

    Redshift refuses ``ALTER DEFAULT PRIVILEGES FOR USER x IN SCHEMA s`` unless
    ``x`` may create in ``s``, even run by a superuser (PostgreSQL doesn't check).
    Such an entry would fail the whole apply, so it's warned about and skipped.
    Redshift refuses a revoke there too. ``memberships`` and ``privileges`` are
    what holds once the plan's grants have run, as they run before default
    privileges change (and its revokes after).
    """
    member_of: dict[str, set[str]] = {}
    for m in memberships:
        member_of.setdefault(m.member, set()).add(m.role)

    def holders(name: str) -> set[str]:
        """Return ``name``, every group and role it is in (through roles too), PUBLIC."""
        found, todo = {name, "public"}, [name]
        while todo:
            for role in member_of.get(todo.pop(), ()):
                if role not in found:
                    found.add(role)
                    todo.append(role)
        return found

    def can_create(owner: str, schema: str) -> bool:
        """Return whether ``owner`` may create in ``schema`` once the plan is applied."""
        role = current.roles.get(owner)
        if role and role.superuser:
            return True
        # owning it counts only if it does now and keeps it: a change of owner
        # runs only with --allow-owner, so the plan can't count on one
        key = ("schemas", schema)
        if current.owners.get(key) == owner and owner_of.get(key) == owner:
            return True
        return any(
            Privilege(h, "schemas", schema, "create") in privileges
            for h in holders(owner)
        )

    kept: list[Operation] = []
    refused: set[tuple[str, str]] = set()
    for op in defaults:
        if isinstance(op, (GrantDefault, RevokeDefault)) and op.in_schema:
            if not can_create(op.owner, op.in_schema):
                refused.add((op.owner, op.in_schema))
                continue
        kept.append(op)
    for owner, schema in sorted(refused):
        hint = (
            # its group roles are granted at sign-in, which this check doesn't see
            "its identity provider's group roles don't count here; GRANT CREATE "
            f"ON SCHEMA {schema} to it, or leave out schema: to cover what it "
            "creates in every schema"
            if provider_managed(owner)
            else f"GRANT CREATE ON SCHEMA {schema} to it, or fix the entry's owner"
        )
        warnings.append(
            f"default_privileges: {owner} can't create in {schema}, and Redshift "
            f"changes default privileges for a user only where it can; skipped "
            f"({hint})"
        )
    return kept


def public_create_notes(state: State, schemas: list[str] | None) -> list[str]:
    """Return a warning per schema in scope where PUBLIC (every user) may CREATE.

    Unless the spec declares PUBLIC's grants for the schema, this is said, not
    revoked: any user can create objects there (and on PostgreSQL before 15,
    functions that shadow ones other users call).
    """
    return [
        f"schema {p.object_name}: PUBLIC (every user) can CREATE in it, which "
        "the spec doesn't manage; REVOKE CREATE ON SCHEMA "
        f"{p.object_name} FROM PUBLIC closes it (or declare public: "
        "{type: builtin} with its grants)"
        for p in sorted(state.public_privileges)
        if p.object_type == "schemas"
        and p.privilege == "create"
        and (not schemas or p.object_name in schemas)
    ]


def _plan_iam(spec: Spec, current: State, managed: set[str]) -> list[Operation]:
    """Return the AWS IAM GRANT and REVOKE that link the spec's IAM identities."""
    want = {(name, arn) for name, p in spec.principals.items() for arn in p.iam}
    have = {(role, arn) for role, arn in current.iam_links if role in managed}
    return [LinkIam(role=r, arn=a) for r, a in sorted(want - have)] + [
        UnlinkIam(role=r, arn=a) for r, a in sorted(have - want)
    ]


def unmanaged_notes(privileges: set[Privilege], outcome: str) -> list[str]:
    """Return one note per privilege and object type pgsesame doesn't manage.

    A warehouse can hold thousands (GRANT ALL on views gives Redshift's INSERT,
    DELETE ... on each): a count and a few examples, not a line each.
    """
    by_kind: dict[tuple[str, str], list[Privilege]] = {}
    for p in sorted(privileges):
        by_kind.setdefault((p.privilege, p.object_type), []).append(p)
    notes = []
    for (privilege, kind), held in sorted(by_kind.items()):
        examples = ", ".join(f"{p.grantee} on {p.object_name}" for p in held[:3])
        more = f", and {len(held) - 3} more" if len(held) > 3 else ""
        if len(held) == 1:
            count, said = "1 grant", outcome.replace("they are", "it is")
        else:
            count, said = f"{len(held)} grants", outcome
        notes.append(
            f"{privilege.upper()} on {kind} isn't a privilege pgsesame manages: "
            f"{count} {said} ({examples}{more})"
        )
    return notes


def _superuser(current: State, name: str) -> bool:
    """Return whether a role is a superuser on the server."""
    role = current.roles.get(name)
    return role is not None and role.superuser


# roles that give a member a superuser's power, or a platform admin's: running
# programs and reading or writing files as the server, or the managed platforms'
# stand-ins for a superuser
ADMIN_ROLES = frozenset(
    {
        "pg_execute_server_program",
        "pg_read_server_files",
        "pg_write_server_files",
        "rds_superuser",
        "cloudsqlsuperuser",
        "alloydbsuperuser",
        "azure_pg_admin",
        "supabase_admin",
        "sys:superuser",
    }
)


def _powerful(current: State, wanted: set[Membership]) -> set[str]:
    """Return the roles whose membership makes a superuser or a platform admin.

    A superuser, an admin role, and any role that is (or the plan makes) a member
    of one of those: membership passes through roles, so joining it is the same.
    """
    out = {n for n, r in current.roles.items() if r.superuser} | ADMIN_ROLES
    edges = current.memberships | wanted
    grew = True
    while grew:
        more = {m.member for m in edges if m.role in out} - out
        out |= more
        grew = bool(more)
    return out


def _system_role(name: str) -> bool:
    """Return whether a role is the platform's own (never adopted by prefix)."""
    return name.startswith(
        ("pg_", "rds", "sys:", "cloudsql", "alloydb", "supabase")
    ) or name in ("postgres", "PUBLIC", "dbowner")  # dbowner: Aurora DSQL's


def _platforms(schema: str, current: State) -> bool:
    """Return whether a platform's admin role, one the user can't act as, owns a schema.

    Owning its tables doesn't make them the user's (Supabase's supabase_functions,
    owned by supabase_admin). A schema the plan creates, or one owned by postgres
    or pg_database_owner, stays the user's.
    """
    owner = current.owners.get(("schemas", schema))
    return (
        current.acts_as is not None
        and owner is not None
        and owner not in current.acts_as
        and owner.startswith(("supabase", "rds", "cloudsql", "alloydb"))
    )


def _in_managed_schemas(p: Privilege, spec: Spec) -> bool:
    """Return whether manage.schemas (if any) covers the privilege's object."""
    schemas = spec.manage.schemas
    if not schemas or p.object_type in UNQUALIFIED:
        return True
    schema = p.object_name if p.object_type == "schemas" else schema_of(p.object_name)
    return schema in schemas

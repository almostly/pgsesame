"""The statements a plan is made of, as typed objects.

Each operation knows its kind (``create``, ``change`` or ``remove``, which the plan
colours green, yellow and red), whether it takes something away (revokes and
membership removals need ``--allow-revoke``, drops ``--allow-drop``, owner changes
``--allow-owner``), and how to
render itself with ``psycopg.sql``, so names are always quoted and never pasted
into SQL text.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, Literal, cast

from psycopg import sql
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    model_validator,
)

from pgsesame.spec import ATTRIBUTES, PRIVILEGES, one_expression, provider_managed
from pgsesame.state import Identity, parent, split

if TYPE_CHECKING:  # LiteralString is typing's from Python 3.11 on
    from typing_extensions import LiteralString

Kind = Literal["create", "change", "remove"]
# what apply needs a flag for: taking access away (revoke), dropping (drop), and
# changing an owner (owner: the old owner loses what owning gave it)
Gate = Literal["revoke", "drop", "owner", "superuser"]

# GRANT's keyword for each object type, and each privilege's keyword, written out
# as constants: psycopg.sql only takes literal strings as SQL
_ON = {
    "databases": sql.SQL("DATABASE"),
    "schemas": sql.SQL("SCHEMA"),
    "tables": sql.SQL("TABLE"),
    "views": sql.SQL("TABLE"),
    "sequences": sql.SQL("SEQUENCE"),
    "columns": sql.SQL("TABLE"),
    "functions": sql.SQL("ROUTINE"),  # a function or a procedure
    "foreign_tables": sql.SQL("TABLE"),
    "foreign_servers": sql.SQL("FOREIGN SERVER"),
}
# the types whose names are schema-qualified
_IN_SCHEMA = ("tables", "views", "sequences", "foreign_tables")
_PRIVILEGE = {
    "alter": sql.SQL("ALTER"),
    "connect": sql.SQL("CONNECT"),
    "create": sql.SQL("CREATE"),
    "delete": sql.SQL("DELETE"),
    "drop": sql.SQL("DROP"),
    "execute": sql.SQL("EXECUTE"),
    "insert": sql.SQL("INSERT"),
    "maintain": sql.SQL("MAINTAIN"),
    "references": sql.SQL("REFERENCES"),
    "select": sql.SQL("SELECT"),
    "temp": sql.SQL("TEMP"),
    "temporary": sql.SQL("TEMPORARY"),
    "trigger": sql.SQL("TRIGGER"),
    "truncate": sql.SQL("TRUNCATE"),
    "update": sql.SQL("UPDATE"),
    "usage": sql.SQL("USAGE"),
}
assert set(_PRIVILEGE) >= set().union(
    *(p for engine in PRIVILEGES.values() for p in engine.values())
), "every privilege the spec accepts needs its keyword here"


# argument types as the catalog writes them: names, dots, quotes, [], spaces, commas
_ARGUMENT_TYPES = re.compile(r'^[\w .,"\[\]]*$')


def _routine(name: str) -> sql.Composed:
    """Return ``ROUTINE s.f(types)`` for a function named ``s.f(types)``.

    The types come from the catalog and are written as SQL, checked first: a name
    is quoted, the types can't be.
    """
    schema, rest = split(name)
    routine, types = rest.split("(", 1)
    types = types.removesuffix(")")
    if not _ARGUMENT_TYPES.match(types):
        raise ValueError(f"{name}: not a function's argument types")
    return sql.SQL("{} {}({})").format(
        _ON["functions"],
        sql.Identifier(schema, routine),
        sql.SQL(cast("LiteralString", types)),
    )


def _object(object_type: str, name: str) -> sql.Composed:
    """Return what a GRANT is ON: ``TABLE s.t``, ``SCHEMA s``; a column's table."""
    if object_type == "functions":
        return _routine(name)
    if object_type == "columns":  # the table a column grant is ON
        name = parent(name)
    parts = split(name) if object_type in (*_IN_SCHEMA, "columns") else [name]
    return sql.SQL("{} {}").format(_ON[object_type], sql.Identifier(*parts))


def _privilege_on(privilege: str, object_type: str, name: str) -> sql.Composed:
    """Return ``SELECT ON TABLE s.t``, or for a column ``SELECT (c) ON TABLE s.t``."""
    if object_type == "columns":
        column = sql.Identifier(split(name)[-1])
        return sql.SQL("{} ({}) ON {}").format(
            _privilege(privilege), column, _object(object_type, name)
        )
    return sql.SQL("{} ON {}").format(_privilege(privilege), _object(object_type, name))


def _privilege(privilege: str) -> sql.SQL:
    """Return a privilege's SQL keyword."""
    return _PRIVILEGE[privilege]


class Operation(BaseModel):
    """One statement in a plan."""

    model_config = ConfigDict(frozen=True)

    kind: ClassVar[Kind] = "create"
    gate: ClassVar[Gate | None] = None  # the flag apply needs to run it
    order: ClassVar[int] = 0  # position in the plan: dependencies first

    @property
    def needs(self) -> Gate | None:
        """Return the flag apply needs to run this operation, if any."""
        return self.gate

    @property
    def alone(self) -> bool:
        """Return whether this runs outside the apply's transaction, before it."""
        return False

    def statement(self) -> sql.Composed:
        """Return the SQL to run."""
        raise NotImplementedError

    def display(self) -> sql.Composed:
        """Return the SQL to show in a plan (secrets masked)."""
        return self.statement()


def _grantee(name: str, identity: Identity) -> sql.Composed:
    """Return a grantee as GRANT and REVOKE name it: Redshift says GROUP and ROLE."""
    if name == "public":  # PUBLIC, every user: a keyword (no role can be named so)
        return sql.SQL("{}").format(sql.SQL("PUBLIC"))
    if identity == "group":
        return sql.SQL("GROUP {}").format(sql.Identifier(name))
    if identity == "role":
        return sql.SQL("ROLE {}").format(sql.Identifier(name))
    return sql.SQL("{}").format(sql.Identifier(name))


class CreateRole(Operation):
    """Create a principal: a PostgreSQL role, or a Redshift user, group or role."""

    order: ClassVar[int] = 10
    op: Literal["create_role"] = "create_role"
    name: str
    identity: Identity = "pg"
    login: bool = False
    # SecretStr: the password never shows in a repr, a log or an error; only
    # statement() unwraps it, into a quoted literal
    password: SecretStr | None = Field(None, exclude=True)  # never saved
    # where apply finds the password again when it runs a saved change set
    password_env: str | None = None
    password_disabled: bool = False
    connection_limit: int | None = None  # None: unlimited, as a principal is created

    @model_validator(mode="after")
    def _limit_where_it_exists(self) -> CreateRole:
        """Refuse a connection limit on a Redshift group or role: neither has one."""
        if self.connection_limit is not None and self.identity in ("group", "role"):
            raise ValueError(f"a Redshift {self.identity} has no connection limit")
        return self

    @property
    def alone(self) -> bool:
        """Return whether this is an identity provider's group role on Redshift.

        Redshift links one to the provider's group, and refuses to inside a
        transaction block.
        """
        return self.identity == "role" and provider_managed(self.name)

    def _sql(self, password: sql.Composable | None) -> sql.Composed:
        """Return the CREATE statement for this principal, with ``password``."""
        name = sql.Identifier(self.name)
        if self.identity == "group":
            return sql.SQL("CREATE GROUP {}").format(name)
        if self.identity == "role":
            return sql.SQL("CREATE ROLE {}").format(name)
        if self.identity == "user":  # Redshift: a user always has a password clause
            parts = [
                sql.SQL("CREATE USER {} PASSWORD {}").format(
                    name, password if password is not None else sql.SQL("DISABLE")
                )
            ]
        else:
            parts = [
                sql.SQL("CREATE ROLE {}").format(name),
                sql.SQL("LOGIN" if self.login else "NOLOGIN"),
            ]
            if password is not None:
                parts.append(sql.SQL("PASSWORD {}").format(password))
        # in the CREATE: an identity provider's user can't be altered in the
        # transaction that creates it
        if self.connection_limit is not None:
            parts.append(
                sql.SQL("CONNECTION LIMIT {}").format(
                    sql.Literal(self.connection_limit)
                )
            )
        return sql.SQL(" ").join(parts)

    def statement(self) -> sql.Composed:
        """Return the CREATE statement, with the password when there is one."""
        if self.password is None or self.password_disabled:
            return self._sql(None)
        return self._sql(sql.Literal(self.password.get_secret_value()))

    def display(self) -> sql.Composed:
        """Return the CREATE statement with the password masked."""
        if self.password is None or self.password_disabled:
            return self._sql(None)
        return self._sql(sql.SQL("'********'"))


class AlterPassword(Operation):
    """Set a user's password again, from the environment variable the spec names."""

    kind: ClassVar[Kind] = "change"
    # it overrides a password someone set or disabled by hand: --allow-revoke
    gate: ClassVar[Gate | None] = "revoke"
    order: ClassVar[int] = 20
    op: Literal["alter_password"] = "alter_password"
    name: str
    identity: Identity = "pg"
    password: SecretStr | None = Field(None, exclude=True)  # never saved
    password_env: str

    def _sql(self, password: sql.Composable) -> sql.Composed:
        """Return ALTER USER (Redshift) or ALTER ROLE ... PASSWORD ``password``."""
        verb = "ALTER USER" if self.identity == "user" else "ALTER ROLE"
        return sql.SQL("{} {} PASSWORD {}").format(
            sql.SQL(verb), sql.Identifier(self.name), password
        )

    def statement(self) -> sql.Composed:
        """Return the statement with the password, read when the plan was made."""
        if self.password is None:
            raise ValueError(
                f"{self.password_env} is not set: no password for {self.name}"
            )
        return self._sql(sql.Literal(self.password.get_secret_value()))

    def display(self) -> sql.Composed:
        """Return the statement with the password masked."""
        return self._sql(sql.SQL("'********'"))


class AlterLogin(Operation):
    """Let a PostgreSQL role log in, or stop it."""

    kind: ClassVar[Kind] = "change"
    order: ClassVar[int] = 20
    op: Literal["alter_login"] = "alter_login"
    name: str
    login: bool

    def statement(self) -> sql.Composed:
        """Return ALTER ROLE ... LOGIN or NOLOGIN."""
        return sql.SQL("ALTER ROLE {} {}").format(
            sql.Identifier(self.name), sql.SQL("LOGIN" if self.login else "NOLOGIN")
        )


class SetConnectionLimit(Operation):
    """Cap how many connections a user (PostgreSQL: a role) may have at once."""

    kind: ClassVar[Kind] = "change"
    order: ClassVar[int] = 20
    op: Literal["set_connection_limit"] = "set_connection_limit"
    name: str
    limit: int | None  # None: unlimited
    identity: Identity = "pg"

    @property
    def alone(self) -> bool:
        """Return whether this is an identity provider's user on Redshift.

        Redshift alters one (an external user) only outside a transaction block.
        """
        return self.identity == "user" and provider_managed(self.name)

    def statement(self) -> sql.Composed:
        """Return ALTER ROLE ... CONNECTION LIMIT, or Redshift's ALTER USER."""
        unlimited = "UNLIMITED" if self.identity == "user" else "-1"
        return sql.SQL("ALTER {} {} CONNECTION LIMIT {}").format(
            sql.SQL("USER" if self.identity == "user" else "ROLE"),
            sql.Identifier(self.name),
            sql.SQL(unlimited) if self.limit is None else sql.Literal(self.limit),
        )


class SetSuperuser(Operation):
    """Make a role a superuser, or stop it being one: either way a flag of its own."""

    kind: ClassVar[Kind] = "change"
    gate: ClassVar[Gate | None] = "superuser"
    order: ClassVar[int] = 21
    op: Literal["set_superuser"] = "set_superuser"
    name: str
    enabled: bool
    identity: Identity = "pg"

    def statement(self) -> sql.Composed:
        """Return ALTER ROLE ... [NO]SUPERUSER, or Redshift's ALTER USER ... [NO]CREATEUSER."""
        if self.identity == "user":
            keyword = "CREATEUSER" if self.enabled else "NOCREATEUSER"
            return sql.SQL("ALTER USER {} {}").format(
                sql.Identifier(self.name), sql.SQL(keyword)
            )
        keyword = "SUPERUSER" if self.enabled else "NOSUPERUSER"
        return sql.SQL("ALTER ROLE {} {}").format(
            sql.Identifier(self.name), sql.SQL(keyword)
        )


# each attribute's keywords, given and taken, as constants for psycopg.sql
_ATTRIBUTE = {
    "createdb": (sql.SQL("CREATEDB"), sql.SQL("NOCREATEDB")),
    "createrole": (sql.SQL("CREATEROLE"), sql.SQL("NOCREATEROLE")),
    "replication": (sql.SQL("REPLICATION"), sql.SQL("NOREPLICATION")),
    "bypassrls": (sql.SQL("BYPASSRLS"), sql.SQL("NOBYPASSRLS")),
}
assert set(_ATTRIBUTE) == set(ATTRIBUTES), "every attribute needs its keywords"


# a replication connection streams every published row, whatever the grants
POWERFUL_ATTRIBUTES = frozenset({"replication", "bypassrls"})


class SetAttribute(Operation):
    """Give a PostgreSQL role an attribute (CREATEDB ...), or take it away."""

    kind: ClassVar[Kind] = "change"
    order: ClassVar[int] = 20
    op: Literal["set_attribute"] = "set_attribute"
    name: str
    attribute: str
    enabled: bool

    @property
    def needs(self) -> Gate | None:
        """Return the flag this change needs, if any.

        Taking an attribute away is access lost (revoke). REPLICATION and
        BYPASSRLS read past grants and row-level security, so giving either is
        superuser-like (superuser).
        """
        if not self.enabled:
            return "revoke"
        return "superuser" if self.attribute in POWERFUL_ATTRIBUTES else None

    def statement(self) -> sql.Composed:
        """Return ALTER ROLE ... CREATEDB, NOCREATEDB and so on."""
        given, taken = _ATTRIBUTE[self.attribute]
        return sql.SQL("ALTER ROLE {} {}").format(
            sql.Identifier(self.name), given if self.enabled else taken
        )


# a system permission's words, checked again where they become SQL
_SYSTEM_PERMISSION = re.compile(r"^[a-z]+( [a-z]+)*$")


class _System(Operation):
    """A Redshift system permission of a role (GRANT ... TO ROLE)."""

    role: str
    permission: str

    def _permission(self) -> sql.SQL:
        """Return the permission as SQL keywords, if it is only words."""
        if not _SYSTEM_PERMISSION.match(self.permission):
            raise ValueError(f"{self.permission}: not a system permission")
        return sql.SQL(cast("LiteralString", self.permission.upper()))


class GrantSystem(_System):
    """Give a Redshift role a system permission."""

    order: ClassVar[int] = 35  # after the role exists
    op: Literal["grant_system"] = "grant_system"

    def statement(self) -> sql.Composed:
        """Return GRANT <permission> TO ROLE ..."""
        return sql.SQL("GRANT {} TO ROLE {}").format(
            self._permission(), sql.Identifier(self.role)
        )


class RevokeSystem(_System):
    """Take a system permission from a Redshift role."""

    kind: ClassVar[Kind] = "remove"
    gate: ClassVar[Gate | None] = "revoke"
    order: ClassVar[int] = 55
    op: Literal["revoke_system"] = "revoke_system"

    def statement(self) -> sql.Composed:
        """Return REVOKE <permission> FROM ROLE ..."""
        return sql.SQL("REVOKE {} FROM ROLE {}").format(
            self._permission(), sql.Identifier(self.role)
        )


_OWNED = {
    "databases": sql.SQL("DATABASE"),
    "schemas": sql.SQL("SCHEMA"),
    "tables": sql.SQL("TABLE"),
    "views": sql.SQL("TABLE"),  # ALTER TABLE ... OWNER TO takes a view on both engines
    "sequences": sql.SQL("SEQUENCE"),
    "foreign_tables": sql.SQL("FOREIGN TABLE"),
    "foreign_servers": sql.SQL("SERVER"),
}


class AlterOwner(Operation):
    """Give an object to the principal the spec says owns it."""

    kind: ClassVar[Kind] = "change"
    # the old owner loses every right owning gave it: run only with --allow-owner
    gate: ClassVar[Gate | None] = "owner"
    order: ClassVar[int] = 15  # after the owners exist, before grants
    op: Literal["alter_owner"] = "alter_owner"
    object_type: str
    object_name: str
    owner: str
    owner_identity: Identity = "pg"

    def statement(self) -> sql.Composed:
        """Return ALTER {DATABASE|SCHEMA|TABLE|SEQUENCE|...} ... OWNER TO ..."""
        parts = (
            split(self.object_name)
            if self.object_type in _IN_SCHEMA
            else [self.object_name]
        )
        return sql.SQL("ALTER {} {} OWNER TO {}").format(
            _OWNED[self.object_type], sql.Identifier(*parts), sql.Identifier(self.owner)
        )


def _membership(
    verb: Literal["add", "remove"],
    member: str,
    member_identity: Identity,
    role: str,
    role_identity: Identity,
) -> sql.Composed:
    """Render a membership change for the kind of identity ``role`` is."""
    add = verb == "add"
    if role_identity == "group":  # Redshift groups hold users
        return sql.SQL("ALTER GROUP {} {} USER {}").format(
            sql.Identifier(role),
            sql.SQL("ADD" if add else "DROP"),
            sql.Identifier(member),
        )
    if role_identity == "role":  # Redshift roles go to users and other roles
        return sql.SQL("{} ROLE {} {} {}").format(
            sql.SQL("GRANT" if add else "REVOKE"),
            sql.Identifier(role),
            sql.SQL("TO" if add else "FROM"),
            _grantee(member, member_identity),
        )
    return sql.SQL("{} {} {} {}").format(
        sql.SQL("GRANT" if add else "REVOKE"),
        sql.Identifier(role),
        sql.SQL("TO" if add else "FROM"),
        sql.Identifier(member),
    )


class ActAs(Operation):
    """Make the connected user a member of ``role``, so it may act as it.

    A CREATEROLE user (an RDS, Aurora or AlloyDB admin user) gets only ADMIN OPTION
    on a role it creates from PostgreSQL 16 on; changing the role's default
    privileges, or giving it an object, needs membership too. ``gated``: the flag
    of the operations that need it, so it runs only with them. ``options``: say
    INHERIT and SET (PostgreSQL 16+), which a NOINHERIT user doesn't get otherwise.
    """

    order: ClassVar[int] = 12  # after the role exists, before it owns anything
    op: Literal["act_as"] = "act_as"
    role: str
    gated: Gate | None = None
    options: bool = False

    @property
    def needs(self) -> Gate | None:
        """Return the flag apply needs to run this operation, if any."""
        return self.gated

    def statement(self) -> sql.Composed:
        """Return GRANT role TO CURRENT_USER, WITH INHERIT and SET from 16 on."""
        return sql.SQL("GRANT {} TO CURRENT_USER{}").format(
            sql.Identifier(self.role),
            sql.SQL(" WITH INHERIT TRUE, SET TRUE" if self.options else ""),
        )


class AddMember(Operation):
    """Make ``member`` a member of ``role`` (a group or role on Redshift)."""

    order: ClassVar[int] = 30
    op: Literal["add_member"] = "add_member"
    member: str
    role: str
    member_identity: Identity = "pg"
    role_identity: Identity = "pg"
    # "superuser": the role is, or leads to, a superuser or a platform's admin
    gated: Gate | None = None

    @property
    def needs(self) -> Gate | None:
        """Return the flag apply needs to run this operation, if any."""
        return self.gated

    def statement(self) -> sql.Composed:
        """Return GRANT role TO member, or Redshift's form for the identity."""
        return _membership(
            "add", self.member, self.member_identity, self.role, self.role_identity
        )


class Grant(Operation):
    """Grant a privilege on an object."""

    order: ClassVar[int] = 40
    op: Literal["grant"] = "grant"
    grantee: str
    object_type: str
    object_name: str
    privilege: str
    grantee_identity: Identity = "pg"

    def statement(self) -> sql.Composed:
        """Return GRANT privilege ON object TO grantee."""
        return sql.SQL("GRANT {} TO {}").format(
            _privilege_on(self.privilege, self.object_type, self.object_name),
            _grantee(self.grantee, self.grantee_identity),
        )


class Revoke(Operation):
    """Revoke a privilege on an object."""

    kind: ClassVar[Kind] = "remove"
    gate: ClassVar[Gate | None] = "revoke"
    order: ClassVar[int] = 50
    op: Literal["revoke"] = "revoke"
    grantee: str
    object_type: str
    object_name: str
    privilege: str
    grantee_identity: Identity = "pg"

    def statement(self) -> sql.Composed:
        """Return REVOKE privilege ON object FROM grantee."""
        return sql.SQL("REVOKE {} FROM {}").format(
            _privilege_on(self.privilege, self.object_type, self.object_name),
            _grantee(self.grantee, self.grantee_identity),
        )


class RevokeGrantOption(Operation):
    """Take back the right to grant a privilege on, keeping the privilege itself."""

    kind: ClassVar[Kind] = "remove"
    gate: ClassVar[Gate | None] = "revoke"
    order: ClassVar[int] = 50
    op: Literal["revoke_grant_option"] = "revoke_grant_option"
    grantee: str
    object_type: str
    object_name: str
    privilege: str
    grantee_identity: Identity = "pg"

    def statement(self) -> sql.Composed:
        """Return REVOKE GRANT OPTION FOR privilege ON object FROM grantee."""
        return sql.SQL("REVOKE GRANT OPTION FOR {} FROM {}").format(
            _privilege_on(self.privilege, self.object_type, self.object_name),
            _grantee(self.grantee, self.grantee_identity),
        )


class LinkIam(Operation):
    """Aurora DSQL: let an IAM identity sign in as a role (AWS IAM GRANT)."""

    order: ClassVar[int] = 25  # after the role is created and can log in
    op: Literal["link_iam"] = "link_iam"
    role: str
    arn: str

    def statement(self) -> sql.Composed:
        """Return AWS IAM GRANT role TO 'arn'."""
        return sql.SQL("AWS IAM GRANT {} TO {}").format(
            sql.Identifier(self.role), sql.Literal(self.arn)
        )


class UnlinkIam(Operation):
    """Aurora DSQL: stop an IAM identity signing in as a role (AWS IAM REVOKE)."""

    kind: ClassVar[Kind] = "remove"
    gate: ClassVar[Gate | None] = "revoke"
    order: ClassVar[int] = 60
    op: Literal["unlink_iam"] = "unlink_iam"
    role: str
    arn: str

    def statement(self) -> sql.Composed:
        """Return AWS IAM REVOKE role FROM 'arn'."""
        return sql.SQL("AWS IAM REVOKE {} FROM {}").format(
            sql.Identifier(self.role), sql.Literal(self.arn)
        )


class RemoveMember(Operation):
    """Take ``member`` out of ``role`` (a group or role on Redshift)."""

    kind: ClassVar[Kind] = "remove"
    gate: ClassVar[Gate | None] = "revoke"
    order: ClassVar[int] = 60
    op: Literal["remove_member"] = "remove_member"
    member: str
    role: str
    member_identity: Identity = "pg"
    role_identity: Identity = "pg"

    def statement(self) -> sql.Composed:
        """Return REVOKE role FROM member, or Redshift's form for the identity."""
        return _membership(
            "remove", self.member, self.member_identity, self.role, self.role_identity
        )


def _table(name: str) -> sql.Composed:
    """Return ``schema.table`` as a quoted identifier."""
    return sql.SQL("{}").format(sql.Identifier(*split(name)))


def _roles(roles: tuple[str, ...]) -> sql.Composed:
    """Return a policy's roles for TO: quoted names, PUBLIC as a keyword."""
    return sql.SQL(", ").join(
        sql.SQL("PUBLIC") if r == "public" else sql.Identifier(r) for r in roles
    )


def _expression(text: str) -> sql.SQL:
    """Return a policy expression from the spec as SQL.

    A policy's USING / WITH CHECK is SQL by design: it comes from the reviewed
    spec, and goes into the statement as written. Without a semicolon it can't end
    the statement and start another, which plan's probes would run unreviewed.
    """
    return sql.SQL(cast("LiteralString", one_expression(text)))


# an expression field of an operation: checked again when a change set is loaded
Expression = Annotated[str, AfterValidator(one_expression)]


_COMMAND = {
    "all": sql.SQL("ALL"),
    "select": sql.SQL("SELECT"),
    "insert": sql.SQL("INSERT"),
    "update": sql.SQL("UPDATE"),
    "delete": sql.SQL("DELETE"),
}


def _clauses(using: str | None, with_check: str | None) -> list[sql.Composable]:
    """Return a policy's USING and WITH CHECK clauses, the ones it has."""
    parts: list[sql.Composable] = []
    if using:
        parts.append(sql.SQL("USING ({})").format(_expression(using)))
    if with_check:
        parts.append(sql.SQL("WITH CHECK ({})").format(_expression(with_check)))
    return parts


class CreatePolicy(Operation):
    """Create a row-level security policy."""

    order: ClassVar[int] = 42
    op: Literal["create_policy"] = "create_policy"
    table: str
    name: str
    command: str
    permissive: bool
    roles: tuple[str, ...]
    using: Expression | None = None
    with_check: Expression | None = None

    def statement(self) -> sql.Composed:
        """Return CREATE POLICY ... ON table AS ... FOR ... TO ... USING/WITH CHECK."""
        parts: list[sql.Composable] = [
            sql.SQL("CREATE POLICY {} ON {} AS {} FOR {} TO {}").format(
                sql.Identifier(self.name),
                _table(self.table),
                sql.SQL("PERMISSIVE" if self.permissive else "RESTRICTIVE"),
                _COMMAND[self.command],
                _roles(self.roles),
            )
        ]
        return sql.SQL(" ").join(parts + _clauses(self.using, self.with_check))


class AlterPolicy(Operation):
    """Change a policy's roles or expressions (ALTER POLICY)."""

    kind: ClassVar[Kind] = "change"
    order: ClassVar[int] = 43
    op: Literal["alter_policy"] = "alter_policy"
    table: str
    name: str
    roles: tuple[str, ...]
    using: Expression | None = None
    with_check: Expression | None = None

    def statement(self) -> sql.Composed:
        """Return ALTER POLICY ... ON table TO ... USING/WITH CHECK."""
        parts: list[sql.Composable] = [
            sql.SQL("ALTER POLICY {} ON {} TO {}").format(
                sql.Identifier(self.name), _table(self.table), _roles(self.roles)
            )
        ]
        return sql.SQL(" ").join(parts + _clauses(self.using, self.with_check))


class DropPolicy(Operation):
    """Drop a policy (also the first half of replacing one ALTER can't change)."""

    kind: ClassVar[Kind] = "remove"
    gate: ClassVar[Gate | None] = "drop"
    order: ClassVar[int] = 41  # before the creates: a replaced policy keeps its name
    op: Literal["drop_policy"] = "drop_policy"
    table: str
    name: str

    def statement(self) -> sql.Composed:
        """Return DROP POLICY ... ON table."""
        return sql.SQL("DROP POLICY {} ON {}").format(
            sql.Identifier(self.name), _table(self.table)
        )


class EnableRowSecurity(Operation):
    """Turn row-level security on for a table."""

    order: ClassVar[int] = 44
    op: Literal["enable_row_security"] = "enable_row_security"
    table: str

    def statement(self) -> sql.Composed:
        """Return ALTER TABLE ... ENABLE ROW LEVEL SECURITY."""
        return sql.SQL("ALTER TABLE {} ENABLE ROW LEVEL SECURITY").format(
            _table(self.table)
        )


class ForceRowSecurity(Operation):
    """Apply a table's policies to its owner too (FORCE), or stop (NO FORCE)."""

    kind: ClassVar[Kind] = "change"
    order: ClassVar[int] = 45
    op: Literal["force_row_security"] = "force_row_security"
    table: str
    force: bool

    def statement(self) -> sql.Composed:
        """Return ALTER TABLE ... FORCE / NO FORCE ROW LEVEL SECURITY."""
        return sql.SQL("ALTER TABLE {} {} ROW LEVEL SECURITY").format(
            _table(self.table), sql.SQL("FORCE" if self.force else "NO FORCE")
        )


class DisableRowSecurity(Operation):
    """Turn row-level security off for a table: every row visible again."""

    kind: ClassVar[Kind] = "remove"
    gate: ClassVar[Gate | None] = "drop"
    order: ClassVar[int] = 46
    op: Literal["disable_row_security"] = "disable_row_security"
    table: str

    def statement(self) -> sql.Composed:
        """Return ALTER TABLE ... DISABLE ROW LEVEL SECURITY."""
        return sql.SQL("ALTER TABLE {} DISABLE ROW LEVEL SECURITY").format(
            _table(self.table)
        )


# ---------------------------------------------------------------------------
# Default privileges: grants on objects an owner creates from now on
# ---------------------------------------------------------------------------
_DEFAULT_ON = {
    "tables": sql.SQL("TABLES"),
    "sequences": sql.SQL("SEQUENCES"),
    "functions": sql.SQL("FUNCTIONS"),
    "schemas": sql.SQL("SCHEMAS"),
}


class _Default(Operation):
    """An ALTER DEFAULT PRIVILEGES entry: what ``grantee`` gets on ``owner``'s new objects."""

    owner: str
    in_schema: str  # "" for every schema
    object_type: str
    privilege: str
    grantee: str
    grantee_identity: Identity = "pg"
    owner_identity: Identity = "pg"

    def _alter(self, verb: str) -> sql.Composed:
        """Return the ALTER DEFAULT PRIVILEGES statement that grants or revokes it."""
        # Redshift names an owner FOR USER; PostgreSQL FOR ROLE (any role)
        target = sql.SQL("FOR {} {}").format(
            sql.SQL("ROLE" if self.owner_identity == "pg" else "USER"),
            sql.Identifier(self.owner),
        )
        where = (
            sql.SQL(" IN SCHEMA {}").format(sql.Identifier(self.in_schema))
            if self.in_schema
            else sql.SQL("")
        )
        action = sql.SQL(
            "GRANT {} ON {} TO {}" if verb == "grant" else "REVOKE {} ON {} FROM {}"
        )
        return sql.SQL("ALTER DEFAULT PRIVILEGES {}{} {}").format(
            target,
            where,
            action.format(
                _privilege(self.privilege),
                _DEFAULT_ON[self.object_type],
                _grantee(self.grantee, self.grantee_identity),
            ),
        )


class GrantDefault(_Default):
    """Grant a privilege on the objects an owner creates from now on."""

    order: ClassVar[int] = 48
    op: Literal["grant_default"] = "grant_default"

    def statement(self) -> sql.Composed:
        """Return ALTER DEFAULT PRIVILEGES FOR ... [IN SCHEMA ...] GRANT ... TO ..."""
        return self._alter("grant")


class RevokeDefault(_Default):
    """Revoke a default privilege: objects created from now on don't get it."""

    kind: ClassVar[Kind] = "remove"
    gate: ClassVar[Gate | None] = "revoke"
    # before any privilege is revoked: Redshift changes a user's default
    # privileges in a schema only while it may still create there
    order: ClassVar[int] = 49
    op: Literal["revoke_default"] = "revoke_default"

    def statement(self) -> sql.Composed:
        """Return ALTER DEFAULT PRIVILEGES FOR ... [IN SCHEMA ...] REVOKE ... FROM ..."""
        return self._alter("revoke")


# ---------------------------------------------------------------------------
# Redshift dynamic data masking
# ---------------------------------------------------------------------------
def _type(text: str) -> sql.SQL:
    """Return a policy input's type as SQL."""
    # a policy input's type, from the spec (checked to be words and an optional
    # (n) or (p, s)) or from Redshift's catalog
    return sql.SQL(cast("LiteralString", text))


def _mask_grantee(grantee: str, grantee_type: str) -> sql.Composable:
    """Return a masking grantee: PUBLIC, ROLE name, or a user's name."""
    if grantee_type == "public":
        return sql.SQL("{}").format(sql.SQL("PUBLIC"))
    if grantee_type == "role":
        return sql.SQL("ROLE {}").format(sql.Identifier(grantee))
    return sql.Identifier(grantee)


def _columns(names: tuple[str, ...]) -> sql.Composed:
    """Return column names as a quoted, comma-separated list."""
    return sql.SQL(", ").join(sql.Identifier(n) for n in names)


class _Replaceable(Operation):
    """A masking operation that may be part of replacing a policy.

    A policy ALTER can't change is replaced: detach it everywhere, drop it, create
    it, attach it again. All of that needs --allow-drop, or none of it runs.
    """

    replacing: bool = False

    @property
    def needs(self) -> Gate | None:
        """Return drop while replacing a policy, else the operation's own gate."""
        return "drop" if self.replacing else self.gate


class CreateMaskingPolicy(_Replaceable):
    """Create a masking policy."""

    order: ClassVar[int] = 72
    op: Literal["create_masking_policy"] = "create_masking_policy"
    name: str
    inputs: tuple[tuple[str, str], ...]
    using: Expression

    def statement(self) -> sql.Composed:
        """Return CREATE MASKING POLICY ... WITH (inputs) USING (expression)."""
        inputs = sql.SQL(", ").join(
            sql.SQL("{} {}").format(sql.Identifier(n), _type(t)) for n, t in self.inputs
        )
        return sql.SQL("CREATE MASKING POLICY {} WITH ({}) USING ({})").format(
            sql.Identifier(self.name), inputs, _expression(self.using)
        )


class AlterMaskingPolicy(Operation):
    """Change a masking policy's expression (its output type stays)."""

    kind: ClassVar[Kind] = "change"
    order: ClassVar[int] = 73
    op: Literal["alter_masking_policy"] = "alter_masking_policy"
    name: str
    using: Expression

    def statement(self) -> sql.Composed:
        """Return ALTER MASKING POLICY ... USING (expression)."""
        return sql.SQL("ALTER MASKING POLICY {} USING ({})").format(
            sql.Identifier(self.name), _expression(self.using)
        )


class DropMaskingPolicy(Operation):
    """Drop a masking policy (also the middle of replacing one ALTER can't change)."""

    kind: ClassVar[Kind] = "remove"
    gate: ClassVar[Gate | None] = "drop"
    order: ClassVar[int] = 71
    op: Literal["drop_masking_policy"] = "drop_masking_policy"
    name: str

    def statement(self) -> sql.Composed:
        """Return DROP MASKING POLICY."""
        return sql.SQL("DROP MASKING POLICY {}").format(sql.Identifier(self.name))


class _Attachment(_Replaceable):
    """A masking policy attached to columns of a table, for one grantee."""

    policy: str
    table: str
    columns: tuple[str, ...]
    grantee: str
    grantee_type: str


class AttachMaskingPolicy(_Attachment):
    """Attach a masking policy to columns, for a grantee, at a priority."""

    order: ClassVar[int] = 74
    op: Literal["attach_masking_policy"] = "attach_masking_policy"
    inputs: tuple[str, ...]
    priority: int

    def statement(self) -> sql.Composed:
        """Return ATTACH MASKING POLICY ... ON table (cols) [USING (...)] TO ... PRIORITY n."""
        using = (
            sql.SQL(" USING ({})").format(_columns(self.inputs))
            if self.inputs != self.columns
            else sql.SQL("")
        )
        return sql.SQL(
            "ATTACH MASKING POLICY {} ON {} ({}){} TO {} PRIORITY {}"
        ).format(
            sql.Identifier(self.policy),
            _table(self.table),
            _columns(self.columns),
            using,
            _mask_grantee(self.grantee, self.grantee_type),
            sql.Literal(self.priority),
        )


def _detach(op: _Attachment) -> sql.Composed:
    """Return the DETACH MASKING POLICY statement for an attachment."""
    return sql.SQL("DETACH MASKING POLICY {} ON {} ({}) FROM {}").format(
        sql.Identifier(op.policy),
        _table(op.table),
        _columns(op.columns),
        _mask_grantee(op.grantee, op.grantee_type),
    )


class DetachMaskingPolicy(_Attachment):
    """Detach a masking policy from a grantee: the grantee sees the column as before."""

    kind: ClassVar[Kind] = "remove"
    gate: ClassVar[Gate | None] = "revoke"
    order: ClassVar[int] = 70  # first: frees a priority another policy moves into
    op: Literal["detach_masking_policy"] = "detach_masking_policy"

    def statement(self) -> sql.Composed:
        """Return DETACH MASKING POLICY ... ON table (cols) FROM ..."""
        return _detach(self)


class ReattachMaskingPolicy(_Attachment):
    """Detach before attaching again at other priorities: a change, not a revoke.

    One DETACH removes every priority a grantee has for the policy on the column,
    so changing a priority is a detach and the attaches that follow it.
    """

    kind: ClassVar[Kind] = "change"
    order: ClassVar[int] = 70
    op: Literal["reattach_masking_policy"] = "reattach_masking_policy"

    def statement(self) -> sql.Composed:
        """Return DETACH MASKING POLICY ... ON table (cols) FROM ..."""
        return _detach(self)


# ---------------------------------------------------------------------------
# Redshift row-level security
# ---------------------------------------------------------------------------
class CreateRlsPolicy(_Replaceable):
    """Create a Redshift RLS policy."""

    order: ClassVar[int] = 77
    op: Literal["create_rls_policy"] = "create_rls_policy"
    name: str
    columns: tuple[tuple[str, str], ...]
    alias: str | None = None
    using: Expression

    def statement(self) -> sql.Composed:
        """Return CREATE RLS POLICY ... [WITH (columns) [AS alias]] USING (predicate)."""
        parts: list[sql.Composable] = [
            sql.SQL("CREATE RLS POLICY {}").format(sql.Identifier(self.name))
        ]
        if self.columns:
            parts.append(
                sql.SQL("WITH ({})").format(
                    sql.SQL(", ").join(
                        sql.SQL("{} {}").format(sql.Identifier(n), _type(t))
                        for n, t in self.columns
                    )
                )
            )
            if self.alias:
                parts.append(sql.SQL("AS {}").format(sql.Identifier(self.alias)))
        parts.append(sql.SQL("USING ({})").format(_expression(self.using)))
        return sql.SQL(" ").join(parts)


class AlterRlsPolicy(Operation):
    """Change a Redshift RLS policy's predicate (its columns and alias stay)."""

    kind: ClassVar[Kind] = "change"
    order: ClassVar[int] = 78
    op: Literal["alter_rls_policy"] = "alter_rls_policy"
    name: str
    using: Expression

    def statement(self) -> sql.Composed:
        """Return ALTER RLS POLICY ... USING (predicate)."""
        return sql.SQL("ALTER RLS POLICY {} USING ({})").format(
            sql.Identifier(self.name), _expression(self.using)
        )


class DropRlsPolicy(Operation):
    """Drop a Redshift RLS policy (the middle of replacing one ALTER can't change)."""

    kind: ClassVar[Kind] = "remove"
    gate: ClassVar[Gate | None] = "drop"
    order: ClassVar[int] = 76
    op: Literal["drop_rls_policy"] = "drop_rls_policy"
    name: str

    def statement(self) -> sql.Composed:
        """Return DROP RLS POLICY."""
        return sql.SQL("DROP RLS POLICY {}").format(sql.Identifier(self.name))


class _RlsAttachment(_Replaceable):
    """A Redshift RLS policy attached to a table, for one grantee."""

    policy: str
    table: str
    grantee: str
    grantee_type: str


class AttachRlsPolicy(_RlsAttachment):
    """Attach a Redshift RLS policy to a table, for a user, a role or PUBLIC."""

    order: ClassVar[int] = 79
    op: Literal["attach_rls_policy"] = "attach_rls_policy"

    def statement(self) -> sql.Composed:
        """Return ATTACH RLS POLICY ... ON table TO ..."""
        return sql.SQL("ATTACH RLS POLICY {} ON {} TO {}").format(
            sql.Identifier(self.policy),
            _table(self.table),
            _mask_grantee(self.grantee, self.grantee_type),
        )


class DetachRlsPolicy(_RlsAttachment):
    """Detach a Redshift RLS policy: the rows it showed, or hid, change for the grantee."""

    kind: ClassVar[Kind] = "remove"
    gate: ClassVar[Gate | None] = "revoke"
    order: ClassVar[int] = 75
    op: Literal["detach_rls_policy"] = "detach_rls_policy"

    def statement(self) -> sql.Composed:
        """Return DETACH RLS POLICY ... ON table FROM ..."""
        return sql.SQL("DETACH RLS POLICY {} ON {} FROM {}").format(
            sql.Identifier(self.policy),
            _table(self.table),
            _mask_grantee(self.grantee, self.grantee_type),
        )


class SetRowLevelSecurity(Operation):
    """Turn a Redshift table's row-level security on or off, and say how policies combine.

    Turning it off shows every row to everyone who can read the table: that needs
    --allow-drop, as on PostgreSQL.
    """

    kind: ClassVar[Kind] = "change"
    order: ClassVar[int] = 80  # last: its policies are attached first
    op: Literal["set_row_level_security"] = "set_row_level_security"
    table: str
    enabled: bool
    conjunction: Literal["and", "or"] = "and"

    @property
    def needs(self) -> Gate | None:
        """Return drop for turning RLS off; nothing for on."""
        return None if self.enabled else "drop"

    def statement(self) -> sql.Composed:
        """Return ALTER TABLE ... ROW LEVEL SECURITY ON CONJUNCTION TYPE ... (or OFF)."""
        if not self.enabled:
            return sql.SQL("ALTER TABLE {} ROW LEVEL SECURITY OFF").format(
                _table(self.table)
            )
        return sql.SQL(
            "ALTER TABLE {} ROW LEVEL SECURITY ON CONJUNCTION TYPE {}"
        ).format(
            _table(self.table), sql.SQL("OR" if self.conjunction == "or" else "AND")
        )


class AddToPublication(Operation):
    """Publish a table's changes (Supabase Realtime's supabase_realtime)."""

    order: ClassVar[int] = 47  # after its row-level security is on
    op: Literal["add_to_publication"] = "add_to_publication"
    publication: str
    table: str

    def statement(self) -> sql.Composed:
        """Return ALTER PUBLICATION ... ADD TABLE."""
        return sql.SQL("ALTER PUBLICATION {} ADD TABLE {}").format(
            sql.Identifier(self.publication), _table(self.table)
        )


class RemoveFromPublication(Operation):
    """Stop publishing a table's changes: its subscribers hear nothing more."""

    kind: ClassVar[Kind] = "remove"
    gate: ClassVar[Gate | None] = "revoke"
    order: ClassVar[int] = 39  # before anything else changes about the table
    op: Literal["remove_from_publication"] = "remove_from_publication"
    publication: str
    table: str

    def statement(self) -> sql.Composed:
        """Return ALTER PUBLICATION ... DROP TABLE."""
        return sql.SQL("ALTER PUBLICATION {} DROP TABLE {}").format(
            sql.Identifier(self.publication), _table(self.table)
        )


# a plan's operations as one type, told apart by ``op``: what a change set stores
AnyOperation = Annotated[
    CreateRole
    | ActAs
    | AlterOwner
    | AlterLogin
    | AlterPassword
    | SetAttribute
    | SetConnectionLimit
    | SetSuperuser
    | GrantSystem
    | RevokeSystem
    | AddMember
    | Grant
    | Revoke
    | RevokeGrantOption
    | LinkIam
    | UnlinkIam
    | RemoveMember
    | CreatePolicy
    | AlterPolicy
    | DropPolicy
    | EnableRowSecurity
    | ForceRowSecurity
    | DisableRowSecurity
    | GrantDefault
    | RevokeDefault
    | CreateMaskingPolicy
    | AlterMaskingPolicy
    | DropMaskingPolicy
    | AttachMaskingPolicy
    | DetachMaskingPolicy
    | ReattachMaskingPolicy
    | CreateRlsPolicy
    | AlterRlsPolicy
    | DropRlsPolicy
    | AttachRlsPolicy
    | DetachRlsPolicy
    | SetRowLevelSecurity
    | AddToPublication
    | RemoveFromPublication,
    Field(discriminator="op"),
]

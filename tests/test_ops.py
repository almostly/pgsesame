"""The SQL each operation renders to (no database)."""

import pytest
from pydantic import TypeAdapter

from pgsesame.ops import AddMember, AlterLogin, AlterOwner, CreateRole, Grant
from pgsesame.ops import AnyOperation, RemoveMember, Revoke, SetConnectionLimit
from pgsesame.redshift import _connection_limit


@pytest.mark.parametrize(
    ("op", "expected"),
    [
        (CreateRole(name="reader", login=False), 'CREATE ROLE "reader" NOLOGIN'),
        (
            CreateRole(name="alice", login=True, password="s3cret"),
            "CREATE ROLE \"alice\" LOGIN PASSWORD 's3cret'",
        ),
        (AlterLogin(name="etl", login=True), 'ALTER ROLE "etl" LOGIN'),
        (AddMember(member="alice", role="reader"), 'GRANT "reader" TO "alice"'),
        (RemoveMember(member="alice", role="reader"), 'REVOKE "reader" FROM "alice"'),
        (
            Grant(
                grantee="r",
                object_type="schemas",
                object_name="analytics",
                privilege="usage",
            ),
            'GRANT USAGE ON SCHEMA "analytics" TO "r"',
        ),
        (
            Grant(
                grantee="r",
                object_type="views",
                object_name="marts.v",
                privilege="select",
            ),
            'GRANT SELECT ON TABLE "marts"."v" TO "r"',
        ),
        (
            Grant(
                grantee="r",
                object_type="databases",
                object_name="dev",
                privilege="connect",
            ),
            'GRANT CONNECT ON DATABASE "dev" TO "r"',
        ),
        (
            Revoke(
                grantee="r",
                object_type="sequences",
                object_name="s.ids",
                privilege="usage",
            ),
            'REVOKE USAGE ON SEQUENCE "s"."ids" FROM "r"',
        ),
    ],
)
def test_rendered_sql(op, expected):
    assert op.statement().as_string() == expected


def test_names_are_quoted_not_pasted():
    op = Grant(
        grantee='IAM:alice"; DROP TABLE x; --',
        object_type="tables",
        object_name='analytics."Daily ""Sales"""',
        privilege="select",
    )
    assert op.statement().as_string() == (
        'GRANT SELECT ON TABLE "analytics"."Daily ""Sales""" '
        'TO "IAM:alice""; DROP TABLE x; --"'
    )


def test_a_dot_inside_quotes_is_part_of_the_name():
    name = 'userrisk_dwh."roll rates.csv"'
    table = Grant(
        grantee="analyst", object_type="tables", object_name=name, privilege="select"
    )
    assert table.statement().as_string() == (
        'GRANT SELECT ON TABLE "userrisk_dwh"."roll rates.csv" TO "analyst"'
    )
    column = Grant(
        grantee="analyst",
        object_type="columns",
        object_name=f"{name}.month",
        privilege="select",
    )
    assert column.statement().as_string() == (
        'GRANT SELECT ("month") ON TABLE "userrisk_dwh"."roll rates.csv" TO "analyst"'
    )
    owner = AlterOwner(object_type="tables", object_name=name, owner="etl")
    assert owner.statement().as_string() == (
        'ALTER TABLE "userrisk_dwh"."roll rates.csv" OWNER TO "etl"'
    )


def test_a_plan_never_shows_a_password():
    op = CreateRole(name="alice", login=True, password="s3cret")
    assert "s3cret" not in op.display().as_string()
    assert "s3cret" not in repr(op) and "s3cret" not in str(op)


def test_removals_are_gated():
    assert Revoke.gate == RemoveMember.gate == "revoke"
    assert Grant.gate is None and CreateRole.gate is None


def test_row_level_security_sql():
    from pgsesame.ops import (
        AlterPolicy,
        CreatePolicy,
        DisableRowSecurity,
        DropPolicy,
        EnableRowSecurity,
        ForceRowSecurity,
    )

    create = CreatePolicy(
        table="app.notes",
        name="own notes",
        command="update",
        permissive=False,
        roles=("authenticated", "public"),
        using="owner = current_user",
        with_check="owner = current_user",
    )
    assert create.statement().as_string() == (
        'CREATE POLICY "own notes" ON "app"."notes" AS RESTRICTIVE FOR UPDATE '
        'TO "authenticated", PUBLIC USING (owner = current_user) '
        "WITH CHECK (owner = current_user)"
    )
    alter = AlterPolicy(table="app.notes", name="p", roles=("public",), using="true")
    assert (
        alter.statement().as_string()
        == 'ALTER POLICY "p" ON "app"."notes" TO PUBLIC USING (true)'
    )
    assert DropPolicy(table="app.notes", name="p").statement().as_string() == (
        'DROP POLICY "p" ON "app"."notes"'
    )
    assert EnableRowSecurity(table="app.notes").statement().as_string() == (
        'ALTER TABLE "app"."notes" ENABLE ROW LEVEL SECURITY'
    )
    assert ForceRowSecurity(table="app.notes", force=False).statement().as_string() == (
        'ALTER TABLE "app"."notes" NO FORCE ROW LEVEL SECURITY'
    )
    assert DisableRowSecurity.gate == DropPolicy.gate == "drop"
    assert DropPolicy.order < CreatePolicy.order  # a replaced policy keeps its name


def test_column_grants_name_the_column_and_its_table():
    from pgsesame.ops import Grant, Revoke

    grant = Grant(
        grantee="bi",
        object_type="columns",
        object_name="crm.c.email",
        privilege="select",
    )
    assert (
        grant.statement().as_string(None)
        == 'GRANT SELECT ("email") ON TABLE "crm"."c" TO "bi"'
    )
    revoke = Revoke(
        grantee="bi",
        object_type="columns",
        object_name="crm.c.email",
        privilege="update",
        grantee_identity="role",
    )
    assert (
        revoke.statement().as_string(None)
        == 'REVOKE UPDATE ("email") ON TABLE "crm"."c" FROM ROLE "bi"'
    )


def test_a_connection_limit_on_postgresql_and_redshift():
    cases = [
        (
            SetConnectionLimit(name="app", limit=5),
            'ALTER ROLE "app" CONNECTION LIMIT 5',
        ),
        (
            SetConnectionLimit(name="app", limit=None),
            'ALTER ROLE "app" CONNECTION LIMIT -1',
        ),
        (
            SetConnectionLimit(name="IAM:jane", limit=0, identity="user"),
            'ALTER USER "IAM:jane" CONNECTION LIMIT 0',
        ),
        (
            SetConnectionLimit(name="bob", limit=None, identity="user"),
            'ALTER USER "bob" CONNECTION LIMIT UNLIMITED',
        ),
    ]
    for op, expected in cases:
        assert op.statement().as_string() == expected
        # a change set stores it and reads it back
        stored = TypeAdapter(AnyOperation).validate_json(op.model_dump_json())
        assert stored == op


def test_a_limit_is_set_as_a_principal_is_created():
    from pgsesame.ops import CreateRole

    cases = [
        (
            CreateRole(name="app", login=True, connection_limit=5),
            'CREATE ROLE "app" LOGIN CONNECTION LIMIT 5',
        ),
        (
            CreateRole(
                name="awsidc:jane@example.com", identity="user", connection_limit=0
            ),
            'CREATE USER "awsidc:jane@example.com" PASSWORD DISABLE CONNECTION LIMIT 0',
        ),
        (CreateRole(name="bob", identity="user"), 'CREATE USER "bob" PASSWORD DISABLE'),
    ]
    for op, expected in cases:
        assert op.statement().as_string() == expected
        stored = TypeAdapter(AnyOperation).validate_json(op.model_dump_json())
        assert stored == op


def test_a_limit_on_a_redshift_group_or_role_is_refused():
    from pydantic import ValidationError

    from pgsesame.ops import CreateRole

    for identity in ("group", "role"):
        with pytest.raises(ValidationError, match="has no connection limit"):
            CreateRole(name="analysts", identity=identity, connection_limit=3)


def test_only_an_identity_providers_user_is_altered_alone():
    users = ["awsidc:jane@example.com", "okta:jane", "IAM:jane", "IAMR:etl", "analyst"]
    alone = [
        SetConnectionLimit(name=name, limit=1, identity="user").alone for name in users
    ]
    assert alone == [True, True, False, False, False]
    assert not SetConnectionLimit(name="app", limit=1).alone  # PostgreSQL


def test_redshifts_connection_limit_is_read_as_a_number_or_unlimited():
    assert [_connection_limit(v) for v in ("UNLIMITED", "5", " 12 ", 0)] == [
        None,
        5,
        12,
        0,
    ]


def test_foreign_tables_and_servers():
    cases = [
        (
            Grant(
                grantee="r",
                object_type="foreign_tables",
                object_name="lake.orders",
                privilege="select",
            ),
            'GRANT SELECT ON TABLE "lake"."orders" TO "r"',
        ),
        (
            Grant(
                grantee="etl",
                object_type="foreign_servers",
                object_name="aurora_analytics_server",
                privilege="usage",
            ),
            'GRANT USAGE ON FOREIGN SERVER "aurora_analytics_server" TO "etl"',
        ),
        (
            AlterOwner(
                object_type="foreign_tables", object_name="lake.orders", owner="etl"
            ),
            'ALTER FOREIGN TABLE "lake"."orders" OWNER TO "etl"',
        ),
        (
            AlterOwner(object_type="foreign_servers", object_name="lake", owner="etl"),
            'ALTER SERVER "lake" OWNER TO "etl"',
        ),
    ]
    for op, expected in cases:
        assert op.statement().as_string() == expected

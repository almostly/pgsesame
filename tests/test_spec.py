"""Spec loading and validation (no database)."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from pgsesame import spec
from pgsesame.cli import app

EXAMPLE = Path(__file__).parents[1] / "examples" / "redshift.yaml"


def _parse(**overrides):
    """Parse a minimal PostgreSQL spec with ``overrides`` applied."""
    raw = {"version": 1, "engine": "postgres", "principals": {}}
    raw.update(overrides)
    return spec.parse(raw)


def _problems(**overrides) -> list[str]:
    """Return the problems parsing the spec with ``overrides`` raises."""
    with pytest.raises(spec.SpecError) as err:
        _parse(**overrides)
    return err.value.problems


def test_the_example_is_valid():
    loaded = spec.load(EXAMPLE)
    assert loaded.engine == "redshift"
    alice = loaded.principals["alice"]
    assert (alice.type, alice.can_login, alice.groups) == ("user", True, ["analysts"])
    assert loaded.principals["etl"].password == "disabled"
    assert loaded.default_privileges[0].grants() == {"tables": ["select"]}
    assert loaded.default_privileges[0].in_schema == "analytics"


def test_users_log_in_and_roles_do_not_by_default():
    loaded = _parse(principals={"u": {"type": "user"}, "r": {"type": "role"}})
    assert loaded.principals["u"].can_login and not loaded.principals["r"].can_login


def test_every_structural_problem_is_reported_with_its_path():
    problems = _problems(
        engine="mysql",
        colour="blue",
        principals={"a": {"type": "role", "nickname": "x"}, "b": {"type": "admin"}},
    )
    assert "colour: unknown key" in problems
    assert any(p.startswith("engine:") for p in problems)
    assert "principals.a.nickname: unknown key" in problems
    assert any(p.startswith("principals.b.type:") for p in problems)
    assert any(p.startswith("version:") for p in _problems(version=2))


def test_every_reference_problem_is_reported_once_the_structure_is_valid():
    problems = _problems(
        principals={
            "a": {"type": "role", "member_of": ["ghost"]},
            "b": {"type": "user", "member_of": ["phantom"]},
        }
    )
    assert problems == [
        "principals.a.member_of: ghost is not declared",
        "principals.b.member_of: phantom is not declared",
    ]


def test_groups_are_redshift_only():
    problems = _problems(principals={"g": {"type": "group"}})
    assert problems == ["principals.g.type: groups exist on Redshift only"]


def test_privileges_are_checked_per_engine():
    redshift_only = {"type": "role", "privileges": {"tables": {"alter": ["s.t"]}}}
    assert _problems(principals={"r": redshift_only})[0].startswith(
        "principals.r.privileges.tables.alter: not a postgres privilege"
    )
    loaded = _parse(engine="redshift", principals={"r": redshift_only})
    assert loaded.principals["r"].privileges == {"tables": {"alter": ["s.t"]}}


def test_redshift_has_no_connect_privilege():
    # GRANT CONNECT ON DATABASE is a syntax error on Redshift
    connect = {"type": "user", "privileges": {"databases": {"connect": ["dev"]}}}
    problems = _problems(engine="redshift", principals={"u": connect})
    assert problems == [
        "principals.u.privileges.databases.connect: not a redshift privilege on "
        "databases (create, temp, temporary)"
    ]
    assert _parse(principals={"u": {**connect, "type": "role"}})  # PostgreSQL has it


def test_function_grants_are_refused_on_redshift_not_skipped():
    execute = {"type": "role", "privileges": {"functions": {"execute": ["s.f"]}}}
    problems = _problems(engine="redshift", principals={"r": execute})
    assert len(problems) == 1
    assert problems[0].startswith("principals.r.privileges.functions: pgsesame doesn't")
    # default privileges on functions are planned on Redshift, and stay allowed
    _parse(
        engine="redshift",
        principals={"r": {"type": "role"}},
        default_privileges=[{"owner": "etl", "grantee": "r", "functions": ["execute"]}],
    )


def test_redshift_refuses_names_it_would_fold_to_lower_case():
    problems = _problems(
        engine="redshift",
        principals={
            "Analyst": {
                "type": "role",
                "privileges": {"tables": {"select": ["Sales.t"]}},
            },
            "IAMR:Etl-TaskRole-AbC1": {"type": "user"},  # named by Redshift: kept
            "awsidc:Auditor@example.com": {"type": "user"},  # Identity Center: kept
            "my-idp:Finance": {"type": "role"},  # a namespace with a hyphen: kept
        },
        manage={"schemas": ["Sales", "x:Sales"]},  # a schema isn't federated
    )
    assert [p.split(": ", 2)[:2] for p in problems] == [
        ["principals.Analyst", "Analyst"],
        ["principals.Analyst.privileges.tables", "Sales.t"],
        ["manage.schemas", "Sales"],
        ["manage.schemas", "x:Sales"],
    ]
    assert "it would be analyst; write it that way" in problems[0]
    _parse(principals={"Analyst": {"type": "role"}})  # PostgreSQL keeps the case


def test_passwords_never_go_in_the_spec():
    problems = _problems(principals={"u": {"type": "user", "password": "hunter2"}})
    assert problems[0].startswith("principals.u.password: input should be 'disabled'")


def test_a_user_may_name_a_group_in_member_of():
    principals = {"g": {"type": "group"}, "u": {"type": "user", "member_of": ["g"]}}
    loaded = _parse(engine="redshift", principals=principals)  # planned as groups
    assert loaded.principals["u"].member_of == ["g"]
    problems = _problems(
        engine="redshift",
        principals={"g": {"type": "group"}, "r": {"type": "role", "member_of": ["g"]}},
    )
    assert problems == ["principals.r.member_of: g is a group, which holds users only"]


def test_default_privileges_name_declared_principals():
    problems = _problems(
        principals={"etl": {"type": "user"}},
        default_privileges=[
            {"owner": "etl", "grantee": "nobody", "tables": ["select"]}
        ],
    )
    assert problems == ["default_privileges[0].grantee: nobody is not declared"]


def test_default_privileges_name_real_privileges():
    problems = _problems(
        principals={"etl": {"type": "user"}},
        default_privileges=[{"owner": "etl", "grantee": "etl", "tables": ["fly"]}],
    )
    assert problems[0].startswith("default_privileges.0.tables.0: input should be")
    # a privilege that exists, but not on this engine, is caught by the second pass
    problems = _problems(
        principals={"etl": {"type": "user"}},
        default_privileges=[{"owner": "etl", "grantee": "etl", "tables": ["alter"]}],
    )
    assert problems == [
        "default_privileges[0].tables: alter is not a postgres privilege on tables"
    ]


@pytest.mark.parametrize(
    ("principal", "where"),
    [
        ({"type": "user", "password_env": "ALICE PW"}, "principals.u.password_env"),
        (
            {"type": "role", "privileges": {"tables": {"select": ["a.b.c.d"]}}},
            "principals.u.privileges.tables.select.0",
        ),
        (
            {"type": "role", "privileges": {"tables": {"fly": ["a.b"]}}},
            "principals.u.privileges.tables.fly",
        ),
        ({"type": "role", "member_of": [""]}, "principals.u.member_of.0"),
    ],
)
def test_malformed_values_are_stopped_at_the_edge(principal, where):
    problems = _problems(principals={"u": principal})
    assert len(problems) == 1 and problems[0].startswith(f"{where}: ")


def test_names_are_held_to_the_engines_limit():
    long_name = "r" * 64
    problems = _problems(principals={long_name: {"type": "role"}})
    assert problems == [f"principals.{long_name}: longer than postgres's 63 bytes"]
    _parse(engine="redshift", principals={long_name: {"type": "role"}})  # fine there


def test_cli_validate():
    runner = CliRunner()
    ok = runner.invoke(app, ["validate", str(EXAMPLE)])
    assert ok.exit_code == 0 and "valid redshift spec" in ok.output


def test_the_json_schema_describes_the_spec():
    schema = spec.json_schema()
    assert schema["title"] == "pgsesame spec"
    principal = schema["$defs"]["Principal"]
    assert principal["additionalProperties"] is False
    assert "schema" in schema["$defs"]["DefaultPrivilege"]["properties"]


def test_masking_is_checked_whole():
    principals = {"support": {"type": "role"}, "analysts": {"type": "group"}}
    problems = _problems(
        engine="redshift",
        principals=principals,
        masking={
            "policies": {
                "sesame_unmasked_x": {"type": "int", "using": "0"},
                "both": {"type": "int", "input": {"a": "int"}, "using": "a"},
                "pair": {"input": {"a": "int", "b": "int"}, "using": "a + b"},
            },
            "columns": {
                "s.t.a": {"unmasked": ["support"]},
                "s.t.b": {"mask": "pair", "roles": {"analysts": "missing"}},
                "s.t.c": {
                    "mask": "pair",
                    "unmasked": ["support"],
                    "roles": {"support": "pair"},
                    "inputs": ["x", "y"],
                },
            },
        },
    )
    assert problems == [
        "masking.policies.sesame_unmasked_x: sesame_unmasked_* names are pgsesame's own",
        "masking.policies.both: give type (one input) or input (several)",
        "masking.columns.s.t.a.unmasked: there's no mask to see past",
        "masking.columns.s.t.b.inputs: pair reads 2 columns; list them in inputs",
        "masking.columns.s.t.b.roles.analysts: missing is not a declared policy",
        "masking.columns.s.t.b.roles: analysts is a group; Redshift masks for users "
        "and roles only",
        "masking.columns.s.t.c: support can't be both unmasked and masked",
    ]


def test_masking_is_redshifts():
    problems = _problems(masking={"policies": {}, "columns": {}})
    assert problems == [
        "masking: dynamic data masking is Redshift's; on PostgreSQL use column privileges"
    ]


def test_redshift_rls_parses():
    loaded = _parse(
        engine="redshift",
        principals={"analyst": {"type": "role"}},
        rls={
            "policies": {
                "sports": {
                    "columns": {"catgroup": "varchar(10)"},
                    "alias": "c",
                    "using": "c.catgroup = 'Sports'",
                }
            },
            "tables": {
                "s.category": {
                    "conjunction": "or",
                    "attach": {"sports": ["analyst", "public"]},
                }
            },
        },
    )
    assert loaded.rls is not None
    table = loaded.rls.tables["s.category"]
    assert (table.enabled, table.conjunction) == (True, "or")
    assert table.attach == {"sports": ["analyst", "public"]}


def test_redshift_rls_problems():
    problems = _problems(
        engine="redshift",
        principals={"analysts": {"type": "group"}},
        rls={
            "policies": {
                "p": {"alias": "t", "using": "true; drop table x"},
            },
            "tables": {
                "s.t": {"attach": {"p": ["analysts", "nobody"], "missing": []}},
            },
        },
    )
    assert problems == [
        "rls.policies.p.using: an expression can't contain ';'",
        "rls.policies.p.alias: Redshift takes an alias only after the columns "
        "(WITH (...) AS alias)",
        "rls.tables.s.t.attach.p: analysts is a group; Redshift attaches RLS "
        "policies to users and roles only",
        "rls.tables.s.t.attach.p: nobody is not declared",
        "rls.tables.s.t.attach.missing: not a declared policy",
        "rls.tables.s.t.attach.missing: attached to no one",
    ]


def test_redshift_rls_and_postgres_rls_each_on_their_engine():
    assert _problems(rls={"policies": {}, "tables": {}}) == [
        "rls: Redshift's row-level security; on PostgreSQL use row_level_security"
    ]
    assert _problems(engine="redshift", row_level_security={"s.t": {}}) == [
        "row_level_security: PostgreSQL's; Redshift's RLS policies go in rls "
        "(policies, and the tables they're attached to)"
    ]


def test_a_masking_type_is_a_type_not_sql():
    problems = _problems(
        engine="redshift",
        masking={"policies": {"p": {"type": "int); drop table x; --", "using": "1"}}},
    )
    assert problems[0].startswith("masking.policies.p.type: string should match")


def test_column_privileges_name_columns():
    problems = _problems(
        principals={
            "u": {
                "type": "role",
                "owns": {"columns": ["s.t.c"]},
                "privileges": {
                    "columns": {
                        "select": ["s.t", "s.*", "s.t.c"],
                        "truncate": ["s.t.c"],
                    },
                    "tables": {"select": ["s.t.c"]},
                },
            }
        }
    )
    assert problems == [
        "principals.u.owns.columns: a column is owned with its table",
        "principals.u: s.t: a column is schema.table.column",
        "principals.u: s.*: a column is schema.table.column",
        "principals.u: s.t.c: three parts name a column (use columns)",
        "principals.u.privileges.columns.truncate: not a postgres privilege on columns "
        "(insert, references, select, update)",
    ]


def test_a_name_with_a_dot_is_quoted_and_only_then():
    _parse(
        principals={
            "u": {
                "type": "role",
                "privileges": {
                    "tables": {"select": ['userrisk_dwh."roll rates.csv"']},
                    "columns": {"select": ['userrisk_dwh."roll rates.csv".month']},
                },
            }
        }
    )
    problems = _problems(
        principals={
            "u": {
                "type": "role",
                "privileges": {"tables": {"select": ['"public".todos']}},
            }
        },
        row_level_security={'public."todos"': {}},
    )
    assert problems == [
        'principals.u: "public".todos: write it as public.todos (only a name with a '
        'dot or a double quote in it is quoted, as "roll rates.csv")',
        'row_level_security: public."todos": write it as public.todos (only a name '
        'with a dot or a double quote in it is quoted, as "roll rates.csv")',
    ]
    # an unclosed quote isn't a name at all
    (problem,) = _problems(
        principals={
            "u": {"type": "role", "privileges": {"tables": {"select": ['s."roll']}}}
        }
    )
    assert problem.startswith("principals.u.privileges.tables.select.0: string should")


def test_redshift_grants_select_and_update_on_columns():
    problems = _problems(
        engine="redshift",
        principals={
            "u": {"type": "role", "privileges": {"columns": {"insert": ["s.t.c"]}}}
        },
    )
    assert problems == [
        "principals.u.privileges.columns.insert: not a redshift privilege on columns "
        "(select, update)"
    ]


def test_a_policy_for_public_names_no_other_role():
    problems = _problems(
        principals={"r": {"type": "role"}},
        row_level_security={
            "s.t": {"policies": {"p": {"to": ["r", "public"], "using": "true"}}}
        },
    )
    assert problems == [
        "row_level_security.s.t.policies.p.to: public covers every role; list it alone"
    ]


def test_default_privileges_take_the_types_each_engine_has():
    problems = _problems(
        engine="redshift",
        principals={"r": {"type": "role"}},
        default_privileges=[
            {
                "owner": "etl",
                "grantee": "r",
                "sequences": ["usage"],
                "tables": ["select"],
            },
            {"owner": "etl", "grantee": "nobody", "tables": ["select"]},
        ],
    )
    assert problems == [
        "default_privileges[0].sequences: redshift has no default privileges on sequences "
        "(tables, functions)",
        "default_privileges[1].grantee: nobody is not declared",
    ]
    problems = _problems(
        principals={"r": {"type": "role"}},
        default_privileges=[
            {"owner": "etl", "schema": "s", "grantee": "r", "schemas": ["usage"]}
        ],
    )
    assert problems == [
        "default_privileges[0].schemas: default privileges on schemas take no schema"
    ]


def test_dsql_refuses_what_aurora_dsql_lacks_once_each():
    arn = "arn:aws:iam::123456789012:role/app"
    problems = _problems(
        engine="dsql",
        principals={
            "app": {
                "type": "role",
                "iam": [arn],
                "password_env": "APP_PW",
                "owns": {"schemas": ["s"]},
                "privileges": {
                    "databases": {"create": ["postgres"]},
                    "tables": {"maintain": ["s.t"]},
                },
            }
        },
        row_level_security={"s.t": {}},
    )
    assert [p.split(":")[0] for p in problems] == [
        "principals.app",
        "principals.app.iam",
        "principals.app.privileges.databases",
        "principals.app.owns",
        "principals.app.privileges.tables.maintain",
        "row_level_security",
    ]


def test_iam_links_are_aurora_dsqls():
    arn = "arn:aws:iam::123456789012:role/app"
    loaded = _parse(engine="dsql", principals={"app": {"type": "user", "iam": [arn]}})
    assert loaded.principals["app"].iam == [arn]
    problems = _problems(principals={"app": {"type": "user", "iam": [arn]}})
    assert problems == [
        "principals.app.iam: IAM links are Aurora DSQL's (engine: dsql)"
    ]
    with pytest.raises(spec.SpecError):  # not an ARN
        _parse(engine="dsql", principals={"app": {"type": "user", "iam": ["app"]}})


def test_a_redshift_superuser_has_a_password():
    principals = {"dba": {"type": "user", "password": "disabled"}}
    problems = _problems(
        engine="redshift", principals=principals, manage={"superusers": ["dba"]}
    )
    assert problems == [
        "manage.superusers: dba has password: disabled, and Redshift refuses a "
        "superuser without a password"
    ]
    _parse(
        principals=principals, manage={"superusers": ["dba"]}
    )  # PostgreSQL allows it


def test_an_external_policy_takes_no_definition():
    problems = _problems(
        engine="redshift",
        masking={
            "policies": {
                "hashed": {"external": True, "using": "sha2(value, 256)"},
                "bare": {"type": "int"},
            }
        },
    )
    assert problems == [
        "masking.policies.hashed: an external policy is defined on the cluster; "
        "give no using",
        "masking.policies.bare: needs using (or external: true)",
    ]

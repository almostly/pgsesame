"""Redshift row-level security, planned and applied end to end.

Set ``PGSESAME_TEST_REDSHIFT_DSN`` to a superuser connection on a Redshift with
RLS (Amazon Redshift, or oblako's redshift-local from the release with RLS
policies); the tests skip without it, and skip on an engine without
svv_rls_policy. They work in their own schema, ``sesame_rls``, and drop it, their
policies and their identities before and after.
"""

import os
import textwrap

import psycopg
import pytest
import yaml
from psycopg.conninfo import make_conninfo
from typer.testing import CliRunner

from pgsesame.cli import app

DSN = os.environ.get("PGSESAME_TEST_REDSHIFT_DSN", "")


def _has_rls() -> bool:
    """Return whether the DSN's database has row-level security policies."""
    if not DSN:
        return False
    try:
        with psycopg.connect(DSN, connect_timeout=10) as conn:
            conn.execute("select 1 from svv_rls_policy limit 1")
        return True
    except psycopg.Error:
        return False


pytestmark = pytest.mark.skipif(
    not _has_rls(), reason="set PGSESAME_TEST_REDSHIFT_DSN to a Redshift with RLS"
)

ROLES = ("sesame_rls_analyst", "sesame_rls_builder")
USERS = ("sesame_rls_alice",)
PASSWORD = "Abcdef12"
SPEC = """
version: 1
engine: redshift
principals:
  sesame_rls_analyst: {type: role}
rls:
  policies:
    sesame_sports:
      columns: {catgroup: varchar(10)}
      using: "catgroup = 'Sports'"
    sesame_nba:
      columns: {catname: varchar(10)}
      alias: c
      using: "c.catname = 'NBA'"
  tables:
    sesame_rls.category:
      conjunction: and
      attach:
        sesame_sports: [sesame_rls_analyst]
        sesame_nba: [sesame_rls_analyst]
"""


def _cleanup(conn) -> None:
    """Drop the test schema (it takes the attachments), the policies and identities."""
    conn.execute("DROP SCHEMA IF EXISTS sesame_rls CASCADE")
    # this file's policies only: CASCADE detaches them wherever they are
    for (name,) in conn.execute(
        "select polname from svv_rls_policy where polname in ('sesame_sports', "
        "'sesame_nba')"
    ).fetchall():
        conn.execute(f'DROP RLS POLICY "{name}" CASCADE')
    for stmt in [
        *(f"DROP USER IF EXISTS {u}" for u in USERS),
        *(f"DROP ROLE {r}" for r in ROLES),
    ]:
        try:
            conn.execute(stmt)
        except psycopg.Error:
            pass  # not there


@pytest.fixture
def db():
    """Yield an admin connection with a fresh sesame_rls.category table."""
    with psycopg.connect(DSN, autocommit=True) as conn:
        _cleanup(conn)
        for stmt in [
            "CREATE SCHEMA sesame_rls",
            "CREATE TABLE sesame_rls.category "
            "(catid int, catgroup varchar(10), catname varchar(10))",
            "INSERT INTO sesame_rls.category VALUES (1, 'Sports', 'NBA'), "
            "(2, 'Sports', 'NHL'), (3, 'Concerts', 'Pop')",
            f"CREATE USER sesame_rls_alice PASSWORD '{PASSWORD}'",
            "GRANT USAGE ON SCHEMA sesame_rls TO PUBLIC",
            "GRANT SELECT ON sesame_rls.category TO PUBLIC",
        ]:
            conn.execute(stmt)
        yield conn
        _cleanup(conn)


def _spec(tmp_path, text=SPEC):
    """Write ``text`` to a spec file; return its path."""
    path = tmp_path / "spec.yaml"
    path.write_text(textwrap.dedent(text))
    return str(path)


def _sesame(*args):
    """Run the CLI against the DSN; return its exit code and output."""
    result = CliRunner().invoke(app, [*args, "--dsn", DSN], env={"NO_COLOR": "1"})
    return result.exit_code, result.stdout + result.stderr


def _alice_reads() -> list[int]:
    """Return the catids sesame_rls_alice sees."""
    alice = make_conninfo(DSN, user="sesame_rls_alice", password=PASSWORD)
    with psycopg.connect(alice) as conn:
        return [
            r[0]
            for r in conn.execute(
                "select catid from sesame_rls.category order by catid"
            ).fetchall()
        ]


def _attached(conn) -> set[tuple]:
    """Return the RLS policies attached in sesame_rls."""
    return set(
        conn.execute(
            "select polname, grantee, granteekind from svv_rls_attached_policy "
            "where relschema = 'sesame_rls'"
        ).fetchall()
    )


def _policies(conn) -> set[tuple]:
    """Return this file's RLS policies: name, columns and predicate."""
    return set(
        conn.execute(
            "select polname, polatts, polqual from svv_rls_policy "
            "where polname like 'sesame%'"
        ).fetchall()
    )


def _rls_on(conn) -> bool:
    """Return whether sesame_rls.category has RLS on."""
    row = conn.execute(
        "select is_rls_on from svv_rls_relation "
        "where relschema = 'sesame_rls' and relname = 'category'"
    ).fetchone()
    return row is not None and row[0] in (True, "t")


def test_plan_apply_then_nothing_to_do(db, tmp_path):
    spec = _spec(tmp_path)
    code, out = _sesame("plan", spec)
    assert code == 2, out
    assert (
        'CREATE RLS POLICY "sesame_nba" WITH ("catname" varchar(10)) AS "c" '
        "USING (c.catname = 'NBA')" in out
    )
    assert (
        'ATTACH RLS POLICY "sesame_sports" ON "sesame_rls"."category" '
        'TO ROLE "sesame_rls_analyst"' in out
    )
    assert (
        'ALTER TABLE "sesame_rls"."category" ROW LEVEL SECURITY ON CONJUNCTION TYPE AND'
        in out
    )
    code, out = _sesame("apply", spec)
    assert code == 0, out
    assert _attached(db) == {
        ("sesame_sports", "sesame_rls_analyst", "role"),
        ("sesame_nba", "sesame_rls_analyst", "role"),
    }
    assert _alice_reads() == []  # no policy reaches alice
    db.execute("GRANT ROLE sesame_rls_analyst TO sesame_rls_alice")
    assert _alice_reads() == [1]  # Sports and NBA
    # converged, and the probes were rolled back
    code, out = _sesame("plan", spec)
    assert code == 0, out
    assert db.execute(
        "select count(*) from svv_rls_policy where polname like 'pgsesame%'"
    ).fetchone() == (0,)


def test_a_table_on_only_for_datashares_is_switched_on(db, tmp_path):
    # svv_rls_relation lists it, with is_rls_on 'f', which is not "on"
    db.execute("ALTER TABLE sesame_rls.category ROW LEVEL SECURITY ON FOR DATASHARES")
    code, out = _sesame("plan", _spec(tmp_path))
    assert code == 2, out
    assert (
        'ALTER TABLE "sesame_rls"."category" ROW LEVEL SECURITY ON CONJUNCTION TYPE AND'
        in out
    )
    assert _sesame("apply", _spec(tmp_path))[0] == 0
    assert _alice_reads() == []
    assert _sesame("plan", _spec(tmp_path))[0] == 0


def test_a_predicate_change_is_an_alter_and_or_a_change(db, tmp_path):
    assert _sesame("apply", _spec(tmp_path))[0] == 0
    db.execute("GRANT ROLE sesame_rls_analyst TO sesame_rls_alice")
    changed = SPEC.replace("catgroup = 'Sports'", "catgroup = 'Concerts'").replace(
        "conjunction: and", "conjunction: or"
    )
    code, out = _sesame("plan", _spec(tmp_path, changed))
    assert code == 2, out
    assert "ALTER RLS POLICY \"sesame_sports\" USING (catgroup = 'Concerts')" in out
    assert "ROW LEVEL SECURITY ON CONJUNCTION TYPE OR" in out
    assert "ATTACH" not in out and "DETACH" not in out
    assert _sesame("apply", _spec(tmp_path, changed))[0] == 0
    assert _alice_reads() == [1, 3]  # Concerts, or NBA
    assert _sesame("plan", _spec(tmp_path, changed))[0] == 0


def test_a_column_change_replaces_the_policy_with_allow_drop(db, tmp_path):
    assert _sesame("apply", _spec(tmp_path))[0] == 0
    changed = SPEC.replace(
        "      columns: {catgroup: varchar(10)}\n      using: \"catgroup = 'Sports'\"",
        '      columns: {catid: int}\n      using: "catid < 3"',
    )
    before = _policies(db)
    code, out = _sesame("apply", _spec(tmp_path, changed))
    assert "skipped: needs --allow-drop" in out  # replacing drops
    assert "nothing to apply" in out
    assert _policies(db) == before
    code, out = _sesame("apply", _spec(tmp_path, changed), "--allow-drop")
    assert code == 0, out
    assert ("sesame_sports", "sesame_rls_analyst", "role") in _attached(db)
    assert _sesame("plan", _spec(tmp_path, changed))[0] == 0


def test_an_attachment_left_out_is_detached_with_allow_revoke(db, tmp_path):
    assert _sesame("apply", _spec(tmp_path))[0] == 0
    fewer = SPEC.replace("        sesame_nba: [sesame_rls_analyst]\n", "")
    code, out = _sesame("plan", _spec(tmp_path, fewer))
    assert code == 2, out
    assert (
        'DETACH RLS POLICY "sesame_nba" ON "sesame_rls"."category" '
        'FROM ROLE "sesame_rls_analyst"' in out
    )
    assert (
        "skipped: needs --allow-revoke" in _sesame("apply", _spec(tmp_path, fewer))[1]
    )
    assert ("sesame_nba", "sesame_rls_analyst", "role") in _attached(db)
    assert _sesame("apply", _spec(tmp_path, fewer), "--allow-revoke")[0] == 0
    assert _attached(db) == {("sesame_sports", "sesame_rls_analyst", "role")}
    # the policy itself isn't the spec's to drop: it stays, noted
    code, out = _sesame("plan", _spec(tmp_path, fewer))
    assert code == 0, out


def test_turning_rls_off_takes_allow_drop(db, tmp_path):
    assert _sesame("apply", _spec(tmp_path))[0] == 0
    off = SPEC.replace("      conjunction: and\n", "      enabled: false\n")
    code, out = _sesame("plan", _spec(tmp_path, off))
    assert 'ALTER TABLE "sesame_rls"."category" ROW LEVEL SECURITY OFF' in out
    assert "skipped: needs --allow-drop" in _sesame("apply", _spec(tmp_path, off))[1]
    assert _rls_on(db)
    assert _sesame("apply", _spec(tmp_path, off), "--allow-drop")[0] == 0
    assert _alice_reads() == [1, 2, 3]


def test_import_writes_what_the_database_has_and_plans_nothing(db, tmp_path):
    assert _sesame("apply", _spec(tmp_path))[0] == 0
    imported = tmp_path / "imported.yaml"
    result = CliRunner().invoke(
        app,
        [
            "import",
            "--dsn",
            DSN,
            "--engine",
            "redshift",
            "--prefix",
            "sesame_rls_",
            "--schema",
            "sesame_rls",
            "-o",
            str(imported),
        ],
        env={"NO_COLOR": "1"},
    )
    assert result.exit_code == 0, result.stdout + result.stderr
    rls = yaml.safe_load(imported.read_text())["rls"]
    assert rls["tables"] == {
        "sesame_rls.category": {
            "attach": {
                "sesame_nba": ["sesame_rls_analyst"],
                "sesame_sports": ["sesame_rls_analyst"],
            }
        }
    }
    assert rls["policies"]["sesame_nba"]["alias"] == "c"
    code, out = _sesame("plan", str(imported))
    assert code == 0, out


def test_a_rebuilt_table_gets_its_policies_attached_again(db, tmp_path):
    # dbt and other builders drop a table and create it again: the attachments
    # and the table's RLS setting go with the old table, and the next plan
    # puts them back
    spec = _spec(tmp_path)
    assert _sesame("apply", spec)[0] == 0
    db.execute("GRANT ROLE sesame_rls_analyst TO sesame_rls_alice")
    assert _alice_reads() == [1]
    for stmt in [
        "DROP TABLE sesame_rls.category",
        "CREATE TABLE sesame_rls.category "
        "(catid int, catgroup varchar(10), catname varchar(10))",
        "INSERT INTO sesame_rls.category VALUES (1, 'Sports', 'NBA'), "
        "(2, 'Sports', 'NHL'), (3, 'Concerts', 'Pop')",
        "GRANT SELECT ON sesame_rls.category TO PUBLIC",
    ]:
        db.execute(stmt)
    assert _attached(db) == set()
    assert _alice_reads() == [1, 2, 3]  # unprotected until the next apply
    code, out = _sesame("plan", spec)
    assert code == 2, out
    assert (
        'ATTACH RLS POLICY "sesame_sports" ON "sesame_rls"."category" '
        'TO ROLE "sesame_rls_analyst"' in out
    )
    assert "ROW LEVEL SECURITY ON CONJUNCTION TYPE AND" in out
    assert "CREATE RLS POLICY" not in out  # the policies outlive the table
    assert _sesame("apply", spec)[0] == 0
    assert _alice_reads() == [1]
    assert _sesame("plan", spec)[0] == 0


IGNORE = SPEC.replace(
    "  sesame_rls_analyst: {type: role}",
    "  sesame_rls_analyst: {type: role}\n"
    "  sesame_rls_builder: {type: role, system: [ignore rls]}",
)


def test_a_role_with_ignore_rls_reads_every_row(db, tmp_path):
    # a builder such as dbt's reads the source rows whatever the policies say
    spec = _spec(tmp_path, IGNORE)
    code, out = _sesame("plan", spec)
    assert code == 2, out
    assert 'GRANT IGNORE RLS TO ROLE "sesame_rls_builder"' in out, out
    assert _sesame("apply", spec)[0] == 0
    assert _alice_reads() == []
    db.execute("GRANT ROLE sesame_rls_builder TO sesame_rls_alice")
    assert _alice_reads() == [1, 2, 3]
    assert _sesame("plan", spec)[0] == 0

    imported = tmp_path / "imported.yaml"
    code, out = _sesame("import", "-o", str(imported))
    assert code == 0, out
    builder = yaml.safe_load(imported.read_text())["principals"]["sesame_rls_builder"]
    assert builder["system"] == ["ignore rls"]

"""plan and apply against a real PostgreSQL server.

Set ``PGSESAME_TEST_DSN`` to a superuser connection (for example a PostgreSQL in
Docker); the tests skip without it. They work in their own database,
``sesame_test``, and every role they make is named ``sesame_test_*``. Roles belong
to the whole server, so both are dropped before and after each test.
"""

import os
import textwrap
import threading
import time

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo
from typer.testing import CliRunner

from pgsesame import db
from pgsesame.cli import app

DSN = os.environ.get("PGSESAME_TEST_DSN", "")
P = "sesame_test_"  # every role the tests make
pytestmark = [
    pytest.mark.postgres,
    pytest.mark.skipif(
        not DSN, reason="set PGSESAME_TEST_DSN to run against PostgreSQL"
    ),
]

SPEC = f"""
version: 1
engine: postgres
principals:
  {P}reader:
    type: role
    privileges:
      schemas:
        usage: [analytics]
      tables:
        select: [analytics.*]
  {P}writer:
    type: role
    member_of: [{P}reader]
    privileges:
      tables:
        insert: [analytics.events]
  {P}alice:
    type: user
    password_env: SESAME_TEST_ALICE_PASSWORD
    member_of: [{P}writer]
"""


def _cleanup(admin: psycopg.Connection) -> None:
    """Drop the test database and the roles the tests create."""
    admin.execute("DROP DATABASE IF EXISTS sesame_test WITH (FORCE)")
    roles = admin.execute(
        "SELECT rolname FROM pg_roles WHERE rolname LIKE %s",
        (P.replace("_", "\\_") + "%",),
    ).fetchall()
    for (name,) in roles:
        admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(name)))


@pytest.fixture
def dsn():
    """Yield a DSN for a fresh sesame_test database with schemas analytics and marts."""
    admin = psycopg.connect(DSN, autocommit=True)
    _cleanup(admin)
    admin.execute("CREATE DATABASE sesame_test")
    test_dsn = make_conninfo(DSN, dbname="sesame_test")
    with psycopg.connect(test_dsn, autocommit=True) as conn:
        conn.execute(
            """
            CREATE SCHEMA analytics;
            CREATE TABLE analytics.events (id int);
            CREATE TABLE analytics.daily (day date);
            CREATE SCHEMA marts;
            CREATE TABLE marts.sales (amount numeric);
            """
        )
    yield test_dsn
    _cleanup(admin)
    admin.close()


def _spec(tmp_path, text=SPEC):
    """Write ``text`` to a spec file; return its path."""
    path = tmp_path / "spec.yaml"
    path.write_text(textwrap.dedent(text))
    return str(path)


def _sesame(*args, env=None):
    """Run the CLI; return its exit code and output, with any crash appended."""
    result = CliRunner().invoke(app, list(args), env={"NO_COLOR": "1", **(env or {})})
    crash = (
        f"\n{result.exception!r}"
        if result.exception and not isinstance(result.exception, SystemExit)
        else ""
    )
    return result.exit_code, result.stdout + result.stderr + crash


def _needs_superuser(dsn: str) -> None:
    """Skip unless connected as a superuser (a managed platform's admin isn't one)."""
    with psycopg.connect(dsn) as conn:
        row = conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
        if row.fetchone() != (True,):
            pytest.skip("needs a superuser connection")


def test_plan_apply_then_nothing_to_do(dsn, tmp_path):
    spec = _spec(tmp_path)
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 2, out
    assert f'+ CREATE ROLE "{P}reader" NOLOGIN' in out
    assert f'+ GRANT SELECT ON TABLE "analytics"."daily" TO "{P}reader"' in out
    assert f'+ GRANT "{P}reader" TO "{P}writer"' in out
    assert "marts" not in out  # analytics.* is only analytics

    env = {"SESAME_TEST_ALICE_PASSWORD": "alice-pw-1"}
    code, out = _sesame("apply", spec, "--dsn", dsn, env=env)
    assert code == 0, out
    assert "alice-pw-1" not in out  # the password is masked in the output

    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 0, out
    assert "nothing to do" in out

    # alice logs in with her password and reads through the role chain
    alice = make_conninfo(dsn, user=f"{P}alice", password="alice-pw-1")
    with psycopg.connect(alice) as conn:
        conn.execute("INSERT INTO analytics.events VALUES (1)")
        assert conn.execute("SELECT count(*) FROM analytics.daily").fetchone() == (0,)


def test_a_grant_option_the_spec_doesnt_give_is_drift(dsn, tmp_path):
    spec = _spec(tmp_path)
    assert _sesame("apply", spec, "--dsn", dsn)[0] == 0
    with psycopg.connect(dsn, autocommit=True) as conn:  # the right to grant it on
        conn.execute(
            f'GRANT SELECT ON analytics.events TO "{P}reader" WITH GRANT OPTION'
        )
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 2, out
    assert (
        f'- REVOKE GRANT OPTION FOR SELECT ON TABLE "analytics"."events" '
        f'FROM "{P}reader"  needs --allow-revoke'
    ) in out, out
    assert _sesame("apply", spec, "--dsn", dsn, "--allow-revoke")[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0
    with psycopg.connect(dsn, autocommit=True) as conn:  # SELECT itself stays
        assert conn.execute(
            "SELECT has_table_privilege(%s, 'analytics.events', 'SELECT'), "
            "has_table_privilege(%s, 'analytics.events', 'SELECT WITH GRANT OPTION')",
            (f"{P}reader", f"{P}reader"),
        ).fetchone() == (True, False)


def test_a_disabled_password_is_seen_and_set_again(dsn, tmp_path):
    spec, env = _spec(tmp_path), {"SESAME_TEST_ALICE_PASSWORD": "alice-pw-1"}
    assert _sesame("apply", spec, "--dsn", dsn, env=env)[0] == 0
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f'ALTER ROLE "{P}alice" PASSWORD NULL')
    code, out = _sesame("plan", spec, "--dsn", dsn, env=env)
    assert code == 2, out
    assert f"~ ALTER ROLE \"{P}alice\" PASSWORD '********'" in out, out
    assert "needs --allow-revoke" in out  # it overrides what was done by hand
    assert _sesame("apply", spec, "--dsn", dsn, "--allow-revoke", env=env)[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn, env=env)[0] == 0
    psycopg.connect(make_conninfo(dsn, user=f"{P}alice", password="alice-pw-1")).close()


def test_grants_to_public(dsn, tmp_path):
    public = f"""
version: 1
engine: postgres
principals:
  public:
    type: builtin
    privileges:
      schemas: {{usage: [analytics]}}
      tables: {{select: [analytics.daily]}}
  {P}nobody:
    type: user
    password_env: NOBODY_PW
"""
    env = {"NOBODY_PW": "nobody-pw-1"}
    spec = _spec(tmp_path, public)
    code, out = _sesame("plan", spec, "--dsn", dsn, env=env)
    assert 'GRANT SELECT ON TABLE "analytics"."daily" TO PUBLIC' in out, out
    assert _sesame("apply", spec, "--dsn", dsn, env=env)[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn, env=env)[0] == 0
    nobody = make_conninfo(dsn, user=f"{P}nobody", password="nobody-pw-1")
    with psycopg.connect(nobody) as conn:  # holds nothing itself: PUBLIC's
        conn.execute("SELECT count(*) FROM analytics.daily")
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("GRANT INSERT ON analytics.daily TO PUBLIC")
    code, out = _sesame("plan", spec, "--dsn", dsn, env=env)
    assert 'REVOKE INSERT ON TABLE "analytics"."daily" FROM PUBLIC' in out, out
    assert "CONNECT" not in out  # PUBLIC's database default: not in its scope
    assert _sesame("apply", spec, "--dsn", dsn, "--allow-revoke", env=env)[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn, env=env)[0] == 0


def test_drift_is_revoked_only_when_allowed(dsn, tmp_path):
    spec = _spec(tmp_path)
    assert _sesame("apply", spec, "--dsn", dsn)[0] == 0
    with psycopg.connect(dsn, autocommit=True) as conn:  # someone grants by hand
        conn.execute(f'GRANT DELETE ON analytics.events TO "{P}reader"')
        conn.execute(f'GRANT USAGE ON SCHEMA marts TO "{P}writer"')

    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 2, out
    assert f'- REVOKE DELETE ON TABLE "analytics"."events" FROM "{P}reader"' in out
    assert "needs --allow-revoke" in out

    code, out = _sesame("apply", spec, "--dsn", dsn)
    assert code == 0 and "2 statement(s) skipped" in out, out
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 2  # still drifted

    code, out = _sesame("apply", spec, "--dsn", dsn, "--allow-revoke")
    assert code == 0, out
    assert "REVOKE DELETE" in out and "needs --allow-revoke" not in out  # allowed
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0


def test_membership_removal_and_login_change(dsn, tmp_path):
    assert _sesame("apply", _spec(tmp_path), "--dsn", dsn)[0] == 0
    changed = SPEC.replace(f"    member_of: [{P}writer]\n", "    login: false\n")
    spec = _spec(tmp_path, changed)
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert f'~ ALTER ROLE "{P}alice" NOLOGIN' in out
    assert f'- REVOKE "{P}writer" FROM "{P}alice"' in out
    assert _sesame("apply", spec, "--dsn", dsn, "--allow-revoke")[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0


def test_roles_outside_the_spec_are_left_alone(dsn, tmp_path):
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f'CREATE ROLE "{P}someone_else"')
        conn.execute(f'GRANT SELECT ON marts.sales TO "{P}someone_else"')
    code, out = _sesame("apply", _spec(tmp_path), "--dsn", dsn, "--allow-revoke")
    assert code == 0 and "someone_else" not in out, out
    with psycopg.connect(dsn) as conn:
        assert conn.execute(
            "SELECT has_table_privilege(%s, 'marts.sales', 'SELECT')",
            (f"{P}someone_else",),
        ).fetchone() == (True,)


def test_a_missing_object_is_warned_about_and_skipped(dsn, tmp_path):
    # a table the spec names may be dropped (a dbt model removed): the rest of the
    # plan still applies, and the warning says which grant was skipped
    spec = _spec(
        tmp_path, SPEC.replace("insert: [analytics.events]", "insert: [analytics.nope]")
    )
    env = {"SESAME_TEST_ALICE_PASSWORD": "alice-pw-1"}
    code, out = _sesame("plan", spec, "--dsn", dsn, env=env)
    assert code == 2, out
    assert "! principals." in out and "analytics.nope does not exist; skipped" in out
    assert _sesame("apply", spec, "--dsn", dsn, env=env)[0] == 0
    code, out = _sesame("plan", spec, "--dsn", dsn, env=env)
    assert code == 0 and "analytics.nope does not exist; skipped" in out, out


def test_a_change_set_applies_exactly_what_was_planned(dsn, tmp_path):
    spec, saved = _spec(tmp_path), str(tmp_path / "changes.json")
    env = {"SESAME_TEST_ALICE_PASSWORD": "alice-pw-2"}
    code, out = _sesame("plan", spec, "--dsn", dsn, "-o", saved, env=env)
    assert code == 2 and "Saved to" in out, out
    text = (tmp_path / "changes.json").read_text()
    assert "alice-pw-2" not in text and "SESAME_TEST_ALICE_PASSWORD" in text

    code, out = _sesame("show", saved)
    assert code == 0 and f'+ CREATE ROLE "{P}alice" LOGIN' in out, out

    # a change elsewhere in the database doesn't get in the way
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("CREATE TABLE marts.extra (x int)")
    code, out = _sesame("apply", saved, "--dsn", dsn, env=env)
    assert code == 0, out
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0
    alice = make_conninfo(dsn, user=f"{P}alice", password="alice-pw-2")
    psycopg.connect(alice).close()  # the password came from the environment again


def test_a_change_set_is_refused_when_the_plan_would_differ(dsn, tmp_path):
    spec, saved = _spec(tmp_path), str(tmp_path / "changes.json")
    assert _sesame("plan", spec, "--dsn", dsn, "-o", saved)[0] == 2
    with psycopg.connect(dsn, autocommit=True) as conn:  # analytics.* grows
        conn.execute("CREATE TABLE analytics.late (x int)")
    code, out = _sesame("apply", saved, "--dsn", dsn)
    assert code == 1 and "the database changed since" in out, out
    assert '"analytics"."late"' in out  # the new plan is shown
    with psycopg.connect(dsn) as conn:  # nothing ran
        assert conn.execute(
            "SELECT count(*) FROM pg_roles WHERE rolname LIKE %s", (f"{P}%",)
        ).fetchone() == (0,)


def test_a_second_apply_waits_then_plans_against_the_first(dsn, tmp_path):
    spec, saved = _spec(tmp_path), str(tmp_path / "changes.json")
    assert _sesame("plan", spec, "--dsn", dsn, "-o", saved)[0] == 2
    result: list[tuple[int, str]] = []
    with psycopg.connect(dsn) as other:  # another apply, holding the lock
        other.execute(
            "SELECT pg_advisory_xact_lock(hashtext('pgsesame apply'), "
            "hashtext(current_database()))"
        )
        thread = threading.Thread(
            target=lambda: result.append(_sesame("apply", saved, "--dsn", dsn))
        )
        thread.start()
        with psycopg.connect(dsn, autocommit=True) as watch:
            deadline = time.monotonic() + 30
            while not watch.execute(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
                "AND NOT granted"
            ).fetchone() == (1,):
                assert time.monotonic() < deadline, f"apply never waited: {result}"
                time.sleep(0.1)
        other.execute("CREATE TABLE analytics.late (x int)")
    thread.join(30)
    code, out = result[0]
    # planned only after the other one committed, so it saw the new table
    assert code == 1 and "the database changed since" in out, out


def test_apply_gives_up_on_a_lock_held_too_long(dsn, tmp_path, monkeypatch):
    monkeypatch.setattr(db, "LOCK_WAIT", "1s")
    spec, saved = _spec(tmp_path), str(tmp_path / "changes.json")
    assert _sesame("plan", spec, "--dsn", dsn, "-o", saved)[0] == 2
    with psycopg.connect(dsn) as other:
        other.execute(
            "SELECT pg_advisory_xact_lock(hashtext('pgsesame apply'), "
            "hashtext(current_database()))"
        )
        code, out = _sesame("apply", saved, "--dsn", dsn)
    assert code == 1 and "waiting for another sesame apply" in out, out
    assert "held this database for 1s; nothing was changed" in out, out


def test_an_edited_or_misdirected_change_set_is_refused(dsn, tmp_path):
    import json

    spec, saved = _spec(tmp_path), tmp_path / "changes.json"
    assert _sesame("plan", spec, "--dsn", dsn, "-o", str(saved))[0] == 2
    original = json.loads(saved.read_text())

    edited = {**original, "spec": {**original["spec"], "engine": "redshift"}}
    saved.write_text(json.dumps(edited))
    code, out = _sesame("apply", str(saved), "--dsn", dsn)
    assert code == 1 and "edited after planning" in out, out

    elsewhere = {**original, "target": "someone@prod:warehouse"}
    saved.write_text(json.dumps(elsewhere))
    code, out = _sesame("apply", str(saved), "--dsn", dsn)
    assert code == 1 and "planned against someone@prod:warehouse" in out, out


def test_a_failed_apply_changes_nothing(dsn, tmp_path, monkeypatch):
    from pgsesame import cli
    from pgsesame.ops import Operation

    class Boom(Operation):
        """An operation that runs last and fails."""

        order = 99  # last, after every role and grant ran

        def statement(self):
            """Return a statement that fails: a division by zero."""
            return sql.SQL("SELECT 1 / 0")

    make = cli.planner.make

    def make_with_a_failure(*args, **kwargs):
        """Return the plan ``make`` would, with Boom appended."""
        plan = make(*args, **kwargs)
        plan.operations.append(Boom())
        return plan

    monkeypatch.setattr(cli.planner, "make", make_with_a_failure)
    code, out = _sesame("apply", _spec(tmp_path), "--dsn", dsn)
    assert code == 1 and "nothing was changed" in out, out
    # which statement failed, as the plan shows it: the last one
    assert "apply failed at statement" in out and "SELECT 1 / 0" in out, out
    assert "division by zero" in out, out
    with psycopg.connect(dsn) as conn:  # the roles created before it rolled back
        assert conn.execute(
            "SELECT count(*) FROM pg_roles WHERE rolname LIKE %s", (f"{P}%",)
        ).fetchone() == (0,)


def test_grant_all_is_read_whatever_the_server_version(dsn, tmp_path):
    # PostgreSQL 17 added MAINTAIN, which GRANT ALL includes: it must neither crash
    # a plan nor be revoked unless the spec manages it
    assert _sesame("apply", _spec(tmp_path), "--dsn", dsn)[0] == 0
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f'GRANT ALL ON analytics.daily TO "{P}reader"')
    code, out = _sesame("plan", _spec(tmp_path), "--dsn", dsn)
    assert code == 2, out  # the extra grants are drift
    assert f'- REVOKE INSERT ON TABLE "analytics"."daily" FROM "{P}reader"' in out
    assert _sesame("apply", _spec(tmp_path), "--dsn", dsn, "--allow-revoke")[0] == 0
    assert _sesame("plan", _spec(tmp_path), "--dsn", dsn)[0] == 0


def test_a_platforms_builtin_role(dsn, tmp_path):
    # a role the platform owns (Supabase's authenticated, say), with grants of its own
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f'CREATE ROLE "{P}platform" NOLOGIN')
        conn.execute(f'GRANT USAGE ON SCHEMA marts TO "{P}platform"')
        conn.execute(f'GRANT SELECT ON marts.sales TO "{P}platform"')
    spec = _spec(
        tmp_path,
        f"""
version: 1
engine: postgres
principals:
  {P}platform:
    type: builtin
    privileges:
      schemas:
        usage: [analytics]
      tables:
        select: [analytics.*]
  {P}app:
    type: user
    password: disabled
    member_of: [{P}platform]
""",
    )
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 2, out
    assert f'CREATE ROLE "{P}platform"' not in out
    assert f'+ GRANT "{P}platform" TO "{P}app"' in out
    assert "marts" not in out  # the platform's grants are outside the spec's scope
    assert _sesame("apply", spec, "--dsn", dsn, "--allow-revoke")[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0
    with psycopg.connect(dsn) as conn:  # still there
        assert conn.execute(
            "SELECT has_table_privilege(%s, 'marts.sales', 'SELECT')", (f"{P}platform",)
        ).fetchone() == (True,)


RLS = f"""
version: 1
engine: postgres
principals:
  {P}alice:
    type: user
    password_env: SESAME_TEST_ALICE_PASSWORD
    privileges:
      schemas:
        usage: [analytics]
      tables:
        select: [analytics.notes]
row_level_security:
  analytics.notes:
    policies:
      own_rows:
        command: select
        to: [{P}alice]
        using: "owner = current_user"
"""


def test_row_level_security(dsn, tmp_path):
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("CREATE TABLE analytics.notes (owner text, body text)")
        conn.execute(
            f"INSERT INTO analytics.notes VALUES ('{P}alice', 'mine'), ('bob', 'his')"
        )
    env = {"SESAME_TEST_ALICE_PASSWORD": "alice-pw-3"}
    spec = _spec(tmp_path, RLS)
    code, out = _sesame("plan", spec, "--dsn", dsn, env=env)
    assert code == 2, out
    assert '+ ALTER TABLE "analytics"."notes" ENABLE ROW LEVEL SECURITY' in out
    assert (
        f'+ CREATE POLICY "own_rows" ON "analytics"."notes" AS PERMISSIVE FOR SELECT TO "{P}alice" USING (owner = current_user)'
        in out
    )
    assert _sesame("apply", spec, "--dsn", dsn, env=env)[0] == 0
    # converged although PostgreSQL stores the expression in its own form
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 0, out
    alice = make_conninfo(dsn, user=f"{P}alice", password="alice-pw-3")
    with psycopg.connect(alice) as conn:
        assert conn.execute("SELECT body FROM analytics.notes").fetchall() == [
            ("mine",)
        ]

    # a changed expression is an ALTER; a changed command replaces the policy
    altered = _spec(
        tmp_path, RLS.replace("owner = current_user", "owner = session_user")
    )
    code, out = _sesame("plan", altered, "--dsn", dsn)
    assert '~ ALTER POLICY "own_rows"' in out, out
    assert _sesame("apply", altered, "--dsn", dsn)[0] == 0
    replaced = _spec(tmp_path, RLS.replace("command: select", "command: all"))
    code, out = _sesame("plan", replaced, "--dsn", dsn)
    assert (
        '- DROP POLICY "own_rows" ON "analytics"."notes"  needs --allow-drop' in out
    ), out
    assert _sesame("apply", replaced, "--dsn", dsn, "--allow-drop")[0] == 0
    assert _sesame("plan", replaced, "--dsn", dsn)[0] == 0

    # a policy made by hand on a managed table is drift
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("CREATE POLICY sneaky ON analytics.notes FOR SELECT USING (true)")
    code, out = _sesame("plan", replaced, "--dsn", dsn)
    assert '- DROP POLICY "sneaky" ON "analytics"."notes"' in out, out


COLUMNS = f"""
version: 1
engine: postgres
principals:
  {P}support:
    type: role
    privileges:
      schemas:
        usage: [analytics]
      columns:
        select: [analytics.people.id, analytics.people.name]
        update: [analytics.people.name]
"""


def test_column_privileges(dsn, tmp_path):
    _needs_superuser(dsn)
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("CREATE TABLE analytics.people (id int, name text, ssn text)")
        conn.execute("INSERT INTO analytics.people VALUES (1, 'ann', '123')")
    spec = _spec(tmp_path, COLUMNS)
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 2, out
    assert (
        f'+ GRANT SELECT ("name") ON TABLE "analytics"."people" TO "{P}support"' in out
    )
    assert _sesame("apply", spec, "--dsn", dsn)[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"SET ROLE {P}support")
        assert conn.execute("SELECT id, name FROM analytics.people").fetchall() == [
            (1, "ann")
        ]
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT ssn FROM analytics.people")
        conn.execute("RESET ROLE")
        # a column grant made by hand is drift, revoked only when allowed
        conn.execute(f"GRANT SELECT (ssn) ON analytics.people TO {P}support")
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert (
        f'- REVOKE SELECT ("ssn") ON TABLE "analytics"."people" FROM "{P}support"'
        in out
    ), out
    assert _sesame("apply", spec, "--dsn", dsn, "--allow-revoke")[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0


FUNCTIONS = f"""
version: 1
engine: postgres
principals:
  {P}caller:
    type: role
    privileges:
      schemas:
        usage: [analytics]
      functions:
        execute: [analytics.score, analytics.refresh, "analytics.convert(analytics.cents)"]
  {P}other:
    type: role
    privileges:
      schemas:
        usage: [analytics]
default_privileges:
  - owner: {P}owner
    schema: analytics
    grantee: {P}caller
    functions: [execute]
"""


def test_function_privileges(dsn, tmp_path):
    _needs_superuser(dsn)
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(
            f"""
            CREATE ROLE {P}owner;
            GRANT CREATE, USAGE ON SCHEMA analytics TO {P}owner;
            CREATE DOMAIN analytics.cents AS bigint;
            CREATE FUNCTION analytics.score(int) RETURNS int RETURN $1 * 2;
            CREATE FUNCTION analytics.score(text) RETURNS int RETURN length($1);
            CREATE FUNCTION analytics.convert(analytics.cents) RETURNS numeric
                RETURN $1 / 100.0;
            CREATE FUNCTION analytics.unnamed() RETURNS int RETURN 1;
            CREATE PROCEDURE analytics.refresh() LANGUAGE sql BEGIN ATOMIC SELECT 1; END;
            """
        )
    spec = _spec(tmp_path, FUNCTIONS)
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 2, out
    for routine in (
        '"analytics"."score"(integer)',
        '"analytics"."score"(text)',
        '"analytics"."refresh"()',
        '"analytics"."convert"(analytics.cents)',
    ):
        # granted to the caller, and PostgreSQL's default EXECUTE for PUBLIC taken
        assert f'+ GRANT EXECUTE ON ROUTINE {routine} TO "{P}caller"' in out, out
        assert f"- REVOKE EXECUTE ON ROUTINE {routine} FROM PUBLIC" in out, out
    assert "unnamed" not in out  # a function the spec doesn't name is left alone
    assert _sesame("apply", spec, "--dsn", dsn, "--allow-revoke")[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0

    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"SET ROLE {P}caller")
        assert conn.execute(
            "SELECT analytics.score(2), analytics.score('abc')"
        ).fetchone() == (4, 3)
        conn.execute("CALL analytics.refresh()")
        conn.execute(f"SET ROLE {P}other")
        assert conn.execute("SELECT analytics.unnamed()").fetchone() == (1,)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT analytics.score(1)")
        # a function made later gets EXECUTE from the default privilege: not drift
        conn.execute("RESET ROLE")
        conn.execute(f"SET ROLE {P}owner")
        conn.execute("CREATE FUNCTION analytics.later() RETURNS int RETURN 2")
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0


ADMIN_LIMITS = f"""
version: 1
engine: postgres
principals:
  {P}foreign:
    type: role
    login: true
  {P}mine:
    type: role
    member_of: [{P}foreign]
"""


def test_an_admin_user_that_is_not_a_superuser(dsn, tmp_path):
    with psycopg.connect(dsn, autocommit=True) as conn:
        if conn.info.server_version < 160000:
            pytest.skip("ADMIN OPTION limits a CREATEROLE user from PostgreSQL 16")
        # like an RDS or Aurora admin user: CREATEROLE, not a superuser
        conn.execute(f"CREATE ROLE {P}master LOGIN CREATEROLE PASSWORD 'master-pw-1'")
        conn.execute(f"CREATE ROLE {P}foreign NOLOGIN")  # a superuser's role
    master = make_conninfo(dsn, user=f"{P}master", password="master-pw-1")
    spec = _spec(tmp_path, ADMIN_LIMITS)
    code, out = _sesame("plan", spec, "--dsn", master)
    assert code == 2, out
    assert f'+ CREATE ROLE "{P}mine"' in out
    assert "ALTER ROLE" not in out and "GRANT" not in out
    assert f"{P}foreign: can't change its login as this user" in out
    assert f"{P}mine: can't grant {P}foreign as this user" in out
    code, out = _sesame("apply", spec, "--dsn", master)
    assert code == 0, out  # what it can do, and nothing that would fail
    # once it is given ADMIN OPTION on the role, the rest follows
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"GRANT {P}foreign TO {P}master WITH ADMIN OPTION")
    code, out = _sesame("plan", spec, "--dsn", master)
    assert f'~ ALTER ROLE "{P}foreign" LOGIN' in out, out
    assert f'+ GRANT "{P}foreign" TO "{P}mine"' in out, out


ACTING_AS = f"""
version: 1
engine: postgres
principals:
  {P}etl:
    type: role
    owns:
      schemas: [staging]
      tables: [staging.*]
  {P}reader:
    type: role
    privileges:
      schemas:
        usage: [staging]
default_privileges:
  - owner: {P}etl
    schema: staging
    grantee: {P}reader
    tables: [select]
  - owner: {P}foreign
    schema: staging
    grantee: {P}reader
    tables: [select]
"""


def test_an_admin_user_acts_as_the_roles_it_creates(dsn, tmp_path):
    with psycopg.connect(dsn, autocommit=True) as conn:
        if conn.info.server_version < 160000:
            pytest.skip("ADMIN OPTION limits a CREATEROLE user from PostgreSQL 16")
        # like an RDS, Aurora or AlloyDB admin user: CREATEROLE, not a superuser
        conn.execute(f"CREATE ROLE {P}master LOGIN CREATEROLE PASSWORD 'master-pw-1'")
        conn.execute(f"GRANT CREATE ON DATABASE sesame_test TO {P}master")
        conn.execute(f"CREATE ROLE {P}foreign NOLOGIN")  # a superuser's role
    master = make_conninfo(dsn, user=f"{P}master", password="master-pw-1")
    with psycopg.connect(master, autocommit=True) as conn:
        conn.execute("CREATE SCHEMA staging")
        conn.execute("CREATE TABLE staging.loads (id int)")
    spec = _spec(tmp_path, ACTING_AS)
    code, out = _sesame("plan", spec, "--dsn", master)
    assert code == 2, out
    # it has only ADMIN OPTION on etl: it joins it to give it objects and set its
    # default privileges; foreign's it can't, so they're noted, not run
    assert f'+ GRANT "{P}etl" TO CURRENT_USER WITH INHERIT TRUE, SET TRUE' in out, out
    assert f"{P}foreign: can't act as it as this user" in out, out
    assert _sesame("apply", spec, "--dsn", master, "--allow-owner")[0] == 0
    code, out = _sesame("plan", spec, "--dsn", master)
    assert code == 0, out
    with psycopg.connect(dsn) as conn:
        assert conn.execute(
            "SELECT tableowner FROM pg_tables WHERE schemaname = 'staging'"
        ).fetchall() == [(f"{P}etl",)]


DEFAULTS = f"""
version: 1
engine: postgres
principals:
  {P}etl:
    type: role
  {P}reader:
    type: role
    privileges:
      schemas:
        usage: [analytics]
default_privileges:
  - owner: {P}etl
    schema: analytics
    grantee: {P}reader
    tables: [select]
"""


def test_default_privileges_reach_the_tables_made_later(dsn, tmp_path):
    spec = _spec(tmp_path, DEFAULTS)
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 2, out
    assert (
        f'+ ALTER DEFAULT PRIVILEGES FOR ROLE "{P}etl" IN SCHEMA "analytics" '
        f'GRANT SELECT ON TABLES TO "{P}reader"' in out
    ), out
    assert _sesame("apply", spec, "--dsn", dsn)[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"GRANT CREATE ON SCHEMA analytics TO {P}etl")
        conn.execute(f"SET ROLE {P}etl")
        conn.execute("CREATE TABLE analytics.made_later (x int)")
        conn.execute("RESET ROLE")
        assert conn.execute(
            "SELECT has_table_privilege(%s, 'analytics.made_later', 'SELECT')",
            (f"{P}reader",),
        ).fetchone() == (True,)
        # the grant the default privilege gave the new table isn't drift (the
        # CREATE given by hand just above is)
        code, out = _sesame("plan", spec, "--dsn", dsn)
        assert "made_later" not in out, out
        conn.execute("DROP TABLE analytics.made_later")
        conn.execute(f"REVOKE CREATE ON SCHEMA analytics FROM {P}etl")
        # a default privilege made by hand for a managed grantee is drift
        conn.execute(
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {P}etl IN SCHEMA analytics "
            f"GRANT INSERT ON TABLES TO {P}reader"
        )
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert "REVOKE INSERT ON TABLES" in out and "needs --allow-revoke" in out, out
    assert _sesame("apply", spec, "--dsn", dsn, "--allow-revoke")[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0
    # what the spec stops wanting is revoked too, so the owner can be dropped
    empty = _spec(tmp_path, DEFAULTS.split("default_privileges:")[0])
    assert _sesame("apply", empty, "--dsn", dsn, "--allow-revoke")[0] == 0


def test_a_table_with_a_dot_in_its_name_is_granted_and_imported(dsn, tmp_path):
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute('CREATE TABLE analytics."roll rates.csv" (month date)')
    spec = _spec(
        tmp_path,
        f"""
        version: 1
        engine: postgres
        principals:
          {P}reader:
            type: role
            privileges:
              schemas:
                usage: [analytics]
              tables:
                select: ['analytics."roll rates.csv"']
              columns:
                update: ['analytics."roll rates.csv".month']
        """,
    )
    code, out = _sesame("apply", spec, "--dsn", dsn)
    assert code == 0, out
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 0, out
    imported = tmp_path / "imported.yaml"
    code, out = _sesame(
        "import",
        "--dsn",
        dsn,
        "--prefix",
        P,
        "-o",
        str(imported),
    )
    assert code == 0, out
    assert 'analytics."roll rates.csv"' in imported.read_text()
    code, out = _sesame("plan", str(imported), "--dsn", dsn)
    assert code == 0, out


def test_import_writes_a_spec_whose_plan_is_empty(dsn, tmp_path):
    env = {"SESAME_TEST_ALICE_PASSWORD": "alice-pw-4"}
    assert _sesame("apply", _spec(tmp_path), "--dsn", dsn, env=env)[0] == 0
    assert _sesame("apply", _spec(tmp_path, DEFAULTS), "--dsn", dsn)[0] == 0
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"GRANT SELECT (amount) ON marts.sales TO {P}reader")
        conn.execute(f"CREATE ROLE {P}outside")
        conn.execute(f"GRANT {P}outside TO {P}reader")
        # a function the spec will name: PUBLIC keeps its default EXECUTE, and a
        # role outside the import holds it too
        conn.execute("CREATE FUNCTION analytics.score(int) RETURNS int RETURN $1")
        conn.execute(f"GRANT EXECUTE ON FUNCTION analytics.score TO {P}reader")
        conn.execute(f"GRANT EXECUTE ON FUNCTION analytics.score TO {P}outside")
    imported = tmp_path / "imported.yaml"
    code, out = _sesame(
        "import",
        "--dsn",
        dsn,
        "--prefix",
        P + "r",
        "--prefix",
        P + "w",
        "--prefix",
        P + "a",
        "--prefix",
        P + "e",
        "-o",
        str(imported),
    )
    assert code == 0, out
    text = imported.read_text()
    assert "password" not in text
    assert f"{P}outside:\n    type: builtin" in text  # referred to, not managed
    assert "marts.sales.amount" in text and "default_privileges:" in text
    code, out = _sesame("plan", str(imported), "--dsn", dsn)
    assert code == 0, out  # the database as it is: nothing to do

    # --schema: only that schema's grants, and the spec says so (manage.schemas)
    scoped = tmp_path / "scoped.yaml"
    code, out = _sesame(
        "import",
        "--dsn",
        dsn,
        "--prefix",
        P,
        "--schema",
        "analytics",
        "-o",
        str(scoped),
    )
    assert code == 0, out
    text = scoped.read_text()
    assert "manage:\n  schemas:\n  - analytics" in text and "marts." not in text
    code, out = _sesame("plan", str(scoped), "--dsn", dsn)
    assert code == 0, out  # marts' grants are outside: not drift


def test_a_plan_written_as_a_migration(dsn, tmp_path):
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"CREATE ROLE {P}reader")
        conn.execute(f"GRANT INSERT ON analytics.daily TO {P}reader")  # drift
    migrations = tmp_path / "supabase" / "migrations"
    # a password the plan would set stays out of a file someone commits
    env = {"SESAME_TEST_ALICE_PASSWORD": "alice-pw-5"}
    code, out = _sesame(
        "plan", _spec(tmp_path), "--dsn", dsn, "--migration", str(migrations), env=env
    )
    assert code == 1 and "sets a password for" in out, out
    assert not migrations.exists()

    code, out = _sesame(
        "plan", _spec(tmp_path), "--dsn", dsn, "--migration", str(migrations)
    )
    assert code == 2, out
    (written,) = migrations.glob("*_pgsesame.sql")
    assert len(written.name) == len("20261013120000_pgsesame.sql")
    text = written.read_text()
    assert f'GRANT SELECT ON TABLE "analytics"."daily" TO "{P}reader";\n' in text
    revoke = f'REVOKE INSERT ON TABLE "analytics"."daily" FROM "{P}reader";'
    assert f"-- needs --allow-revoke: {revoke}" in text
    assert "alice-pw" not in text

    with psycopg.connect(dsn, autocommit=True) as conn:  # as supabase db push would
        conn.execute(text.encode())
    code, out = _sesame("plan", _spec(tmp_path), "--dsn", dsn)
    assert code == 2 and "Plan: 0 to add, 0 to change, 1 to remove" in out, out


PUBLICATION = """
version: 1
engine: postgres
principals: {}
publications:
  sesame_test_changes:
    tables: [analytics.events]
"""


def test_a_publications_tables(dsn, tmp_path):
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("CREATE PUBLICATION sesame_test_changes FOR TABLE analytics.daily")
    spec = _spec(tmp_path, PUBLICATION)
    changes = tmp_path / "changes.json"
    code, out = _sesame("plan", spec, "--dsn", dsn, "-o", str(changes))
    assert code == 2, out
    assert (
        '+ ALTER PUBLICATION "sesame_test_changes" ADD TABLE "analytics"."events"'
        in out
    )
    assert (
        '- ALTER PUBLICATION "sesame_test_changes" DROP TABLE "analytics"."daily"'
        in out
    )
    # a change set keeps both; apply runs the removal only when allowed
    assert _sesame("apply", str(changes), "--dsn", dsn, "--allow-revoke")[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0
    with psycopg.connect(dsn) as conn:
        assert conn.execute(
            "SELECT schemaname || '.' || tablename FROM pg_publication_tables "
            "WHERE pubname = 'sesame_test_changes'"
        ).fetchall() == [("analytics.events",)]


ATTRIBUTES = f"""
version: 1
engine: postgres
principals:
  {P}migrator:
    type: role
    attributes: [createdb, createrole]
  {P}replicator:
    type: role
    attributes: [replication]
"""


def test_role_attributes(dsn, tmp_path):
    _needs_superuser(dsn)
    spec = _spec(tmp_path, ATTRIBUTES)
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 2, out
    assert f'~ ALTER ROLE "{P}migrator" CREATEDB' in out, out
    code, out = _sesame("apply", spec, "--dsn", dsn)
    assert code == 0 and "skipped: needs --allow-superuser" in out, out
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 2  # REPLICATION still to give
    assert _sesame("apply", spec, "--dsn", dsn, "--allow-superuser")[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"ALTER ROLE {P}migrator BYPASSRLS")  # by hand: drift
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert f'~ ALTER ROLE "{P}migrator" NOBYPASSRLS' in out, out
    assert "needs --allow-revoke" in out
    assert _sesame("apply", spec, "--dsn", dsn, "--allow-revoke")[0] == 0
    with psycopg.connect(dsn) as conn:
        assert conn.execute(
            "SELECT rolcreatedb, rolcreaterole, rolbypassrls, rolreplication "
            "FROM pg_roles WHERE rolname = %s",
            (f"{P}migrator",),
        ).fetchone() == (True, True, False, False)

    # import writes them, so its spec plans nothing
    imported = tmp_path / "imported.yaml"
    assert _sesame("import", "--dsn", dsn, "--prefix", P, "-o", str(imported))[0] == 0
    assert "attributes:\n    - createdb\n    - createrole" in imported.read_text()
    assert _sesame("plan", str(imported), "--dsn", dsn)[0] == 0


CONNECTION_LIMITS = f"""
version: 1
engine: postgres
principals:
  {P}app:
    type: user
    connection_limit: 5
  {P}batch:
    type: user
"""


def test_connection_limits(dsn, tmp_path):
    _needs_superuser(dsn)
    spec = _spec(tmp_path, CONNECTION_LIMITS)
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 2 and f'+ CREATE ROLE "{P}app" LOGIN CONNECTION LIMIT 5' in out, out
    assert _sesame("apply", spec, "--dsn", dsn)[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"ALTER ROLE {P}app CONNECTION LIMIT 9")  # drift
        conn.execute(f"ALTER ROLE {P}batch CONNECTION LIMIT 2")  # not in the spec
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 2 and f'ALTER ROLE "{P}app" CONNECTION LIMIT 5' in out, out
    assert f'"{P}batch" CONNECTION' not in out, out  # not given: left alone
    assert _sesame("apply", spec, "--dsn", dsn)[0] == 0
    with psycopg.connect(dsn) as conn:
        assert conn.execute(
            "SELECT rolname, rolconnlimit FROM pg_roles WHERE rolname LIKE %s "
            "ORDER BY 1",
            (f"{P}%",),
        ).fetchall() == [(f"{P}app", 5), (f"{P}batch", 2)]

    # import writes the limits, so its spec plans nothing
    imported = tmp_path / "imported.yaml"
    assert _sesame("import", "--dsn", dsn, "--prefix", P, "-o", str(imported))[0] == 0
    text = imported.read_text()
    assert "connection_limit: 5" in text and "connection_limit: 2" in text
    assert _sesame("plan", str(imported), "--dsn", dsn)[0] == 0


FOREIGN = f"""
version: 1
engine: postgres
principals:
  {P}analyst:
    type: role
    privileges:
      schemas: {{usage: [lake]}}
      foreign_tables: {{select: [lake.*]}}
  {P}etl:
    type: user
    password: disabled
    owns:
      foreign_tables: [lake.orders]
    privileges:
      foreign_servers: {{usage: [lake_server]}}
"""


def test_foreign_tables_and_servers(dsn, tmp_path):
    _needs_superuser(dsn)
    with psycopg.connect(dsn, autocommit=True) as conn:
        # a wrapper with no handler: enough to create, grant and own, not to query
        conn.execute(
            """
            CREATE FOREIGN DATA WRAPPER sesame_test_fdw;
            CREATE SERVER lake_server FOREIGN DATA WRAPPER sesame_test_fdw;
            CREATE SCHEMA lake;
            CREATE FOREIGN TABLE lake.orders (id int) SERVER lake_server;
            CREATE FOREIGN TABLE lake.customers (id int) SERVER lake_server;
            """
        )
    spec = _spec(tmp_path, FOREIGN)
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 2, out
    assert f'GRANT SELECT ON TABLE "lake"."customers" TO "{P}analyst"' in out, out
    assert f'GRANT USAGE ON FOREIGN SERVER "lake_server" TO "{P}etl"' in out, out
    assert f'ALTER FOREIGN TABLE "lake"."orders" OWNER TO "{P}etl"' in out, out
    assert _sesame("apply", spec, "--dsn", dsn, "--allow-owner")[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"GRANT INSERT ON lake.customers TO {P}analyst")  # drift
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert f'REVOKE INSERT ON TABLE "lake"."customers" FROM "{P}analyst"' in out, out
    assert _sesame("apply", spec, "--dsn", dsn, "--allow-revoke")[0] == 0
    with psycopg.connect(dsn) as conn:
        assert conn.execute(
            "SELECT has_table_privilege(%s, 'lake.customers', 'SELECT'), "
            "has_table_privilege(%s, 'lake.customers', 'INSERT'), "
            "has_server_privilege(%s, 'lake_server', 'USAGE'), "
            "(SELECT relowner::regrole::text FROM pg_class "
            "WHERE oid = 'lake.orders'::regclass)",
            (f"{P}analyst", f"{P}analyst", f"{P}etl"),
        ).fetchone() == (True, False, True, f"{P}etl")

    # import writes them, so its spec plans nothing
    imported = tmp_path / "imported.yaml"
    assert _sesame("import", "--dsn", dsn, "--prefix", P, "-o", str(imported))[0] == 0
    text = imported.read_text()
    assert "foreign_tables:" in text and "foreign_servers:" in text, text
    assert _sesame("plan", str(imported), "--dsn", dsn)[0] == 0


def test_an_admin_sets_only_the_attributes_it_holds(dsn, tmp_path):
    with psycopg.connect(dsn) as conn:
        if conn.info.server_version < 160000:
            pytest.skip("from PostgreSQL 16 an admin gives only what it holds")
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"CREATE ROLE {P}admin LOGIN CREATEROLE CREATEDB PASSWORD 'pw'")
    admin = make_conninfo(dsn, user=f"{P}admin", password="pw")
    code, out = _sesame("plan", _spec(tmp_path, ATTRIBUTES), "--dsn", admin)
    assert code == 2, out
    assert f'~ ALTER ROLE "{P}migrator" CREATEDB' in out, out
    assert f"{P}replicator: can't change its REPLICATION as this user" in out, out
    assert f'ALTER ROLE "{P}replicator" REPLICATION' not in out
    assert _sesame("apply", _spec(tmp_path, ATTRIBUTES), "--dsn", admin)[0] == 0


SUPERUSERS = f"""
version: 1
engine: postgres
principals: {{}}
manage:
  superusers: [{P}dba]
"""


def test_superusers_are_who_the_spec_lists(dsn, tmp_path):
    _needs_superuser(dsn)
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"CREATE ROLE {P}intern LOGIN SUPERUSER")
        conn.execute(f"CREATE ROLE {P}dba LOGIN")
    spec = _spec(tmp_path, SUPERUSERS)
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 2, out
    assert f"! {P}intern is a superuser, which manage.superusers doesn't list" in out
    assert f'ALTER ROLE "{P}intern" NOSUPERUSER  needs --allow-superuser' in out, out
    assert f'ALTER ROLE "{P}dba" SUPERUSER  needs --allow-superuser' in out, out
    assert "postgres is a superuser" not in out  # the bootstrap superuser stays one
    # without the flag nothing changes, whatever else is allowed
    flags = ["--allow-revoke", "--allow-drop", "--allow-owner"]
    assert _sesame("apply", spec, "--dsn", dsn, *flags)[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 2
    assert _sesame("apply", spec, "--dsn", dsn, "--allow-superuser")[0] == 0
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0
    with psycopg.connect(dsn) as conn:
        assert conn.execute(
            "SELECT rolname FROM pg_roles WHERE rolsuper AND rolname LIKE %s",
            (f"{P}%",),
        ).fetchall() == [(f"{P}dba",)]


OWNERSHIP = f"""
version: 1
engine: postgres
principals:
  {P}etl:
    type: role
    owns:
      schemas: [analytics]
      tables: [analytics.*]
    privileges:
      tables:
        select: [analytics.*]   # implied by owning them: nothing to grant
"""


def test_ownership(dsn, tmp_path):
    spec = _spec(tmp_path, OWNERSHIP)
    code, out = _sesame("plan", spec, "--dsn", dsn)
    assert code == 2, out
    assert f'~ ALTER SCHEMA "analytics" OWNER TO "{P}etl"' in out
    assert f'~ ALTER TABLE "analytics"."events" OWNER TO "{P}etl"' in out
    assert "GRANT SELECT" not in out
    assert "needs --allow-owner" in out
    code, out = _sesame("apply", spec, "--dsn", dsn)  # no flag: shown, skipped
    assert code == 0 and "skipped: needs --allow-owner" in out, out
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 2
    assert _sesame("apply", spec, "--dsn", dsn, "--allow-owner")[0] == 0
    with psycopg.connect(dsn) as conn:
        owners = conn.execute(
            "SELECT tableowner FROM pg_tables WHERE schemaname = 'analytics'"
        ).fetchall()
    assert {o for (o,) in owners} == {f"{P}etl"}
    assert _sesame("plan", spec, "--dsn", dsn)[0] == 0


def test_a_redshift_spec_against_postgresql_says_what_is_missing(tmp_path):
    # Redshift's SVV views aren't on PostgreSQL: a clear error, not a traceback
    spec = tmp_path / "spec.yaml"
    spec.write_text("version: 1\nengine: redshift\nprincipals: {}\n")
    code, out = _sesame("plan", str(spec), "--dsn", DSN)
    assert code == 1, out
    assert "can't read the catalog" in out and "svv_" in out
    assert "Traceback" not in out and "Undefined" not in out


def test_import_without_engine_finds_postgresql(tmp_path):
    out_file = tmp_path / "imported.yaml"
    code, out = _sesame("import", "--dsn", DSN, "-o", str(out_file))
    assert code == 0, out
    assert "engine: postgres" in out_file.read_text()

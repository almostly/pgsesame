"""First-run rough edges: messages, help, AWS region, Data API speed (no services)."""

import json
import re

import pytest
from typer.testing import CliRunner

from pgsesame import aws, redshift
from pgsesame.aws import DataApiDatabase
from pgsesame.cli import app
from pgsesame.console import console, operation


def test_brackets_in_output_are_text_not_markup():
    with console.capture() as captured:
        operation(
            "create",
            "GRANT SELECT ON t TO x -- see pgsesame[redshift] and ARRAY[value]",
        )
    out = captured.get()
    assert "pgsesame[redshift]" in out and "ARRAY[value]" in out


def test_help_groups_the_aws_options():
    result = CliRunner().invoke(
        app, ["import", "--help"], env={"NO_COLOR": "1", "COLUMNS": "120"}
    )
    # on GitHub Actions Rich colours the help even with NO_COLOR: read the text
    text = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout)
    assert "AWS (needs pgsesame[redshift], [rds] or [aurora])" in text
    assert "--region" in text and "--profile" in text


def test_no_region_says_where_to_set_one(tmp_path, monkeypatch):
    pytest.importorskip("boto3")
    config = tmp_path / "config"
    config.write_text("[profile dev]\noutput = json\n")  # a profile without a region
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    for name in ("AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    aws.configure("dev", None)
    try:
        with pytest.raises(ValueError, match=r"pass --region.*\[profile dev\]"):
            aws._client("redshift-data")
        aws.configure("dev", "eu-west-1")
        assert aws._client("redshift-data").meta.region_name == "eu-west-1"
    finally:
        aws.configure(None, None)


class RecordingDataApi:
    """Answers like the Redshift Data API and records the order of calls."""

    def __init__(self):
        """Start with no calls made."""
        self.calls: list[str] = []
        self.count = 0

    def execute_statement(self, **kwargs):
        """Record the call; return the next statement id."""
        self.count += 1
        self.calls.append(f"execute {self.count}")
        return {"Id": str(self.count)}

    def describe_statement(self, Id):
        """Record the wait; return a finished statement that took two seconds."""
        self.calls.append(f"wait {Id}")
        return {"Status": "FINISHED", "HasResultSet": True, "Duration": 2_000_000_000}

    def get_statement_result(self, Id, NextToken=None):
        """Return one row holding the statement's id."""
        return {"Records": [[{"longValue": int(Id)}]]}


def test_catalog_queries_run_together_over_the_data_api(monkeypatch, capsys):
    client = RecordingDataApi()
    db = DataApiDatabase("dev", workgroup="wg", client=client)
    monkeypatch.setenv("SESAME_TIMING", "1")
    rows = redshift.fetch(db, {"a": "select 1", "b": "select 2", "c": "select 3"})
    assert rows == {"a": [(1,)], "b": [(2,)], "c": [(3,)]}
    # every statement is submitted before any is waited for
    assert client.calls[:3] == ["execute 1", "execute 2", "execute 3"]
    err = capsys.readouterr().err
    assert "sesame: a: 1 rows, 2.00s" in err and "catalog read in" in err


@pytest.mark.parametrize(
    ("service", "extra"),
    [
        ("redshift-data", "redshift"),
        ("redshift-serverless", "redshift"),
        ("rds", "rds"),
        ("rds-data", "rds"),
    ],
)
def test_without_boto3_the_hint_names_the_extra(service, extra, monkeypatch):
    import builtins

    real = builtins.__import__

    def no_boto3(name, *args, **kwargs):
        """Import as usual, except boto3, which raises ImportError."""
        if name == "boto3":
            raise ImportError("no boto3")
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_boto3)
    with pytest.raises(RuntimeError, match=rf"pgsesame\[{extra}\]"):
        aws._client(service)


class MaskingDataApi(RecordingDataApi):
    """Answers the masking reads: allowed or not, and nothing attached yet."""

    def __init__(self, allowed=True):
        """Set whether the user may see masking policies."""
        super().__init__()
        self.allowed = allowed

    def get_statement_result(self, Id, NextToken=None):
        """Answer the permission check with ``allowed``; other reads find nothing."""
        if Id == "1":  # can this user see masking policies
            return {"Records": [[{"booleanValue": self.allowed}]]}
        return {"Records": []}


def _masking_spec():
    """Return a Redshift spec that masks one column with one policy."""
    from pgsesame import spec

    return spec.parse(
        {
            "version": 1,
            "engine": "redshift",
            "principals": {"r": {"type": "role"}},
            "masking": {
                "policies": {"p": {"type": "varchar(9)", "using": "'*'::varchar(9)"}},
                "columns": {"s.t.c": {"mask": "p"}},
            },
        }
    )


def test_masking_reads_run_together_over_the_data_api():
    from pgsesame import masking
    from pgsesame.state import State

    client = MaskingDataApi()
    db = DataApiDatabase("dev", workgroup="wg", client=client)
    masking.read(db, _masking_spec(), State())
    # the permission check, policies, attachments and column types: one round
    assert client.calls[:4] == ["execute 1", "execute 2", "execute 3", "execute 4"]

    refused = DataApiDatabase(
        "dev", workgroup="wg", client=MaskingDataApi(allowed=False)
    )
    with pytest.raises(masking.MaskingError, match="can't see masking policies"):
        masking.read(refused, _masking_spec(), State())


class ProbingDataApi:
    """A Data API that keeps masking probes, as Redshift's would for one plan."""

    def __init__(self, deny_batch=False, fail_read=False):
        """Set whether a batch is refused and whether the read fails."""
        self.deny_batch, self.fail_read = deny_batch, fail_read
        self.probes: list[str] = []
        self.dropped: list[str] = []
        self.statements: dict[str, str] = {}

    def batch_execute_statement(self, Sqls, **kwargs):
        """Keep the policies a batch creates and drops; raise if batches are refused."""
        if self.deny_batch:
            raise RuntimeError("AccessDenied: BatchExecuteStatement")
        for text in Sqls:
            name = text.split('"')[1]
            if text.startswith("CREATE MASKING POLICY"):
                self.probes.append(name)
            elif text.startswith("DROP MASKING POLICY"):
                self.dropped.append(name)
        return {"Id": "batch"}

    def execute_statement(self, Sql, **kwargs):
        """Keep the read's SQL; return its id."""
        self.statements["read"] = Sql
        return {"Id": "read"}

    def describe_statement(self, Id):
        """Return the read as failed if set up so; every other statement finished."""
        if Id == "read" and self.fail_read:
            return {"Status": "FAILED", "Error": "boom"}
        return {"Status": "FINISHED", "HasResultSet": Id == "read", "Duration": 0}

    def get_statement_result(self, Id, NextToken=None):
        """Return one row per probe: its name, input column and expression."""
        return {
            "Records": [
                [
                    {"stringValue": probe},
                    {
                        "stringValue": '[{"colname":"value","type":"character varying(9)"}]'
                    },
                    {
                        "stringValue": json.dumps(
                            [
                                {
                                    "expr": "CAST('*' AS VARCHAR(9))",
                                    "type": "character varying(9)",
                                }
                            ]
                        )
                    },
                ]
                for probe in self.probes
            ]
        }


def test_masking_expressions_compared_over_the_data_api_with_probes():
    from pgsesame import masking
    from pgsesame.state import State

    client = ProbingDataApi()
    db = DataApiDatabase("dev", workgroup="wg", client=client)
    found = masking.normalize(db, _masking_spec(), State())
    assert found is not None and found["p"].expression == "CAST('*' AS VARCHAR(9))"
    assert client.probes and client.dropped == client.probes  # created, then dropped
    assert all(p.startswith("pgsesame_probe_") for p in client.probes)


def test_masking_probes_are_dropped_even_when_the_read_fails():
    from pgsesame import masking
    from pgsesame.aws import DataApiError
    from pgsesame.state import State

    client = ProbingDataApi(fail_read=True)
    db = DataApiDatabase("dev", workgroup="wg", client=client)
    with pytest.raises(DataApiError):
        masking.normalize(db, _masking_spec(), State())
    assert client.dropped == client.probes


def test_without_batch_rights_expressions_simply_arent_compared():
    from pgsesame import masking
    from pgsesame.state import State

    db = DataApiDatabase("dev", workgroup="wg", client=ProbingDataApi(deny_batch=True))
    assert masking.normalize(db, _masking_spec(), State()) is None


class _NoDatabase:
    """A connection that's never queried: the plan is made up by the test."""

    database = "dev"
    target = "fake:dev"

    def render(self, statement):
        """Return a statement as text, as a real connection would."""
        return statement.as_string(None)

    def close(self):
        """Nothing to close."""


@pytest.mark.parametrize("command", ["plan", "apply"])
def test_notes_are_printed_when_there_is_nothing_to_do(command, tmp_path, monkeypatch):
    # an import followed by an empty plan mustn't hide that PUBLIC can still create
    from pgsesame import cli, planner

    note = "schema public: PUBLIC (every user) can CREATE in it"
    monkeypatch.setattr(cli, "_connect", lambda options: _NoDatabase())
    monkeypatch.setattr(cli, "_plan", lambda loaded, db: planner.Plan([], [note]))
    spec = tmp_path / "spec.yaml"
    spec.write_text("version: 1\nengine: redshift\nprincipals: {}\n")
    result = CliRunner().invoke(
        app, [command, str(spec), "--dsn", "host=x"], env={"NO_COLOR": "1"}
    )
    assert result.exit_code == 0, result.output
    assert f"note: {note}" in result.output
    assert "nothing to" in result.output


@pytest.mark.parametrize("variable", ["AWS_REGION", "AWS_DEFAULT_REGION"])
def test_the_region_comes_from_either_variable(variable, tmp_path, monkeypatch):
    # boto3 itself reads only AWS_DEFAULT_REGION; the error says AWS_REGION works
    config = tmp_path / "config"
    config.write_text("[default]\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    for name in ("AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(variable, "eu-west-1")
    aws.configure(None, None)
    assert aws._client("sts").meta.region_name == "eu-west-1"


@pytest.mark.parametrize("index", [1, None])
def test_a_failed_apply_names_the_statement(index, tmp_path, monkeypatch):
    from psycopg import sql

    from pgsesame import cli, planner
    from pgsesame.db import StatementFailed
    from pgsesame.ops import Grant, GrantDefault

    ops = [
        Grant(grantee="r", object_type="schemas", object_name="s", privilege="usage"),
        GrantDefault(
            owner="iiashchuk",
            in_schema="ds_reporting",
            object_type="tables",
            privilege="select",
            grantee="r",
        ),
    ]

    class Failing(_NoDatabase):
        """A connection whose apply fails at one statement."""

        def run(self, statements: list[sql.Composed]) -> None:
            """Fail the way Redshift does."""
            raise StatementFailed(
                index, len(statements), Exception("permission denied for schema")
            )

    monkeypatch.setattr(cli, "_connect", lambda options: Failing())
    planned = planner.Plan(list(ops), [])
    monkeypatch.setattr(cli, "_plan", lambda loaded, db: planned)
    spec = tmp_path / "spec.yaml"
    spec.write_text("version: 1\nengine: postgres\nprincipals: {}\n")
    result = CliRunner().invoke(
        app, ["apply", str(spec), "--dsn", "host=x"], env={"NO_COLOR": "1"}
    )
    assert result.exit_code == 1, result.output
    assert "permission denied for schema" in result.output
    if index is None:
        assert "apply failed, nothing was changed" in result.output
    else:
        assert "apply failed at statement 2 of 2, nothing was changed" in result.output
        assert (
            '+ ALTER DEFAULT PRIVILEGES FOR ROLE "iiashchuk" IN SCHEMA "ds_reporting"'
            in result.output
        )


def test_identity_center_statements_run_before_the_transaction(tmp_path, monkeypatch):
    from psycopg import sql

    from pgsesame import cli, planner
    from pgsesame.db import StatementFailed
    from pgsesame.ops import CreateRole, Grant, SetConnectionLimit

    ops = [
        CreateRole(name="awsidc:analysts", identity="role"),
        # an external user: Redshift refuses ALTER EXTERNAL USER in a transaction
        SetConnectionLimit(name="awsidc:jane@example.com", limit=10, identity="user"),
        SetConnectionLimit(name="IAMR:etl", limit=5, identity="user"),
        Grant(
            grantee="awsidc:analysts",
            object_type="schemas",
            object_name="s",
            privilege="usage",
            grantee_identity="role",
        ),
    ]
    ran: list[tuple[str, str]] = []

    class Recording(_NoDatabase):
        """A connection that records how each statement ran, then fails the grant."""

        def run_alone(self, statement: sql.Composed) -> None:
            """Record a statement run outside a transaction."""
            ran.append(("alone", statement.as_string(None)))

        def run(self, statements: list[sql.Composed]) -> None:
            """Record the transaction, then fail its first statement."""
            ran.extend(("transaction", s.as_string(None)) for s in statements)
            raise StatementFailed(0, len(statements), Exception("permission denied"))

    monkeypatch.setattr(cli, "_connect", lambda options: Recording())
    monkeypatch.setattr(cli, "_plan", lambda loaded, db: planner.Plan(list(ops), []))
    spec = tmp_path / "spec.yaml"
    spec.write_text("version: 1\nengine: redshift\nprincipals: {}\n")
    result = CliRunner().invoke(
        app, ["apply", str(spec), "--dsn", "host=x"], env={"NO_COLOR": "1"}
    )
    assert ran == [
        ("alone", 'CREATE ROLE "awsidc:analysts"'),
        ("alone", 'ALTER USER "awsidc:jane@example.com" CONNECTION LIMIT 10'),
        ("transaction", 'ALTER USER "IAMR:etl" CONNECTION LIMIT 5'),
        ("transaction", 'GRANT USAGE ON SCHEMA "s" TO ROLE "awsidc:analysts"'),
    ]
    assert result.exit_code == 1, result.output
    assert (
        "apply failed at statement 3 of 4, only the identity provider statements "
        "before it were applied" in result.output
    )


def test_a_failed_statement_before_the_transaction_names_what_ran(
    tmp_path, monkeypatch
):
    from psycopg import sql

    from pgsesame import cli, planner
    from pgsesame.ops import SetConnectionLimit

    ops = [
        SetConnectionLimit(name="awsidc:a@example.com", limit=1, identity="user"),
        SetConnectionLimit(name="awsidc:b@example.com", limit=1, identity="user"),
    ]

    class FailsSecond(_NoDatabase):
        """A connection whose second statement outside a transaction fails."""

        calls = 0

        def run_alone(self, statement: sql.Composed) -> None:
            """Fail the second call."""
            FailsSecond.calls += 1
            if FailsSecond.calls == 2:
                raise Exception("permission denied")

        def run(self, statements: list[sql.Composed]) -> None:
            """Run nothing: the plan is all statements outside the transaction."""

    for first in (True, False):
        FailsSecond.calls = 0 if first else 1  # fail the second, or the first
        monkeypatch.setattr(cli, "_connect", lambda options: FailsSecond())
        monkeypatch.setattr(
            cli, "_plan", lambda loaded, db: planner.Plan(list(ops), [])
        )
        spec = tmp_path / "spec.yaml"
        spec.write_text("version: 1\nengine: redshift\nprincipals: {}\n")
        result = CliRunner().invoke(
            app, ["apply", str(spec), "--dsn", "host=x"], env={"NO_COLOR": "1"}
        )
        assert result.exit_code == 1, result.output
        expected = (
            "apply failed at statement 2 of 2, only the identity provider "
            "statements before it were applied"
            if first
            else "apply failed at statement 1 of 2, nothing was changed"
        )
        assert expected in result.output, result.output


def test_a_failed_data_api_batch_names_the_statements_run_before_it(
    tmp_path, monkeypatch
):
    from psycopg import sql

    from pgsesame import cli, planner
    from pgsesame.ops import Grant, SetConnectionLimit

    ops = [
        SetConnectionLimit(name="awsidc:a@example.com", limit=1, identity="user"),
        Grant(
            grantee="analyst",
            object_type="schemas",
            object_name="s",
            privilege="usage",
            grantee_identity="user",
        ),
    ]

    class BatchRefused(_NoDatabase):
        """A connection whose transaction fails as the Data API's batch does."""

        def run_alone(self, statement: sql.Composed) -> None:
            """Run it."""

        def run(self, statements: list[sql.Composed]) -> None:
            """Refuse the batch, as a whole."""
            raise aws.DataApiError("batch refused")

    monkeypatch.setattr(cli, "_connect", lambda options: BatchRefused())
    monkeypatch.setattr(cli, "_plan", lambda loaded, db: planner.Plan(list(ops), []))
    spec = tmp_path / "spec.yaml"
    spec.write_text("version: 1\nengine: redshift\nprincipals: {}\n")
    result = CliRunner().invoke(
        app, ["apply", str(spec), "--dsn", "host=x"], env={"NO_COLOR": "1"}
    )
    assert result.exit_code == 1, result.output
    assert (
        "apply failed, only the identity provider statements before it were applied"
        in result.output
    ), result.output
    assert "batch refused" in result.output


def test_plan_as_json(tmp_path, monkeypatch):
    import json

    from pgsesame import cli, planner
    from pgsesame.ops import Grant, Operation, Revoke

    ops = [
        Grant(grantee="r", object_type="schemas", object_name="s", privilege="usage"),
        Revoke(grantee="r", object_type="schemas", object_name="t", privilege="usage"),
    ]
    planned = planner.Plan(list[Operation](ops), ["a note"], warnings=["a warning"])
    monkeypatch.setattr(cli, "_connect", lambda options: _NoDatabase())
    monkeypatch.setattr(cli, "_plan", lambda loaded, db, as_json=False: planned)
    spec = tmp_path / "spec.yaml"
    spec.write_text("version: 1\nengine: postgres\nprincipals: {}\n")
    changes = tmp_path / "changes.json"
    args = ["plan", str(spec), "--dsn", "host=x", "--format", "json"]
    result = CliRunner().invoke(app, [*args, "-o", str(changes)])
    assert result.exit_code == 2, result.output
    assert json.loads(result.stdout) == {
        "target": "fake:dev",
        "changes": True,
        "add": 1,
        "change": 0,
        "remove": 1,
        "operations": [
            {
                "kind": "create",
                "sql": 'GRANT USAGE ON SCHEMA "s" TO "r"',
                "needs": None,
            },
            {
                "kind": "remove",
                "sql": 'REVOKE USAGE ON SCHEMA "t" FROM "r"',
                "needs": "revoke",
            },
        ],
        "warnings": ["a warning"],
        "notes": ["a note"],
        "change_set": str(changes),
        "migration": None,
    }
    assert changes.exists()

    # nothing to do: exit 0, and the notes still come
    empty = planner.Plan([], ["a note"])
    monkeypatch.setattr(cli, "_plan", lambda loaded, db, as_json=False: empty)
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["notes"] == ["a note"]


def test_plan_as_json_lists_the_specs_problems(tmp_path):
    import json

    spec = tmp_path / "spec.yaml"
    spec.write_text(
        "version: 1\nengine: postgres\n"
        "principals: {app: {type: user, member_of: [ghost]}}\n"
    )
    result = CliRunner().invoke(
        app, ["plan", str(spec), "--dsn", "host=x", "--format", "json"]
    )
    assert result.exit_code == 1, result.output
    assert json.loads(result.stdout) == {
        "errors": ["principals.app.member_of: ghost is not declared"]
    }

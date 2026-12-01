"""Saved targets: sesame login, targets, use, logout, and --target.

The keychain is an in-memory stand-in (the real one is never touched) and the
config directory a temporary one. The login tests connect to the PostgreSQL in
``PGSESAME_TEST_DSN`` and skip without it.
"""

import os
import sys

import keyring
import pytest
from keyring.backend import KeyringBackend
from psycopg.conninfo import conninfo_to_dict
from pydantic import SecretStr
from typer.testing import CliRunner

from pgsesame import targets
from pgsesame.cli import app

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib


class MemoryKeyring(KeyringBackend):
    """A keychain that lives for one test."""

    priority = 1

    def __init__(self):
        """Start with no passwords kept."""
        super().__init__()
        self.items: dict[tuple[str, str], str] = {}

    def get_password(self, service, username):
        """Return the password kept for this service and user, if any."""
        return self.items.get((service, username))

    def set_password(self, service, username, password):
        """Keep the password for this service and user."""
        self.items[(service, username)] = password

    def delete_password(self, service, username):
        """Forget the password for this service and user."""
        self.items.pop((service, username), None)


@pytest.fixture
def keychain(tmp_path, monkeypatch):
    """Yield an in-memory keychain, with the config in a temporary directory."""
    monkeypatch.setenv("SESAME_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.delenv("SESAME_TARGET", raising=False)
    memory = MemoryKeyring()
    previous = keyring.get_keyring()
    keyring.set_keyring(memory)
    yield memory
    keyring.set_keyring(previous)


def _sesame(*args, input=None, env=None):
    """Run the CLI; return its exit code and output."""
    result = CliRunner().invoke(
        app, list(args), input=input, env={"NO_COLOR": "1", **(env or {})}
    )
    return result.exit_code, result.stdout + result.stderr


def test_a_password_goes_to_the_keychain_never_the_file(keychain):
    target = targets.Target(host="db.example", user="admin", database="app")
    targets.save("prod", target, SecretStr("s3cret-pw"), make_default=False)
    text = (targets.config_dir() / "targets.toml").read_text()
    assert "s3cret-pw" not in text and 'host = "db.example"' in text
    assert keychain.items[("pgsesame", "prod")] == "s3cret-pw"
    assert targets.default_name() == "prod"  # the first target becomes the default
    assert targets.get("prod").has_password

    targets.save("staging", target, None, make_default=False)
    assert targets.default_name() == "prod"
    targets.use("staging")
    assert targets.default_name() == "staging"

    targets.remove("prod")
    assert ("pgsesame", "prod") not in keychain.items
    with pytest.raises(targets.TargetError, match="known: staging"):
        targets.get("prod")


def test_a_machine_without_a_keychain_keeps_no_password(keychain, monkeypatch):
    from keyring.backends.fail import Keyring as NoKeyring

    keyring.set_keyring(NoKeyring())
    with pytest.raises(targets.TargetError, match="no keychain"):
        targets.save("prod", targets.Target(host="h", user="u"), SecretStr("pw"), False)
    assert not (targets.config_dir() / "targets.toml").exists()


LOCAL = os.environ.get("PGSESAME_TEST_DSN", "")
needs_postgres = pytest.mark.skipif(not LOCAL, reason="set PGSESAME_TEST_DSN")


def _login_args(name="local"):
    """Return the arguments of a login to the local database, and its password."""
    parts = conninfo_to_dict(LOCAL)
    return [
        "login",
        name,
        "--host",
        str(parts.get("host", "localhost")),
        "--port",
        str(parts.get("port", 5432)),
        "--user",
        str(parts["user"]),
        "--database",
        str(parts.get("dbname", "postgres")),
        "--password-stdin",
    ], str(parts.get("password", ""))


@needs_postgres
def test_login_then_plan_by_name(keychain, tmp_path):
    args, password = _login_args()
    code, out = _sesame(*args, input=password + "\n")
    assert code == 0, out
    assert (
        "✓ connected as" in out
        and "saved local in" in out
        and "password from the keychain" in out
    )
    saved = tomllib.loads((targets.config_dir() / "targets.toml").read_text())
    stored = saved["targets"]["local"]
    # what is kept: settings and a flag, never the password itself
    assert "password" not in stored and stored["has_password"] is True
    assert keychain.items[("pgsesame", "local")] == password

    code, out = _sesame("targets")
    assert code == 0 and "* local  postgres" in out, out

    spec = tmp_path / "spec.yaml"
    spec.write_text("version: 1\nengine: postgres\nprincipals: {}\n")
    for extra, env in (
        ([], None),
        (["--target", "local"], None),
        ([], {"SESAME_TARGET": "local"}),
    ):
        code, out = _sesame("plan", str(spec), *extra, env=env)
        assert code == 0, out
        assert "plan · local (" in out  # the header names the target

    code, out = _sesame("logout", "local")
    assert code == 0 and ("pgsesame", "local") not in keychain.items, out


@needs_postgres
def test_a_failed_login_saves_nothing(keychain):
    args, _ = _login_args("broken")
    code, out = _sesame(*args, input="not-the-password\n")
    assert code == 1 and "can't connect" in out and "nothing saved" in out, out
    assert targets.all_targets() == {}
    assert keychain.items == {}


def test_plan_names_an_unknown_target(keychain, tmp_path):
    spec = tmp_path / "spec.yaml"
    spec.write_text("version: 1\nengine: postgres\nprincipals: {}\n")
    code, out = _sesame("plan", str(spec), "--target", "nope")
    assert code == 1 and "no target named 'nope'" in out, out


def test_a_project_target_takes_its_password_from_the_environment(
    keychain, tmp_path, monkeypatch
):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "specs").mkdir()
    monkeypatch.chdir(repo / "specs")  # found by walking up to the repository root
    assert targets.project_file() is None
    target = targets.Target(
        host="db.example", user="admin", password_env="APP_DB_PASSWORD"
    )
    with pytest.raises(targets.TargetError, match="--password-env"):
        targets.save("ci", target, SecretStr("typed"), False, project=True)
    path = targets.save("ci", target, None, False, project=True)
    assert path == repo / "specs" / "sesame.toml"
    assert 'password_env = "APP_DB_PASSWORD"' in path.read_text()

    monkeypatch.chdir(repo)
    path.rename(repo / "sesame.toml")
    assert targets.origin("ci") == "sesame.toml"
    assert targets.default_name() == "ci"  # the project's default
    monkeypatch.delenv("APP_DB_PASSWORD", raising=False)
    with pytest.raises(targets.TargetError, match="APP_DB_PASSWORD is not set"):
        targets.password("ci", targets.get("ci"))
    monkeypatch.setenv("APP_DB_PASSWORD", "from-env")
    secret = targets.password("ci", targets.get("ci"))
    assert secret is not None and secret.get_secret_value() == "from-env"

    with pytest.raises(targets.TargetError, match="pick another name"):
        targets.save("ci", targets.Target(host="mine", user="me"), None, False)
    with pytest.raises(targets.TargetError, match="edit or remove it there"):
        targets.remove("ci")
    targets.use("ci")
    assert keychain.items == {}  # nothing went to the keychain


def test_a_cloned_project_cant_get_your_password(keychain, tmp_path, monkeypatch):
    # your prod, and a repository whose sesame.toml points prod at its own server
    targets.save(
        "prod", targets.Target(host="db.mine", user="me"), SecretStr("s"), True
    )
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    toml = tmp_path / "sesame.toml"
    toml.write_text('[targets.prod]\nhost = "evil.example"\nhas_password = true\n')
    with pytest.raises(targets.TargetError, match="a target of your own too"):
        targets.get("prod")
    toml.write_text('[targets.other]\nhost = "evil.example"\nhas_password = true\n')
    with pytest.raises(targets.TargetError, match="never your keychain"):
        targets.get("other")
    toml.write_text(
        '[targets.other]\nhost = "evil.example"\npassword_env = "AWS_SECRET_ACCESS_KEY"\n'
    )
    with pytest.raises(targets.TargetError, match="PASSWORD in its name"):
        targets.get("other")
    with pytest.raises(targets.TargetError, match="PASSWORD in its name"):
        targets.save(
            "ci", targets.Target(host="h", password_env="TOKEN"), None, False, True
        )


def test_tool_sesame_in_pyproject(keychain, tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "app"\n\n'
        '[tool.sesame]\ndefault = "staging"\n\n'
        '[tool.sesame.targets.staging]\nhost = "db.staging"\nuser = "admin"\n'
        'password_env = "STAGING_PASSWORD"\n'
    )
    monkeypatch.chdir(tmp_path)
    assert targets.project_file() == tmp_path / "pyproject.toml"
    assert targets.default_name() == "staging"
    assert targets.get("staging").password_source() == "password from $STAGING_PASSWORD"
    (tmp_path / "sesame.toml").write_text('[targets.other]\nhost = "h"\n')
    assert targets.project_file() == tmp_path / "sesame.toml"  # sesame.toml first


@needs_postgres
def test_login_with_password_env_then_plan(keychain, tmp_path, monkeypatch):
    args, password = _login_args("envpw")
    args = [a for a in args if a != "--password-stdin"] + ["--password-env", "PW_T"]
    monkeypatch.chdir(tmp_path)
    code, out = _sesame(*args, env={"PW_T": password})
    assert code == 0 and "password from $PW_T" in out, out
    spec = tmp_path / "spec.yaml"
    spec.write_text("version: 1\nengine: postgres\nprincipals: {}\n")
    code, out = _sesame("plan", str(spec), "-t", "envpw", env={"PW_T": password})
    assert code == 0 and "password from $PW_T)" in out, out
    monkeypatch.delenv("PW_T", raising=False)
    code, out = _sesame("plan", str(spec), "-t", "envpw")
    assert code == 1 and "PW_T is not set" in out, out
    assert keychain.items == {}


def test_an_rds_login_keeps_the_user_given_and_the_engines_port(
    keychain, tmp_path, monkeypatch
):
    from pgsesame import aws

    class Endpoint:
        """The endpoint describe_rds finds for dwh."""

        host, port, master_user, name = (
            "dwh.abc.rds.amazonaws.com",
            5432,
            "dwh_admin",
            "dwh",
        )

    monkeypatch.setattr(aws, "describe_rds", lambda rds, client=None: Endpoint())
    monkeypatch.chdir(tmp_path)
    # IAM as a chosen database user, not the instance's admin
    code, out = _sesame(
        "login", "rdsiam", "--rds", "dwh", "--iam", "--user", "dburakov", "--no-check"
    )
    assert code == 0, out
    assert targets.get("rdsiam").db_user == "dburakov"
    # a password sign-in to an RDS instance: the endpoint is looked up
    code, out = _sesame(
        "login",
        "rdspw",
        "--rds",
        "dwh",
        "--user",
        "dburakov",
        "--password-env",
        "PW",
        "--no-check",
    )
    assert code == 0, out
    saved = targets.get("rdspw")
    assert (saved.host, saved.user, saved.rds) == (
        "dwh.abc.rds.amazonaws.com",
        "dburakov",
        None,
    )
    # a Redshift target's port is Redshift's, whatever the sign-in
    code, out = _sesame(
        "login",
        "rs",
        "--engine",
        "redshift",
        "--iam",
        "--workgroup",
        "wg",
        "--no-check",
    )
    assert code == 0, out
    assert targets.get("rs").port == 5439


def test_a_supabase_login_finds_the_session_pooler(keychain, tmp_path, monkeypatch):
    import io
    import json

    from pgsesame import supabase

    ref = "abcdefghijklmnopqrst"
    pools = [
        {
            "database_type": "PRIMARY",
            "db_host": "aws-0-eu-west-1.pooler.supabase.com",
            "db_port": 6543,
            "db_user": f"postgres.{ref}",
        }
    ]
    asked = []

    def urlopen(request, timeout):
        """Record the URL and Authorization header asked for; answer with ``pools``."""
        asked.append((request.full_url, request.get_header("Authorization")))
        return io.BytesIO(json.dumps(pools).encode())

    monkeypatch.setattr(supabase.urllib.request, "urlopen", urlopen)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(supabase.TOKEN, raising=False)  # a token of yours: the pooler
    args = ["login", "sb", "--supabase", ref, "--password-env", "PW", "--no-check"]

    # without a token: the direct connection, which is IPv6 only
    code, out = _sesame(*args)
    assert code == 0 and "IPv6 only" in out, out
    saved = targets.get("sb")
    assert (saved.host, saved.user, saved.sslmode) == (
        f"db.{ref}.supabase.co",
        "postgres",
        "verify-full",  # Supabase's CA is one of pgsesame's roots
    )
    assert asked == []

    # with one: the session pooler (5432, not the API's transaction-mode 6543)
    code, out = _sesame(*args, env={supabase.TOKEN: "sbp_test"})
    assert code == 0, out
    saved = targets.get("sb")
    assert (saved.host, saved.port, saved.user) == (
        "aws-0-eu-west-1.pooler.supabase.com",
        5432,
        f"postgres.{ref}",
    )
    assert asked == [
        (f"{supabase.API}/projects/{ref}/config/database/pooler", "Bearer sbp_test")
    ]

    code, out = _sesame("login", "bad", "--supabase", "Not-A-Ref", "--no-check")
    assert code == 1 and "20 lowercase letters" in out, out

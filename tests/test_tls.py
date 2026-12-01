"""TLS settings: which servers are verified, against which roots."""

from pathlib import Path

from pgsesame import tls


def test_a_remote_server_is_verified_and_this_machine_isnt(monkeypatch):
    monkeypatch.delenv("PGSSLMODE", raising=False)
    monkeypatch.delenv("PGSSLROOTCERT", raising=False)
    remote = tls.settings("db.example.com")
    assert remote["sslmode"] == "verify-full"
    roots = Path(remote["sslrootcert"]).read_text()
    assert roots.count("BEGIN CERTIFICATE") > 100  # public roots and Amazon RDS's
    supabase = (tls.CERTS / "supabase-prod-ca-2021.pem").read_text().strip()
    assert supabase in roots
    assert tls.settings("localhost") == {"sslmode": "prefer"}
    assert tls.settings("db.example.com", "require") == {"sslmode": "require"}
    mine = tls.settings("db.example.com", "verify-ca", "/my/ca.pem")
    assert mine == {"sslmode": "verify-ca", "sslrootcert": "/my/ca.pem"}
    monkeypatch.setenv("PGSSLMODE", "require")  # libpq's own variable still wins
    assert tls.settings("db.example.com") == {"sslmode": "require"}


def test_an_unverified_remote_server_is_warned_about():
    assert "isn't checked" in (tls.warning("db.example.com", "require") or "")
    assert "isn't checked" in (tls.warning("db.example.com", "prefer") or "")
    assert tls.warning("db.example.com", "verify-full") is None
    assert tls.warning("127.0.0.1", "disable") is None
    assert tls.warning("/var/run/postgresql", "prefer") is None

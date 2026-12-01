"""TLS for connections: verify the server, unless it's on this machine.

``sslmode=require`` encrypts but takes any certificate, so whoever sits between
pgsesame and the database could pose as it and read the password or token.
``verify-full`` checks the certificate against trusted roots and the host name.
The roots are certifi's (the public authorities: Redshift's, Aurora DSQL's,
RDS Proxy's) and Amazon RDS's own, which RDS and Aurora instances use.
"""

from __future__ import annotations

import os
import tempfile
from functools import cache
from pathlib import Path

LOCAL = ("localhost", "127.0.0.1", "::1")
RDS_BUNDLE = Path(__file__).parent / "certs" / "rds-global-bundle.pem"
VERIFIED = ("verify-ca", "verify-full")


def local(host: str | None) -> bool:
    """Return whether ``host`` is this machine (or a Unix socket)."""
    return not host or host in LOCAL or host.startswith("/")


@cache
def roots() -> str:
    """Return a file with the public roots and Amazon RDS's, written once."""
    import certifi

    text = Path(certifi.where()).read_text() + "\n" + RDS_BUNDLE.read_text()
    with tempfile.NamedTemporaryFile(
        "w", prefix="pgsesame-roots-", suffix=".pem", delete=False
    ) as f:
        f.write(text)
    return f.name


def settings(
    host: str | None, sslmode: str | None = None, sslrootcert: str | None = None
) -> dict[str, str]:
    """Return the sslmode (and roots) to connect to ``host`` with.

    The mode given, else PGSSLMODE, else verify-full for a remote host and prefer
    on this machine. A verifying mode without roots given (or PGSSLROOTCERT) gets
    pgsesame's.
    """
    mode = sslmode or os.environ.get("PGSSLMODE")
    mode = mode or ("prefer" if local(host) else "verify-full")
    out = {"sslmode": mode}
    if mode in VERIFIED:
        out["sslrootcert"] = sslrootcert or os.environ.get("PGSSLROOTCERT") or roots()
    return out


def warning(host: str | None, sslmode: str) -> str | None:
    """Return a warning when a remote server isn't verified, else None."""
    if local(host) or sslmode in VERIFIED:
        return None
    return (
        f"sslmode={sslmode}: {host}'s certificate isn't checked, so a server posing "
        "as it would get the password; use sslmode=verify-full"
    )

"""A connection to the database being managed.

A thin layer over psycopg: read rows, and run a list of statements in one
transaction. The planner and the readers only see this interface, so the Redshift
IAM and Data API connections can provide the same one later.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, Protocol

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo
from pydantic import SecretStr


class StatementFailed(Exception):
    """Statement ``index`` (from 0) of ``total`` failed, and the run rolled back.

    ``index`` is None when the server didn't say which one.
    """

    def __init__(self, index: int | None, total: int, error: Exception):
        """Keep which statement failed, and why."""
        super().__init__(str(error))
        self.index, self.total, self.error = index, total, error


class PartiallyApplied(StatementFailed):
    """A statement failed after ``done`` of ``total`` were applied and committed."""

    def __init__(self, done: int, total: int, error: Exception):
        """Keep how far the apply got, and why it stopped."""
        super().__init__(done, total, error)
        self.done = done


# one lock per database: applies on other databases of the server don't wait
TRY_LOCK = (
    b"select pg_try_advisory_xact_lock("
    b"hashtext('pgsesame apply'), hashtext(current_database()))"
)
LOCK = (
    b"select pg_advisory_xact_lock("
    b"hashtext('pgsesame apply'), hashtext(current_database()))"
)
LOCK_WAIT = "10min"


class LockTimeout(Exception):
    """Another sesame apply held the database's lock for all of ``LOCK_WAIT``."""


class Connection(Protocol):
    """What the readers and the CLI use from a connection, whichever kind it is."""

    @property
    def database(self) -> str:
        """Return the database's name."""
        ...

    @property
    def target(self) -> str:
        """Return where the connection goes, for headers and change sets."""
        ...

    def rows(self, query: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        """Run a catalog query and return its rows."""
        ...

    def render(self, statement: sql.Composed) -> str:
        """Return a statement as SQL text."""
        ...

    def run(self, statements: list[sql.Composed]) -> None:
        """Run statements in one transaction."""
        ...

    def run_alone(self, statement: sql.Composed) -> None:
        """Run one statement outside any transaction."""
        ...

    def close(self) -> None:
        """Release the connection."""
        ...


class Database:
    """A psycopg connection, from a DSN or the standard ``PG*`` variables."""

    def __init__(self, dsn: SecretStr | None = None):
        """Connect; no DSN uses PGHOST, PGUSER, PGPASSWORD and the rest.

        The DSN can carry a password, so it stays a SecretStr until the moment it
        is handed to libpq; ``target`` shows the connection without it.
        """
        secret = dsn.get_secret_value() if dsn is not None else ""
        self.conn = psycopg.connect(secret, autocommit=True)

    @property
    def database(self) -> str:
        """Return the name of the connected database."""
        return self.conn.info.dbname

    def tls_warning(self) -> str | None:
        """Return a warning when the server's certificate wasn't verified."""
        from pgsesame import tls

        options = {o.keyword.decode(): o.val for o in self.conn.pgconn.info}
        mode = (options.get("sslmode") or b"prefer").decode()
        return tls.warning(self.conn.info.host, mode)

    @property
    def target(self) -> str:
        """Return the connection as pgcli shows it: ``user@host:database``."""
        info = self.conn.info
        return f"{info.user}@{info.host}:{info.dbname}"

    def signs_in(self, user: str, password: str) -> bool | None:
        """Return whether ``user`` signs in with ``password`` on this server.

        Same host, port, database and TLS as this connection. None when it can't
        be told (the server unreachable): only a refused password is False.
        """
        info = self.conn.info
        settings = {
            **{
                k: v
                for k, v in info.get_parameters().items()
                if k not in ("user", "password", "passfile")
            },
            "host": info.host,
            "port": str(info.port),
            "dbname": info.dbname,
            "user": user,
            "password": password,
            "connect_timeout": "10",
        }
        try:
            psycopg.connect(make_conninfo(**settings)).close()
            return True
        except psycopg.OperationalError as e:
            # refused: "password authentication failed"; anything else (a timeout,
            # no route) says nothing about the password
            return False if "password" in str(e).lower() else None

    def rows(self, query: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        """Run a catalog query and return its rows."""
        with self.conn.cursor() as cur:
            # constant SQL from the readers; no parameters means no placeholders,
            # so a LIKE pattern's % stays a %
            cur.execute(query.encode(), params or None)
            return cur.fetchall()

    def render(self, statement: sql.Composed) -> str:
        """Return a composed statement as the SQL text the server will run."""
        return statement.as_string(self.conn)

    @contextmanager
    def held(self, waiting: Callable[[], None] = lambda: None) -> Iterator[None]:
        """Hold one transaction from the plan's reads to the last statement.

        Its advisory lock makes another sesame apply on this database wait until
        this one commits; that one then plans against what this one changed, so
        its saved change set no longer matches and it refuses. Plan's probes and
        ``run`` nest in the transaction as savepoints. Only sesame applies take
        the lock: a change made another way while apply runs isn't held off.
        ``waiting`` is called when another apply holds the lock, which is waited
        for up to ``LOCK_WAIT``.
        """
        with self.conn.transaction(), self.conn.cursor() as cur:
            cur.execute(TRY_LOCK)
            row = cur.fetchone()
            if not (row and row[0]):
                waiting()
                # set_config(..., true) is SET LOCAL, with the value as a parameter
                cur.execute(
                    b"select set_config('lock_timeout', %s, true)", (LOCK_WAIT,)
                )
                try:
                    cur.execute(LOCK)
                except psycopg.errors.LockNotAvailable:
                    raise LockTimeout(LOCK_WAIT) from None
                cur.execute(b"set local lock_timeout to default")
            yield

    def run_alone(self, statement: sql.Composed) -> None:
        """Run one statement outside any transaction (the connection autocommits)."""
        self.conn.execute(statement)

    def run(self, statements: list[sql.Composed]) -> None:
        """Run statements in one transaction: all of them, or none."""
        with self.conn.transaction(), self.conn.cursor() as cur:
            for index, statement in enumerate(statements):
                try:
                    cur.execute(statement)
                except psycopg.Error as e:
                    raise StatementFailed(index, len(statements), e) from e

    def close(self) -> None:
        """Close the connection."""
        self.conn.close()

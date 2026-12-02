"""Connections through AWS: Redshift and RDS/Aurora, by IAM or a Data API.

These need boto3, from the ``redshift``, ``rds`` or ``aurora`` extra (the same
in each: ``pip install "pgsesame[redshift]"``), and take AWS credentials
from the usual chain (environment, profile, instance role).

* ``iam_database``: ask AWS for temporary database credentials
  (``GetClusterCredentialsWithIAM`` for a provisioned cluster,
  ``redshift-serverless GetCredentials`` for a workgroup), then connect directly.
  No password is stored anywhere; the machine needs a network path to Redshift.
* ``DataApiDatabase``: run statements over the Redshift Data API, AWS's HTTPS
  API, so no network path to the database is needed. The plan runs as one
  ``BatchExecuteStatement``, which Redshift runs as a single transaction.

For Amazon RDS and Aurora PostgreSQL:

* ``rds_iam_database``: sign an IAM authentication token (``generate_db_auth_token``,
  valid 15 minutes) and connect over TLS with it as the password. The only way
  into an Aurora cluster made with express configuration, whose admin user is set
  up for it.
* ``RdsDataApiDatabase``: the RDS Data API, which unlike Redshift's has
  transactions, so apply runs between BeginTransaction and CommitTransaction.

``describe_rds`` finds an RDS instance or Aurora cluster by its identifier, so
only that needs to be given. Each provides what the planner uses from a
connection: ``rows``, ``run``, ``render``, ``database`` and ``target``.
"""

from __future__ import annotations

import os
import re
import time
from typing import Any

import psycopg
from psycopg import sql
from pydantic import SecretStr

from pgsesame.db import Database, PartiallyApplied, StatementFailed

# BatchExecuteStatement takes at most 40 SQL statements
BATCH_LIMIT = 40
# how long a Data API session outlives its last statement, in seconds
SESSION_KEEP_ALIVE = 300


_SESSION: dict[str, str | None] = {"profile": None, "region": None}


def configure(profile: str | None = None, region: str | None = None) -> None:
    """Use this AWS profile and region for the connections made from now on."""
    _SESSION["profile"], _SESSION["region"] = profile, region


def configure_defaults(profile: str | None, region: str | None) -> None:
    """Fill in a profile and region where none was given (a saved target's)."""
    _SESSION["profile"] = _SESSION["profile"] or profile
    _SESSION["region"] = _SESSION["region"] or region


def _boto3(service: str = ""):
    """Return the boto3 module, or say which extra installs it."""
    try:
        import boto3
    except ImportError as e:
        extra = (
            "rds"
            if service.startswith("rds")
            else "dsql"
            if service == "dsql"
            else "redshift"
        )
        raise RuntimeError(
            f"connecting through AWS needs boto3, which comes with the {extra} extra: "
            f"uv tool install --force 'pgsesame[{extra}]' (or pip install "
            f"'pgsesame[{extra}]'; for Aurora, pgsesame[aurora] is the same)"
        ) from e
    return boto3


def _client(service: str) -> Any:
    """Return a boto3 client from the configured profile and region.

    The region comes from --region, else AWS_REGION / AWS_DEFAULT_REGION, else the
    profile's ``region`` in ~/.aws/config; without one, say where to set it.
    """
    # boto3 reads AWS_DEFAULT_REGION but not AWS_REGION (the AWS CLI and the other
    # SDKs read both, AWS_REGION first): read it here, so either works
    region = _SESSION["region"] or os.environ.get("AWS_REGION") or None
    session = _boto3(service).session.Session(
        profile_name=_SESSION["profile"], region_name=region
    )
    if not session.region_name:
        profile = _SESSION["profile"] or session.profile_name
        raise ValueError(
            "no AWS region: pass --region, set AWS_REGION, or add `region = ...` "
            f"to the [{'profile ' + profile if profile != 'default' else 'default'}] "
            "section of ~/.aws/config"
        )
    return session.client(service)


def iam_database(
    database: str, cluster: str | None = None, workgroup: str | None = None
) -> Database:
    """Connect to Redshift with temporary credentials AWS issues for this identity."""
    if workgroup:
        serverless = _client("redshift-serverless")
        creds = serverless.get_credentials(workgroupName=workgroup, dbName=database)
        endpoint = serverless.get_workgroup(workgroupName=workgroup)["workgroup"][
            "endpoint"
        ]
        user, password = creds["dbUser"], creds["dbPassword"]
    elif cluster:
        redshift = _client("redshift")
        creds = redshift.get_cluster_credentials_with_iam(
            ClusterIdentifier=cluster, DbName=database
        )
        endpoint = redshift.describe_clusters(ClusterIdentifier=cluster)["Clusters"][0][
            "Endpoint"
        ]
        endpoint = {"address": endpoint["Address"], "port": endpoint["Port"]}
        user, password = creds["DbUser"], creds["DbPassword"]
    else:
        raise ValueError("--iam needs --cluster or --workgroup")
    from psycopg.conninfo import make_conninfo

    from pgsesame import tls

    dsn = make_conninfo(
        host=endpoint["address"],
        port=endpoint["port"],
        dbname=database,
        user=user,
        password=password,
        **tls.settings(endpoint["address"]),
    )
    return Database(SecretStr(dsn))


class DataApiError(Exception):
    """A statement the Redshift Data API ran failed.

    ``described`` is what DescribeStatement said about it, for a batch: which of
    its statements failed.
    """

    def __init__(self, message: str, described: dict[str, Any] | None = None):
        """Keep the error's text and the statement's description."""
        super().__init__(message)
        self.described = described or {}


def _failed_index(error: DataApiError, total: int) -> int | None:
    """Return which statement of a batch failed (from 0), or None if unsaid.

    DescribeStatement lists a batch's statements in order with their status; the
    error's text also says ``Query #n failed`` (from 1).
    """
    for index, sub in enumerate(error.described.get("SubStatements") or ()):
        if sub.get("Status") in ("FAILED", "ABORTED"):
            return index
    found = re.search(r"Query #(\d+)", str(error))
    if found and 0 < int(found.group(1)) <= total:
        return int(found.group(1)) - 1
    return None


class DataApiDatabase:
    """A Redshift database reached through the Redshift Data API."""

    def __init__(
        self,
        database: str,
        cluster: str | None = None,
        workgroup: str | None = None,
        secret_arn: str | None = None,
        db_user: str | None = None,
        client: Any = None,
    ):
        """Address a cluster or workgroup; authenticate with a secret, a DB user or IAM."""
        if not (cluster or workgroup):
            raise ValueError("--data-api needs --cluster or --workgroup")
        self.client = client or _client("redshift-data")
        self._database = database
        self._where: dict[str, str] = {"Database": database}
        if workgroup:
            self._where["WorkgroupName"] = workgroup
        else:
            self._where["ClusterIdentifier"] = str(cluster)
        if secret_arn:
            self._where["SecretArn"] = secret_arn
        elif db_user:
            self._where["DbUser"] = db_user
        self._label = f"data-api:{workgroup or cluster}:{database}"

    @property
    def database(self) -> str:
        """Return the database's name."""
        return self._database

    @property
    def target(self) -> str:
        """Return where the statements go: ``data-api:<cluster or workgroup>:<db>``."""
        return self._label

    def _wait(self, statement_id: str) -> dict[str, Any]:
        """Poll a statement until it finishes; raise its error if it failed."""
        delay = 0.1
        while True:
            described = self.client.describe_statement(Id=statement_id)
            status = described["Status"]
            if status == "FINISHED":
                return described
            if status in ("FAILED", "ABORTED"):
                raise DataApiError(described.get("Error") or status, described)
            time.sleep(delay)
            delay = min(delay * 2, 1.0)

    def rows(self, query: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        """Run a catalog query and return its rows."""
        if params:
            raise ValueError("the Data API path takes no parameters")
        return self.rows_many([query])[0]

    def rows_many(self, queries: list[str]) -> list[list[tuple[Any, ...]]]:
        """Run catalog queries at the same time and return each one's rows.

        Every statement is submitted first, then each is waited for: over the
        Data API a query is an HTTP round trip plus polling, so running them one
        after another costs the sum of those, and together about the slowest.
        ``durations`` keeps each statement's time as Redshift reports it.
        """
        ids = [
            self.client.execute_statement(Sql=query, **self._where)["Id"]
            for query in queries
        ]
        out: list[list[tuple[Any, ...]]] = []
        self.durations: list[float] = []
        for statement_id in ids:
            described = self._wait(statement_id)
            self.durations.append(described.get("Duration", 0) / 1e9)
            out.append(self._result(statement_id, described))
        return out

    def _result(
        self, statement_id: str, described: dict[str, Any]
    ) -> list[tuple[Any, ...]]:
        """Return a finished statement's rows, following every page."""
        if not described.get("HasResultSet"):
            return []
        out: list[tuple[Any, ...]] = []
        token = None
        while True:
            kwargs = {"Id": statement_id}
            if token:
                kwargs["NextToken"] = token
            page = self.client.get_statement_result(**kwargs)
            out += [
                tuple(_value(field) for field in record) for record in page["Records"]
            ]
            token = page.get("NextToken")
            if not token:
                return out

    def render(self, statement: sql.Composed) -> str:
        """Return a composed statement as SQL text (quoting needs no connection)."""
        return statement.as_string()

    def run_alone(self, statement: sql.Composed) -> None:
        """Run one statement outside any transaction: a call of its own."""
        sql_ = self.render(statement)
        self._wait(self.client.execute_statement(Sql=sql_, **self._where)["Id"])

    def run(self, statements: list[sql.Composed]) -> None:
        """Run the statements as one transaction.

        Up to ``BATCH_LIMIT`` statements go as one batch, which Redshift runs as
        one transaction. A longer plan would be refused as a batch, so it runs in a
        Data API session instead: BEGIN, each statement, COMMIT, one call each on
        the session's connection, and ROLLBACK if any of them fails.
        """
        sqls = [self.render(statement) for statement in statements]
        if len(sqls) > BATCH_LIMIT:
            self._run_in_session(sqls)
            return
        try:
            started = self.client.batch_execute_statement(Sqls=sqls, **self._where)
        except Exception as e:
            code = getattr(e, "response", {}).get("Error", {}).get("Code")
            if code == "AccessDeniedException":
                raise DataApiError(
                    f"{e}\napply runs the plan as one transaction, which needs "
                    "redshift-data:BatchExecuteStatement (plan needs only "
                    "ExecuteStatement, DescribeStatement and GetStatementResult)"
                ) from None
            raise
        try:
            self._wait(started["Id"])
        except DataApiError as e:
            raise StatementFailed(_failed_index(e, len(sqls)), len(sqls), e) from e

    def _run_in_session(self, sqls: list[str]) -> None:
        """Run ``sqls`` between BEGIN and COMMIT on one Data API session's connection.

        BEGIN opens the session (named by the database and credentials); every
        statement after it names only the session, so all of them share its
        transaction. The first failure rolls it back and is raised.
        """
        started = self.client.execute_statement(
            Sql="BEGIN", SessionKeepAliveSeconds=SESSION_KEEP_ALIVE, **self._where
        )
        self._wait(started["Id"])
        session = started["SessionId"]

        def call(text: str) -> None:
            """Run one statement on the session and wait for it to finish."""
            # a session already names the database and the credentials
            self._wait(self.client.execute_statement(Sql=text, SessionId=session)["Id"])

        index = 0
        try:
            for index, text in enumerate(sqls):
                call(text)
        except Exception as e:
            try:
                call("ROLLBACK")
            except Exception:  # the session ending rolls the transaction back too
                pass
            if isinstance(e, DataApiError):
                raise StatementFailed(index, len(sqls), e) from e
            raise
        call("COMMIT")

    def close(self) -> None:
        """Nothing to close: each call is its own HTTPS request."""


def _value(field: dict[str, Any]) -> Any:
    """Return a Data API field (one typed key, or isNull) as a Python value."""
    if field.get("isNull"):
        return None
    for key in ("stringValue", "longValue", "booleanValue", "doubleValue"):
        if key in field:
            return field[key]
    return None


# ---------------------------------------------------------------------------
# Amazon RDS and Aurora PostgreSQL
# ---------------------------------------------------------------------------
class RdsEndpoint:
    """Where an RDS instance or Aurora cluster listens, and who administers it."""

    def __init__(
        self,
        host: str,
        port: int = 5432,
        master_user: str | None = None,
        arn: str | None = None,
        name: str | None = None,
        cluster: bool = False,
        iam_enabled: bool | None = None,
    ):
        """Keep the endpoint; the ARN is the Data API's resource (a cluster's).

        ``iam_enabled`` is what AWS reports (None: not known, for a bare host),
        so an IAM sign-in that can't work is refused with the reason, not left
        to fail at the server.
        """
        self.host, self.port = host, port
        self.master_user, self.arn = master_user, arn
        self.name = name or host.split(".", 1)[0]
        self.cluster = cluster
        self.iam_enabled = iam_enabled


def describe_rds(rds: str, client: Any = None) -> RdsEndpoint:
    """Return the endpoint of an Aurora cluster or RDS instance, by identifier.

    A name with a dot is taken as an endpoint host as it is. Otherwise the Aurora
    clusters are asked first, then the RDS instances.
    """
    if "." in rds:
        return RdsEndpoint(rds, name=rds)
    client = client or _client("rds")
    try:
        cluster = client.describe_db_clusters(DBClusterIdentifier=rds)["DBClusters"][0]
        return RdsEndpoint(
            cluster["Endpoint"],
            cluster.get("Port", 5432),
            cluster.get("MasterUsername"),
            cluster.get("DBClusterArn"),
            rds,
            cluster=True,
            iam_enabled=cluster.get("IAMDatabaseAuthenticationEnabled"),
        )
    except client.exceptions.DBClusterNotFoundFault:
        pass
    try:
        found = client.describe_db_instances(DBInstanceIdentifier=rds)["DBInstances"]
    except client.exceptions.DBInstanceNotFoundFault:
        raise ValueError(f"no Aurora cluster or RDS instance named {rds!r}") from None
    instance = found[0]
    return RdsEndpoint(
        instance["Endpoint"]["Address"],
        instance["Endpoint"].get("Port", 5432),
        instance.get("MasterUsername"),
        instance.get("DBInstanceArn"),
        rds,
        iam_enabled=instance.get("IAMDatabaseAuthenticationEnabled"),
    )


def rds_iam_database(
    database: str,
    rds: str,
    db_user: str | None = None,
    port: int | None = None,
    client: Any = None,
) -> Database:
    """Connect to RDS or Aurora PostgreSQL with a signed IAM authentication token.

    ``db_user`` defaults to the cluster's or instance's admin user; it must be a
    member of ``rds_iam``, and the caller needs ``rds-db:connect`` for it.
    """
    client = client or _client("rds")
    endpoint = describe_rds(rds, client)
    if endpoint.iam_enabled is False:
        kind = "cluster" if endpoint.cluster else "instance"
        raise ValueError(
            f"IAM database authentication is off on {endpoint.name}: enable it "
            f"(aws rds modify-db-{kind} --db-{kind}-identifier {endpoint.name} "
            "--enable-iam-database-authentication) or sign in with a password"
        )
    user = db_user or endpoint.master_user  # an explicit user wins
    if not user:
        raise ValueError("--iam with --rds needs --db-user (the endpoint is a host)")
    token = client.generate_db_auth_token(
        DBHostname=endpoint.host,
        Port=port or endpoint.port,
        DBUsername=user,
        Region=client.meta.region_name,
    )
    from psycopg.conninfo import make_conninfo

    from pgsesame import tls

    dsn = make_conninfo(
        host=endpoint.host,
        port=port or endpoint.port,
        dbname=database,
        user=user,
        password=token,
        **tls.settings(endpoint.host),
    )
    return Database(SecretStr(dsn))


class RdsDataApiDatabase:
    """An Aurora PostgreSQL database reached through the RDS Data API."""

    def __init__(
        self,
        database: str,
        resource_arn: str,
        secret_arn: str,
        name: str | None = None,
        client: Any = None,
    ):
        """Address a cluster by ARN; the Data API signs in with the secret's user."""
        self.client = client or _client("rds-data")
        self._database = database
        self._where = {
            "resourceArn": resource_arn,
            "secretArn": secret_arn,
            "database": database,
        }
        self._label = f"rds-data:{name or resource_arn.rsplit(':', 1)[-1]}:{database}"

    @property
    def database(self) -> str:
        """Return the database's name."""
        return self._database

    @property
    def target(self) -> str:
        """Return where the statements go: ``rds-data:<cluster>:<db>``."""
        return self._label

    def rows(self, query: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        """Run a catalog query and return its rows."""
        if params:
            raise ValueError("the Data API path takes no parameters")
        result = self.client.execute_statement(sql=query, **self._where)
        return [
            tuple(_rds_value(f) for f in record) for record in result.get("records", [])
        ]

    def render(self, statement: sql.Composed) -> str:
        """Return a composed statement as SQL text (quoting needs no connection)."""
        return statement.as_string()

    def run_alone(self, statement: sql.Composed) -> None:
        """Run one statement; no statement on RDS needs to run alone."""
        self.run([statement])

    def run(self, statements: list[sql.Composed]) -> None:
        """Run statements in one transaction: all of them, or none."""
        tx = self.client.begin_transaction(
            resourceArn=self._where["resourceArn"],
            secretArn=self._where["secretArn"],
            database=self._database,
        )["transactionId"]
        index = 0
        try:
            for index, statement in enumerate(statements):
                self.client.execute_statement(
                    sql=self.render(statement), transactionId=tx, **self._where
                )
        except Exception as e:
            self.client.rollback_transaction(
                resourceArn=self._where["resourceArn"],
                secretArn=self._where["secretArn"],
                transactionId=tx,
            )
            # the service's own error (a botocore ClientError): this statement's
            if getattr(e, "response", None):
                raise StatementFailed(index, len(statements), e) from e
            raise
        self.client.commit_transaction(
            resourceArn=self._where["resourceArn"],
            secretArn=self._where["secretArn"],
            transactionId=tx,
        )

    def close(self) -> None:
        """Nothing to close: each call is its own HTTPS request."""


def _rds_value(field: dict[str, Any]) -> Any:
    """Return an RDS Data API field as a Python value (arrays as lists)."""
    if field.get("isNull"):
        return None
    if "arrayValue" in field:
        return _rds_array(field["arrayValue"])
    for key in ("stringValue", "longValue", "booleanValue", "doubleValue"):
        if key in field:
            return field[key]
    return None


def _rds_array(array: dict[str, Any]) -> list[Any]:
    """Return an RDS Data API arrayValue as a list, nested arrays included."""
    if "arrayValues" in array:
        return [_rds_array(a) for a in array["arrayValues"]]
    for key in ("stringValues", "longValues", "booleanValues", "doubleValues"):
        if key in array:
            return list(array[key])
    return []


class DsqlDatabase(Database):
    """An Aurora DSQL database: PostgreSQL, but one DDL statement per transaction."""

    def run(self, statements: list[sql.Composed]) -> None:
        """Run each statement in its own transaction, in order.

        Aurora DSQL refuses a second DDL statement in a transaction, and a GRANT
        is DDL, so a plan can't be one transaction. A failure stops the run and
        says how many statements before it were applied.
        """
        for done, statement in enumerate(statements):
            try:
                self.conn.execute(statement)
            except psycopg.Error as e:
                raise PartiallyApplied(done, len(statements), e) from None


def dsql_database(
    cluster: str, db_user: str | None = None, client: Any = None
) -> DsqlDatabase:
    """Connect to an Aurora DSQL cluster (identifier or endpoint) with an IAM token.

    As ``admin`` (the default) the token is an admin one (dsql:DbConnectAdmin);
    as another role, a role the caller's IAM identity is linked to
    (dsql:DbConnect, after AWS IAM GRANT).
    """
    client = client or _client("dsql")
    region = client.meta.region_name
    host = cluster if "." in cluster else f"{cluster}.dsql.{region}.on.aws"
    user = db_user or "admin"
    token = (
        client.generate_db_connect_admin_auth_token(host, region)
        if user == "admin"
        else client.generate_db_connect_auth_token(host, region)
    )
    from psycopg.conninfo import make_conninfo

    from pgsesame import tls

    dsn = make_conninfo(
        host=host, dbname="postgres", user=user, password=token, **tls.settings(host)
    )
    return DsqlDatabase(SecretStr(dsn))

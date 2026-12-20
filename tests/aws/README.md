# Testing against Amazon Redshift Serverless

`serverless.yaml` is a short-lived workgroup for the integration tests. Deploy,
test, delete:

```bash
sam deploy --template-file tests/aws/serverless.yaml --stack-name pgsesame-test \
  --resolve-s3 --parameter-overrides AllowedCidr=$(curl -s https://checkip.amazonaws.com)/32
# the admin password is in Secrets Manager:
#   aws redshift-serverless get-namespace --namespace-name pgsesame-test \
#     --query namespace.adminPasswordSecretArn
PGSESAME_TEST_REDSHIFT_DSN="postgresql://sesame_admin:<password>@<host>:5439/dev?sslmode=require" \
PGSESAME_TEST_AWS_WORKGROUP=pgsesame-test PGSESAME_TEST_AWS_DATABASE=dev \
PGSESAME_TEST_AWS_SECRET_ARN=<secret arn> \
  uv run pytest tests/test_redshift.py tests/test_aws.py tests/test_masking.py
sam delete --stack-name pgsesame-test
```

What to expect:

- The workgroup's public endpoint can take a while after the stack reports it
  available before it accepts connections: minutes on 2026-10-06, about 25 on
  2026-10-07. The Data API works at once, so it tells a slow endpoint from a
  broken one.
- `--iam`: the database user an IAM identity maps to (`IAM:<user>`) is created at
  its first login, without a password and without privileges. Redshift refuses a
  superuser without a password, so the tests grant one with
  `ALTER USER "IAM:x" PASSWORD '...' CREATEUSER`; IAM sign-in keeps working.
- `--data-api`: `plan` needs `redshift-data:ExecuteStatement`,
  `DescribeStatement` and `GetStatementResult`; `apply` also needs
  `BatchExecuteStatement`, as it runs the whole plan as one transaction.

Last run, 2026-10-06 (us-east-1): every test in `test_redshift.py` and
`test_aws.py` passed against Serverless, unchanged from redshift-local.

2026-10-07 (us-east-1): every test in `test_masking.py` passed against
Serverless, once the tests cast their constant (`'***'::varchar(64)`), which
Redshift requires.

2026-10-07, again (us-east-1), for 0.2.1: all 15 tests in `test_redshift.py` and
`test_masking.py` passed, default privileges (a role and a group grantee, for one
schema and for every schema), ownership (schemas and tables to a user) and
`sesame import` (an empty plan against the imported spec) among them. A first
deploy rolled back on a `ThrottlingException` reading the workgroup's endpoint;
deleting the stack and deploying again worked.

2026-10-13 (us-east-1), for 0.3's privileges: 26 of 28 in `test_redshift.py`,
`test_aws.py` and `test_masking.py` passed on the first run; the endpoint took
about 5 minutes. The two failures:

- Redshift refuses a superuser without a password (`CREATEUSER and PASSWORD
  DISABLE are incompatible`), which redshift-local allows: the superuser test now
  gives its users passwords, and a spec listing a `password: disabled` user in
  `manage.superusers` is refused. That test, and the system permission one,
  then passed.
- `test_data_api`: the free-tier `admin` user wasn't allowed
  `redshift-data:BatchExecuteStatement`, which apply needs; not a code change.
  With `redshift-data:*` added to its inline `RedshiftFullAccess` policy (the
  user's inline policies are at IAM's 2,048-character limit, so not a statement
  of its own), both tests in `test_aws.py` passed on a fresh stack.

System permissions beyond redshift-local's, granted, compared and revoked as a
spec says: `CREATE USER`, `ALTER USER`, `DROP USER`, `CREATE ROLE` and `ACCESS
SYSTEM TABLE`, with `sys:monitor` joined. The superusers were `rdsdb`, the
platform's, and the admin: listing the admin in `manage.superusers` warned about
nothing. Then `sam delete`; the managed admin secret went with the namespace.

2026-10-24 (us-east-1), superusers and disabled passwords, by hand as the
namespace admin. Redshift refuses a superuser without a password whichever way
it would arise: `ALTER USER x CREATEUSER` on a user whose password is disabled,
and `ALTER USER x PASSWORD DISABLE` on a superuser, both fail with SQLSTATE 42601,
"Superusers cannot have disabled passwords". Both at once works
(`CREATEUSER PASSWORD '...'`, `NOCREATEUSER PASSWORD DISABLE`). Whose password is
disabled can't be read: `pg_user_info.passwd` is `********` for every user, a
disabled one too, `svv_user_info` has no such column, and `pg_shadow` and
`svl_user_info` are refused to the admin. So a plan that makes a user a superuser
notes the requirement unless the spec gives that user a `password_env`.

2026-12-06 (us-east-1), connection limits, through the Data API as the namespace
admin. Redshift's `pg_user` has no `useconnlimit`:
the limits are in `svv_user_info.connection_limit` (text, a number or `UNLIMITED`)
and `pg_user_info.useconnlimit`. `svv_user_info.user_name` is `char(128)`, padded,
and leaves out `rdsdb`. Plan, apply and a second empty plan for a plain user and a
pre-created `IAMR:` user; a limit changed by hand was put back, and one on a user
whose spec gives none was left; import wrote every limit and planned nothing.
Signing in as the role, through the Data API and through DuckDB 2.0.1's Redshift
extension (`WORKGROUP` with `ACCOUNT_ID`), used the user pgsesame had made (same
`usesysid`), and a limit of 0 refused it: `too many connections for user
"IAMR:..."`. DuckDB keeps one connection, so a limit of 1 is enough for it.
`IAM:admin`, the admin's own IAM user, was a superuser, so import skipped it.
Then the role and the stack were deleted.

2026-12-20 (us-east-1), row-level security: all 6 tests in `test_redshift_rls.py`
passed, and oblako's own RLS tests (run with `OBLAKO_TEST_RS_HOST` and the
admin's credentials) passed but for what Redshift returns differently, since
matched in redshift-local. Found by hand as the namespace admin:

- A superuser reads past RLS.
- `polqual` is rewritten (`"rls_table"."g" = CAST('a' AS TEXT)`), and a policy
  without `AS` has the alias `rls_table`.
- PUBLIC is `grantee` `public`, `granteekind` `public`.
- `svv_rls_relation.is_rls_on` and `is_rls_datashare_on` are `char(1)`, `t` or
  `f`; the conjunction is `varchar(3)`, `and` or `or`, unpadded. A table with RLS
  off but on for datashares is listed with `is_rls_on` `f`: pgsesame read that as
  on, now fixed.
- A table's first plain `ON` sets the datashare setting too; after that `ON`
  without `CONJUNCTION TYPE` keeps the conjunction, and the two are set apart.
- An integer predicate is cast to boolean; any other type is refused ("argument
  of POLICY must be type boolean"). Dropping a column an attached policy reads is
  refused (2BP01). `DROP ROLE` has no `IF EXISTS`.

The endpoint accepted a first connection about 2 minutes after the stack was
up, then refused some for a few minutes more. Then `sam delete`.

## Aurora PostgreSQL, express configuration

A cluster made with express configuration needs no VPC or template: it is
reachable over the internet through its gateway, with IAM authentication only.

```bash
aws rds create-db-cluster --db-cluster-identifier pgsesame-express \
  --engine aurora-postgresql --with-express-configuration      # available in ~20 s
sesame plan spec.yaml --iam --rds pgsesame-express             # as its admin, postgres
```

- The caller needs `rds-db:connect` on the cluster's database users; the free-tier
  `admin` user has `AmazonRDSFullAccess`, which doesn't include it, so the run used
  a temporary role with only that (and the Data API's actions), deleted afterwards.
- The gateway accepts IAM tokens only: a test that signs in as one of its own users
  with a password is refused (`PAM authentication failed`). The rest of
  `test_postgres.py` passes.
- The Data API is off on an express cluster and can't use the admin user: enable it
  (`aws rds enable-http-endpoint`, ready about 20 s later) and give it a user with a
  password in Secrets Manager. It returns arrays as `arrayValue` lists.

Last run, 2026-10-07 (us-east-1, Aurora PostgreSQL 17.9): `test_rds.py` passed
through the Data API; 18 of `test_postgres.py` passed and the 4 that sign in with a
password were refused by the gateway, as above; a spec granting `rds_iam` was
applied as `postgres` (not a superuser: ADMIN OPTION on the `rds_*` roles, none
on `rdsadmin`, which the plan left alone) and the user it made then signed in with
its own token. Then the cluster, the secret and the role were deleted.


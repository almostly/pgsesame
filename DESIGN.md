# pgsesame design

pgsesame manages database permissions from a YAML file. You declare roles, users,
groups, memberships, privileges and ownership; `sesame plan` reads what the
database currently grants, compares it with the file, and prints the SQL that
would close the difference; `sesame apply` runs it. The workflow follows Terraform:
the file is reviewed in a pull request, the plan is reviewed before anything runs,
and a second plan after apply should be empty.

It targets PostgreSQL and Amazon Redshift. They share most of the GRANT
vocabulary but differ in principals (Redshift has groups next to users and roles),
in privileges (Redshift adds ALTER, TRUNCATE, DROP and ASSUMEROLE) and in how the
catalog exposes them, so each engine has its own reader and SQL renderer behind a
common model.

## Lessons this design starts from

redtape (Redshift) and pgbedrock (PostgreSQL) both did this job and are both
unmaintained. Running redtape 0.4.2 against a production Redshift cluster showed
what an access manager has to get right:

- **Read the real catalog without crashing.** redtape's ACL parser rejects
  privilege letters it does not know (Redshift's `A` and `P`) and the extra columns
  newer Redshift functions return. pgsesame reads Redshift through its `SVV_*`
  privilege views, which spell privileges out, and treats anything it does not
  model as "unmanaged", reported but never fatal.
- **Diff, do not re-emit.** redtape re-issued every declared grant on every run.
  pgsesame compares desired and current state as sets keyed by name, so a run
  issues only the change, and a converged database plans nothing.
- **Revoke, but only when asked.** A tool that cannot revoke cannot converge; a
  tool that revokes by default is dangerous. redtape's unfiltered plan contained 46
  DROP USER/GROUP statements. pgsesame plans revokes and drops but applies them only
  with explicit flags, and never touches principals outside its scope.
- **Cover what people actually declare.** Default privileges, ownership and
  Redshift roles are first-class, not afterthoughts.

## Workflow

```
spec.yaml ──load + validate──▶ desired state ─┐
                                              ├─ diff ─▶ plan (ordered SQL) ─▶ apply
database ──read catalog──────▶ current state ─┘
```

- `sesame validate spec.yaml`: parse and check the file; no database needed.
- `sesame plan spec.yaml`: connect, read, diff, print the plan. The exit code
  follows `terraform plan -detailed-exitcode`: 0 nothing to do, 2 changes planned,
  1 error, so CI can tell "drift" from "failure".
- `sesame apply spec.yaml`: plan, then run the plan.

### Change sets

For review before anything runs, as CloudFormation's change sets and
`terraform plan -out` do: `sesame plan spec.yaml -o changes.json` saves the plan,
`sesame show changes.json` prints it again without a database, and
`sesame apply changes.json` runs exactly those statements.

A change set embeds the validated spec (with its SHA-256, so an edited file is
refused), the target it was planned against (`user@host:db`; applying it anywhere
else is refused), when it was made, and the typed operations. Apply plans again
from the embedded spec against the database as it is now and runs the saved
statements only if the new plan is identical; otherwise it refuses and shows the
new plan. So a change that matters (a grant made by hand, a new table under
`schema.*`) stops a stale change set, and a change elsewhere does not. No secret
is written: a new role's password stays out of the file and is read again from
its environment variable at apply.

In a pull request: CI runs `sesame plan -o`, the plan is posted for review, and
the merge job runs `sesame apply` on that file.

## The CLI's look

The command is `sesame`, styled after pgcli: green is the accent colour (the
header, the `user@host:db` connection line, help headings), and the plan colours
its operations the way Terraform does: green `+` for creates and grants, red `-`
for revokes and drops, yellow `~` for changes such as ownership. Colour turns off
when the output is not a terminal or `NO_COLOR` is set, so CI logs stay plain. An
interactive `sesame shell` in pgcli's style (prompt_toolkit, completion of
principal and object names) is a possible later addition, not part of the first
milestones.

## The spec

Principal-centric, so a reviewer reads one block to see everything a role can do.

```yaml
version: 1
engine: redshift            # or postgres

principals:
  etl:
    type: user
    login: true
    owns:
      schemas: [analytics]

  analyst:
    type: role
    member_of: [reader]
    privileges:
      schemas:
        usage: [analytics, marts]
      tables:
        select: [analytics.*, marts.daily_sales]

  reader:
    type: role

  alice:
    type: user
    login: true
    groups: [analysts]       # Redshift only
    member_of: [analyst]

  analysts:
    type: group              # Redshift only

default_privileges:
  - owner: etl               # objects etl creates ...
    schema: analytics        # ... in this schema ...
    grantee: analyst         # ... are readable by analyst
    tables: [select]
```

Rules:

- **Principal types**: `role` and `user` on both engines (a PostgreSQL user is a
  role that can log in); `group` on Redshift only.
- **Privileges by object type**: `databases`, `schemas`, `tables`, `views`,
  `sequences` (PostgreSQL), `functions`; each maps privilege names to object
  patterns. `schema.*` means every existing object of that type in the schema,
  expanded when the plan is made; future objects are covered by
  `default_privileges`, as in the database itself.
- **Ownership** (`owns`) is declared on the owner. Changing it plans
  `ALTER ... OWNER TO`.
- **No secrets.** Passwords never appear in the spec. A login user either gets its
  password from an environment variable named in the spec
  (`password_env: ALICE_PASSWORD`), authenticates through IAM (Redshift
  `IAM:` users), or has `password: disabled`.
- Unknown keys, unknown principals in references and engine-specific keys on the
  wrong engine are validation errors, reported with the YAML path.

## Scope: what pgsesame manages

The spec's principals are managed. Everything else in the database is **observed
but untouched**: reported in the plan as unmanaged, never altered. A spec can widen
its scope with `manage: {prefixes: [app_, svc_]}` to take over principals by name,
so a team can adopt pgsesame one area at a time. Built-in principals (`PUBLIC`
aside), superusers, the connecting user and Redshift's `rdsdb` are never managed.

## Reading the current state

**PostgreSQL**: `pg_roles` and `pg_auth_members` for principals and memberships;
`aclexplode()` over `pg_database`, `pg_namespace`, `pg_class` and `pg_proc` ACLs
for privileges; `pg_default_acl` for default privileges; object owners from the
same catalogs.

**Redshift**: `SVV_USER_INFO` and `pg_group` for users and groups,
`SVV_ROLES`, `SVV_USER_GRANTS` and `SVV_ROLE_GRANTS` for roles and role membership,
`SVV_RELATION_PRIVILEGES`, `SVV_SCHEMA_PRIVILEGES`, `SVV_DATABASE_PRIVILEGES`,
`SVV_FUNCTION_PRIVILEGES` and `SVV_DEFAULT_PRIVILEGES` for privileges. These views
name each privilege, so there is no ACL string to parse. Where a view is missing,
the reader falls back to ACL strings with a parser that keeps letters it does not
know as unmanaged privileges.

Both readers return the same model: principals, memberships, a set of
`(grantee, privilege, object)` triples, owners and default-privilege entries.

## Diff and plan

Desired and current state are compared as sets. Each difference becomes one
operation (create principal, grant, revoke, add member, change owner, ...), and
the plan orders them so every statement can succeed: create principals first,
then ownership, then grants and memberships, then revokes, then drops last.
Operations render to engine-specific SQL with identifiers quoted on both sides
(including `IAM:` user names), `PUBLIC` kept as a keyword.

Revokes and drops are always planned and shown, but marked; `apply` runs them only
with `--allow-revoke` and `--allow-drop`. Without the flags, apply runs the
additive part and reports what it skipped.

## Applying

PostgreSQL runs the plan in one transaction: all of it or none. Redshift runs it in
one transaction where its statements allow, and otherwise statement by statement,
stopping at the first error and reporting what ran. After apply, `sesame plan`
should be empty; the integration tests assert exactly that.

## Connecting

Connection settings are not part of the spec: the same spec is planned against
development, staging and production, so where to connect comes from the command
line or the environment. Redshift speaks PostgreSQL's wire protocol, so a direct
connection is the same psycopg connection for both engines; only how the
credentials are obtained differs.

- **Credentials**: `--dsn`, or the standard libpq variables (`PGHOST`, `PGPORT`,
  `PGDATABASE`, `PGUSER`, `PGPASSWORD`) and `~/.pgpass`. Works for PostgreSQL and
  for Redshift with a database user's password.
- **Redshift with IAM** (`pip install "pgsesame[redshift]"`): `--cluster ID` or
  `--workgroup NAME` with `--iam`. pgsesame asks AWS for temporary database
  credentials (`GetClusterCredentialsWithIAM` or `GetClusterCredentials` for a
  provisioned cluster, `redshift-serverless GetCredentials` for a workgroup) with
  the usual AWS credential chain, then connects directly with them. No password is
  stored anywhere; the machine still needs a network path to the database.
- **Redshift Data API** (same extra): `--data-api` with `--cluster ID` or
  `--workgroup NAME`, authenticated with `--secret-arn` or IAM. Statements go over
  AWS's HTTPS API, so no network path to the database is needed, which suits CI
  runners outside the VPC. The Data API runs one statement (or one batch) per call,
  so apply sends the plan as a batch where Redshift allows it.

All three produce the same connection interface inside pgsesame (run a query,
run statements), so the reader, planner and applier do not know which one is in
use, and the integration tests can run the same scenarios over each.

## Implementation choices

- **The spec is pydantic models.** Pydantic checks the structure (types, unknown
  keys, allowed values); a second pass checks what needs the whole spec
  (engine-specific privileges, references between principals). Both report every
  problem with its YAML path. `sesame schema` prints the spec's JSON Schema, so
  editors can complete and check the YAML as it's written.
- **Statements are typed objects, not strings.** The planner produces frozen
  pydantic models (`CreateRole`, `Grant`, `Revoke`, `AddMember`, `AlterOwner`,
  ...); each renders itself for PostgreSQL or Redshift in one place, and golden
  tests pin the SQL for both engines.
- **SQL is composed with `psycopg.sql`** (`SQL`, `Identifier`, `Literal`), so
  names from the spec are always quoted correctly (`IAM:alice`, mixed case,
  reserved words) and never concatenated into SQL. The Data API path renders the
  same objects to text with the same quoting rules.
- **Catalog queries are named constants**, one module per engine, each covered by
  the integration tests against a real server.
- **No SQLAlchemy.** Its Core has no constructs for GRANT, REVOKE, roles, default
  privileges or ownership, its reflection does not cover roles or ACLs, and it
  needs a DBAPI driver, which the Data API does not have. It would add weight
  without removing any SQL. An adapter that accepts a SQLAlchemy engine as a
  connection can come later if users ask for it.

## Masking (0.2, Redshift)

What people decide about sensitive data is per column: which roles see the raw
value, which see a partial mask, and what everyone else sees. Redshift's dynamic
data masking can express that, but through mechanics that are easy to get wrong
by hand: a policy per mask, an attachment per column and grantee, and a priority
on each attachment that decides which policy wins. pgsesame takes the decision as
written and works out the mechanics.

```yaml
masking:
  policies:                      # reusable masks
    redact:
      type: varchar(256)         # one input, named value
      using: "'***'::varchar(256)"
    email_domain:
      type: varchar(256)
      using: "regexp_replace(value, '^[^@]+', '***')"
    card_last4:
      input: {card: varchar(19)} # or several named inputs
      using: "'****-' || right(card, 4)"

  columns:
    crm.customers.email:
      mask: redact               # what everyone sees
      unmasked: [pii_reader]     # these see the raw value
      roles:                     # these see their own mask
        support: email_domain
    crm.customers.phone:
      mask: redact
      unmasked: [pii_reader, fraud]
```

### How it maps onto Redshift

Facts from Redshift's documentation (ATTACH MASKING POLICY, the policy
hierarchy): the attachment with the highest priority applies; the default
priority is 0; two different policies can't be attached to one column at the same
priority, even for different grantees, though one policy can be attached to
several grantees at one priority; a grantee is a user, a role or PUBLIC (not a
group); ALTER MASKING POLICY changes only the expression; DROP MASKING POLICY
refuses while the policy is attached; creating, attaching and reading policies
needs a superuser or the `sys:secadmin` role.

So, for each column:

| Spec | Attachment | Priority |
|---|---|---|
| `mask` | the policy, `TO PUBLIC` | 10 |
| `roles` | each role's policy, `TO ROLE r` | 20, 30, ... in the order written (later wins); a role with the policy before it shares that priority |
| `unmasked` | a pass-through policy, `TO ROLE r` for each | 1000, shared |

The pass-through policy (`USING (value)`) is created by pgsesame, one per column
type, named `sesame_unmasked_<type>` (`sesame_unmasked_varchar_256`), and
marked as pgsesame's own. A role that is both `unmasked` and in `roles` is a
validation error, and so is a group, a role the spec doesn't declare, and
masking on PostgreSQL (use column privileges there).

### Checked on Redshift Serverless (2026-10-07)

The mapping above, run as written: an ordinary user read `***`, a `support`
user `***@example.com`, a `pii_reader` the raw value, and a user with both roles
the raw value. Also confirmed: one policy attached to two roles at one priority;
a different policy at the same priority refused ("already attached ... with same
priority"); `TO GROUP` a syntax error; a policy dropped while attached refused;
`ALTER` changes the expression only; a user without `sys:secadmin` reads zero
rows from the views.

What the documentation doesn't say, and the design follows:

- **Redshift stores an expression in its own form**, not as written: `'***'`
  is kept as `CAST(CAST('***' AS VARCHAR) AS VARCHAR(256))`, a column as
  `"masked_table"."value"`, functions in upper case. So a changed expression can't
  be found by comparing text. pgsesame compares by round trip: in a transaction it
  creates a scratch policy with the spec's expression, reads back Redshift's form
  and rolls back (checked: the policy is gone afterwards), then compares that.
- **Input types are not enforced on attach**: a `varchar(256)` policy attached
  to a `varchar(32)` column without complaint. pgsesame doesn't reject a mismatch,
  and keeps one pass-through policy per exact column type, so raw values come back
  with the column's own type.
- **The same policy can be attached to one grantee twice, at two priorities**,
  and one `DETACH` removes both. A priority change is therefore a detach and an
  attach of everything for that grantee and column. Priorities as high as 100000
  are accepted.
- **A policy's output type can differ from its input**: `regexp_replace` on a
  `varchar(256)` gives `text`, and ALTER can't change it later ("different
  types"). Changing it means replacing the policy (`--allow-drop`). The types
  are compared exactly: `varchar(64)` and `varchar(10)` clash, as do `varchar`
  and `text`.
- **A constant needs a cast**: `USING ('***')` is refused, on CREATE and ALTER
  ("with ambiguous type is not supported", hint "The masking expression requires
  type casting"); `USING ('***'::varchar(256))` is accepted. A literal in a CASE
  takes its type from the other branch and needs none.

The views, as Redshift fills them:
`svv_masking_policy.input_columns` is JSON, `[{"colname":"value","type":"character
varying(256)"}]`; `policy_expression` is JSON, `[{"expr":"...","type":"..."}]`;
`svv_attached_masking_policy.input_columns` and `output_columns` are JSON arrays
(`["email"]`), `grantee` is `public` with `grantee_type` `public` for PUBLIC,
otherwise `role` or `user`. Column privileges are in `svv_column_privileges`
(`namespace_name`, `relation_name`, `column_name`, `privilege_type`,
`identity_id`, `identity_name`, `identity_type`).

### Reading and diffing

`svv_masking_policy` gives each policy's inputs and expression;
`svv_attached_masking_policy` each attachment's table, columns, grantee, grantee
type and priority. A user without the rights to see them gets zero rows, which
would read as "nothing attached", so pgsesame checks first (superuser, or
`sys:secadmin` in `svv_user_grants`) and stops with a clear message otherwise.

Managed: the policies the spec declares, pgsesame's pass-through policies, and
every attachment on the columns the spec lists. Attachments on other columns, and
other policies, are reported in the plan and left alone.

### The plan

In order: create policies; alter a declared policy whose expression changed;
attach; change an attachment's priority (detach, then attach); detach
attachments the spec no longer wants (`--allow-revoke`); a policy whose inputs
changed is detached everywhere, dropped and created again (`--allow-drop`, as
it briefly leaves the columns unmasked within the transaction). A grant without
a mask (`select` on a table with a masked column) is still a grant: masking
decides what a reader sees, privileges decide whether they read at all.

### Amazon RDS and Aurora PostgreSQL (0.2)

RDS and Aurora run PostgreSQL, so the reader, planner and SQL are the ones
pgsesame already has. What is AWS's own:

- **IAM authentication.** `--iam --rds-host <endpoint> --db-user <user>`: boto3
  signs a short-lived authentication token (`generate_db_auth_token`) that is the
  password, over TLS. Aurora takes its cluster endpoint the same way.
- **The RDS Data API** for Aurora: `--data-api --resource-arn <cluster arn>
  --secret-arn <secret>`. Unlike Redshift's, it has transactions
  (`BeginTransaction`, `ExecuteStatement` with the transaction id,
  `CommitTransaction`), so apply stays one transaction.
- **Built-in roles, brought forward from 0.3.** A user signs in with IAM once it
  is a member of `rds_iam`, so a spec writes `member_of: [rds_iam]` without
  declaring `rds_iam`. Built-in roles (`rds_iam`, `rds_superuser`,
  `rds_password`, `rds_replication`, and Redshift's `sys:*`, which masking needs
  for `sys:secadmin`) can be referenced and are never created, altered or
  dropped. Memberships in them are managed like any other.
- **The master user isn't a superuser.** It belongs to `rds_superuser` and has
  CREATEROLE. pgsesame runs as it, and on PostgreSQL 16+ it manages only the roles
  it created (or holds ADMIN OPTION on); a role it can't manage is reported in the
  plan, not attempted.

Testing: locally, oblako's RDS (a real PostgreSQL per instance, and its RDS Data
API) covers the reader, the planner and the Data API path. IAM tokens can't be
checked locally, so they, and an Aurora cluster's configuration (cluster
endpoint, Data API, IAM authentication on, the master user's rights), are tested
on AWS with a short-lived Aurora Serverless v2 cluster, in the same session as
Redshift masking.

## Testing

Against Redshift Serverless, as the identity views were. For local runs and CI,
oblako's redshift-local gains masking in two steps: first the catalog (the DDL
statements and the two SVV views, stored in pg_oblako), which is enough for
plan, apply and an empty re-plan; then the effect on queries, so a test can
also check what each role reads.

## Row-level security on Redshift

Redshift's RLS isn't PostgreSQL's: a policy is a database object of its own
(the columns its predicate reads, an optional alias, the predicate), attached to
tables per user, role or PUBLIC, and each table says whether RLS is on and how
the policies reaching one user combine (AND by default, or OR). A user no policy
reaches sees no rows. So it has its own section, `rls`, shaped as Redshift is:

```yaml
rls:
  policies:
    sports:
      columns: {catgroup: varchar(10)}   # WITH (...)
      alias: c                           # optional, AS c
      using: "c.catgroup = 'Sports'"
  tables:
    public.category:
      conjunction: and                   # or
      attach:
        sports: [analyst, public]        # users, roles, or public
```

Managed: the policies the spec declares, every attachment on the tables it lists
(one it doesn't list is detached, `--allow-revoke`), and those tables' setting.
Other policies are noted and left alone; other tables aren't read. A table the
spec lists has RLS on unless it says `enabled: false`; turning it off shows every
row to everyone who can read the table, so it takes `--allow-drop`, as
DISABLE ROW LEVEL SECURITY does on PostgreSQL. `row_level_security` stays
PostgreSQL's: each section is refused on the other engine, with a pointer.

Reading: `svv_rls_policy` (policies), `svv_rls_attached_policy` (attachments)
and `svv_rls_relation` (each table's setting). Redshift shows attachments to
superusers and `sys:secadmin` only, so, as for masking, that is checked first.
Redshift stores a predicate in its own form (`g = 'a'` becomes `"rls_table"."g" =
CAST('a' AS TEXT)`), so each
declared policy is created under a probe name in a rolled-back transaction and
read back, and that is what's compared. ALTER RLS POLICY changes only the
predicate: a policy whose columns or alias change is detached everywhere,
dropped, created and attached again (`--allow-drop`). A policy created without
`AS` has the alias `rls_table`, which is read as no alias. `svv_rls_relation`
says `t` or `f` (a `char(1)`), and lists a table whose RLS is off but on for
datashares.

In order: detach, drop, create, alter, attach, then set each table's RLS, so a
table switched on already has its policies. `sesame import` writes the section
as the database has it. Lookup tables (`GRANT SELECT ... TO RLS POLICY`) and
RLS on views aren't managed yet.

Tested against oblako's redshift-local, and against Redshift Serverless on
2026-12-20 (`tests/aws/README.md`).

### Column privileges (0.2, both engines)

`select: ["crm.customers(id, name)"]` grants on columns, for both PostgreSQL and
Redshift; read from the column ACLs (PostgreSQL) and the column privilege view
(Redshift). On PostgreSQL this is the built-in way to hide a column from a role.

## Testing

- Unit tests: spec validation, diff and plan ordering, SQL rendering, the ACL
  fallback parser.
- Integration tests: `plan`, `apply`, then an empty `plan`, against PostgreSQL in
  Docker and against oblako's redshift-local. redshift-local does not yet provide the
  `SVV_*` privilege views; adding them to oblako is a prerequisite for the Redshift
  integration tests, and also a parity gain for oblako.

## Roadmap

Done in 0.1: the spec and `sesame validate`; plan and apply for roles, users,
groups, memberships and privileges on PostgreSQL (14 to 18) and Redshift (read
through its SVV views); change sets; Redshift over IAM credentials and the Data
API, each tested against oblako and Redshift Serverless; the GitHub Action
(0.1.1).

Done in 0.2.0 (2026-10-07), masking, Supabase and RDS:

- Done: built-in roles (`type: builtin`) and PostgreSQL row-level security,
  tested on PostgreSQL 14 to 18 and on Supabase with `auth.uid()` policies.
- Done: Redshift dynamic data masking by column and role (above), planned and
  applied against oblako's redshift-local and Redshift Serverless (2026-10-07: the
  tests pass, and users read `***`, `***@example.com` or the raw value as the spec
  says).
- Done: column privileges on PostgreSQL and Redshift (`columns:`, objects named
  `schema.table.column`), tested on PostgreSQL 14 to 18 and redshift-local.
- In oblako: masking policies in redshift-local, the catalog (oblako #73) and
  masked query results (#74).
- Done: RDS and Aurora PostgreSQL (`--rds`): IAM authentication tokens, the RDS
  Data API with transactions, and the admin user's limits (role changes without
  ADMIN OPTION are noted, not attempted); tested on oblako, PostgreSQL 16 and an
  Aurora cluster made with express configuration.

Done in 0.2.1 (2026-10-07), adoption:

- Done: ownership and default privileges, planned and applied; `sesame import`,
  which writes the spec a database has today; `manage.schemas` and
  `manage.prefixes`.

0.3:

- The RDS tests in CI (they need oblako's RDS services).
- More built-in roles (from 0.2's mechanism): Supabase's `anon`,
  `authenticated`, `service_role`, AlloyDB's `alloydbsuperuser`, Cloud SQL's
  `cloudsqlsuperuser`.
- Managed PostgreSQL in CI: Supabase (`supabase start`) and AlloyDB Omni, run as
  the platform's admin role.

0.3, Supabase:

- Done: EXECUTE on PostgreSQL functions and procedures (`functions:`, objects named
  `schema.name(types)`, `schema.name` for every overload). A function the spec
  names is declared in full, so PUBLIC's default EXECUTE and Supabase's grants to
  anon and authenticated are drift there; this is what an Auth hook needs. Tested
  on PostgreSQL 14 and 17 and on Supabase. Not yet on Redshift or Aurora DSQL.
- Done: storage policies. Policies on `storage.objects`, which
  `supabase_storage_admin` owns, worked already; switching row-level security on
  a table the connected user can't act as the owner of is now warned about and
  skipped, where it failed the whole apply. Tested on Supabase.
- Done: custom JWT roles. A built-in role may join the spec's own roles
  (`member_of`, and only those), so `authenticator` can switch to a role a JWT
  names; its memberships in the platform's roles stay the platform's. Tested on
  Supabase.
- Done: warnings where the Data API reaches rows past row-level security: a
  table with it off, or a view without `security_invoker`, that a role
  `authenticator` switches to (and doesn't bypass RLS) can read or write, PUBLIC's
  grants included, after the plan. Only what the connected user can change.
  Supabase keeps its exposed schemas outside the database, so reach is what
  decides. Tested on Supabase.
- Done: `sesame import` on a Supabase project. Its roles are written as built-in
  (the Data API's with their grants in the app's schemas, authenticator with the
  app's roles it joins), its schemas and the default privileges of roles postgres
  can't act as left out; a plan leaves those default privileges alone too. Import
  also writes whoever may execute a function it names, PUBLIC included, which a
  plan otherwise revoked. On the test project: 64 lines instead of 820, and the
  first plan is empty. Tested on Supabase.
- Done: `sesame login --supabase <ref>`: the session pooler from the Management
  API with `SUPABASE_ACCESS_TOKEN` (port 5432, session mode, not the 6543 it
  reports), else the direct connection, which is IPv6 only. Tested on Supabase
  over IPv4.
- Done: a plan written as a migration (`sesame plan --migration
  supabase/migrations`): `<UTC time>_pgsesame.sql`, what needs an --allow flag
  commented out, a plan that sets a password refused. Tested on PostgreSQL and on
  Supabase, the file run as `supabase db push` would.
- Done: Realtime. Policies on `realtime.messages` worked already, as for storage;
  a publication's tables are managed (`publications:`, PostgreSQL), never the
  publication itself, removal behind `--allow-revoke`, and skipped with a warning
  where the connected user can't act as its owner. Tested on PostgreSQL and on
  Supabase's `supabase_realtime`.

0.3, privileges:

- Done: PostgreSQL role attributes (`attributes: [createdb, createrole,
  replication, bypassrls]`), managed once a principal lists them, taking one
  away behind `--allow-revoke`; what a non-superuser admin can't give is noted.
  Import writes them. Tested on PostgreSQL 14 and 17.
- Done: Redshift system permissions (`system: [...]` on a role, read from
  `svv_system_privileges`), managed once a role lists them, revoking behind
  `--allow-revoke`; any name Redshift knows, as words. Joining `sys:` roles works
  as built-ins. Tested on redshift-local, which implements ACCESS SYSTEM TABLE,
  and on Redshift Serverless with CREATE USER, ALTER USER, DROP USER and CREATE
  ROLE too.
- Done: superusers. `manage.superusers` lists who may be one; any other is
  warned about on every plan, and apply demotes it, or promotes a listed role,
  only with `--allow-superuser`. Never the connected user, the platform's own or
  PostgreSQL's bootstrap superuser. Where the admin isn't a superuser (RDS,
  Aurora, Supabase), an audit. The GitHub Action has no input for the flag on
  purpose; `args` passes it. A Redshift user listed with `password: disabled` is
  refused, as Redshift refuses a superuser without a password. Tested on
  PostgreSQL 14 and 17, redshift-local, Redshift Serverless and Supabase.

0.4:

- Done: Redshift's row-level security policies (PostgreSQL's are done in 0.2):
  the `rls` section, see "Row-level security on Redshift".

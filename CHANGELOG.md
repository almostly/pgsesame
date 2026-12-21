# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Commits follow `Area(<+|~|->): description`, where `+` = **Added**, `~` =
**Changed**, `-` = **Removed**. Running `cz bump` turns those commits into the
versioned entries below.

## Unreleased

## v0.11.0 (2026-12-21)

### Added

- **Redshift row-level security**: an `rls` section declares Redshift's RLS policies (the columns a predicate reads, an optional alias, the predicate) and, per table, whether RLS is on, how the policies reaching one user combine (`and`, `or`) and which users and roles (or `public`) each policy reaches. Plan emits CREATE, ALTER and DROP RLS POLICY, ATTACH and DETACH RLS POLICY per table and grantee, and ALTER TABLE ... ROW LEVEL SECURITY ON CONJUNCTION TYPE; import reads `svv_rls_policy`, `svv_rls_attached_policy` and `svv_rls_relation`. Predicates are compared in the form Redshift stores them, read back from probe policies that are always rolled back. A policy whose columns or alias change is replaced, and RLS is turned off, only with `--allow-drop`; a detachment needs `--allow-revoke`. Before, Redshift RLS could not be declared: 0.10.1 refused it.
- **Redshift row-level security**: `system: [ignore rls]` on a role grants Redshift's IGNORE RLS, so a builder such as dbt's reads every row whatever the policies say. It is planned, applied and imported like the other system permissions. Tested against redshift-local.
- **Redshift row-level security**: a table that is dropped and created again (dbt's table materialization) loses its attachments and its RLS setting, and the next plan attaches the policies again and switches RLS back on. Tested against oblako's redshift-local only: re-attaching after a drop-and-recreate has not been tested on Amazon Redshift yet.

## v0.10.1 (2026-12-06)

### Fixed

- **Principals**: `connection_limit` on an identity provider's user (`awsidc:` and other provider namespaces) failed the whole apply on Redshift, which refuses `ALTER EXTERNAL USER` inside a transaction block. That `ALTER USER` now runs on its own before the transaction, as an identity provider's group role is created. A new principal gets its limit in the `CREATE` statement instead of a separate `ALTER`. `IAM:` and `IAMR:` users stay in the transaction.
- **apply**: when a statement run before the transaction fails, the message says the ones before it were applied; before, it said nothing was changed.

## v0.10.0 (2026-12-06)

### Added

- **Foreign data**: on PostgreSQL, `foreign_tables` and `foreign_servers` are object types. A foreign table takes a table's privileges, column grants and an owner; a foreign server takes `USAGE` and an owner. Plan, apply and import cover them, and `tables` default privileges explain grants on foreign tables, as `ON TABLES` covers them. Before, pgsesame skipped foreign tables entirely, so import left their grants out without saying so. This covers lake data read through PostgreSQL: Aurora PostgreSQL's Iceberg and Parquet foreign tables, and pg_lake's file tables.
- **Principals**: `connection_limit` caps a user's connections: a number, or `unlimited`. Plan reads the current limit (PostgreSQL's `pg_roles`, Redshift's `svv_user_info`) and emits `ALTER ROLE` or, on Redshift, `ALTER USER ... CONNECTION LIMIT` when it differs. It works for plain users and for IAM and Identity Center users (`IAM:`, `IAMR:`, `awsidc:`). A principal without the key keeps its limit. Import writes each limit it finds, so an imported spec still plans nothing. Redshift allows it on users only, and Aurora DSQL not at all.

## v0.9.0 (2026-12-03)

### Added

- **Plan**: `plan --format json` prints the plan as one JSON object on stdout, for scripts and agents. It holds each statement with its kind and the `--allow-` flag it needs, the warnings, the notes, and where the change set or migration was saved. Problems in the spec or the plan come as `{"errors": [...]}`. The exit codes are the same.
- **Identity Center**: on Redshift, plan checks an identity provider's user or role before creating it. An Identity Center user not named by email is refused at plan time, as Redshift would refuse it at apply. A namespace that no identity provider on the database has is warned about. Both come from `svv_identity_providers`, and are skipped where it can't be read.

## v0.8.3 (2026-12-02)

### Fixed

- **Identity Center**: on Redshift, apply failed on an Identity Center group's role (`CREATE ROLE "awsidc:..."`), which Redshift creates only outside a transaction. Apply now runs those first, each on its own, then the rest in one transaction. If that transaction fails, the roles stay, and the error says so. Tested on Redshift Serverless with an Identity Center instance: plan, apply, a second plan with nothing to do, and import.

### Changed

- **Spec**: on Redshift, an identity provider principal (`awsidc:`, or another provider's namespace) can't have a password or be a `group`.
- **Default privileges**: the warning for an Identity Center owner that can't create in a schema now says its group roles don't count there, and that leaving out `schema:` covers every schema.

## v0.8.2 (2026-12-01)

### Security

- **Attributes**: giving a role `REPLICATION` or `BYPASSRLS` ran without any flag. Both read past what the spec grants: a replication connection streams every published row, and BYPASSRLS ignores row-level security. Giving either now needs `--allow-superuser`; without it, apply skips the statement and says so. Taking them away still needs `--allow-revoke`.

### Changed

- **Apply**: on PostgreSQL (and Supabase), apply plans and runs its statements in one transaction that holds an advisory lock for that database. A second sesame apply on the same database waits for the first to commit, up to 10 minutes, then plans against what it changed, so a change set planned before that is refused instead of run against a database it wasn't planned for. The lock holds off only sesame applies over a direct connection (not the RDS Data API, Redshift or Aurora DSQL), and only those from this version on.
- **Masking**: an `external: true` policy's expression is no longer read from the catalog. The query that reads the policies returns no expression for it, in plan, apply and `sesame import --external-policy`.

## v0.8.1 (2026-12-01)

### Changed

- **TLS**: Supabase's CA (Supabase Root 2021 CA) is one of pgsesame's roots, so a Supabase database or pooler is verified with no `--sslrootcert`, and `sesame login --supabase` saves `sslmode = "verify-full"` instead of `require`.

## v0.8.0 (2026-12-01)

### Security

- **Plan**: a policy expression (row-level security `using`/`with_check`, masking `using`) could end its statement with `;` and start another. Plan runs these statements as probes it rolls back, so on a pull request a spec could run SQL, even `COMMIT` and then anything else, as the connected user before anyone reviewed it. An expression can't contain `;` any more: the spec, a saved change set, and every statement built from one refuse it.
- **Targets**: a project's `sesame.toml` could define a target with the name of one of yours and `has_password`, and get your keychain password sent to its own host. A project's target can't take a name of yours or read the keychain, and its `password_env` needs PASSWORD in the variable's name.
- **Planner**: a membership in a superuser, or in a role that leads to one or to a platform's admin (`rds_superuser`, `cloudsqlsuperuser`, `alloydbsuperuser`, `pg_execute_server_program` ...), now needs `--allow-superuser`, like making a role a superuser.
- **Action**: apply used whatever file was at the change-set path when the artifact didn't download, a spec included. Plan now always uploads its change set, apply runs only the downloaded one with `--only-change-set`, and with the new `change-set-sha256` input (the plan step's output) only the one the plan job made.
- **TLS**: a saved target to a remote host defaults to `sslmode=verify-full`, and IAM connections (Redshift, RDS, Aurora, Aurora DSQL) verify the server too, against the public roots (certifi) and Amazon RDS's (shipped with pgsesame). `PGSSLMODE` and `PGSSLROOTCERT`, or `--sslmode` and `--sslrootcert` on `sesame login`, still choose. A connection that doesn't verify a remote server prints a warning. Supabase logins keep `require` unless given Supabase's CA with `--sslrootcert`.
- **Supply chain**: the workflows' and the Action's third-party actions are pinned by commit, the Docker image's base images by digest, and the image installs `uv.lock`'s dependencies with their hashes. Dependabot keeps the pins current.

## v0.7.0 (2026-11-30)

### Added

- **Masking**: `external: true` on a Redshift masking policy: it's created on the cluster by hand (an expression with a secret in it, such as a salted hash), and pgsesame attaches it but never creates, compares or alters it, so the expression stays out of the spec, the plan and the logs. A plan fails if the cluster doesn't have it. `sesame import --external-policy NAME` writes a policy that way.

## v0.6.1 (2026-11-30)

### Fixed

- **Spec**: on Redshift, the case check refused federated users and groups that Redshift names in mixed case, such as Identity Center's `awsidc:Auditor@example.com`. Only `IAM:` and `IAMR:` were exempt, so such a user had to be written in lower case, didn't match, and apply tried to create it again. A principal whose name has a namespace prefix now keeps its case.

## v0.6.0 (2026-11-06)

### Fixed

- **Planner**: an admin user that isn't a superuser (RDS, Aurora, AlloyDB, from PostgreSQL 16) failed an apply that set default privileges for, or gave an object to, a role it created, since it holds only ADMIN OPTION on it. The plan now makes it a member first (`GRANT etl TO CURRENT_USER WITH INHERIT TRUE, SET TRUE` from 16 on), only with the flag its statements need, and for a role it doesn't administer, or when the spec manages the connected user itself, notes the change and leaves it out. Aurora DSQL, whose admin isn't a superuser either, now reads whom it acts as and gets the same.

### Added

- **Tests**: the PostgreSQL integration tests run against a managed platform's admin user, skipping the four that need a superuser; tested on AlloyDB Express.
- **Install**: the AWS extras (`redshift`, `rds`, `aurora`, `dsql`) include `botocore[crt]`, which reads the credentials `aws login` saves.

## v0.5.1 (2026-10-27)

### Fixed

- **Planner**: a default privilege for a superuser grantee was planned again on every apply, since its existing entry wasn't compared. Such a rule is now left alone with a note, as a superuser's grants are.

## v0.5.0 (2026-10-27)

Tables with a dot in their name. A spec without one reads as before.

### Changed

- **Spec**: a table, view or column name with a dot or a double quote in it is written in double quotes (`userrisk_dwh."roll rates.csv"`, `""` for a `"`), and import and plan read such names from the catalog that way; before, a dot in a name was taken for the one after the schema, so validation refused the cluster. Every other name reads as before, and a name quoted where it needn't be is refused with how to write it. A name with a double quote in it, which was written bare, now takes the quoted form
- **Docs**: the README's status says 0.5

## v0.4.2 (2026-10-25)

Fixes from a review of 0.4: the Data API warnings 0.4.1 hid, and a Redshift note.

### Changed

- **Planner**: only a schema owned by a platform's admin role the connected user can't act as (Supabase's supabase_admin, RDS's rdsadmin) hides its tables and defaults from the Data API warnings; 0.4.1 hid any schema whose owner it couldn't act as, such as postgres's public before PostgreSQL 15, or one the plan creates
- **Planner**: the note that Redshift refuses a superuser without a password is also given when its password_env isn't set
- **Console**: pygments is a declared dependency, loaded for the workbench theme only, and highlighting runs in linear time
- **CI**: the redshift-local log tail includes stderr

## v0.4.1 (2026-10-24)

A fix for Supabase projects with Database Webhooks on.

### Changed

- **Planner**: a table or view in a schema whose owner the connected user can't act as (Supabase's supabase_functions, owned by supabase_admin) isn't warned about as open to the Data API, as defaults there already weren't; checked on a local Supabase and the real project
- **Docs**: the README's status says 0.4

## v0.4.0 (2026-10-24)

A theme for the terminal, and Redshift's rule that a superuser has a password.
Nothing changes for an existing spec: the theme is opt-in, and the new plan note
only explains what Redshift already refuses.

### Added

- **Console**: SESAME_THEME=workbench highlights a plan's SQL in SQL Workbench/J's colors (keywords, types, operators, functions, names and strings), the +/~/- marker keeping the plan's color; the default output is unchanged

### Changed

- **Planner**: making a Redshift user a superuser notes that Redshift refuses one without a password, unless the spec gives it a password_env, as whose password is disabled can't be read; checked on Redshift Serverless
- **CI**: the Redshift job signs in to AWS through GitHub's OIDC and pulls redshift-local from ECR Public as an account, not anonymously, whose shared allowance ran out; redshift-local pinned at oblako 73f9d17, which refuses ALTER USER leaving a superuser without a password and has pg_user_info and svv_user_info as Redshift does
- **Tests**: every helper, fixture and fake in the tests has a docstring, checked by pydocstyle and test_docstrings.py as the package's are

## v0.3.1 (2026-10-21)

For Supabase's change on October 30, 2026: new tables in public are no longer
granted to anon, authenticated and service_role through its default privileges,
so a migration that creates a table has to grant it, which a spec does. A spec
imported before then still lists those defaults, and a plan now warns about them.

### Changed

- **Planner**: default privileges that give the Data API's roles (or PUBLIC) each new table are warned about, as its rows are open to them until its row-level security is turned on; defaults of an owner, or in a schema, the connected user can't act as (Supabase's supabase_admin and storage) are left out
- **CI**: redshift-local pinned to oblako 0.5.0, which refuses CREATEUSER with PASSWORD DISABLE and takes the CREATE USER, ALTER USER, DROP USER and CREATE ROLE system permissions as Redshift does; the tests cover all five and manage.superusers' password rule

## v0.3.0 (2026-10-13)

Supabase support, and privileges beyond grants: function grants, storage and
Realtime, custom JWT roles, warnings where the Data API reaches rows past
row-level security, Supabase-aware import, login and migrations; and role
attributes, Redshift system permissions and superusers. The new keys are opt-in;
one thing a 0.2 spec may plan differently: grants on functions, which 0.2 noted and
skipped, are now planned.

### Added

- **Planner**: EXECUTE on PostgreSQL functions and procedures, by schema.name (every overload), schema.name(types) or schema.*; a function the spec names is declared in full, so PUBLIC's default EXECUTE and Supabase's grants to anon and authenticated are drift there, as an Auth hook needs
- **Spec**: a built-in role joins the spec's own roles (member_of, only those), so Supabase's authenticator can switch to a custom role a JWT names; its memberships in the platform's roles stay the platform's
- **Spec**: a publication's tables (publications:, PostgreSQL), as Supabase Realtime's supabase_realtime sends their changes; removal needs --allow-revoke, and publications are never created or dropped
- **Planner**: a plan warns where Supabase's Data API reaches rows past row-level security, a table with it off or a view without security_invoker that a role authenticator switches to can read or write
- **Plan**: sesame plan --migration writes the plan as <UTC time>_pgsesame.sql for supabase db push, what needs an --allow flag commented out; a plan that sets a password is refused, as the file is committed
- **Login**: sesame login --supabase <ref> finds a project's session pooler with SUPABASE_ACCESS_TOKEN set, else uses its direct connection, which is IPv6 only
- **Spec**: PostgreSQL role attributes (createdb, createrole, replication, bypassrls), managed once a principal lists them; taking one away needs --allow-revoke, and what a non-superuser admin can't give is noted; import writes them
- **Spec**: Redshift system permissions on a role (system: [access system table, ...]), managed once it lists them, revoked with --allow-revoke; import writes them, and joining sys: roles is tested
- **Spec**: manage.superusers lists who may be a superuser; any other is warned about on every plan, and apply demotes or promotes only with --allow-superuser, never the connected user, the platform's own or PostgreSQL's bootstrap superuser; an audit where the admin isn't one. A Redshift user with password: disabled can't be listed, as Redshift refuses a superuser without a password
- **Examples**: pgsesame for a Supabase app: built-in roles, column grants, auth.uid() policies and a dashboard's login; tested on Supabase

### Changed

- **Planner**: a spec's grants on functions, which 0.2 noted as planned from a later milestone and skipped, are planned; a function they name gets exactly the EXECUTE grants the spec gives, so PUBLIC's default is revoked with --allow-revoke
- **Import**: on Supabase the platform stays the platform's: its roles written as built-in, its schemas and other owners' default privileges left out; default privileges of an owner the connected user can't act as are left alone by plans too
- **Planner**: a built-in role's unmodeled privileges are noted only where the spec speaks for it (declaring anon noted every view in public)
- **CI**: redshift-local pinned to oblako 0.4.1, which refuses default privileges to an owner that can't create in the schema as Redshift does; a test applies such a spec end to end

### Fixed

- **Planner**: a built-in role's default privileges are managed in the schemas the spec names for it, so a rule for service_role converges instead of being planned again on every run
- **Planner**: row-level security is switched only on tables the connected user can act as the owner of; elsewhere (Supabase's storage.objects) the switch is warned about and skipped and the policies still planned, where it failed the whole apply
- **Import**: whoever may execute a function the import names is written too, PUBLIC included, so the first plan is empty (it revoked PUBLIC's default EXECUTE)

## v0.2.8 (2026-10-11)

A clean plan no longer turns into a failed apply on Redshift's default privileges,
and a failed apply says which statement failed.

### Fixed

- **Planner**: on Redshift, a default privilege for one schema whose owner can't create there (no CREATE directly, through a group or role, or PUBLIC, and not the schema's owner or a superuser) is warned about and skipped, as Redshift refuses it even to a superuser and the whole apply failed; a revoke there is skipped too. Default privileges are now revoked before any privilege is
- **Apply**: a failed apply names the statement that failed and its position, as the plan shows it, on every connection (the Data API said only `Query #10 failed`)

## v0.2.7 (2026-10-10)

What a superuser owns is planned.

### Fixed

- **Planner**: a principal that is a superuser on the server (`dpu_redshift`, say) had its `owns` skipped, so an object owned by someone else planned nothing and a missing one wasn't warned about. Its ownership is now planned like any owner's (`ALTER ... OWNER TO`, behind `--allow-owner`); its memberships and privileges are still left alone, as a superuser bypasses them

## v0.2.6 (2026-10-10)

Fixes from a parity run on Redshift Serverless against redshift-local, Aurora DSQL
as an engine, and feedback from planning a real warehouse.

### Fixed

- **Redshift**: a role whose masking policy is the column's mask no longer gets PUBLIC's priority; on Redshift that attach replaced PUBLIC's and unmasked the column for everyone else
- **Data API**: a plan over 40 statements runs in one session transaction (BEGIN, each statement, COMMIT), as `BatchExecuteStatement` refuses more than 40
- **Redshift**: a user holding `ACCESS SYSTEM TABLE`, directly or through a role, sees every grant, so plan, apply and import need no superuser; without it they say so
- **Planner**: a grant the spec's own default privileges gave a table created later isn't drift, so `apply --allow-revoke` no longer takes it back
- **AWS**: `AWS_REGION` is read, as the error and `--help` say
- **Import**: without `--engine`, import detects Redshift from its SVV views; a missing catalog view gets a plain error, not a traceback
- **CLI**: plan and apply print their notes even when there's nothing to do

### Changed

- **Planner**: an object the spec names that doesn't exist is warned about and its grant skipped, not fatal; privileges pgsesame doesn't manage get one note per kind, not one per grant
- **Apply**: owner changes run only with the new `--allow-owner` (the old owner loses what owning gave it), and a password reset only with `--allow-revoke`; the Action takes `allow-owner`
- **Spec**: on Redshift, CONNECT and function grants are refused instead of failing or being skipped, and so are names Redshift would fold to lower case

### Added

- **DSQL**: Aurora DSQL as `engine: dsql`: IAM links (`iam:`) planned as `AWS IAM GRANT`/`REVOKE`; `--dsql` and `sesame login --dsql` sign in with an IAM token; apply runs one statement per transaction and, if one fails, says how many ran
- **Planner**: a grant option the spec doesn't give, on a privilege it keeps, is drift: `REVOKE GRANT OPTION FOR`, with `--allow-revoke`
- **Planner**: plan signs in as each user that has a `password_env`; a password disabled or changed by hand is set again, since no catalog shows it
- **Spec**: grants to PUBLIC, declared as `public: {type: builtin}`, read back on both engines and revoked as drift only in the schemas its privileges name
- **CLI**: `sesame grants` lists the grants a spec declares as JSON or CSV, for tools that rebuild tables to put them back
- **Docs**: `examples/dbt`: a table dbt rebuilds keeps its declared grants through one post-hook
- **Hooks**: pydocstyle, and a test that asks for a docstring on every function and class, private and nested ones too

## v0.2.5 (2026-10-09)

Fixes from importing a masked Redshift Serverless warehouse: `sesame import`
then `plan` is empty for masking attached at the default priority.

### Fixed

- **Redshift**: roles that share one masking policy now share its priority, as Redshift allows for one policy and several grantees, so a column with one policy attached to several roles at priority 0 (the default) no longer plans a detach and re-attach of each; import orders tied roles by name, not at random
- **Redshift**: a masking policy whose spec text is already Redshift's stored form (as `sesame import` writes it) is no longer altered when storing that text again reads back differently
- **CLI**: `apply --allow-revoke` and `--allow-drop` no longer label the statements they run as needing those flags

### Added

- **Spec**: a user's `member_of` may name a Redshift group, planned as `groups` is, with a note; a role naming a group is still refused, as groups hold users only
- **Plan**: `plan` and `import` warn when a schema in scope gives CREATE to PUBLIC, with the `REVOKE` that closes it; PUBLIC's schema grants are read, not managed yet
- **Docs**: the README's status says 0.2: ownership, default privileges, import, row-level security and masking

## v0.2.4 (2026-10-07)

Safety on Redshift without a superuser, and RDS sign-in as the user you name.

### Fixed

- **RDS**: an explicit user now wins over the instance's or cluster's admin user (`sesame login --rds ... --iam --user X` signed in as the admin), so IAM sign-in can use a least-privilege database user; `--rds` with a password looks the endpoint up and saves a server target
- **RDS**: a sign-in that can't work is refused with the reason, not a server error: IAM authentication off on the instance or cluster, or the RDS Data API asked of an RDS instance (it needs an Aurora cluster with its HTTP endpoint on)
- **Targets**: a Redshift target saved with IAM or the Data API keeps Redshift's port, 5439, not 5432
- **Redshift**: as a non-superuser (an IAM user, say), Redshift's SVV views show only that user's own grants, so `sesame import` wrote a spec missing other memberships, column grants and the `sys:*` roles, which a superuser's plan then revoked; import now refuses on Redshift without a superuser, and plan and apply say up front that they see only part of the catalog

## v0.2.3 (2026-10-07)

Masking compared by order and over the Data API, so importing an already-masked
schema plans nothing that changes what anyone reads.

### Changed

- **Redshift**: masking priorities are compared by order, not number: where a column's attachments already rank everyone as the spec does, the plan keeps the database's numbers, so `sesame import` then `plan` is empty for masking set up in the right order; an order that differs is still corrected, and import notes only the columns the plan will change
- **Redshift**: over the Data API, masking expressions are compared too: probe policies are created, read back and dropped in the same plan (never attached); without `BatchExecuteStatement` the plan says it couldn't compare them
- **Docs**: upgrading with `uv tool install --force --refresh`, as uv can otherwise reuse a cached version

## v0.2.2 (2026-10-07)

Fixes from a first run against a production Redshift cluster over the Data API,
and masking in `sesame import`.

### Added

- **CLI**: `--region` and `--profile` on plan, apply and import (and `--profile` on `sesame login`, kept with the target); without a region anywhere, the message says where to set one
- **CLI**: `SESAME_TIMING=1` prints each catalog query's time and row count

### Changed

- **Install**: the `rds` and `aurora` extras, beside `redshift`: each brings boto3, for IAM sign-in and the Data APIs; the message without it names the extra for the path used
- **CLI**: the AWS options are grouped in `--help` under "AWS (needs pgsesame[redshift], [rds] or [aurora])"
- **Redshift**: masking's reads (who may see policies, the policies, attachments, column types) run together over the Data API
- **Redshift**: reading the catalog is faster: over the Data API the queries run at the same time, tables and columns come from the catalog rather than svv_tables and svv_columns (which also reach external schemas), and every column is read only when the spec grants on columns

### Fixed

- **Redshift**: a default privilege pgsesame doesn't model (a `P` in Redshift's default ACLs) made `sesame import` write a spec that failed its own validation, and a plan revoke it: it is now noted and left alone, as for grants
- **CLI**: text in square brackets was dropped from messages and plans (`pgsesame[redshift]` printed as `pgsesame`, `ARRAY[x]` lost its index): output now prints data as text, not markup

## v0.2.1 (2026-10-07)

Adoption: ownership and default privileges applied, and a way onto a database
that already has roles and grants (`sesame import`, `manage:`).

### Added

- **Spec**: ownership planned and applied (`owns`: `ALTER ... OWNER TO` for the objects a principal lists; databases, schemas, tables, views and sequences on PostgreSQL, schemas, tables and views on Redshift, where the owner is a user); objects the spec doesn't list keep their owner, an object has one owner, and an owner's privileges on its own objects are implied, never granted or revoked; `sesame import` writes `owns`
- **Spec**: default privileges planned and applied (`ALTER DEFAULT PRIVILEGES`, `FOR ROLE` on PostgreSQL, `FOR USER` on Redshift) for the spec's grantees; the owner needn't be declared (often the ETL or admin user); a default privilege the spec doesn't list is drift, revoked with `--allow-revoke`
- **CLI**: `sesame import` writes the spec that reproduces what a database grants today (roles, memberships, grants, column grants, default privileges; no passwords), so a first plan is empty; `--schema` and `--prefix` narrow it and become the spec's `manage:`
- **Spec**: `manage.schemas` compares grants only in the named schemas, so a team adopts pgsesame one area at a time; `manage.prefixes` also manages undeclared roles by name (their grants become drift; never dropped, never a superuser)

### Changed

- **Spec**: a Redshift principal's `groups` may name a `builtin` principal (a group the spec refers to, not manages)
- **CI**: the Redshift job runs on oblako 0.2.0's redshift-local

## v0.2.0 (2026-10-07)

Platforms' own roles and row-level security, a login instead of a DSN, Redshift
masking and column privileges, and Amazon RDS and Aurora.

### Added

- **Spec**: built-in roles (`type: builtin`): a platform's own roles (Supabase's `authenticated`, `anon`, `service_role`; RDS's `rds_iam`) can be granted to and joined, are never created or altered, and have their privileges managed only in the schemas the spec names for them
- **Postgres**: row-level security per table: enabled and forced, and its policies (command, roles, USING, WITH CHECK, permissive or restrictive); expressions compared in PostgreSQL's stored form by a rolled-back round trip; dropping a policy or disabling RLS needs `--allow-drop`
- **CLI**: `sesame login <name>` saves a target (where to connect and how), its password in the OS keychain, after connecting once to show who pgsesame is there and whether it can manage roles; `sesame targets`, `sesame use`, `sesame logout`; plan and apply take `--target`, `SESAME_TARGET`, or the default target, so no DSN is needed. CI keeps `SESAME_DSN` and the `PG*` variables
- **CLI**: a target can take its password from an environment variable (`sesame login --password-env`), for `.env` files and CI secrets; project targets in `sesame.toml` or `[tool.sesame]` in `pyproject.toml`, committed with the spec (`sesame login --project`), found up to the repository root, ahead of your own; the plan header and `sesame targets` show where each password comes from
- **Redshift**: dynamic data masking by column and role (`masking:`): what everyone sees (`mask`), roles with their own mask in priority order (`roles`), roles that see the raw value through pass-through policies of pgsesame's own (`unmasked`); expressions compared in Redshift's stored form by a rolled-back round trip; a priority move is a change, a detach needs `--allow-revoke`, replacing a policy whose type changed needs `--allow-drop`; tested on oblako's redshift-local and Redshift Serverless
- **Spec**: column privileges (`columns: {select: [schema.table.column]}`): `select`, `insert`, `update` and `references` on PostgreSQL (read from column ACLs), `select` and `update` on Redshift (read from `svv_column_privileges`); drift is revoked with `--allow-revoke`
- **RDS**: Amazon RDS and Aurora PostgreSQL by `--rds <instance or cluster>`: `--iam` signs an IAM authentication token (the admin user by default; the way into an Aurora cluster made with express configuration), `--data-api` goes through the RDS Data API with apply in one transaction; `sesame login --rds` saves either
- **Postgres**: the roles a user can't change (without ADMIN OPTION on them, PostgreSQL 16+, as an RDS admin user or Supabase's `postgres`) are noted in the plan, not attempted
- **Spec**: a row-level security policy for `public` names no other role (PostgreSQL keeps only PUBLIC, so the plan would never settle)
- **Tests**: on Supabase (`PGSESAME_TEST_SUPABASE_DSN`): built-in roles and an `auth.uid()` policy, read as Supabase's API does

### Changed

- **Docs**: the README's first line and the repository description promise what pgsesame does today: roles, users, groups and grants
- **Repo**: `.env` files are ignored, so local secrets are never committed or packaged

## v0.1.1 (2026-10-06)

### Added

- **Action**: a GitHub Action, `uses: almostly/pgsesame@v0.1.1`: `command: plan` posts the plan on the pull request as one comment, updated on each push, and keeps the change set; `command: apply` runs that change set (revokes with `allow-revoke: true`). Outputs `has-changes`, `to-add`, `to-change`, `to-remove`
- **Docs**: the icon, screenshots of a plan, drift and a change set, and how to run pgsesame in GitHub Actions

### Changed

- **Postgres**: `MAINTAIN` (PostgreSQL 17+) is a privilege the spec can declare; a privilege pgsesame doesn't model is noted in the plan instead of failing it
- **Plan**: privileges on `functions` are noted as not planned yet, instead of being skipped silently

## v0.1.0 (2026-10-06)

The first release.

### Added

- **CLI**: the `sesame` command (also installed as `pgsesame`, so `uvx pgsesame` works): `sesame validate`, `sesame plan` (Terraform's exit codes: 0 nothing to do, 2 changes, 1 error), `sesame apply`, `sesame show` and `sesame schema`, in pgcli's green
- **Spec**: principal-centric YAML for roles, users, Redshift groups, memberships, privileges on databases, schemas, tables, views and sequences, ownership and default privileges; parsed into pydantic models with constrained types, every problem reported with its YAML path; a JSON Schema for editors
- **Plan**: only the spec's principals are managed; `schema.*` expands to the schema's objects; revokes and membership removals are planned but applied only with `--allow-revoke`
- **Plan**: change sets: `sesame plan -o` saves the plan, `sesame apply changes.json` runs exactly it, or refuses when the database changed in a way that changes the plan, when it was planned against another database, or when its spec was edited
- **Postgres**: read through the catalog's ACLs; plan and apply in one transaction
- **Redshift**: users, groups and RBAC roles, read through Redshift's SVV views (no ACL parsing); Redshift's DDL and `GROUP` / `ROLE` grantees
- **Redshift**: connect with a password, with temporary IAM credentials (`--iam`, a cluster or a Serverless workgroup), or through the Data API (`--data-api`, one transaction per apply)
- **Release**: on PyPI, and as a container image for CI without Python: `ghcr.io/almostly/pgsesame` (amd64, arm64; tags `0.1.0`, `0.1`, `latest`)
- **Security**: passwords never go in the spec, a plan, a change set or a log: SecretStr from the environment variable the spec names; the DSN is a SecretStr

Ownership and default privileges are validated but not yet planned.

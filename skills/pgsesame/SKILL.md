---
name: pgsesame
description: Manage PostgreSQL, Supabase, Aurora DSQL and Amazon Redshift permissions as code with pgsesame (the sesame CLI). Use when asked to grant or revoke access, add a role or user, set up row-level security (PostgreSQL, Supabase and Redshift) or Redshift masking, audit who can read what, or bring an existing database's grants under a YAML spec.
---

# pgsesame

pgsesame keeps roles, memberships, grants, row-level security and masking in a
YAML spec. `sesame plan` prints the SQL that makes the database match the spec,
and `sesame apply` runs it. Run it with
`uvx --from 'pgsesame[redshift]' sesame ...`, or `sesame` if it is installed.

## The loop

1. **Find the spec.** It is usually `permissions.yaml` in the repo. If there is
   none, write one from the database with `sesame import -o permissions.yaml`
   (narrow it with `--schema` and `--prefix`). Plan it right away: the plan
   should be empty. Show the user anything it plans and any notes before going
   on.
2. **Edit the spec.** Run `sesame schema` for the JSON Schema and
   `sesame validate permissions.yaml` after each edit. Validation needs no
   database.
3. **Plan and save** to a new file for each plan:
   `sesame plan permissions.yaml -o changes-<short-id>.json --format json`.
   Exit code 0 means nothing to do, 2 means changes, 1 means an error. The JSON
   lists each statement with the `--allow-` flag it needs (`needs`), and the
   warnings and notes; read the warnings, since a skipped entry shows up only
   there. Errors come as `{"errors": [...]}`. An error that names a spec entry
   (`masking.policies.pii: ...`) means fix that entry and plan again.
   Report any other error, such as a failed connection or login, to the user
   and leave the spec alone.
4. **Show the plan to the user** and stop. Run `shasum -a 256` on the change
   set and keep the hash. A person reviews the SQL before anything runs.
5. **Apply only the reviewed change set,** and only when the user asks. Check
   that its hash still matches, then run
   `sesame apply changes-<short-id>.json --only-change-set`. Apply plans again
   first and refuses if the plan is no longer the saved one. On PostgreSQL, a
   second apply waits for the first to finish before it plans. Afterwards a new
   plan exits 0, or 2 with only the statements apply skipped.

On PostgreSQL, Supabase and Redshift, apply runs in one transaction, so a
failed apply changes nothing. The exception is Redshift's identity provider
statements (creating an `awsidc:` group role, or changing an `awsidc:` user's
connection limit): Redshift refuses them inside a transaction, so they run
first, each on its own, and stay applied if a later statement fails. Aurora DSQL runs each statement in its own
transaction: a failed apply there leaves the statements before the failure in
place, so plan again and show the user what remains.

In a repo that uses the GitHub Action, stop at step 3: the pull request gets
the plan as a comment, and the apply job runs after merge.

## Rules

- Never pass `--allow-revoke`, `--allow-drop`, `--allow-owner` or
  `--allow-superuser` on your own. Without them, apply skips those statements
  and lists each as `skipped: needs --allow-...`. Report the skipped ones and
  let the user decide.
- Never apply a spec directly, and never apply against production unless the
  user named that target in this request.
- Row-level security: PostgreSQL and Supabase use `row_level_security`;
  Redshift uses `rls` (policies with `columns`, `alias` and `using`, and per
  table `enabled`, `conjunction` and `attach: {policy: [grantees]}`). Aurora
  DSQL has none.
- Policy expressions (`using`, `with_check`) are SQL that plan runs as a probe.
  They may not contain `;`.
- Do not print passwords or DSNs. Use a saved target (`--target`, see
  `sesame targets`), `SESAME_DSN`, or the `PG*` variables. For AWS, use
  `--iam` or `--data-api` with `--workgroup`, `--cluster` or `--rds`, and
  `--dsql` alone for Aurora DSQL.
- Keep each name's case as the database has it. On Redshift, the spec refuses
  upper-case names, except for IAM and Identity Center users (`IAM:`, `IAMR:`,
  `awsidc:`).
- On PostgreSQL, grant foreign tables under `foreign_tables` and foreign servers
  under `foreign_servers` (`USAGE`). Aurora's lake tables are foreign tables on
  `aurora_analytics_server`. pg_lake's roles (`lake_read`, `lake_write`,
  `lake_read_write`) are `type: builtin`, joined with `member_of`.
- A user's `connection_limit` (a number or `unlimited`) is managed only once the
  spec gives it. Without the key, a limit set by hand stays. On Redshift only
  users have one.
- On Redshift, an Identity Center user is `awsidc:` plus its email, and a group
  is a role named `awsidc:` plus the group's name. Both must exist in Identity
  Center. Grant to the group's role.
- A masking policy whose expression must stay secret, such as one with a salt,
  goes in the spec as `external: true`. pgsesame attaches it but never creates
  it or reads its expression. Import it that way
  with `--external-policy NAME`.

## Useful commands

- `sesame show changes-<short-id>.json`: print a saved change set without a
  database.
- `sesame grants permissions.yaml --format csv`: list what the spec grants,
  for an access review.
- `sesame plan permissions.yaml --migration supabase/migrations`: write the
  plan as a Supabase migration instead of applying it.

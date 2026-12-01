---
name: pgsesame
description: Manage PostgreSQL, Supabase, Aurora DSQL and Amazon Redshift permissions as code with pgsesame (the sesame CLI). Use when asked to grant or revoke access, add a role or user, set up row-level security or Redshift masking, audit who can read what, or bring an existing database's grants under a YAML spec.
---

# pgsesame

pgsesame keeps roles, memberships, grants, row-level security and masking in a
YAML spec. `sesame plan` prints the SQL that makes the database match the spec,
and `sesame apply` runs it in one transaction. Run it with
`uvx --from 'pgsesame[redshift]' sesame ...`, or `sesame` if it is installed.

## The loop

1. **Find the spec.** It is usually `permissions.yaml` in the repo. If there is
   none, write one from the database with `sesame import -o permissions.yaml`
   (narrow it with `--schema` and `--prefix`), so the first plan is empty.
2. **Edit the spec.** Run `sesame schema` for the JSON Schema and
   `sesame validate permissions.yaml` after each edit. Validation needs no
   database.
3. **Plan and save.** `sesame plan permissions.yaml -o changes.json`. Exit code
   0 means nothing to do, 2 means changes, 1 means an error. Errors name the
   spec path (`masking.policies.pii: ...`), so fix that entry and plan again.
4. **Show the plan to the user** and stop. A person reviews the SQL before
   anything runs.
5. **Apply only the reviewed change set,** and only when the user asks:
   `sesame apply changes.json --only-change-set`. Apply refuses if the database
   changed since the plan. A second plan after apply should exit 0.

In a repo that uses the GitHub Action, stop at step 3: the pull request gets
the plan as a comment, and the apply job runs after merge.

## Rules

- Never pass `--allow-revoke`, `--allow-drop`, `--allow-owner` or
  `--allow-superuser` on your own. Without them, apply skips those statements
  and lists each as `skipped: needs --allow-...`. Report the skipped ones and
  let the user decide.
- Never apply a spec directly, and never apply against production unless the
  user named that target in this request.
- Policy expressions (`using`, `with_check`) are SQL that plan runs as a probe.
  They may not contain `;`.
- Do not print passwords or DSNs. Use a saved target (`--target`, see
  `sesame targets`), `SESAME_DSN`, or the `PG*` variables. For AWS, use
  `--iam` or `--data-api` with `--workgroup`, `--cluster`, `--rds` or `--dsql`.
- An Identity Center user on Redshift (`awsidc:Name`) keeps its case. Every
  other name is lowercase.
- A masking policy whose expression must stay secret, such as one with a salt,
  goes in the spec as `external: true`. pgsesame then attaches it but never
  creates or reads its expression. Import it that way with
  `--external-policy NAME`.

## Useful commands

- `sesame show changes.json`: print a saved change set without a database.
- `sesame grants permissions.yaml --format csv`: list what the spec grants,
  for an access review.
- `sesame plan permissions.yaml --migration supabase/migrations`: write the
  plan as a Supabase migration instead of applying it.

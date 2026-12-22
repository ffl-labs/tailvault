# SPEC addendum: on-demand secret use and operator-approved use (MIG-4, MIG-5)

Status: implemented. Read with `docs/SPEC.md` §5-§9 and
`docs/SPEC-addendum-agent-writes.md` (which introduced `use.paths`,
`use.operator_paths` and `run --secrets-from`). Walkthroughs:
`docs/integrations/running-agents.md`,
`docs/guide/operator.md` §4, `docs/guide/agent-quickstart.md`.

## Why

A long-running agent (the Hermes gateway) used to start with ~130 secrets in its
environment. MIG-4 lets it fetch an imported secret **when a task needs it**;
MIG-5 shrinks the start-up set to the few names the process cannot boot without
and puts the most sensitive secrets behind a human approval per use. Nothing in
this addendum changes the core promise: a secret value is delivered only to a
child process, never returned to the model, MCP, `--json` or a log.

## Discovery: `secret ls`

`tailvault secret ls [PREFIX]` (alias of `secret list`, `GET /v1/agent/secrets`)
lists the secrets the caller may write or use: path, kind, origin, version, keyed
fingerprint, a `USE` column (`yes`, `approval` or `-`) and any pending version.
`PREFIX` filters by whole path segments (`a/b` matches `a/b` and `a/b/c`, not
`a/bc`). `--json` rows carry `can_use` and `use_needs_approval`. No output ever
contains a value.

## Use: `run --secret PATH[=ENV_NAME]`

`--secret` is repeatable. Without `=ENV_NAME` the variable is named after the last
path segment; a segment that is not a valid variable name is a usage error (exit 2)
that says to add `=ENV_NAME`. `--secrets-from FILE` adds `ENV_NAME=path` lines.
Names starting `TAILVAULT_`, `LD_` or `DYLD_`, and a fixed list of loader and shell variables (`PATH`, `IFS`, `BASH_ENV`, `NODE_OPTIONS`, `PYTHONPATH`, …), are refused. The CLI fetches all
secrets in one `POST /v1/agent/secret-env` call (up to 256 items); if any item is
missing or refused the whole call fails and the child never starts. With only
secrets and no leases the real binary `execve()`s the child.

## Policy: `secrets.use`

| field | releases | approval |
|---|---|---|
| `paths` | secrets the profile wrote, by glob | none |
| `operator_paths` | operator-imported secrets, exact folders | none; one audited `secret.use` event per call |
| `approve_operator_paths` (MIG-5) | operator-imported secrets, exact paths | an operator approves each use |

`operator_paths` and `approve_operator_paths` share one validation: every segment
is literal except an optional final `*`, at least two literal segments, no `**`,
nothing under `restricted/`. `ssh_ca` and `db_admin` secrets are never released
this way. When a path matches both lists, **approval wins**.

### Approval flow (MIG-5)

1. `POST /v1/agent/secret-env` for a path under `approve_operator_paths` answers
   `202 pending_approval {approval_id, poll_after_s}` (a `reason` is required); the
   CLI exits 19 and the child does not start. Audit: `secret.use` with decision
   `needs_approval`.
2. The operator decides in the inbox (passkey step-up): the card shows paths and
   versions, the agent's reason and never a value. Only *once* scope exists.
3. The agent repeats the same call (`--wait` does this) and the values are released
   once. The approval is bound to the exact set of paths **and versions**: a
   different set, or a rotation in between, asks again. Audit: `secret.use` with
   decision `allow` and the `approval_id`.
4. `--wait-timeout` bounds the wait; a denial is `approval_denied` (exit 20).

`whoami.secrets` reports `use`, `use_operator` and `use_approve`. `policy diff`
reports `secret_use_operator_added` and `secret_use_approve_added` as widenings
(lifting a path out of `approve_operator_paths` while `operator_paths` still covers
it counts as widened too). `api/policy.schema.json` knows both fields.

## Operator-only surfaces

Imports (`tailvault import ...`, `POST /v1/imports/check|events`) and policy
writes (`PUT /v1/policy`, `/v1/policy/profiles`, `/v1/policy/services`) require an
operator passkey session. `GET /v1/policy` and the structured policy reads return
an `ETag`; a write needs `If-Match` (`428 precondition_required` without it); one that no longer matches the stored document is
`409 conflict`, and `If-None-Match: *` makes the first apply create-only.

## Docs stay true

`cmd/tailvault/docs_drift_test.go` fails when a CLI command is missing from
`llms.txt` or the agent quickstart, an error code (with its `next_action`) is
missing from `llms.txt`, a registered route is missing from `api/openapi.yaml`, or
a registered flag is missing from its command's `--help`. It runs in `make test`
and therefore `make ci`.

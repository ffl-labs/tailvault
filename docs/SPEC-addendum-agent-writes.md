# SPEC addendum: agents can create and rotate secrets (S26)

Status: implemented in S26. Read with `docs/SPEC.md` §1, §3, §5–§9.

## Why

> "I want agents to be able to update and create secrets. Like rotating a
> secret, but also when they are building, they need a place to put the secrets
> that get created."

The original design gave agents no write path. This addendum adds one without
weakening the core promise.

## Principle: write-only

An agent may **write** a secret. It can never **read one back** through the
API, MCP or `--json` output. Using a secret is unchanged: through the broker (a
service the operator bound to the secret) or a lease/`tailvault run`.

The one agent-facing response that carries a value is `POST /v1/agent/secret-env`
(`tailvault run --secret PATH=ENV`), which is the same delivery path as a
static lease with `deliver=material`: it is limited to the agent's own `use`
namespace, audited before release, and exposed by no MCP tool. There is no
`--reveal` for agents.

**Operator-imported secrets (MIG-2).** A service that must hold ~130 imported
values in its environment (the Hermes gateway) cannot first re-create them as
agent-written secrets. `use.operator_paths` extends `use` to operator-imported
secrets, and only to those the operator lists explicitly:

```yaml
      use:
        paths: ["agents/hermes/**"]                    # agent-written secrets (unchanged)
        operator_paths: ["shared/prod/dns/*", "hermes/prod/*"]   # operator-imported secrets, folder by folder
```

- `operator_paths` entries are validated at compile time: every segment is literal except an optional final `*`, with at least a project and a folder (two literal segments). `**`, `*/*/*`, `shared/*/x`, `ab*` are rejected. `ssh_ca` and `db_admin` secrets are never released through `operator_paths` (not_found), so lease backends keep their short-lived-lease guarantee. `use.paths` alone still never releases an operator secret.
- `use.from_profiles` (SEC-10/AUTH-6): `use.paths` releases an agent-written value only when the profile that wrote the current version equals the caller's profile; `from_profiles: [other]` adds writer profiles explicitly (existing profiles only). The writer profile, author, origin and path are bound into the v2 envelope AAD; v1 agent-written versions are never released through `use`.
- It releases values only through the same `POST /v1/agent/secret-env` / `tailvault run` path:
  one `secret.use` audit event per call, written before any value is opened, naming every
  operator-imported path released (`meta.operator_paths`). Reads through MCP, `--json`, list or
  whoami are unchanged: no values.
- `GET /v1/agent/secrets` marks operator secrets matching `operator_paths` `can_use: true`, and
  `whoami.secrets.use_operator` lists the folders.
- A policy diff reports adding an `operator_paths` entry as **widened**.
- A single `run` call may carry up to 256 `--secret` items (was 16), or a mapping file with
  `tailvault run --secrets-from FILE` (`ENV_NAME=path` lines; names and paths only, errors never echo a
  line; exit 2 for a bad mapping, 1 for an unreadable file; any vault refusal fails the whole run before the
  child starts). `run` forwards SIGINT, SIGTERM, SIGHUP, SIGUSR1 and SIGUSR2 to the child; with only secrets (no leases, no `--json`) the real binary `execve()`s the child instead, so it keeps the wrapper's PID.
  A worked multi-agent example is in `docs/integrations/hermes-example.md`. MIG-4/MIG-5 (`secret ls`, `run --secret` defaults, `approve_operator_paths`, `--wait` for secret use) are specified in `docs/SPEC-addendum-on-demand-use.md`.

## Policy (deny by default)

```yaml
profiles:
  hermes:
    secrets:
      create: { paths: ["agents/hermes/**", "apps/myapp/**"], activate: auto }     # auto | approve
      rotate: { paths: ["github/pat-acme", "apps/myapp/**"], activate: approve }   # new version of an EXISTING secret
      use:    { paths: ["agents/hermes/**"] }       # may inject own-namespace secrets via `tailvault run --secret`
      kinds:  [api_key, password, generic]          # optional; default excludes ssh_ca and db_admin
      rate: 30/h                                    # writes per profile
      max_secrets: 100                              # secrets under the create paths
```

- Path globs use the service-path matcher. Paths are validated (segments of `[A-Za-z0-9._-]` only, so no encodings; no `..`, `.`, empty
  segments) before matching.
- `create` on an existing path is `conflict` (409), never an overwrite. It is
  enforced by the store's unique constraint at insert time, so two racing
  creates have exactly one winner.
- An operator-owned secret can only get a new version if a `rotate` glob matches it.
- Outside every glob the answer is `path_not_allowed` (403) with the allowed
  globs in `allowed` and a `contact_operator` next action. A profile with no
  `secrets` rule at all, or a kind it may not write, gets `not_granted` (403).
- The kind allow-list applies to rotation as well: the existing secret's kind
  must be listed in `kinds`, so a `rotate` glob never hands an agent an
  operator's `db_admin` or `ssh_ca` secret.
- `ssh_ca` and `db_admin` are refused unless `kinds` lists them.

## Endpoints

| Call | Result |
|---|---|
| `POST /v1/agent/secrets` `{path, kind, value \| generate:{length,charset}, reason, metadata}` | 201 metadata, or 202 `pending_approval` |
| `POST /v1/agent/secrets/{path}/versions` `{value \| generate, reason}` | 201 / 202 |
| `GET /v1/agent/secrets` | metadata of the secrets the profile wrote or may rotate |
| `POST /v1/agent/secret-env` | child-env material (own namespace, `use` rule) |

Responses carry `id, path, kind, version, status, version_status, fingerprint,
origin` (+ `approval_id`). The fingerprint is a prefix of
`HMAC-SHA256(K_fp, value)` where `K_fp = HKDF(MK, "tailvault/secret-fingerprint/v1")`,
so an agent can confirm "the value I wrote" without the vault revealing it, and
a stolen fingerprint cannot be brute-forced offline without MK.

`generate` is the preferred path: the value is made inside the vault (crypto/rand,
charsets `alnum|hex|base64url|ascii`, length 16–1024) and never enters the
agent's or the model's context. `--from-stdin` / `--from-file` exist so tool
output can be piped in; values are never accepted on argv. Values sent through
MCP appear in model context, and the MCP tool descriptions say so.

## Activation and rotation

- `activate: auto`: the version is current immediately.
- `activate: approve`: the version is `pending_activation` and unusable. The
  vault creates an approval (value masked; fingerprint and the agent's reason
  shown) and answers 202 `pending_approval` + `approval_id`. The operator
  approves with passkey step-up. Deny or expiry marks it `rejected`; it never
  becomes current. An approval can only activate the version it was created for.
- Rotation keeps the previous version for 30 days (SPEC §3). The operator rolls
  back from the console (step-up). The broker and leases read the current
  version, so a rotation takes effect on the next call after activation.

## Limits

Maximum value 64 KiB, allowed kinds, per-profile write rate, per-namespace
secret count. Each is a policy-visible refusal (`invalid_request`,
`not_granted`, `path_not_allowed`, `rate_limited`).

## Audit and notification

Exactly one audit event per write: actor, path, version, fingerprint,
activation and reason, never the value. If the audit append fails the write is
undone. The operator is notified through the approvals inbox (and ntfy/webhook
when configured).

## Console

Secrets screen: origin (agent / operator / import), status, per-version author,
"agent-written" badge, versions panel with step-up rollback. Approvals inbox:
pending activations. Agents drawer: secrets each agent wrote.

## CLI, MCP, whoami

`tailvault secret create|rotate|list [--json]`, `--generate --length --charset`,
`--from-stdin`, `--from-file`, `--wait`; `tailvault run --secret PATH=ENV -- cmd`.
MCP: `create_secret`, `rotate_secret`, `list_my_secrets` (metadata only).
`whoami` lists the writable namespaces.

## Updated threat model (additions to SPEC §1)

| Threat | Mitigation |
|---|---|
| Poisoned or malicious write (injection makes the agent store attacker-chosen or junk values) | Deny-by-default namespaces; `activate: approve` keeps a human between a write and use; every write audited with fingerprint and reason; operator sees the fingerprint and can roll back for 30 days. Residual: an `auto` namespace accepts whatever the agent writes there |
| Overwriting an operator secret | `create` never overwrites (unique constraint at insert, race-safe); rotation needs an explicit `rotate` glob; rotation adds a version and keeps the old one |
| Read-back / exfiltration through the write path | No agent endpoint, MCP tool or JSON output returns a value; responses carry only an MK-keyed fingerprint; canary-scan tests cover every agent endpoint and tool after a write; `generate` keeps the value out of agent context |
| Write-then-proxy: write a secret, bind it to a service pointing at an attacker host | Agents cannot create or edit services. Upstreams are fixed by the operator's policy and the egress guard; an agent-written secret is only ever sent to the services the operator bound it to |
| Namespace escape (`..`, encodings, glob tricks, case/Unicode) | Strict path validation before matching; the same matcher as service paths; a table of escape attempts is in the tests |
| Storage abuse (flood, huge values) | 64 KiB value cap, per-profile write rate, per-namespace count cap, kind allow-list, metadata size cap |
| Approval bypass (activating a different version, or a replay) | An approval is bound to one version id; deny/expiry never activates; activation needs passkey step-up |
| Log leak of a value | Values are sealed immediately; no value in logs, audit, errors or approval text (the approval shows only the fingerprint) |

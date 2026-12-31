# Stability and deprecation policy

This page says what you can build on. Tailvault is versioned with
[semver](https://semver.org); the HTTP API is versioned separately by its path
prefix (`/v1`). Anything not marked **stable** here can change in any release.

> **Before 1.0:** no version has been released and the project's
> [CHANGELOG](../CHANGELOG.md) says minor releases may still break things.
> The classes below say what is *intended* to be stable; the guarantees
> (additive-only, deprecation window) bind from the **1.0 release** on. Until
> then, breaking a stable item is allowed but must be listed in the CHANGELOG
> and the golden tests updated in the same change.
>
> **Status:** the decisions marked *Decision* below are the project's proposed
> 1.0 positions. They are enforced by the snapshot tests listed at the end, so
> changing them is a visible diff.

## What the classes mean

| Class | Promise |
|---|---|
| **stable** | Within a major version: **additive changes only**. Fields, endpoints, flags, tools and error codes are added, never removed, renamed, retyped or given a different meaning. Behaviour that breaks a correct client is a breaking change, even if the schema is unchanged. Removal goes through the [deprecation policy](#deprecation-policy) first. |
| **experimental** | May change or disappear in any release, with a note under "Experimental" in the CHANGELOG but no deprecation window. Marked `x-stability: experimental` in `api/openapi.yaml`. Pin an exact version if you depend on one. |
| **internal** | Wire between Tailvault's own components (server to `keyd`). Not for third parties. Server and `keyd` should run the same release; the supported skew is in the [compatibility windows](#compatibility-windows) table and [`upgrading.md`](upgrading.md). |

What "additive only" means for **clients**: you must ignore unknown JSON fields,
unknown error `code`s (fall back on the HTTP status and `retryable`), unknown
enum values and unknown MCP result fields. A client that does that never breaks
on a stable surface within a major version.

What stays free to change even on a stable surface: human-readable text
(`detail`, `title`, `--help`, table output, tool descriptions), ordering of
object keys and of unordered lists, ids and fingerprints' values (not their
format), performance and rate-limit numbers set by policy, and anything the
docs describe as a bug.

## Inventory

### 1. HTTP API (`/v1`)

`api/openapi.yaml` is the source of truth; every operation carries an
`x-stability` field, and `cmd/tailvault/testdata/stability/openapi-ops.golden`
lists them all.

| Surface | Class | Endpoints |
|---|---|---|
| **Agent API** | stable | `GET /v1/whoami`, `GET /v1/services`, `POST /v1/enroll`, `POST /v1/auth/session`, `GET/POST /v1/approvals`, `GET /v1/approvals/{id}`, `GET/POST /v1/leases`, `DELETE /v1/leases/{id}` |
| **Broker** | stable | `/b/{service}/{path}` (all methods) |
| **Discovery** | stable | `GET /llms.txt` (format of the *content* is prose and not covered), `GET /openapi.json`, `GET /v1/system/status` |
| **Agent secret writes** | experimental | `GET/POST /v1/agent/secrets`, `POST /v1/agent/secrets/{path}/versions`, `POST /v1/agent/secret-env`, `POST /v1/agent/access-requests`, `GET /v1/agent/access-requests/{id}` |
| **Operator API** | experimental | everything using the `operatorSession` cookie: `/v1/operator/*`, `/v1/auth/passkey/*`, `/v1/auth/logout`, `/v1/secrets*`, `/v1/imports/*`, `/v1/agents*`, `/v1/enrollments*`, `/v1/enrollment-join-credential`, `/v1/access/*`, `/v1/policy*`, `/v1/audit*`, `PUT/DELETE /v1/services/{name}`, `POST /v1/approvals/{id}/decide`, `POST /v1/system/unseal`, `POST /v1/system/keyd-rewrap`, `POST /v1/system/operator-recovery` |
| **keyd** | internal | `GET /v1/health`, `POST /v1/wrap`, `/v1/unwrap`, `/v1/checkpoint` on `tailvault keyd` |

*Decision: the agent surface (what an AI agent or its tooling calls) is stable at 1.0.
The operator API is experimental because its only supported client is the
bundled console and CLI, which ship in the same binary and always match it.
Promote it to stable when a third-party operator client is a real use case.
The agent secret-write endpoints are recent and still moving.*

Request authentication (the `Authorization: Tailvault <token>` scheme and the
`Tailvault-Signature` construction in `contract.RequestSigningString`) is part
of the stable agent API.

**Errors (stable).** Every non-2xx response is `application/problem+json`
(RFC 9457) with the fields of `contract.Problem` (`type`, `title`, `status`,
`code`, `retryable`, optional `detail`, `allowed`, `next_action`,
`retry_after_s`, ...). Rules:

- The `code` set is closed per major version and listed in `docs/guide/agent-quickstart.md` / `llms.txt`.
  New codes may be added (clients must tolerate unknown ones).
- A code is **never reused** for a different condition, never renamed, and
  keeps its HTTP status, `retryable` flag and CLI exit code (`10`-`34` today).
  A retired code stays reserved forever. New codes take the next unused exit
  number.
- `type` is `https://tailvault/errors/<code>`. Code names are the stable
  identifier; match on `code`, not on `title` or `detail`.

`error-codes.golden` records every code with its status, retryable flag and
exit code.

### 2. CLI

| Command | Class |
|---|---|
| `enroll`, `whoami`, `services`, `curl`, `run`, `lease` (`list`, `revoke`), `mcp`, `skill install`, `version` | **stable** |
| `secret` (`create`, `rotate`, `list`/`ls`, `move`, `delete`), `run --secret`, `approve`, `access request` | experimental |
| `server`, `keyd`, `policy`, `audit`, `import`, `backup`, `restore`, `rotate`, `recovery` | experimental (operator commands) |

Stable CLI means: command and subcommand names, flag names and meaning, the
`--json` global flag, the exit-status table (`0` ok, `1` local failure, `2`
usage, `3` audit verification failed, `10`-`34` per error code, `127` the
`run` child command was not found). `run` otherwise exits with the child's own
exit status (`128+N` when killed by signal N), and the
`--json` output schema. Specifically:

- Under `--json`, failures print one of two documents on stdout: a server
  error is the `contract.Problem` document; usage errors and local failures
  (bad flags, missing config, `ExitError`) print `{"error": "<message>",
  "hint": "<what to try>"}`. Branch on the exit status, not the document.

- `--json` output on stdout is **additive only**: keys are added, never
  renamed, removed or retyped. `omitempty` fields (`?` in the golden) may be
  absent.
- Machine output goes to stdout; warnings and deprecation notices go to
  stderr, so they never corrupt `--json`.
- New flags may be added. A flag's default may change only if the old default
  was a bug.
- For the **agent commands**, secret values never reach stdout/JSON except
  through `run` (child environment) and `lease --reveal`; that is a security
  invariant, not just a promise about shape. The experimental operator command
  `recovery regenerate` deliberately prints the new recovery kit (including its
  age `identity`, a private key) once; treat its output as a secret.

The full command/flag list with defaults is
`cmd/tailvault/testdata/stability/cli-commands.golden`; the field-level JSON
shapes are `cli-json.golden`.

The state files the CLI keeps on disk (`config.json`, `session.json`, agent
key files), the backup/recovery-kit formats and the audit log's on-disk and
export format are versioned by their own `version` fields and are **not**
covered by this page; they are never silently changed in a way that breaks
reading old data.

### 3. MCP (`/mcp`, `tailvault mcp`)

| Tool | Class |
|---|---|
| `whoami`, `list_services`, `describe_service`, `http_request`, `request_approval`, `check_approval`, `create_lease`, `revoke_lease` | **stable** |
| `create_secret`, `rotate_secret`, `list_my_secrets` | experimental |

Stable means: the tool name, every existing input parameter's name, type and
meaning, and that required parameters are never added to an existing tool (new
parameters are optional). Results are JSON text content; fields are additive
only, and failures use the same problem document (`code`, `retryable`,
`next_action`). Tool *descriptions* are prose, include the caller's policy
summary, and may change. The transport (MCP spec revision, stateless
streamable HTTP) follows the MCP spec; Tailvault will not drop a spec revision
within a major version without a deprecation notice.

*Decision: MCP tools count as stable, because agents and their prompts hard-code
tool names and a silent rename breaks them with no compile-time signal. The
stable set is the one in the table; the three secret-write tools follow the
experimental agent-writes API.*

`internal/mcp/testdata/stability/mcp-tools.golden.json` snapshots every tool's
name, input schema (types, required, additionalProperties) and annotations.

### 4. Error codes

See [Errors](#1-http-api-v1) above: one list serves HTTP, CLI exit statuses and
MCP results. Stable.

### 5. Notifications, audit forwarding and keyd evaluation mode

Experimental until 1.0 is tagged with them listed here as stable. This covers the Telegram, SMTP and syslog environment
variables, the signed webhook payload (`internal/approval/testdata/webhook_v1.golden.json`), the syslog wire format
(`internal/auditfwd/testdata/syslog_v1.golden`), the `notify.delivery` audit action and `keyd --eval` (software seal). The `_v1`
goldens pin the current format so changes are deliberate and noted under "Experimental" in the CHANGELOG; they are not a
stability promise. The `seal`/`mode` and `keyd_seal`/`keyd_mode` health and status fields follow the HTTP API rules above.
A software-seal keyd is outside the server-vs-keyd window below: use it for evaluation only.

## Compatibility windows

Each surface has its own window. They differ on purpose; this table is the one place that lists them.

| Surface | Promise | Source |
|---|---|---|
| SQLite schema | Upgrade from **every** released schema version (fixture matrix); a DB newer than the binary is refused (`schema_too_new`); no downgrade | [`RELEASING.md`](RELEASING.md) |
| TVBK1 backup | A binary writing format N restores N and N-1 | [`backup-format.md`](backup-format.md) |
| Server vs keyd | Same `MAJOR.MINOR`, or server one minor ahead; advisory only (warns, never refuses); upgrade server first | [`upgrading.md`](upgrading.md) |
| Stable API, CLI `--json`, MCP tools, error codes | Additive only within a major; removal after the deprecation window below | this document |
| Policy YAML | A release reads every schema version it has shipped until a removal has been announced for one minor release; the pre-schema `version` shim is deprecated | [`policy-schema.md`](policy-schema.md) |

## Deprecation policy

Applies to every **stable** item. Experimental items may change without it.

**Window.** *Decision: a deprecated item keeps working for at least **two minor
releases and at least six months** after the release that announces it,
whichever is longer.* Security fixes can shorten this: if keeping an item
makes the product unsafe, it can be disabled sooner, with the reason in the
CHANGELOG and the security advisory.

**Removal.** Stable HTTP endpoints, response fields, error codes, MCP tools
and `--json` keys are removed only in a **new major version** (see below).
Stable CLI commands and flags may be removed in a minor release once the
window has elapsed. Behaviour changes that would break a correct client are
treated like removals.

**How it is announced** (all that apply, from the release that deprecates):

1. **CHANGELOG.md**: a "Deprecated" entry naming the item, the replacement,
   the earliest removal release, and the date.
2. **HTTP**: responses from a deprecated endpoint carry
   `Deprecation: @<unix-seconds>` (the deprecation date, RFC 9745
   structured-date form) and, once
   a removal date is set, `Sunset: <HTTP-date>` plus
   `Link: <https://example.com/docs/stability>; rel="deprecation"`
   (RFC 9745, RFC 8594). Deprecated response *fields* are marked
   `deprecated: true` in `api/openapi.yaml` and keep being populated.
3. **CLI**: one line on **stderr**, `tailvault: warning: <thing> is deprecated
   and will be removed in <version>; use <replacement>`. Never on stdout; with
   `--json` it still goes to stderr. Exit status is unaffected.
4. **MCP**: the tool description starts with `DEPRECATED:` and names the
   replacement; the tool keeps working and results are unchanged.
5. **Docs**: `docs/`, `llms.txt` and `--help` say so; the OpenAPI operation
   gets `deprecated: true`.

A deprecated item is never *repurposed*: error codes, exit statuses, tool
names and JSON keys that are retired stay reserved.

*Status: no stable item is deprecated yet, and the response-header and CLI
stderr helpers are specified here but are added with the first actual
deprecation, together with a test that the header/notice is emitted.*

**Experimental items** change without notice, but every change is listed under
an "Experimental" heading in the CHANGELOG, and an experimental item is either
promoted to stable (flag removed from the docs and `x-stability` changed) or
removed; it does not stay experimental indefinitely across majors.

### When `/v2` is introduced

`/v2` is introduced only when a breaking change to a stable surface cannot be
made additively. Then:

- `/v1` and `/v2` are served side by side by the same binary; `/v1` keeps
  working for at least the full deprecation window (two minor releases and six
  months, counted from the first release that serves `/v2`) and gets the
  `Deprecation`/`Sunset` headers.
- The major version of the product increments (2.0). CLI and MCP changes that
  belong to the break ship in the same major, with `--json` output and MCP
  tools behind the new version's names, and the old names deprecated through
  the same window.
- Error codes are not reset: `/v2` may add new ones but keeps the `/v1` code
  names and exit statuses meaning what they meant.
- Non-breaking improvements continue to land in `/v1` as additions.

## How this is enforced

Snapshot ("golden") tests fail CI when the stable surface changes:

| Test | Golden | Covers |
|---|---|---|
| `cmd/tailvault` `TestStabilityCLICommandsAndFlags` | `testdata/stability/cli-commands.golden` | command tree, flag names and defaults |
| `cmd/tailvault` `TestStabilityCLIJSONShapes` | `testdata/stability/cli-json.golden` | field names/types/optionality of every `--json` output (including `lease list|revoke`, `version`) and both error documents |
| `cmd/tailvault` `TestStabilityErrorCodes` | `testdata/stability/error-codes.golden` | error code, status, retryable, exit status (and fails if an exit status is reused) |
| `cmd/tailvault` `TestStabilityOpenAPIOperations` | `testdata/stability/openapi-ops.golden` | every operation (all HTTP methods, incl. `HEAD`) exists and has `x-stability` |
| `internal/mcp` `TestStabilityMCPToolSchemas` | `testdata/stability/mcp-tools.golden.json` | tool names, input schemas, annotations |

An **additive** change makes the test fail with a diff; regenerate and commit:

```
TAILVAULT_UPDATE_GOLDEN=1 go test ./cmd/tailvault ./internal/mcp -run Stability
```

A diff that **removes or renames** a line of a stable surface must not be
merged unless it is the removal step of a completed deprecation (CHANGELOG
entry older than the window) or a new major version. Reviewers check this.

Not snapshotted (reason): response *bodies* of the REST API are validated
against `api/openapi.yaml` by the existing contract tests
(`internal/contract`, `internal/api`), which catch type changes; tool result
*output* schemas are not published by the MCP server, so only inputs are
snapshotted.

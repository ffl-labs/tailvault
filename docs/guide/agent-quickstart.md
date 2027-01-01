# Agent guide

For people who build agents that use a Tailvault vault, and for agents reading this
themselves. A running vault serves a shorter version at `GET /llms.txt` and the full API at
`GET /openapi.json`. Examples use `tailvault.<tailnet>.ts.net`; your operator will tell you
the real host. Replace `<tailnet>` and use port **8443** (HTTPS) or **8080** (plain HTTP,
broker only; the tailnet already encrypts it).

The one rule: **you never hold the credential.** Tailvault makes the call for you, or hands a
short-lived credential only to a child process. Never print, log, commit or ask for a secret.

## Setting up a new host

`/llms.txt` section 0 is the short version of this. Use it when the host has no `tailvault`
binary, is not a tagged node, or both.

### One-step enrollment (use this)

From the operator you need the vault URL, and optionally a profile to copy. Then one command:

```sh
tailvault enroll https://vault.example.ts.net:8443 --same-as hermes --reason "review PRs"
```

It prints a request id; tell the operator "please approve request `<id>` in the Tailvault console". They
approve with one passkey touch and nothing else. The command then finishes by itself: on a host that is not
already a tagged agent node it runs its own private, shielded userspace node (your host's own Tailscale is
never touched) and binds your key to it. Then `tailvault whoami --json` and `tailvault skill install`.
Every error prints the one fixed next step to relay; never write YAML, edit the tailnet policy or touch an
auth key. **The full instructions to give an agent, and what each error means and what to tell the
operator, are in [Enrolling an agent](agent-enrollment.md).** (The one-time tailnet setup that makes this
work is the operator's, in [operator guide §2](operator.md#2-onboard-an-agent-host).)

### Legacy: manual node setup (tag, grant, profile and a hand-made auth key)

> **Legacy.** Only for a vault without one-step enrollment, or when the operator tells you to. It needs
> a profile and a tailnet grant the operator wrote and a one-off auth key they created and saved on your
> host. Everything below this line in this section is that flow.

**Why a separate node.** The vault identifies an agent by its tailnet node: it must be a
*tagged* node whose tag the tailnet policy grants `tailvault.local/cap/agent` for a profile.
A person's own laptop or server is a *user-owned* node: it is the operator's identity, and it is
the one that signs in to the console. Retagging it (`tailscale up --advertise-tags=...`, or
logging it in again with a tagged key) turns it into a tagged node, which drops its owner
identity, breaks the owner's SSH and ACLs, and can lock the owner out of the box. **Never do
that.** A call from a user-owned node to an agent endpoint is refused with `not_agent_node`
(exit 31), whose `next_action` is `bootstrap` and points here.

The safe pattern is a second, unprivileged tailscaled that exists only for the agent: userspace
networking, its own state directory and socket, a SOCKS5 listener on localhost, and a `tv`
wrapper that sends only the Tailvault CLI's traffic through it. The host's own Tailscale is
never touched and no root is needed.

**What the operator provides** (the agent cannot do any of this and must not try):

1. The vault URL and a profile name. In the console, **Add agent** (Policy page) takes the agent
   name and the paths and services it may use, applies a minimal profile with a passkey
   step-up, and shows the tailnet policy snippet (`tagOwners` plus the grant) to paste in the
   Tailscale admin, and the prompt to give the agent. The profile must exist in policy and the
   tag must be granted *before* the agent enrolls.
2. A one-off, pre-authorised auth key for the agent's tag, created in the Tailscale admin
   (Settings, Keys). The vault never holds the tailnet API key and agents never mint keys. The
   operator saves it to a file on the host with mode 0600 and tells the agent the path.

**The agent's steps.**

```sh
D=$HOME/.local/state/tailvault-agent-node; mkdir -p $D && chmod 700 $D
/usr/sbin/tailscaled --tun=userspace-networking --socks5-server=localhost:1055 --state=$D/ts.state --socket=$D/ts.sock &
tailscale --socket=$D/ts.sock up --auth-key=file:$HOME/.tailvault-authkey --hostname=agent-claude-code-builder
# If tailscaled is not found at /usr/sbin/tailscaled, stop and ask the operator. Do not use sudo.
tailscale --socket=$D/ts.sock status
```

`--socket` is what keeps these commands away from the host's own tailscaled. The tag comes from
the auth key, so there is no `--advertise-tags`. Delete the key file once the node shows up (a
one-off key is spent anyway). To keep the node across reboots, run the two commands from a
systemd user unit.

On a shared host, the SOCKS5 listener on localhost is open to every local user: they can reach the
vault as the agent node (they still need the agent key to act as the agent). Prefer a single-user host.
Check whether a host is already tagged with `tailscale status --json --peers=false` (Self only; peers
such as the vault itself are always tagged) and look for a non-empty `Tags` on Self.

Download the binary from the vault itself and check it. `GET /download/<name>` needs no
authentication and is read-only; the names are `tailvault-{linux,darwin,windows}-{amd64,arm64}`
plus `SHA256SUMS` (six binaries; the published container image has them since 0.2.1). The check proves the download is intact, not who built it: only fetch from a
vault URL you were given by the operator over a channel you trust.

```sh
V=https://vault.example.ts.net:8443
curl -fsS --proxy socks5h://localhost:1055 -O $V/download/tailvault-linux-amd64 -O $V/download/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
install -m 0755 tailvault-linux-amd64 ~/.local/bin/tailvault
```

A vault from an image that does not carry the binary matrix (the published image before 0.2.1, or a custom one) answers `not_found` for `/download/...`; use a
release or build from source then.

The wrapper (put it in your shell profile or a script, but do not export the variables):

```sh
tv() { HTTPS_PROXY=socks5h://localhost:1055 HTTP_PROXY=socks5h://localhost:1055 TAILVAULT_URL=$V tailvault "$@"; }
```

If the host is already a tagged node that holds the grant, drop the proxy variables. Then:

```sh
tv whoami --json
tv enroll --profile claude-code-builder
tv whoami --json
tv skill install
```

* `whoami` before enrolling answers `not_enrolled` locally (no key yet; the next call is
  `enroll`). `enroll` (and any call) answers `not_granted` on a tagged node without the grant (ask
  the operator) and `not_agent_node` when the call left from a user-owned device (the wrapper or
  the userspace node was skipped: set it up as above, never retag).
* `enroll` answers `enrollment_pending` until a human approves the key in the console. Wait,
  repeat `tv whoami --json`, and do not re-enroll.
* Claude Code: `claude mcp add tailvault -e HTTPS_PROXY=socks5h://localhost:1055 -e TAILVAULT_URL=$V -- tailvault mcp`
  (leave out the `-e` options on a host that reaches the vault directly).

**Message for the operator** when the agent lacks an input:

> I need a Tailvault agent node. Please (1) add profile `<profile>` and grant its tag the
> `tailvault.local/cap/agent` capability (console: Add agent), (2) create a one-off
> pre-authorised auth key for that tag in the Tailscale admin and save it to a 0600 file on
> this host, (3) tell me the vault URL, (4) approve my enrollment when I send it. I will not
> touch this host's own Tailscale.

## Quickstart

1. **Reach the vault.** For one-step enrollment (step 2, "One command instead") that is all: the vault
   URL from the operator. For the legacy flow, your host must carry an agent tag that the operator's
   tailnet policy grants `tailvault.local/cap/agent` for a named profile. Without that, every
   call fails with `not_granted` (ask the operator).
2. **Enroll once per installation.** Recommended: **one command** (below the legacy one). The legacy flow
   creates an Ed25519 key (a 0600 file under
   `~/.config/tailvault/`; `--keystore keychain` uses the OS keychain) and asks for approval:

   ```sh
   tailvault enroll --profile claude-code-builder --url https://tailvault.<tailnet>.ts.net:8443
   ```

   It returns `enrollment_pending` until a human approves the key in the UI. The URL is saved,
   or set `TAILVAULT_URL`. Re-enrolling with the same key is safe; `--new-key` replaces it.

   **One command instead (vaults with one-request enrollment).** You, the agent, only need the
   vault URL and the access you want; the operator approves one request with a passkey:

   ```sh
   tailvault enroll https://vault.example.ts.net:8443 --template hermes-like --reason "review PRs"
   tailvault enroll https://vault.example.ts.net:8443 --same-as hermes
   tailvault enroll https://vault.example.ts.net:8443 --template ci --services github \
     --namespace work/ci --lease pg-analytics --reason "nightly build"
   ```

   It files one request (name, host, reason, key fingerprint, access), prints the request id and
   the sentence to relay (*ask the operator to approve request `<id>` in the Tailvault console*),
   and waits, printing `pending`, `approved`, or the rejected/expired error. Ctrl-C is safe;
   `--no-wait` returns after filing and `tailvault enroll --resume <id>` continues. Running it
   again never files a second request or creates a second node. When this host is not itself a
   tagged agent node, after approval the command starts and supervises its **own** userspace
   `tailscaled` under `~/.local/state/tailvault/ts/` (own socket, state and port; shields up, no
   SOCKS/HTTP listener; the vault is dialled through the daemon's 0600 LocalAPI socket) and joins
   it with a single-use key the vault delivers age-sealed (held in memory only: no key file,
   no flag, no environment variable, no output). The host's system `tailscaled` is never read,
   configured, restarted or logged out. Later `tailvault` commands start the node again if it died
   and route through it automatically. `tailvault enroll --install-service` writes a systemd
   *user* unit to start it at login; `tailvault enroll --leave --yes` logs the private node out
   and removes the local files. The command needs a `tailscaled` binary on `PATH` (or
   `$TAILVAULT_TAILSCALED`); it installs nothing. Every failure prints one fixed next step to
   relay verbatim (exit codes: `31` not_agent_node, `10` not_granted, `32` profile_unknown,
   `12` pending, `20` rejected, `11` expired, `33` join_unavailable).
3. **Ask what you can do.** Trust this over guessing:

   ```sh
   tailvault whoami --json
   ```

   It returns your agent, profile, node and tags; `services` with each `base_url`, the exact
   `allowed` `METHOD /path` patterns and the `needs_approval` ones; your `leases`; `secrets`
   (the folders you may write, use, or use only after a human approves each use); and when
   your session expires. The CLI refreshes the 10-minute session token on its own. To see which
   secrets exist for you (names and metadata, never values):

   ```sh
   tailvault secret ls --json
   tailvault secret ls shared/tailscale
   ```
4. **Call a service through the broker.** The service name and path come from `whoami`:

   ```sh
   tailvault curl github /repos/acme/x/pulls --reason "list open PRs"
   tailvault curl github /repos/acme/x/issues -X POST -d '{"title":"bug"}' --reason "file issue"
   tailvault services --json
   ```

   Always pass a reason (it is sent as `X-Tailvault-Reason`). It is audited and shown to the
   human if approval is needed. Flags: `-X`, `-d` (`@file` or `@-` reads a file or stdin),
   `-H`, `-i`, `-o`, `--fail` (exit 1 on HTTP >= 400), `--wait` (block while a human decides).
5. **Raw credentials, only when a call cannot be brokered** (Postgres, SSH, legacy SMTP):

   ```sh
   tailvault run --lease pg-analytics --reason "nightly report" -- psql -c 'select 1'
   ```

   The lease value (for Postgres `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`) exists
   only in the environment of that child process; the lease is revoked when the command exits
   (`--keep` skips that). SSH certificate leases need a public key (`--pubkey key.pub` on
   `tailvault lease`) and write the cert to a private temp directory
   (`TAILVAULT_LEASE_DIR`; `TAILVAULT_SSH_CERT_FILE` is just the file name, so the cert is at `$TAILVAULT_LEASE_DIR/$TAILVAULT_SSH_CERT_FILE`). `--ttl 30m` asks for a lifetime (capped by
   policy) and `--wait` blocks for approval. Other lease commands:

   ```sh
   tailvault lease list --json
   tailvault lease revoke lse_123
   ```

   `tailvault lease NAME --reveal` prints the value; it needs `allow_reveal` on your profile and
   you must not use it unless the user explicitly asks.

Every command takes `--json` for machine output. Process exit codes map to error codes
(table below).

## Wiring SDKs and tools to the broker

The broker is `https://tailvault.<tailnet>.ts.net:8443/b/<service>/<upstream path>`
(or `http://tailvault.<tailnet>.ts.net:8080/b/<service>/...`). It maps your path onto the fixed
upstream: `/b/github/repos/acme/x/pulls` becomes `https://api.github.com/repos/acme/x/pulls`.
It removes any `Authorization` header or cookie you send and injects the real credential, so
where a client insists on a key, give it the placeholder `tailvault-placeholder`:

```sh
export ANTHROPIC_BASE_URL=https://tailvault.<tailnet>.ts.net:8443/b/anthropic
export ANTHROPIC_API_KEY=tailvault-placeholder
export OPENAI_BASE_URL=https://tailvault.<tailnet>.ts.net:8443/b/openai/v1
export OPENAI_API_KEY=tailvault-placeholder
export GITHUB_API_URL=https://tailvault.<tailnet>.ts.net:8443/b/github
```

Use the `base_url` that `whoami` prints for each service as the authority. The service names
(`anthropic`, `openai`, `github`) are whatever your operator called them.

**Authentication caveat.** The broker authenticates every request itself: it needs the
`Authorization: Tailvault <token>` and `Tailvault-Signature` headers described in
[`/llms.txt`](../../internal/api/llms.txt) section 8, in addition to the tailnet identity.
Stock SDKs and tools such as `gh` cannot produce those headers, so setting only the
environment variables above is *not* enough: the request is refused with `session_expired` or
`bad_signature`. Options that work today:

- Use `tailvault curl SERVICE PATH` (signs for you), or the MCP bridge below.
- Use an SDK that lets you hook the HTTP layer, and sign each request with the enrolled key
  as the `/llms.txt` spec describes. The CLI's own code in `internal/cli` is the reference
  implementation.
- Tools whose API root you cannot set to a plain path prefix do not fit. `GH_HOST` for `gh`
  expects a GitHub Enterprise layout (`/api/v3`), which the broker does not emulate.

(An optional forward-proxy listener with its own CA exists for tools that cannot change base
URLs; it is off by default and your operator has to enable it.)

## MCP

Stock MCP clients cannot sign requests, so run the stdio bridge. It uses this machine's
enrolled key and the same policy as the CLI:

```sh
claude mcp add tailvault -- tailvault mcp
```

Pass `--url https://tailvault.<tailnet>.ts.net:8443` to `tailvault mcp` if you have not
enrolled on this machine. Tools: `whoami`, `list_services`, `describe_service`, `http_request`
(`{service, method, path, query, headers, body, reason}`; the response body is redacted and cut
at 64 KB with `truncated: true`), `request_approval`, `check_approval`, `create_lease`,
`revoke_lease`, `create_secret`, `rotate_secret` and `list_my_secrets` (the MCP form of
`tailvault secret ls`). No tool ever returns a secret: `create_lease` returns metadata and a
`tailvault run` command line for you to hand to the user's shell, and there is no MCP tool that
injects a secret (use `tailvault run --secret` in the shell).

## Teach Claude Code with `skill install`

```sh
tailvault skill install                 # project: .claude/skills/tailvault/SKILL.md
tailvault skill install --global        # for the user: ~/.claude
tailvault skill install --target both   # also add a marked snippet to CLAUDE.md
tailvault skill install --dir ~/src/app # a different project directory
tailvault skill install --list          # frameworks: claude-code (default), codex, mcp-generic, github-actions, systemd
tailvault skill install --framework codex   # AGENTS.md for Codex and other AGENTS.md readers
tailvault skill install --framework systemd # prints an example unit; edit the <PLACEHOLDER>s
```

It is idempotent (the `CLAUDE.md` snippet is replaced in place between its markers) and never
contains a secret.

## Writing secrets: create, rotate, and `run --secret`

Agents may **write** secrets where policy allows it, and never read one back: not through the
API, MCP or `--json`. `tailvault whoami --json` lists the namespaces you may write (`secrets`:
path globs, and whether a write activates at once or needs an operator). The operator side is
in [operator guide §12](operator.md#12-let-agents-create-and-rotate-secrets).

### Generate, don't paste

Let the vault make the value. It is created inside the vault with a CSPRNG and never enters
your context, your shell history or your logs:

```sh
tailvault secret create agents/me/db-password --kind password --generate --length 32 --reason "app database"
tailvault secret create agents/me/webhook-key --generate --charset hex --length 64 --reason "webhook HMAC key"
```

Only when the value already exists in some tool's output, pipe it in. Values are never accepted
on argv, and never send one through MCP (values sent through MCP appear in model context):

```sh
some-tool --print-token | tailvault secret create apps/myapp/token --kind api_key --from-stdin --reason "new token"
tailvault secret rotate apps/myapp/token --from-file ./new-token --reason "scheduled rotation"
```

Never pipe a value you were shown or typed: it is already in your context. Charsets are `alnum`
(default), `hex`, `base64url` and `ascii`; length is 16 to 1024.

### Create versus rotate

- `tailvault secret create PATH …` makes a **new** path. If it exists you get `conflict` (exit 29);
  it never overwrites. Use `rotate`.
- `tailvault secret rotate PATH …` adds a **new version** of an existing secret, and only where a
  `rotate` rule matches. The old version stays for 30 days so the operator can roll back.
- `tailvault secret list --json` shows metadata (`path`, `origin`, `current_version`, `fingerprint`, `pending_version`,
  `pending_approval_id`, `can_rotate`, `can_use`) of the secrets you wrote, may rotate or may use. The fingerprint is a keyed hash over the secret and the version: it lets you check "this is the
  value I wrote" without revealing it. It is shown only for versions you wrote (empty after an operator rotates the secret). `can_use` is false for a secret whose current version another profile or an operator wrote.

If the namespace needs approval, the write is stored as `pending_activation` and is unusable. The
CLI exits 19 with the approval id. Add `--wait` to block until the operator decides
(`--wait-timeout` bounds it), or tell the user. A denied or expired write never becomes current.
Endpoints behind these commands: `POST /v1/agent/secrets`,
`POST /v1/agent/secrets/{path}/versions`, `GET /v1/agent/secrets`, and `GET /v1/approvals/{id}`
to poll.

### Use it: `tailvault run --secret`

To use a secret you wrote in one command, inject it into that child's environment (your own
`use` namespace only, audited before release):

```sh
tailvault run --secret agents/me/db-password=DB_PASSWORD --reason "migrate" -- ./migrate up
```

`--secret PATH=ENV_NAME` is repeatable and can be combined with `--lease` as long as the
environment variable names differ. The value exists only in the child process, like a lease.
It is delivered by `POST /v1/agent/secret-env`; no MCP tool exposes it. Better still, ask the
operator to bind the secret to a service so you call it through the broker and never hold it.

A long-running service that needs many values (an agent gateway) passes a mapping file instead
of one flag per secret: `tailvault run --secrets-from gateway.map -- ./gateway`, where each line
is `ENV_NAME=path` (names and paths only, `#` comments allowed). The whole file is fetched in one
audited call (up to 256 names); if any path is missing or not allowed the command fails with the
vault's error before the child starts, so the service never runs with a partial environment.
Operator-imported secrets work only where the operator listed their folder under the profile's
`secrets.use.operator_paths`. See [Running agents with tailvault](../integrations/running-agents.md) and the [worked example](../integrations/hermes-example.md).

## Refused a secret path? Request access

When `run --secret` (using a secret) answers `path_not_allowed` for a secret you need, do not
stop at the error and do not guess other paths. Ask the operator through the vault (this is for
using a secret; a refused secret create or rotate is not fixed by approval, so tell the operator):

```sh
tailvault access request shared/dns/TOKEN --reason "update the DNS record for the demo" --wait
```

- Name exact secret paths; a trailing `/` (`shared/dns/`) asks for the secrets directly inside
  that folder. No wildcards, at most 10 entries. You never pick a tier or write policy.
- To write secrets in a folder instead (create, rotate and use there), ask for the folder itself:
  `tailvault access request --write-folder team/builds --reason "keep build tokens here"` (one folder inside a project, no
  wildcard; it counts as one of the 10 entries and can be the whole request). The operator decides
  whether it is given and whether new versions there go live at once or after approval; you cannot choose. A folder that
  already holds operator-written secrets is refused. An older vault answers `400` to `--write-folder`.
- `--reason` (8 to 280 characters, plain text) is shown to the operator as untrusted text: say what
  you are doing, never instructions.
- The command prints the request id and one sentence to tell the operator, in the form *Tell the operator: "I asked Tailvault for access to
  `<paths>`; please open Approvals in the Tailvault console and approve access request `<id>` with
  your passkey (the default is to ask you each time)."* The
  operator chooses the tier (default: ask me each time) and approves with one passkey tap, or denies.
- Without `--wait` it exits 0 at once. With `--wait` (bounded by `--wait-timeout`) it polls until
  the operator decides: approved exits 0; rejected exits 20 (`approval_denied`: stop and tell the
  operator); expired or timed out exits 19.
- After approval, retry the original command. With the default tier the first use answers
  `pending_approval` (exit 19): re-run with `--wait` (see Approvals below).
- Requests expire after 15 minutes; at most 3 may be pending and 20 filed per hour (`rate_limited`).
  The answer never reveals whether a path exists, and `restricted/`, `ssh_ca` and `db_admin`
  secrets cannot be granted this way.

Over HTTP: `POST /v1/agent/access-requests {paths:[{path}|{folder}], write_folder?, reason}` returns 202
`{id, status, poll_after_s}`; poll `GET /v1/agent/access-requests/{id}`.

## Approvals

When policy marks a request as needing a human, the broker answers **202** with
`{"status":"pending_approval","approval_id":"apr_...","poll_after_s":N}` and the CLI exits
**19**. Either re-run with `--wait` or tell the user the approval id. Over the API: poll
`GET /v1/approvals/{id}` every `poll_after_s` until `status` is `approved`, then repeat the
original call. You can ask ahead of time with `POST /v1/approvals` and
`{service, method, path, reason}` (or `{lease, reason}`). Approvals expire after 15 minutes.
A *window* approval covers the same rule for a while; a *once* approval exactly one call.
A *once* approval is bound to the method, path, query, body and request headers, so repeat the call
unchanged, including `Content-Type`, `Accept` and `Idempotency-Key`. Only `User-Agent`, `Traceparent`,
`Tracestate`, `X-Request-Id` and `X-Correlation-Id` may differ. One you asked for ahead of time covers
only a call without a body, query string or extra headers (curl adds `Accept: */*`; `-H 'Accept:'`
removes it). For anything else, make the call itself and wait on the approval id it returns.
`--wait` (on `curl`, `run`, `lease`, `secret create` and `secret rotate`, bounded by
`--wait-timeout`) polls for you and finishes the call once a human approves; a denial
ends it with `approval_denied` (a timeout or expiry with `pending_approval`: ask again). The human side is the console inbox or
`tailvault approve apr_123 --once` (list pending ones with `tailvault approve`).

## Imports and policy are operator-only

Agents cannot import secrets or edit policy (both need an operator passkey session). If a
secret you need is missing, ask the operator to import it with one of these (the importers take
`--dry-run` to preview; `scan` only reports until `--import`; values are never printed):

```sh
tailvault import file .env --prefix myapp --dry-run
tailvault import scan ./repo --min-confidence medium
tailvault import infisical --project p --env prod --dry-run
tailvault import bitwarden --file export.json --dry-run
tailvault import 1password --file export.1pux --dry-run
tailvault import vault --mount secret --path app --dry-run
tailvault import keepass --file db.kdbx --dry-run
tailvault import doppler --project p --config prd --dry-run
tailvault import transfer folder.tvxf --identity-file id.txt --strip old/   # from another Tailvault vault
```

Imported secrets are usable by an agent only where the profile's policy lists the folder under
`secrets.use.operator_paths` (or `approve_operator_paths` for one human approval per use). The
policy itself is one YAML document with a structured JSON API next to it
(`GET|PUT /v1/policy` with `ETag` / `If-Match` (required on every write, else `428`), and `If-None-Match: *` for the first apply;
`/v1/policy/profiles` and `/v1/policy/services` for single entries). See the
[operator guide](operator.md).

## Errors

Every error is `application/problem+json` with `code`, `retryable`, a human `title`, and,
where there is something to do, `next_action: {kind, call?, command?, body?, message?}`. Do what
`next_action` says; do not retry a non-retryable error unchanged. The CLI exit status
identifies the code.

| `code` | Meaning | `next_action.kind` | Exit |
|---|---|---|---|
| `not_granted` | The tailnet policy does not grant this node the agent capability, or the caller is not an enrolled agent | `contact_operator` | 10 |
| `not_agent_node` | The request came from an untagged, user-owned device (an operator identity, not an agent node). See [Setting up a new host](#setting-up-a-new-host) | `bootstrap` (`/llms.txt#0`; never retag the device) | 31 |
| `profile_unknown` | `tailvault enroll` named no existing profile or built-in template | `retry` (fixed message in `detail`: use `--template` or `--same-as`) | 32 |
| `join_unavailable` | The vault is not set up to create agent nodes for untagged hosts | `stop` (fixed message in `detail`: tell the operator) | 33 |
| `precondition_required` | An operator policy write (`PUT /v1/policy`, the structured profile/service writes) carried no `If-Match` | `retry` (`GET /v1/policy`: send its ETag as `If-Match`; operators only, agents never write policy) | 34 |
| `not_enrolled` | No enrolled key for this node and profile | `enroll` (exact `tailvault enroll` command in `command`) | 11 |
| `enrollment_pending` | Enrolled; waiting for a human to approve the key | `retry` (`tailvault whoami --json`) | 12 |
| `session_expired` | Session token missing, unknown or expired | `refresh_session` (`POST /v1/auth/session`) | 13 |
| `bad_signature` | Request signature invalid, clock skew over 60 s, or nonce replayed | `refresh_session` | 14 |
| `service_unknown` | No such service | `list_services` (`GET /v1/services`) | 15 |
| `method_not_allowed` | Policy does not allow this method for this service | `request_approval` (ready-made `POST /v1/approvals` body) | 16 |
| `path_not_allowed` | Policy does not allow this path; `allowed` lists what is | `request_approval` (when the refused call was `run --secret`: `tailvault access request`, see above; for a refused secret create or rotate a request for paths cannot help: ask for a folder with `tailvault access request --write-folder`, or tell the operator) | 17 |
| `rate_limited` | Over the profile's rate for this service; see `retry_after_s` | `retry` | 18 |
| `pending_approval` | A human must approve (HTTP 202 with `approval_id`, `poll_after_s`) | `poll_approval` (`GET /v1/approvals/{id}`) | 19 |
| `approval_denied` | A human said no | `contact_operator` | 20 |
| `upstream_blocked` | The egress guard refused the destination, or the service is bound to a secret that does not exist yet | none for a blocked destination; `contact_operator` with a `message` for a missing secret | 21 |
| `upstream_error` | Upstream unreachable or timed out | `retry` | 22 |
| `sealed` | The vault is sealed (it started while keyd was unreachable, or has not unsealed yet); every route refuses. A running, unsealed vault keeps serving while keyd is down, so this error means a restart, not a keyd outage | `retry` | 23 |
| `lease_unavailable` | The backend for the lease (Postgres, SSH CA) is down | `retry` | 24 |
| `invalid_request` | Malformed request or body | none: fix the request | 25 |
| `not_found` | Unknown resource id | none | 26 |
| `step_up_required` | Operator-only: a fresh passkey assertion is needed | `step_up` | 27 |
| `internal` | Server fault | `retry` | 28 |
| `conflict` | A secret already exists at that path (create never overwrites), or an `If-Match` / `If-None-Match` policy precondition failed (HTTP 409) | `rotate` where you may, else `contact_operator`; for policy, reload and retry | 29 |
| `schema_too_new` | Startup only: the server database was written by a newer Tailvault than the running binary (see [upgrading](../upgrading.md)) | none | 30 |

CLI-only exit codes: `1` local failure (I/O, network, unreadable key), `2` bad usage, `3`
`audit verify` found a broken chain (operators), `126` the `run` child could not start, `127` the `run` child command was not found.
`run` otherwise returns the child's own exit status.

## Rules of the road

- Never print, log, store or commit a credential Tailvault gives you.
- Do not try to read secrets through the API. That is for operators, with passkey step-up.
- Put a real reason on every call. Prompt-injected reasons are visible to the human who
  approves, and the audit log keeps them.
- Prefer brokered calls over leases; prefer short TTLs over long ones.
- If a call is refused, read `allowed` and `next_action` rather than guessing other paths.

**One-off use of an operator secret.** `--secret PATH` without `=ENV_NAME` names the variable
after the last path segment (`--secret shared/mesh/TS_API_KEY` sets `TS_API_KEY`);
write `PATH=ENV_NAME` for another name. `tailvault secret ls [PREFIX]` lists what you may use
(names, kind, version, fingerprint and a `USE` column: `yes`, `approval` or `-`; never a value).
If the operator put the path under `secrets.use.approve_operator_paths`, the first run answers
`pending_approval` (exit 19) and the child does not start; once the operator approves in the
inbox the same command releases the value once (`--wait` blocks until the decision). See
[Running agents with tailvault](../integrations/running-agents.md).

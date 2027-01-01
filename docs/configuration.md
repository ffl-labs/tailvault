# Configuration reference

Every name and port Tailvault ties to your tailnet is configurable. Precedence is
**flag > environment variable > default**. The defaults are the values used by
earlier releases, so an existing install keeps working with no changes.

There is no configuration file: `tailvault server` and `tailvault keyd` read flags and
`TAILVAULT_*` environment variables (compose and systemd pass the latter).

## Tailnet names

| Setting | Flag | Env | Default | Used by |
|---|---|---|---|---|
| Vault server tag | `--tag-server` (`policy generate`: `--vault-tag`) | `TAILVAULT_TAG_SERVER` | `tag:tailvault` | keyd only accepts unwrap requests from nodes with this tag; `deploy/compose/compose.sidecar.yaml` advertises it |
| keyd tag | `--tag-keyd` (`policy generate`: `--keyd-tag`) | `TAILVAULT_TAG_KEYD` | `tag:tailvault-keyd` | the vault and `backup`/`restore` only talk to a keyd with this tag |
| Capability prefix | `--cap-prefix` | `TAILVAULT_CAP_PREFIX` | `tailvault.local/cap` | the capabilities are `<prefix>/agent` (default `tailvault.local/cap/agent`) and `<prefix>/keyd` (default `tailvault.local/cap/keyd`) |

`--tag-server`, `--tag-keyd` and `--cap-prefix` exist on `tailvault server` and
`tailvault keyd`. Set the **same values on both** and in the tailnet policy. `backup`
and `restore` read the env variables only; so do `recovery regenerate` and every other
command that talks to keyd (they honour `TAILVAULT_TAG_KEYD`). keyd reads its env only
from `/etc/tailvault/keyd.env` (see `deploy/systemd/keyd.env.example`).

Rules (checked at startup, a bad value refuses to start):

- tags look like `tag:<name>`: letters, digits and dashes, starting with a letter;
- the server and keyd tags must differ;
- the capability prefix contains a `/`, has no trailing `/` and no whitespace or quotes.

The vault copies only capabilities under one namespace from Tailscale `WhoIs` into the
caller: `tailvault.local/` with the default prefix, `<prefix>/` with a custom one.
Anything outside it is ignored.

Changing a name is a flag day: update the policy (`tailvault policy generate`, see
[tailnet-policy.md](tailnet-policy.md)) and restart the vault and keyd together.

## Ports and listen addresses

| Setting | Flag | Env | Default | Notes |
|---|---|---|---|---|
| Vault HTTPS (UI, API, MCP, broker) | `tailvault server --listen` | `TAILVAULT_LISTEN` | `:8443` | non-root, so no port below 1024 |
| Plain-HTTP broker (`/b/` only) | `tailvault server --broker-http` | `TAILVAULT_BROKER_HTTP` | `:8080` | `off` disables it |
| keyd | `tailvault keyd --listen` | none | this node's tailnet IPv4 `:8443` | must be a tailnet address; wildcard (`:8443`, `0.0.0.0`) and non-tailnet addresses are refused at start |
| Compose | | `TAILVAULT_LISTEN`, `TAILVAULT_BROKER_HTTP` | as above | `deploy/compose/compose.sidecar.yaml` passes them to `--listen` / `--broker-http` |

A listen address with no host (the defaults `:8443` and `:8080`) binds only the node's own tailnet
IPs, read from tailscaled, and every route on both listeners refuses a request whose source address
is not a Tailscale address (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`). To bind a specific interface,
give the host, for example `--listen 100.64.0.5:8443`; the source check still applies. The test-only
flag `tailvault server --allow-non-tailnet` turns off both the source check and the tailnet-only
default bind. Do not use it in a deployment.

If you change a port, pass the same number to `tailvault policy generate --port`,
`--broker-port` and `--keyd-port` (or export the same `TAILVAULT_LISTEN` /
`TAILVAULT_BROKER_HTTP`) so the policy lets clients reach it.

## Other settings

| Env | Flag | Default | Meaning |
|---|---|---|---|
| `TAILVAULT_DATA` | `server --data` | `/var/lib/tailvault` | server data directory (SQLite lives here) |
| `TAILVAULT_TAILNET_MODE` | `server --tailnet-mode` | `tsnet` | `tsnet` (embedded node) or `sidecar` (external tailscaled). A configured socket with no mode means `sidecar`; an explicit mode always wins |
| `TAILVAULT_TS_SOCKET` | `--ts-socket` | tailscaled's default socket | LocalAPI socket (sidecar). Setting it with no mode implies `sidecar` |
| `TAILVAULT_TS_STATE_DIR` | `server --ts-state-dir` | `<data>/tsnet` | tsnet node state; must persist across restarts |
| `TAILVAULT_TS_AUTHKEY_FILE` | `server --ts-authkey-file` | none | tsnet: file holding the auth key (preferred) |
| `TAILVAULT_TS_AUTHKEY` | none | none | tsnet: auth key inline; only needed on first boot |
| `TAILVAULT_TS_CONTROL_URL` | `server --ts-control-url` | Tailscale's control server | tsnet: control server, e.g. Headscale |
| `TAILVAULT_TS_HOSTNAME` | `server --ts-hostname` | `tailvault` | tsnet: node hostname |
| `TAILVAULT_TS_TAGS` | `server --ts-tags` | none | tsnet: comma-separated tags to request, e.g. `tag:tailvault`. Keep it set for the life of the node; only the auth key is first-join only. If stored node state was started with tags and this is empty, the server exits before contacting the control server. Leave it empty on Headscale, where the key carries the tag ([details](headscale.md#tags), [recovery](guide/operator.md#keep-the-tags-setting-tsnet-mode)) |
| `TAILVAULT_TS_EPHEMERAL` | `server --ts-ephemeral` | off | tsnet: register as an ephemeral node |
| `TAILVAULT_KEYD_URL` | `server --keyd-url` | none | keyd base URL |
| `TAILVAULT_KEYD_PIN` | none | none | SHA-256 SPKI pin of an https keyd |
| `TAILVAULT_OPERATORS` | `server --operators` | none | comma-separated tailnet logins allowed into the console |
| `TAILVAULT_LOG_LEVEL` | none | `info` | `debug`, `info`, `warn`, `error` |
| `TAILVAULT_BACKUP_TARGET` | none | none | scheduled backups taken inside the server: `dir:`, `s3://` or `restic:` target. Off unless set; see [backup](backup.md#scheduled-backups-inside-the-server-tsnet-mode). Invalid combinations stop the server at start |
| `TAILVAULT_BACKUP_EVERY`, `_RETENTION`, `_KEEP` | none | `1h`, `720h`, off | interval (1m or longer), age limit and newest-N limit for the scheduled backups; each needs `TAILVAULT_BACKUP_TARGET` |
| `TAILVAULT_URL` | `--url` (CLI) | enrolled config | vault base URL for the CLI |
| `TAILVAULT_CONFIG` | none | `~/.config/tailvault` | CLI state directory |
| `TAILVAULT_STATE_DIR` | none | `$XDG_STATE_HOME/tailvault`, else `~/.local/state/tailvault` | CLI: where an enrolled agent keeps its private-node state (`agent.json`) |
| `TAILVAULT_KEYSTORE` | none | `file` | CLI: where the agent key lives, `file` or `keychain` (the freedesktop Secret Service, through `secret-tool`) |
| `TAILVAULT_OPERATOR_COOKIE` | `--cookie-file` (operator commands) | none | the console session cookie that operator-only commands (`approve`, `policy`, `audit`, `rewrap-keyd`) send |
| `TAILVAULT_TAILSCALED` | none | none | CLI: the `tailscaled` binary the private node supervises. Default: `tailscaled` found on `PATH` |
| `TAILVAULT_DOWNLOAD_DIR` | none | `/usr/share/tailvault/download` | server: the directory `/download/*` serves the CLI binaries from (the container image fills it). A file over 128 MiB is not served |
| `TAILVAULT_BACKUP_DIR` | none | `$XDG_STATE_HOME/tailvault/import-backups`, else `~/.local/state/tailvault/import-backups` | `tailvault import scan --rewrite`: where copies of the original files are kept. Must be an absolute path outside the scanned tree |
| `TAILVAULT_NTFY_SERVER`, `_TOPIC`, `_TOKEN` | none | none | ntfy approval notifications |
| `TAILVAULT_WEBHOOK_URL`, `_SECRET` | none | none | signed (HMAC-SHA256) webhook approval notifications |
| `TAILVAULT_TELEGRAM_BOT_TOKEN`, `TAILVAULT_TELEGRAM_CHAT_ID` | none | none | Telegram approval notifications |
| `TAILVAULT_SMTP_ADDR`, `_FROM`, `_TO`, `_USER`, `_PASSWORD`, `_TLS` | none | `_TLS=starttls` | email approval notifications; `_TO` is comma separated; `_TLS` is `starttls`, `tls` or `none` |
| `TAILVAULT_AUDIT_SYSLOG_ADDR`, `_PROTO`, `_HOSTNAME` | none | `_PROTO=tcp+tls` | stream the audit log as syslog (RFC 5424); `_PROTO` is `tcp+tls`, `tcp` or `udp` |
| `TAILVAULT_KEYD_TPM_AUTH_FILE` | `keyd --tpm-auth-file` | generated `<data>/kek.tpm.auth` | tpm2 backend: file holding the KEK's TPM authValue, for example a systemd credential |
| `TAILVAULT_KEYD_PASSPHRASE_FILE` | `keyd --passphrase-file` | stdin | age KEK passphrase file |
| `TAILVAULT_ENROLL_TAG` | none | `tag:tailvault-agent` | the one tag whose grant carries only `{"enroll": true}` (one-request agent enrollment). Nodes with this tag may file and poll enrollment requests and nothing else; it is also the only tag the join credential mints. An invalid tag is ignored with a warning. Match it in the tailnet policy ([setup](tailnet-policy.md#agent-enrollment-setup)) |
| `TAILVAULT_ENROLL_TTL` | none | `15m` | how long an enrollment request waits for approval before it expires, from `1m` to `24h` (Go duration, e.g. `30m`). A value outside that range is ignored with a warning. The join key a vault mints for an untagged host always lives 15 minutes |

The Tailscale OAuth client that lets the vault mint join keys for untagged hosts is not an environment
variable or a file. It is set once in the console (Settings → Agent enrollment) with a passkey and stored
sealed in the database; see [Agent enrollment setup](tailnet-policy.md#agent-enrollment-setup).

## Update check

The server checks GitHub for a newer release once a day by default. It is a setting in the console
(Settings → Updates: Off, every 6 hours, daily, weekly), kept in the database, not an environment variable or a flag, so it
needs no restart. Off makes no automatic requests; **Check now** still sends one when pressed (at most one a minute). The
request is one anonymous HTTPS `GET` with the User-Agent `tailvault` and nothing about the installation; GitHub sees the
vault's public IP address. Details: [operator guide](guide/operator.md#10-day-2-operations).

## Not configurable (on purpose)

- The address of the update check (fixed host and path, no redirect to another host) and its 10 second timeout.
- Header names, the `Tailvault` auth scheme and error type URIs are protocol, not deployment.
- The Web UI policy page renders its grant example from the server's effective names and ports
  (`network` in `GET /v1/policy/link-targets`), so it follows `--cap-prefix`, `--tag-server`,
  `--listen` and `--broker-http`. `tailvault policy generate` remains the way to produce the
  whole policy.
- `tailvault policy generate` fails on an unreadable `TAILVAULT_LISTEN` / `TAILVAULT_BROKER_HTTP`
  (for example `:https`) instead of guessing; `--profile` and `--owner` may not contain control
  characters, quotes or backslashes.
- A custom `--cap-prefix` is its own capability namespace (`<prefix>/`); only capabilities under
  it reach the vault. The default prefix keeps the historical `tailvault.local/` namespace.

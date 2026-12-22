# Tailvault adversarial threat model

> Snapshot at `3518d3b`. Several of the hypotheses below have since been fixed; see the [remediation status in REPORT.md](REPORT.md#remediation-status-as-of-9f2a993).

Recon of the **finished** tree at `3518d3bb0adf99354311fc68e172dfcd98257cba` (S29 on `main`). This document is the input for the attack cards (`findings-crypto`, `findings-access-input`, `findings-supply-chain`). It is a **hypothesis list**, not a finding list: nothing here is claimed exploited until a later card produces a PoC.

Example instance named for later work: `https://tailvault.example.ts.net:8443`. **Read-only probing only** against that host. Invasive work belongs on throwaway vaults (the live throwaway-vault script, not shipped in this repo). Agent identity for live checks: `tag:agent-example` via the `tv` wrapper.

## Reviewer independence

The recon ran on a different model family from the one that built the product.

---

## 1. Component diagram

```mermaid
flowchart LR
  subgraph AgentHost["Agent host (tag:agent-*)"]
    Agent[Agent / LLM]
    CLI["tailvault CLI\nEd25519 0600 key"]
    MCPBridge["tailvault mcp\nstdio bridge"]
    Agent --> CLI
    Agent --> MCPBridge
  end

  subgraph Tailnet["WireGuard tailnet"]
    CLI -->|"HTTPS :8443\nHTTP broker :8080"| Vault
    MCPBridge --> Vault
    OpNode["Operator node\n(user-owned, untagged)"] -->|"passkey + cookie"| Vault
    Vault -->|"WhoIs / cert"| LocalAPI["tailscaled LocalAPI\nunix socket"]
    Vault -->|"POST /v1/unwrap"| Keyd["keyd\n(tag:tailvault-keyd)"]
    Keyd --> TPM["TPM2 / age KEK"]
    Keyd --> LocalAPI
  end

  subgraph NodeA["Vault node (Dokploy, tag:tailvault)"]
    Vault["tailvault server\napi + broker + mcp + ui"]
    SQLite[(vault.db WAL\nnamed volume)]
    Vault --> SQLite
  end

  subgraph Upstream["Fixed upstreams"]
    Vault -->|"inject secret, redact"| GH[api.github.com / LLM / …]
    Vault -->|"CREATE ROLE / SSH CA"| PG[Postgres / sshd]
  end

  subgraph OperatorCLI["Operator CLI (same login node)"]
    Import["import file/scan/vaults"]
    Import -->|"cookie + POST /v1/secrets"| Vault
    Hostile[(".env / kdbx / 1pux\nInfisical / op / OpenBao")] --> Import
  end
```

Trust domains (boxes that must not collapse into each other):

1. **Tailnet fabric** — Tailscale coordination + WireGuard. Compromise of a tailnet admin or a stolen auth key mints new nodes.
2. **Vault process** — holds MK in RAM once unsealed; talks to SQLite and upstreams.
3. **keyd process** — holds KEK; never sees secret plaintext; unwraps MK for `tag:tailvault`.
4. **Agent host** — holds only the Ed25519 agent key (and, briefly, lease/`run --secret` material in a child env).
5. **Operator device** — passkeys + `__Host-tailvault_session`; the only human identity.
6. **Upstream APIs / DBs** — receive injected credentials; must not be attacker-chosen.
7. **Import sources** — hostile files and third-party vaults parsed on the operator host.
8. **Dokploy / Docker socket** — spec §4: whoever has this can `exec` the vault. Out of product scope, in deploy scope.

---

## 2. Assets

| ID | Asset | Where it lives | If stolen |
|---|---|---|---|
| A1 | Secret plaintext (API keys, passwords, tokens) | AES-256-GCM envelopes in SQLite; briefly in vault RAM; broker inject buffer; `run` child env; operator `reveal` | Direct credential abuse |
| A2 | Master key (MK, 256-bit) | Vault RAM after unseal; wrapped in DB by keyd KEK and by age recovery | Decrypts every DEK / secret / backup |
| A3 | KEK (256-bit) | keyd RAM; TPM2 sealed blob or age-passphrase file (`0400`) | Unwraps MK_wrapped_keyd |
| A4 | Recovery kit (`AGE-SECRET-KEY-1…`) | Shown once at init; operator offline store | Break-glass unseal without keyd (`crypto/recovery.go:14`) |
| A5 | Per-secret DEKs | Wrapped under MK in `secret_versions` | Decrypt one version if MK known (useless alone) |
| A6 | Agent Ed25519 private key | `~/.config/tailvault/agent.key` 0600 or OS keychain | Sign as that agent from the **same node** (token still node-bound) |
| A7 | Agent session token | CLI `session.json` 0600; SHA-256 in DB | Useless without A6 **and** same node (`authn/agent.go:7`) |
| A8 | Operator session cookie `__Host-tailvault_session` | Browser; `TAILVAULT_OPERATOR_COOKIE` / `--cookie-file` for CLI | Operator API if replayed from the **bound node** |
| A9 | Passkey credentials | Authenticator / virtual authenticator | Login as operator from an operator node |
| A10 | SSH CA private key / Postgres admin secret | Vault envelopes, kinds `ssh_ca` / `db_admin` | Mint certs / roles |
| A11 | Forward-proxy MITM CA key | Sealed in store when fwdproxy enabled | Intercept agent HTTPS |
| A12 | Audit hash-chain key | HKDF-SHA256(MK, `tailvault/audit/v1`) | Forge checkpoints |
| A13 | Policy document | SQLite, compiled in-process | Widen allow/approve/rate |
| A14 | Tailscale node identity / tags / grants | Coordination server + LocalAPI | WhoIs lies if the node is yours |
| A15 | LocalAPI unix socket | `/var/run/tailscale/tailscaled.sock` | WhoIs, certs (`TS_PERMIT_CERT_UID`) |
| A16 | SQLite file + WAL + backups (`.tvbk`, restic) | Named volume / backup target | Ciphertext; still needs MK |
| A17 | Importer source credentials | `--password-file` 0600, env, stdin, `op` session | Drain Bitwarden/1P/Vault/Infisical |
| A18 | `llms.txt` / OpenAPI | Unauthenticated on tailnet | Recon of every route and tool |
| A19 | Secret fingerprints | HMAC of values (`tailvault/secret-fingerprint/v1`) | Oracle if HMAC key or unsalted scan hashes leak |

---

## 3. Actors

| Actor | Network position | What they can already do |
|---|---|---|
| Anonymous (off-tailnet) | Internet / LAN | Nothing if compose publishes no ports. Residual: Dokploy mis-domain, userspace bind `0.0.0.0`. |
| Any tailnet node | CGNAT `100.64/10` or `fd7a:115c:a1e0::/48` | TCP to `:8443`/`:8080` if ACL allows. Hit public routes: `/llms.txt`, `/openapi.json`, `/ui/`, `/v1/system/status`, `/v1/system/unseal`, passkey begins, enroll (then grant check). |
| Granted but unenrolled agent | `tag:agent-*` + `tailvault.local/cap/agent` | `POST /v1/enroll`, then wait for approval (or `enrollment: auto`). |
| Enrolled agent | Same + approved key + session | Broker `/b/`, MCP, leases, agent secret writes, **`/v1/agent/secret-env`**. Prompt-injected LLM is this actor. |
| Other agent / other profile | Different tag or profile | Must not read or use another profile’s services, leases, or `use` paths. |
| Operator (human) | User-owned node, login in `TAILVAULT_OPERATORS` | UI + step-up: reveal, policy, approve, import, recovery. Cookie is node-bound. |
| Local attacker on vault host | Same netns as server | Game over (spec §1). Also: LocalAPI socket, sqlite volume, `/tmp`. |
| Local attacker on agent host | Reads `agent.key`, `session.json`, child env, rewritten `.env` backups | Impersonate that agent from that node; steal `run` material. |
| Local attacker on operator host | Cookie file, import password files, sshfs mounts | Operator actions; drain source vaults. |
| Malicious / compromised dependency | Build + runtime | Crypto, YAML, SQLite, MCP SDK, `go-webauthn`, `tailscale.com`, restic, `op`. |
| Network MITM | Off-WireGuard | Should see only TS noise. On-tailnet: plaintext HTTP broker `:8080` and default keyd HTTP. |
| Tailnet admin / stolen TS auth key | Coordination | Mint `tag:tailvault` or agent tags unless tailnet lock. |
| Dokploy / Docker-socket holder | Host | `exec` vault, dump MK. Accepted residual (spec §4). |
| Upstream | Broker target | Sees injected secret; can echo it (redaction is the control). |

There is **no multi-tenant org model** (spec non-goal). “Other tenant” = another profile, another agent, or another human login on the same vault.

---

## 4. Entry-point inventory

Every row is a real code reference at `3518d3b`. Auth classes: **public** = tailnet reachability only; **agent** = token + Ed25519 signature + WhoIs; **operator** = passkey cookie + operator node; **either**; **keyd-cap** = `tag:tailvault` + `tailvault.local/cap/keyd`.

### 4.1 HTTPS server (`:8443`, `internal/api/api.go`)

| Method / path | Auth | Handler |
|---|---|---|
| `GET /llms.txt` | public | `api.go:200` `getLLMS` |
| `GET /openapi.json` | public | `api.go:201` `getOpenAPI` |
| `GET /v1/system/status` | public, sealed-exempt | `unseal/http.go:17,65` |
| `POST /v1/system/unseal` | public, sealed-exempt, per-peer rate limit | `unseal/http.go:18,66,132` |
| `POST /v1/enroll` | public then WhoIs grant | `api.go:207` → `api/agent.go:16` → `authn/agent.go:151` |
| `POST /v1/auth/session` | public then WhoIs + signed challenge | `api.go:208` → `api/agent.go:35` |
| `POST /v1/auth/passkey/register/begin\|finish` | operator-node WhoIs | `authn/human/http.go:13-14` |
| `POST /v1/auth/passkey/login/begin\|finish` | operator-node WhoIs | `human/http.go:15-16` |
| `POST /v1/auth/passkey/stepup/begin\|finish` | operator session | `human/http.go:17-18` |
| `POST /v1/auth/logout` | cookie | `human/http.go:19` |
| `GET /v1/whoami` | either | `api.go:216` |
| `GET /v1/services` | either | `api.go:217` |
| `GET /v1/approvals`, `GET /v1/approvals/{id}` | either | `api.go:218-219` |
| `GET /v1/leases`, `DELETE /v1/leases/{id}` | either | `api.go:220-221` |
| `GET /v1/agent/secrets` | agent | `api.go:224` `secrets_agent.go:93` |
| `POST /v1/agent/secrets` | agent | `api.go:225` `secrets_agent.go:30` |
| `POST /v1/agent/secrets/{rest...}` (suffix `/versions`) | agent | `api.go:226` `secrets_agent.go:64` |
| `POST /v1/agent/secret-env` | agent | **plaintext out** `api.go:227` `secrets_agent.go:112` `secretwrite.go:916` |
| `POST /v1/approvals` | agent | `api.go:228` |
| `POST /v1/leases` | agent | `api.go:229` |
| `POST /v1/approvals/{id}/decide` | operator | `api.go:232` |
| `GET /v1/agents` | operator | `api.go:233` `admin.go:24` |
| `POST /v1/agents/{id}/approve\|revoke` | operator (+ step-up on approve) | `api.go:234-235` |
| `GET\|PUT /v1/policy`, `POST /v1/policy/diff` | operator / step-up on PUT | `api.go:236-238` |
| `GET /v1/audit`, `POST /v1/audit/verify` | operator | `api.go:239-240` |
| `GET\|POST /v1/secrets`, `GET\|DELETE /v1/secrets/{id}` | operator | `api.go:241-244` |
| `POST /v1/secrets/{id}/versions\|rollback\|reveal` | operator; **reveal is step-up** | `api.go:245-248` `admin.go:647` |
| `GET /v1/secrets/{id}/versions` | operator | `api.go:246` |
| `POST /v1/imports/check`, `POST /v1/imports/events` | operator | `api.go:249-250` |
| `PUT\|DELETE /v1/services/{name}` | operator | `api.go:251-252` |
| `/b/{service}/…` | agent | `api.go:256` `broker/broker.go:117` |
| `/mcp` | agent | `api.go:259` `mcp/mcp.go:109` |
| `GET /ui`, `GET /ui/*` | public static (API still authed) | `ui/ui.go:36-39` |
| sealed gate | all except `/v1/system/*` and `/ui/` | `unseal/http.go:23,29` |

Operator state-changing requests also require same-origin (`api.go:304-357`: `Sec-Fetch-Site`, `Origin`).

### 4.2 Plain HTTP broker (`:8080`)

| Path | Auth | Ref |
|---|---|---|
| `/b/` only | agent (same as HTTPS) | `api.go:157-169` `BrokerHandler`; `broker/serve.go:15,39`; default `contract/names.go:36` |

WireGuard is the only confidentiality for this listener. UI/API are not served here.

### 4.3 keyd (`tailvault keyd --listen`, often `:8443` on node B)

| Path | Auth | Ref |
|---|---|---|
| `GET /v1/health` | keyd-cap (`tag:tailvault` + cap) | `keyd/server.go:88` |
| `POST /v1/wrap` | keyd-cap | `keyd/server.go:89` |
| `POST /v1/unwrap` | keyd-cap **and** `{unwrap:true}`; 10/min per node | `keyd/server.go:90,149` `keyd/ratelimit.go:8` |
| `POST /v1/checkpoint` | keyd-cap | `keyd/server.go:91` |

Default is **plain HTTP** unless `--tls-cert` (`keyd/run.go:177`). Identity is WhoIs on `RemoteAddr` (`keyd/server.go:124-158`).

### 4.4 Optional forward proxy (`:8081`)

| Path | Auth | Ref |
|---|---|---|
| HTTP CONNECT + MITM leaf | `AuthenticateProxy` — **session token, no request signature** | `broker/fwdproxy/proxy.go:34,100,121` `authn/agent.go:475` |

Off by default (`ErrDisabled`). Enabling distributes a CA to agent hosts (A11).

### 4.5 MCP tools (over `/mcp` or `tailvault mcp` stdio)

Registered in `mcp/tools.go:24` and `mcp/secrets.go:16`:

`whoami`, `list_services`, `describe_service`, `http_request`, `request_approval`, `check_approval`, `create_lease`, `revoke_lease`, `create_secret`, `rotate_secret`, `list_my_secrets`.

`http_request` is the broker (`mcp.go:11-12`). `create_secret` **accepts a `value` field that enters model context** (`secrets.go:49`). No MCP tool is supposed to return a secret; leases return metadata only (`mcp.go:18-20`). Cross-site `Sec-Fetch-Site` is refused (`mcp.go:110`).

### 4.6 CLI (`cmd/tailvault/main.go`)

| Command | Slice | Ref | Notes |
|---|---|---|---|
| `server` | S14 | `main.go:70` `internal/api/run.go` | `--listen`, `--broker-http` |
| `keyd`, `keyd init`, `keyd rotate` | S3 | `main.go:72-76` `keyd/run.go` | TPM device, passphrase file |
| `enroll` | S16 | `main.go:78` | Writes 0600 `agent.key` (`cli/config.go:34,214`) |
| `whoami`, `services`, `curl` | S16 | `main.go:80-83` | Signed HTTP to vault |
| `run` | S16/S26 | `main.go:84` `cli/lease.go:260` | Child env; `--lease` and `--secret` |
| `secret create\|rotate\|list` | S26 | `main.go:86-91` | `--from-stdin`, `--from-file`, `--generate` |
| `lease`, `lease list\|revoke` | S16 | `main.go:93-97` | `--reveal` needs `allow_reveal` |
| `approve` | S16 | `main.go:99` | Operator cookie |
| `policy apply\|diff` | S16 | `main.go:101-105` | YAML file input |
| `audit tail\|verify` | S16 | `main.go:107-111` | |
| `rotate mk` | S1 | `main.go:113-115` | |
| `restore`, `backup` | S20 | `main.go:116-117` | DB path, S3/restic/dir, `--keyd`, `--kit-file` |
| `recovery verify\|regenerate` | S20 | `main.go:118-122` | Kit file |
| `import file\|scan` | S27 | `main.go:130-131` | Hostile files; `--rewrite` |
| `import infisical\|bitwarden\|1password\|vault\|keepass\|doppler` | S21/S28 | `main.go:132-137` | Network + files + subprocess |
| `mcp` | S16b | `main.go:138` | stdio → signed `/mcp` |
| `skill install` | S16 | `main.go:140` | Writes SKILL.md |
| `version` | | `main.go:144` | |

Global: `--json` (`main.go:167`). Process ctx is `signal.NotifyContext` (`main.go:152`) — lease cleanup on SIGINT is a known residual (review skill).

### 4.7 Environment variables

| Var | Ref | Role |
|---|---|---|
| `TAILVAULT_DATA` | `contract/names.go:41` | SQLite dir |
| `TAILVAULT_TS_SOCKET` | `names.go:42` | LocalAPI socket |
| `TAILVAULT_KEYD_URL` | `names.go:43` | keyd base URL (compose uses tailnet **IP**) |
| `TAILVAULT_OPERATORS` | `names.go:44` | Operator logins |
| `TAILVAULT_URL` | `names.go:45` | CLI vault URL |
| `TAILVAULT_CONFIG` | `names.go:46` | CLI config dir |
| `TAILVAULT_LOG_LEVEL` | `names.go:47` | slog |
| `TAILVAULT_OPERATOR_COOKIE` | `cli/config.go:42` | Operator cookie for CLI/import |
| `TAILVAULT_KEYSTORE` | `cli/config.go:39` | `file` \| `keychain` |
| `TAILVAULT_KEYD_PASSPHRASE_FILE` | `keyd/run.go:27` | age KEK passphrase |
| `TAILVAULT_FWDPROXY_ADDR` | `fwdproxy/proxy.go:34` | Proxy listen |
| `TAILVAULT_BACKUP_DIR` | `importer/rewrite.go:172` | Scan rewrite backups |
| `TAILVAULT_IMAGE` | `deploy/compose.yaml:44` | Digest-pinned image |
| `TS_AUTHKEY`, `TS_USERSPACE`, `TS_PERMIT_CERT_UID`, `TS_SOCKET` | `compose.yaml:17-26` | Sidecar; kernel mode required |
| `RESTIC_*`, `AWS_*`, `B2_*`, `AZURE_*`, `GOOGLE_*`, `OS_*`, `ST_*`, `RCLONE_*`, proxy vars | `backup/restic.go` (`resticEnvAllowed`) | Backup target secrets; the only variables the restic child receives (`TAILVAULT_*`/`TS_*` never; list in `deploy/RUNBOOK.md`) |
| Importer source env | `importer/cmd_source.go:19` | Infisical/Bitwarden/Vault/Doppler tokens — **not argv** |

### 4.8 Files, IPC, subprocesses

| Surface | Ref |
|---|---|
| SQLite `vault.db` (+ WAL/SHM) | `store/`, compose volume `tailvault-data` |
| Agent `agent.key`, `session.json`, `config.json` | `cli/config.go:33-35` mode 0600 |
| `--password-file` / `--token-file` / `--cookie-file` / `--kit-file` / `--from-file` | importer + CLI; password files must be 0600 |
| `.env`, JSON, YAML, compose, k8s Secret, tfvars | `importer/files.go:24-41` (`maxNodes=50000`) |
| Directory scan | `importer/scan.go:20-23` (1 MiB/file, depth 40, 200k files) |
| Bitwarden JSON / encrypted export | `importer/bitwarden/` |
| 1Password `.1pux` + live `op` | `importer/onepassword/op.go:67` `exec.CommandContext` |
| KeePass `.kdbx` + keyfile | `importer/keepass/kdbx.go` |
| HashiCorp/OpenBao HTTP | `importer/hashivault/vault.go` |
| Infisical HTTP | `importer/infisical/` |
| Doppler HTTP | `importer/doppler/` |
| `--rewrite` backups | `importer/rewrite.go` (must not land next to gitignored `.env`) |
| Policy YAML | `policy/`, `api/policy.schema.json` |
| LocalAPI unix socket | `identity/identity.go:60` `keyd/whois.go:20` |
| TPM `/dev/tpmrm0` or swtpm socket | `keyd/tpm.go`, `--tpm-device` |
| `secret-tool` keychain | `cli/config.go:37-39` |
| `restic` binary | `backup/restic.go` — allow-listed env, repo via `RESTIC_REPOSITORY` (SUPPLY-8) |
| Child process for `run` | `cli/lease.go:260` temp dir 0700, files 0600 |
| Postgres admin connection | `lease/pg/pg.go:187` `CREATE ROLE` string |
| SSH CA signing | `lease/sshca/sshca.go:223` `force-command` |
| Embedded UI `internal/ui/dist` | `ui/ui.go:15` CSP at `:23` |

### 4.9 Deploy / supply chain

| Surface | Ref |
|---|---|
| Dockerfile distroless nonroot 65532 | `Dockerfile:21-33` `EXPOSE 8443 8080` |
| Compose kernel sidecar, no published ports | `deploy/compose.yaml:1-67` |
| GitHub Actions `make ci` | `.github/workflows/ci.yml` (unpinned `checkout@v4`, `setup-go@v5`) |
| Go module | `go.mod` (direct: age, go-webauthn, go-tpm, pgx, MCP SDK, goose, jsonschema, yaml.v3, x/crypto, modernc sqlite, tailscale.com, qr) |
| UI npm | `ui/package.json` / lockfile |

---

## 5. Data flows (secrets)

```text
CREATE
  operator UI/CLI  --(step-up)--> POST /v1/secrets
  agent            --(policy secrets.create)--> POST /v1/agent/secrets
                   generate preferred; value never returned
  import CLI       --(operator cookie)--> POST /v1/secrets + /v1/imports/events
                   source parsed on operator host first (cmd_source.go:67)

SEAL
  Keyring.Seal(AAD=secret_id‖version‖kind‖created_at, pt)
    fresh DEK, AES-256-GCM, random 96-bit nonce
    DEK wrapped under MK (crypto/keyring.go:135)
  MK loaded at boot via keyd Unwrap or recovery kit (unseal/)

STORE
  SQLite secret_versions.ciphertext + wrapped DEK (store/)

RETRIEVE / USE
  broker: Open DEK, inject header/query, strip inbound creds, forward via egress,
          redact secret (+ base64) from response (broker/broker.go)
  lease:  Open admin/CA secret, mint ephemeral PG role or SSH cert or static value,
          deliver only into `tailvault run` child env (cli/lease.go)
  reveal: operator step-up POST /v1/secrets/{id}/reveal
  agent:  POST /v1/agent/secret-env ONLY if origin=agent AND current version
          CreatedBy agt_* AND policy `use` (secretwrite.go:910-968)

SHARE
  not a product feature. Sharing = broker to a fixed upstream, or a lease to a child.

DELETE / ROTATE
  DELETE /v1/secrets/{id} (operator)
  rotate = new version; old kept RollbackWindow 30d (secretwrite.go:50)
  MK rotate rewraps DEKs; keyd rotate rewraps MK
```

---

## 6. STRIDE by component

Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege.

### 6.1 Identity / WhoIs (`internal/identity`)

| | Hypothesis |
|---|---|
| S | Userspace sidecar makes `RemoteAddr` 127.0.0.1 → `ErrNotTailnetAddr` (fail closed, `:42`) **or** a local process WhoIs’s as the vault node. Header spoof (`Tailscale-User-*`) is explicitly untrusted (`identity.go:6-8`). |
| T | CapMap JSON from coordination; malformed caps dropped (`:128`). |
| R | WhoIs failures become generic problems; little audit of denied peers. |
| I | Status / node names in errors. |
| D | LocalAPI latency or denial → every request fails closed (availability). |
| E | A tagged node with **any** `tailvault.local/*` cap passes Resolve (`:102`); finer checks are later. Grant `{profiles:[…]}` mismatch is authn’s job. |

### 6.2 Agent authn (`internal/authn/agent.go`)

| | Hypothesis |
|---|---|
| S | Stolen token without key/node should fail (`:7-21`, `:411`). **Fwdproxy skips signatures** (`:475`). Enrollment auto-approve for CI tags. |
| T | Body hashed then restored (`:443`); mux path vs `RequestURI` mismatch could desync signature vs policy path. |
| R | `session.create` audited (`:403`); failed signatures may be thin. |
| I | Token stored as SHA-256 only (`:111`). |
| D | Nonce cache full → `rate_limited` (`:54-56`, 200k). `MaxPendingPerNode=10` (`:47`). Max body 10 MiB (`:46`). |
| E | Profile taken from agent row, not re-derived from live grant on every request — grant removed in tailnet ACL vs still-active agent. |

### 6.3 Human / passkey (`internal/authn/human`)

| | Hypothesis |
|---|---|
| S | Cookie replay from another node refused (`session.go:90`). `CookieInsecure` is tests-only (`human.go:65`) but a mis-wire drops `Secure`. |
| T | WebAuthn sign-count / origin / RP ID. |
| R | Logout deletes session hash (`session.go:55`). |
| I | `__Host-` cookie (`contract/wire.go:22`). Login/register begins are unauthenticated except operator-node WhoIs. |
| D | Unseal and login not globally lockable by one peer (`unseal/http.go:80`). |
| E | Step-up window; routes that should step-up but only call `operator()`. Import uses cookie from env — XSS/CSRF on operator node. |

### 6.4 API mux (`internal/api`)

| | Hypothesis |
|---|---|
| S | `either()` prefers cookie if no `Authorization` (`api.go:339`). Agent on operator route must 403 (tested). |
| T | `{rest...}` path confusion on agent rotate (`secrets_agent.go:70`). |
| R | Panic recovery logs path not body (`api.go:181`). |
| I | `GET /llms.txt` and OpenAPI are a free map. Reveal and secret-env are the plaintext vents. |
| D | Sealed gate; missing per-route body limits on some admin JSON. |
| E | Policy apply races engine vs store (historical S14); `policyMu` (`api.go:103`). |

### 6.5 Broker + egress (`internal/broker`, `internal/egress`)

| | Hypothesis |
|---|---|
| S | Inbound creds stripped (`broker.go:87-109`); underscore header variants (`X_Forwarded_For`) are a known residual class. |
| T | Path is `EscapedPath` (`:157`); encoding tricks vs policy glob vs upstream. |
| R | One audit event per call (`broker.go` header comment). |
| I | Redaction of injected secret + base64; misses Python `quote()`, mixed-case `%xx`, `/+=` AWS keys, `Range` 206 slices (drop list includes `Range` at `:90`). SSE streaming. |
| D | Response size / 60s timeout (spec §6). |
| E | **Confused deputy**: policy-allowed path + fixed upstream still lets an agent use the **vault’s** credential. SSRF: DNS pin, blocked RFC1918/CGNAT/metadata unless `internal` (`egress/guard.go:159,374`). Redirects. |

### 6.6 MCP (`internal/mcp`)

| | Hypothesis |
|---|---|
| S | Per-request auth; `ContextAgents` trusts context Caller only (`mcp.go:76`). Tool `http_request` rebuilds requests with `RemoteAddr = caller.Addr:0` (`tools.go:152`). |
| T | Stateless Streamable HTTP (`mcp.go:102`). |
| R | Relies on broker/API audit. |
| I | `create_secret.value` in transcripts (`secrets.go:49`). Body truncated 64 KiB (`mcp.go:42`). |
| D | `maxRequestBody` 1 MiB (`mcp.go:45`). |
| E | Prompt-injected agent = fully authed agent. Policy is the only brake. |

### 6.7 Crypto / unseal / keyd

| | Hypothesis |
|---|---|
| S | keyd unwrap only for `tag:tailvault` + unwrap grant (`keyd/server.go:142-156`). Recovery kit **is** MK for anyone who can POST `/v1/system/unseal`. |
| T | AAD on wrap (`wrapAAD` `:23`) and secret AAD (`keyring.go:135`). Checkpoint seq forks (`POST /v1/checkpoint`): since SEC-8 checkpoints must be signed by the pinned audit key and come from the pinned wrapping node, and the vault never pushes a checkpoint for a chain that lacks keyd's witnessed head. Envelope version rollback. |
| R | keyd logs action+node, never bodies (`server.go:107`). |
| I | MK in RAM; mlock (`keyring.go:40`). No guaranteed zeroization vs GC. |
| D | Unwrap 10/min/node (`ratelimit.go:8`) — per-node, not global. Break-glass 5/min/peer (`unseal/http.go:84`). |
| E | Compromised vault node can unwrap at will (it is the intended caller). keyd compromise ≠ secret plaintext (spec), but KEK + stolen DB = game over. |

### 6.8 Store / audit / backup

| | Hypothesis |
|---|---|
| S | sqlc queries; PG **role DDL is fmt.Sprintf** with sanitized idents + hex password (`lease/pg/pg.go:185-188`). |
| T | Audit chain `Append`/`Verify` (`audit/audit.go:134,361`); checkpoint signed with HKDF(MK). SQLite file swap/truncate. |
| R | Broken chain is detectable; unsigned rows before first checkpoint. Since SEC-8 `Verify` also compares the chain with keyd's witnessed head, so deleting the tail and the local checkpoint rows is detected. keyd's pin is trust-on-first-use. |
| I | Fingerprints in metadata; scan fingerprints must not be unsalted oracles (`scan.go:36`). Backup `.tvbk` still ciphertext. `restic` child gets an allow-listed env, never `TAILVAULT_*`/`TS_*`, and the repo goes via `RESTIC_REPOSITORY`, not argv (`restic.go`, SUPPLY-8). |
| D | Single-writer SQLite; WAL on read-only rootfs needs `/data` rw for backup service. |
| E | Restore with attacker snapshot if they have kit or keyd. |

### 6.9 Leases (`internal/lease`, `cli/lease.go`)

| | Hypothesis |
|---|---|
| S | Static lease reveal / MCP must not return values. |
| T | SSH `force-command` / `source-address` (`sshca.go:223`). Host/Port overrides vs `Lease.Target`. |
| R | Revoke/reap audit. |
| I | Child env `PGPASSWORD`; temp files 0600 (`lease.go:246-260`). SIGINT cancels ctx before revoke. |
| D | Reap lock across network I/O (historical). |
| E | `CREATE ROLE … IN ROLE spec.Role` — `spec.Role` must stay an ident, never SQL. |

### 6.10 Agent secret writes (`internal/secretwrite`)

| | Hypothesis |
|---|---|
| S | `use` must not release operator/imported secrets (`:955-968`). Operator-rotated versions of agent secrets blocked (`CreatedBy` prefix). |
| T | Create vs rotate kind allow-list; approval fingerprint binding; concurrent create orphans. |
| R | Audit before usable (`secretwrite.go:15`) and before Env opens (`:914`). |
| I | Env JSON is the intentional plaintext channel (`secrets_agent.go:134`). Fingerprint HMAC. |
| D | `MaxValueBytes` 64 KiB (`:44`); write rate in policy. |
| E | Wide `secrets.create`/`use` globs turn a prompt-injected agent into a vault of its own namespace **and** a reader of those values via `run --secret`. |

### 6.11 Importers (`internal/importer`)

| | Hypothesis |
|---|---|
| S | Operator cookie required; must run on operator node (cookie node-bound). |
| T | YAML aliases, compose `env_file`, zip/1pux slip, KDBX HMAC-before-decrypt (`keepass/kdbx.go:7-11`). |
| R | `/v1/imports/events` audit origin is a label, never a credential (`cmd_source.go:51`). |
| I | Password files 0600; rewrite backups; live Infisical `expandSecretReferences` / `secretValueHidden`. |
| D | `maxNodes`, scan caps, KDBX XML linearization, `op` `WaitDelay`. |
| E | Hostile file → unexpected paths written into the vault; `--rewrite` destroying host files. |

### 6.12 UI (`internal/ui`, `ui/`)

| | Hypothesis |
|---|---|
| S | Static files; API cookie SameSite=Strict. |
| T | CSP forbids external script (`ui.go:23`); `unsafe-inline` styles. |
| I | SPA talks to `/v1/*` on same origin. |
| E | XSS in YAML editor / audit viewer would get the cookie on the operator node. |

### 6.13 Deploy / supply chain

| | Hypothesis |
|---|---|
| S | Unsigned `tailvault` binary; image digest pins in compose. CI actions unpinned by commit SHA (`ci.yml:10-16`). |
| T | `go.mod` / npm lockfile; typosquats. |
| I | `TS_AUTHKEY` in Dokploy env; journald argv leaks (sudo). |
| D | Distroless nonroot, `cap_drop: ALL`, read-only root (`compose.yaml:59-66`). |
| E | Docker socket; `TS_USERSPACE=true` breaks WhoIs; missing `TS_PERMIT_CERT_UID` breaks certs not auth. |

---

## 7. Highest-risk areas (ranked) — top 10 hypotheses

These are the attack-task priorities. Each is a **hypothesis** with a short rationale pointing at code.

1. **Broker confused-deputy + injection/redaction gaps** (`internal/broker/broker.go:117`, `egress/guard.go:374`)  
   The broker is the product: it attaches a real credential to attacker-influenced method/path/query/body inside a policy glob. Residual classes already seen in review: underscore identity headers, encoding of secrets in URLs, SSE, host/redirect pinning. Highest blast radius (GitHub PATs, LLM keys).

2. **`POST /v1/agent/secret-env` plaintext release** (`api.go:227`, `secretwrite.go:916`)  
   The single agent API that returns values. Policy `use` + origin/version checks are the only fence. A prompt-injected agent that can `create` and `use` the same glob exfiltrates generated secrets. MCP cannot call this, but `tailvault run --secret` / raw HTTP can.

3. **WhoIs source-address binding** (`identity/identity.go:6-11,79-82`, compose `TS_USERSPACE=false`)  
   Every authn decision starts at `RemoteAddr`. Userspace, a shared netns local process, fwdproxy, or MCP’s rewritten `:0` port are the ways to become “the vault node” or an enrolled agent. If this breaks, the rest of the design is theatre.

4. **Unauthenticated break-glass unseal** (`unseal/http.go:15-23,75-153`)  
   `POST /v1/system/unseal` is sealed-exempt and runs **before** authentication. The kit is MK. Theft of the printed kit + any tailnet ACL path to `:8443` decrypts the vault. Rate limit is per peer, not a secret.

5. **keyd wrap/unwrap + HTTP-on-tailnet** (`keyd/server.go:88-91,124`, `run.go:177`)  
   A node that can spoof or obtain `tag:tailvault` + unwrap grant gets MK. Checkpoints, wrap AAD, and per-node 10/min limits are the other crypto-plane bugs to poke. Default no TLS.

6. **Hostile importers** (`importer/files.go:41`, `scan.go:20`, `keepass/kdbx.go`, `onepassword/op.go:67`, `cmd_source.go`)  
   Parser DoS, zip/YAML alias, live-API SSRF/redirects, `op` process groups, 0600 cookie/password files, `--rewrite` backups. Runs with operator privilege and writes real secrets.

7. **Lease minting (PG DDL, SSH CA, static)** (`lease/pg/pg.go:187`, `lease/sshca/sshca.go:223`, `cli/lease.go:260`)  
   String-built SQL, admin DEK in RAM, cert constraints, child env after Ctrl-C, `--reveal`. This is the other raw-secret exception besides secret-env.

8. **Operator cookie + step-up coverage** (`human/session.go:14-92`, `api.go:304-337`, `cli/config.go:42`)  
   Node-bound cookie is strong; CLI/env copies, import from the wrong host, missing step-up on a mutating route, and UI XSS are the ways to become the operator.

9. **MCP as fully-powered agent** (`mcp/mcp.go:109`, `tools.go:42` `http_request`, `secrets.go:45` `value`)  
   Same policy as CLI, plus a model that will follow tool descriptions in `llms.txt`. Token-passthrough, context leakage of `value`, and `http_request` chaining with approvals.

10. **Forward-proxy mode + unsigned proxy auth** (`fwdproxy/proxy.go:1-8,34`, `authn/agent.go:475`)  
    Off by default, but when on: MITM CA on agent hosts and **no** `Tailvault-Signature`. Stolen session token from that host may be enough. Attack this if enabled on the live vault; otherwise treat as latent.

**Supply-chain / deploy** is not in the top 10 product-logic list but is the entire scope of the supply-chain review: unpinned GitHub actions (`ci.yml`), `go.mod` (jwt, oauth2, sqlite, yaml, go-webauthn, tailscale.com), npm UI, image digest drift, `TS_AUTHKEY`, Docker socket.

---

## 8. Mapping to downstream attack cards

| Card | Use this document |
|---|---|
| Crypto review | §§2 A2–A5 A12, §6.7–6.8, hypotheses 4–5, 7 (CA), 2 (Env Open) |
| Authn/input review | §§3–4, §6.1–6.6, 6.10–6.12, hypotheses 1–3, 6, 8–10 |
| Supply-chain/deploy review | §4.9, §6.13, compose/Dockerfile/ci.yml/go.mod |
| Live target | Header of this file. Read-only on production. Throwaway vaults for PoCs. |

## 9. Explicit non-goals / accepted residuals (spec §1)

- Vault-host root / Dokploy docker socket = game over.
- Prompt-injected agent **misusing allowed** broker methods (e.g. deleting a permitted GitHub path) is accepted if policy allows it.
- No public internet listener by design; ACLs are Tailscale’s job.
- No multi-tenant isolation beyond profiles.

## 10. Recon method

Read-only inspection of `README.md`, `docs/SPEC.md` §1–6, `go.mod`, `cmd/tailvault/main.go`, `internal/api/api.go` routes, authn, identity, broker, egress, mcp, crypto, keyd, unseal, secretwrite, importer, lease, backup, ui, deploy, `.github/workflows/ci.yml`. No product code was modified. No live destructive probing was performed in this recon.

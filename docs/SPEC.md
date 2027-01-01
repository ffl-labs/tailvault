# Tailvault: A Build-Ready Spec for a Tailscale-Native, Broker-First Secrets Vault for AI Agents

> **Design document, written for its first deployment (a Docker platform on a hypervisor, keyd in a vTPM
> VM, backups to a backup server).** Those references are one example. For deploying Tailvault on your
> own infrastructure, with the options and trade-offs, read [deploy.md](deploy.md); the platform-specific
> material is in [examples/](examples/dokploy.md).

Build it. Make it a single Go binary that runs as a credential broker on your tailnet. Agents get no bearer secret at all. Each agent proves who it is with two things: its Tailscale node identity, looked up with WhoIs, and a per-agent key held on its own host. The vault adds credentials to outbound HTTP calls itself. It hands out raw values only as short-lived database or SSH credentials, and only to tools that need them. The broker pattern is now standard across the industry: Infisical, OneCLI, Tailscale Aperture, Fly.io's Tokenizer and HashiCorp all converged on it in 2026. What none of them offers in a lightweight, self-hosted package is Tailscale-identity agent authentication combined with raw DB/SSH leases and a passkey-gated UI. That gap is the reason to build. The scope is about two to three weeks of parallel agent work.

## TL;DR

- **Infisical is overhead for you.** It is a large multi-product platform: Node backend, required Postgres and Redis, PKI, PAM, KMS, syncs, and three generations of agent products. You use a small part of it. Its own agent strategy has moved to credential brokering, which confirms the core design choice of this spec. Your agents still hold Universal Auth client secrets to reach it, and that is the "secret zero" problem this spec removes.
- **Tailvault's design:**
  - One Go binary (`tailvault server`) plus a tiny `tailvault keyd` on a second Proxmox node.
  - SQLite storage and AES-256-GCM envelope encryption. The master key is unwrapped at boot by keyd, with an offline recovery kit as backup.
  - Agent identity comes from Tailscale WhoIs, tags and app-capability grants, plus an Ed25519 proof-of-possession key per agent. Humans use passkeys.
  - A base-URL gateway broker, an MCP server, a `--json` CLI and a React UI.
  - Deployed as a Dokploy compose stack with a kernel-mode Tailscale sidecar and no Dokploy domain.
- **Build or adopt:** if you want zero build, Infisical's open-source Agent Vault (Go, 2.5k stars on GitHub, though its README now says it "is no longer the recommended way to run Agent Vault for any use case") on a separate node behind Tailscale covers maybe 70% of the need. The rest of this report is a sliced spec of 23 parallel build units with interface contracts and acceptance tests.

---

## Key Findings

### 1. How Infisical works today, and what you don't need

**Architecture.** Infisical self-hosting needs PostgreSQL and Redis. The docs say "PostgreSQL is the only database supported by Infisical" and that Infisical "has been extensively tested with PostgreSQL version 16" (14+ recommended). Redis is a "required, persistent datastore"; an instance "refuses to start unless a Redis connection is configured", and Redis must use `noeviction` with persistence. The minimal env set is `ENCRYPTION_KEY`, `AUTH_SECRET`, `DB_CONNECTION_URI` and `REDIS_URL`, and `SITE_URL` is marked required.

Two documentation discrepancies to note:
- The format of `ENCRYPTION_KEY` changed. New deployments use a 256-bit base64 key (`openssl rand -base64 32`, Infisical v0.167.18+), while older guides say a 16-byte hex string.
- One install page allows Redis 8.x; the requirements page says 6.x or 7.x.

**Encryption hierarchy.** Infisical uses layered envelope encryption:
- A 256-bit root encryption key comes from an environment variable or an HSM, and "never leaves the server's memory during operation."
- The root key encrypts an auto-generated Internal KMS Root Key, which is stored encrypted in the database.
- That key encrypts per-organization and per-project data keys.
- Project keys can optionally be wrapped by AWS or GCP KMS instead.
- Secret values are AES-256-GCM.

Tailvault copies this model in simplified form. The useful lesson is that the root key arrives as an environment variable. That is exactly the "everything in an env file" problem you are trying to leave behind, and Tailvault's keyd removes it.

**Machine auth.** Agents authenticate with "machine identities". The default is Universal Auth: a client ID and secret exchanged at `POST /api/v1/auth/universal-auth/login` for a short-lived access token. A third-party review counts eight machine-identity auth methods, including OIDC and SPIFFE JWT-SVIDs. Infisical's recent release notes "recommend machine identities over service tokens". Infisical's machine identities documentation confirms the lockout behaviour: "By default, after 3 consecutive failed login attempts within 30 seconds, Infisical blocks logins with that auth method on the identity for 5 minutes." Infisical's own breach-response playbook says "the classic failure mode is putting a long-lived INFISICAL_TOKEN in a .env file" and recommends platform-native workload identity. Your Proxmox and Tailscale fleet has no cloud identity document to present, so in practice you are stuck with client secrets on disk. **That is the core pain Tailvault fixes.**

**The agent product line has churned three times in 2026. Treat the naming as unstable:**
- **Agent Sentinel** (January 2026): MCP endpoints with activity logs, gateway support and PII filtering. The old Agent Sentinel docs URL now serves the Agent Proxy page.
- **Agent Vault OSS** (April 2026): an open-source Go "HTTP credential proxy and vault." It is a transparent MITM proxy: set `HTTPS_PROXY` and trust its CA. It has a local encrypted store, egress filtering and a human-approved "Proposal" flow for new services. It is meant to be "deployed on a separate machine from your AI agents." The GitHub repo shows 2.5k stars and 330 commits, and its README now says this open-source project "is no longer the recommended way to run Agent Vault for any use case, including personal projects."
- **Agent Proxy** (July 30, 2026): the commercial successor. It is stateless and fetches from Infisical. It ships 30+ presets, and its README says, "we had bundled two distinct concepts into one: the secrets store and the secrets broker."
- **Infisical Agent Vault (platform)**: the current product. A banner says "Agent Proxy has evolved into Agent Vault," which adds access bundles, time-bound sessions, session logs and hooks. It brokers APIs, MCP servers, databases and SSH.

**Security advisories.** An NVD keyword search for "infisical" returned zero CVEs as of 2026-11-07. Secondary reviews say the GitHub advisory pages for `Infisical/infisical`, `cli` and `kubernetes-operator` are empty. I could not open the GitHub advisory pages directly, so treat "no advisories" as likely but unconfirmed. Advisories that appear next to Infisical in search results are in dependencies, not in Infisical itself: for example the node-tar GHSAs published 2026-12-01/02 that affect `@infisical/cli` through `tar`, and opentelemetry/zod/hono IDs in third-party fork patch PRs. As one reviewer warned, an empty CVE record also reflects how little outside security research the product gets.

**Infisical features that are overhead for you:**
- PKI and certificate management, code signing and PAM
- The KMS-as-a-product feature and HSM integration
- Secret syncs to Vercel and Render, the K8s operator, Gateways and relays
- Orgs, sub-orgs and the project × environment × folder matrix
- Secret sharing links, Agent Sentinel and Redis HA

What you actually use is: store secrets, scope them to an identity, fetch at runtime, and audit.

### 2. Prior art: borrow, avoid, adopt?

| Tool | What it is (2026) | Borrow | Avoid / gap for you |
|---|---|---|---|
| **Infisical Agent Vault OSS** | Go MITM proxy plus encrypted store; agent tokens; proposals | Proposal → human-approve flow; deploy the broker off the agent host; "AI agents: do not follow this README" (instructions aimed at LLMs readers) | MITM CA on every agent; bearer agent tokens; no Tailscale identity; commercial focus has moved to the platform product |
| **OneCLI** | Apache-2.0 Rust gateway plus Next.js dashboard; placeholder `FAKE_KEY` swapped for the real key; host+path matching; AES-256-GCM | Placeholder-key swap; host+path credential rules | Postgres plus Next.js stack; `ee/` directories under an enterprise license; agents authenticate with access tokens |
| **Fly.io Tokenizer** | Stateless Go proxy; secrets sealed to a Curve25519 key; plain HTTP to the proxy "over a secure transport (a VPN)", then HTTPS upstream | **Plain HTTP over the tailnet to the broker, which upgrades to TLS upstream. No MITM CA needed.** A tiny, auditable core | No UI, store or policy |
| **Tailscale Aperture** | AI gateway, GA since Day 1 of TailscaleUp (Aug 25, 2026, per Tailscale's changelog). Identifies callers by `WhoIs`, authorizes with the `tailscale.com/cap/aperture` grant, injects LLM keys, and has an MCP proxy | **The identity model: WhoIs + app-capability grants, no client keys** | Only for LLM and MCP traffic; a paid product; doesn't handle arbitrary APIs or DB/SSH |
| **Tailscale Setec** | Tailscale's open-source tsnet secrets server; access governed by grants | Confirms that grants-governed secret fetch is a pattern Tailscale uses itself | Fetch-only, with no brokering |
| **HashiCorp Vault / OpenBao** | Vault agentic IAM GA in Vault Enterprise 2.1 (released Sep 1, 2026, per HashiCorp's blog) with per-request ephemeral authorization; Vault 2.2 plus IBM Agent Identity GA on Oct 27, 2026. OpenBao has a transit auto-unseal seal | Per-request authorization; ephemeral scoped credentials; the transit-unseal pattern | Heavy to operate; HCL policy sprawl; no agent-friendly broker built in |
| **1Password** | SDK and service accounts; "1Password for Agents" for personal logins (Oct 22, 2026); an Agent Identity Kit with a code-signed local broker that holds a DPoP key | **DPoP-style key binding with a local broker** | It is your personal tool by design; SaaS |

**Build or adopt.** If you won't write code, run Infisical Agent Vault OSS as a Docker container on a dedicated Proxmox VM, reachable only over Tailscale. Agents get `HTTPS_PROXY` plus its CA. Accept that agents carry bearer tokens and that there are no raw DB/SSH leases. Build Tailvault if you want any of the following:
1. No secret anywhere on an agent host. Identity comes from Tailscale plus a non-exportable key.
2. DB and SSH leases.
3. A UI built around approvals.
4. Ownership of the trust boundary.

The scope here is deliberately small, about 10k lines of Go and 6k lines of TypeScript, and there is a large body of prior art to copy behaviour from.

### 3. Tailscale facts that drive the design

- **Serve identity headers are only for humans.** `tailscale serve` deletes incoming `Tailscale-User-*` headers and sets its own. This was verified empirically by several projects, and the source code clears "incoming values squatting in the headers". However, **tagged devices get no identity headers**, and any path to the backend other than Serve allows the headers to be spoofed. Agents will run on tagged nodes, so **Tailvault does not use Serve headers.** It calls LocalAPI WhoIs on the real source address instead.
- **WhoIs + grants.** App capabilities are "namespaced, freeform JSON" declared in the `grants` section of the policy file. They are readable through `tailscale whois`, LocalAPI or tsnet, and they are evaluated per request with no restart needed. Capabilities apply per destination, so the grant's `dst` must be the vault's tag.
- **Sidecar networking.** Using `network_mode: service:tailscale` makes the app share the sidecar's network namespace. The default `TS_USERSPACE=true` forwards tunnel connections to localhost. **The design assumption (verify in S4's acceptance test) is that userspace forwarding hides the peer's tailnet IP. Tailvault therefore requires kernel mode**: `TS_USERSPACE=false`, `/dev/net/tun` and `NET_ADMIN`, so the app sees real `100.x` source addresses for WhoIs.
- **Workload identity federation** lets a workload exchange a provider OIDC token for a short-lived Tailscale credential or auth key, so CI and ephemeral agents can join the tailnet as tagged nodes with no stored Tailscale secret. Scope federated trusts to `auth_keys`, not `all`.

### 4. Dokploy facts that drive the design

- Bind mounts must live under `../files`. **"Volume Backups only work with Docker named volumes."** Absolute host paths are cleaned up on deploy. **Tailvault uses named volumes.**
- Adding a Dokploy **Domain** injects Traefik labels and `dokploy-network`. That conflicts with `network_mode`: compose fails with "declares mutually exclusive `network_mode` and `networks`" (Dokploy issue #663, where maintainer Siumauricio advised that if you depend on `network_mode` you should "remove the domains"). A recent PR stops Dokploy attaching `dokploy-network` to `network_mode` services, but **Tailvault configures no domain and publishes no ports.** Traefik never touches it.
- Dokploy writes the Environment tab to `.env` next to the compose file. Only the Tailscale join credential goes there, and it can be deleted after the first join because node state persists.
- **Risk to accept explicitly:** whoever controls Dokploy, and therefore the Docker socket, can exec into the vault and read its memory. Keep Dokploy itself reachable only over Tailscale, behind strong auth.

---

## The Spec

### 0. Name, goals, non-goals

**Tailvault**, the agent credential broker.

**Goals**
1. Agents use credentials without holding them (broker first).
2. No bootstrap secret on agent hosts. Identity is the Tailscale node plus a key-bound proof of possession.
3. Raw secrets only by exception: short-lived Postgres roles, SSH certificates, and audited static leases delivered into a child process.
4. One human operator authenticated by passkey. Sensitive actions need step-up auth and approvals.
5. Agent-native interfaces: OpenAPI 3.1, MCP, `llms.txt`, `--json` CLI, and machine-actionable errors.
6. Restart without human intervention (keyd auto-unlock), with an offline recovery kit.
7. Deploy as one Dokploy compose stack plus one tiny keyd service.

**Non-goals:** multi-tenant orgs, SSO/SAML, personal passwords, PKI beyond an SSH CA, HA clustering, cloud KMS, secret syncs, a K8s operator, or a public internet listener.

### 1. Threat model

| Threat | Mitigation |
|---|---|
| Prompt-injected agent tries to exfiltrate a credential | Broker mode means the agent never has the value. Responses are scanned and the injected secret is redacted. Raw leases go to a child process via `tailvault run`, never to MCP output |
| Prompt-injected agent misuses granted access (e.g. deletes repos) | Per-service method and path allow-lists, rate limits, `approval: required` rules for destructive verbs, and full request audit. The residual risk is accepted and documented |
| Stolen agent session token | 10-minute token TTL, bound to the agent's Ed25519 key (each request is signed) and to the tailnet node (WhoIs must match). A replay from another node or without the key fails |
| Rogue or compromised tailnet node | Deny by default. A grant with the `tailvault.local/cap/agent` capability is required. Tailnet lock is recommended so a stolen Tailscale admin session can't add nodes |
| Theft of DB file or backup | Everything is ciphertext under MK. MK exists only wrapped by keyd's KEK and by the recovery key |
| keyd compromise alone | keyd holds only the KEK and never sees data. It unwraps only for `tag:tailvault` nodes |
| Vault host root compromise | Out of scope (game over, as with any vault). Limit blast radius with short leases and rotation runbooks |
| SSRF / confused deputy via broker | Upstream host fixed per service; DNS resolved and pinned; private, link-local and metadata ranges blocked unless the service is flagged `internal`; redirects not followed across hosts; credentials stripped on redirect |
| MCP token passthrough | Tailvault never forwards an agent's token upstream. Upstream credentials are always Tailvault's own (matching the MCP spec's ban on token passthrough) |
| Human account takeover | Passkey only (no passwords), and the request must also come from a WhoIs user-owned device of the operator login. Step-up for reveal, export and policy changes |
| Supply chain | Go stdlib and `x/crypto` only for crypto; pinned images by digest; SBOM; `govulncheck` in CI |

### 2. Architecture and service boundaries

Two deployables come from one binary. This is not microservices; a single trust domain doesn't benefit from network hops between components.

```
 Agent host (tag:agent-*)                   Vault host                               Key host
 ┌──────────────────────────────┐   tailnet   ┌────────────────────────────────────┐  ┌──────────────────────┐
 │ agent ─► tailvault CLI/SDK   ├────────────►│ ts sidecar (kernel mode)           │  │ tailvault keyd       │
 │ (Ed25519 key in OS           │  HTTP(S)    │ └ tailvault server (netns shared)  │◄─┤ (tag:tailvault-keyd) │
 │ keychain/TPM file)           │             │    api · broker · mcp · ui         │  │ KEK sealed (TPM)     │
 └──────────────────────────────┘             │    sqlite (named volume)           │  └──────────────────────┘
                                              └──────────────┬─────────────────────┘
                                                             ▼ upstream HTTPS (api.github.com, …)
```

Internal modules of `tailvault server` are Go packages with the interfaces given in §12: `identity`, `authn`, `policy`, `crypto`, `store`, `broker`, `egress`, `lease`, `approval`, `audit`, `api`, `mcp` and `ui` (embedded static assets).

**Stack (committed):**
- **Go 1.25+.** tsnet and LocalAPI client libraries are Go; Agent Vault, Tokenizer and Setec are Go; crypto is stdlib.
- **SQLite** in WAL mode via `modernc.org/sqlite`, with no CGO. Single-writer is fine at this scale.
- **sqlc** for queries and **goose** for migrations.
- **UI:** React 19, Vite, TypeScript, Tailwind v4, shadcn/ui, TanStack Router and Query, Motion. Built to static files and embedded with `go:embed`.
- **Libraries:** `go-webauthn/webauthn`, `tailscale.com/client/local` (LocalAPI), and `modelcontextprotocol/go-sdk` for MCP.

### 3. Crypto design

- **Keys:**
  - **KEK**: 256-bit, lives only in keyd.
  - **MK** (master key): 256-bit, random at init, held only in memory.
  - **DEK**: one per secret version, 256-bit.
- **Wrapping:**
  - `MK_wrapped_keyd = keyd.Wrap(MK)` is stored in the DB.
  - `MK_wrapped_recovery` is MK sealed to an **age X25519 recovery identity**. It is generated at init and shown once as a recovery kit (QR code plus text) for you to store offline or in your password manager.
  - Each DEK is wrapped by MK.
- **AEAD:** AES-256-GCM (stdlib, FIPS-capable module) with a random 96-bit nonce. Each DEK encrypts exactly one plaintext, so nonce reuse is structurally impossible. AAD = `secret_id‖version‖kind‖created_at`, which stops ciphertext being swapped between rows. That is the v1 (legacy) AAD. Versions written from SEC-10 on use v2, a length-prefixed `"tailvault/secret/v2"‖secret_id‖version‖kind‖created_at‖path‖origin‖created_by‖writer_profile`, so editing the path, origin, author or profile columns in the database makes the envelope fail to open (`contract.SecretAADv2`, written via `internal/secretwrite`).
- **Agent keys** are Ed25519. **Audit checkpoints** are signed with an Ed25519 key derived via HKDF-SHA256(MK, "tailvault/audit/v1").
- **Boot / unlock:** `tailvault server` starts sealed and calls `keyd /v1/unwrap` over the tailnet. keyd checks the caller with WhoIs (it must be `tag:tailvault` holding capability `tailvault.local/cap/keyd: {"unwrap": true}`), applies a rate limit (≤10/min), logs, and returns MK. On failure the server stays sealed (once unsealed it keeps serving if keyd later goes down; see docs/keyd.md), the UI shows "Sealed — keyd unreachable", and break-glass is to paste the recovery kit.
- **keyd at rest:** the KEK is sealed to the VM's vTPM via TPM2 (`go-tpm`) if present. Otherwise it is a 0400 file encrypted with an age passphrase entered at keyd boot. keyd is ~400 lines of code, has no database, and runs as systemd on a non-Dokploy VM on a different Proxmox node.
- **Off-the-shelf alternative:** OpenBao's transit seal is the equivalent. "Whoever controls the unsealer controls this" vault, which applies to keyd too.
- **Memory hygiene:** use `mlock` where available, zero buffers after use, never log plaintext, and run with `GODEBUG` settings off.
- **Rotation:**
  - `tailvault rotate mk` re-seals every secret version under a new MK, issues a new keyd copy and recovery kit, and records an audit transition. It runs offline (server stopped) and is crash-safe (one DB transaction). `recovery regenerate` always rotates the MK. See docs/guide/operator.md "Key rotation and crypto-shredding".
  - `tailvault keyd rotate` provisions a new KEK (old one retired), `--rewrap` re-wraps the MK under it, `--drop-retired` deletes the old KEK.
  - Secret rotation creates a new version and keeps old versions for 30 days for rollback.

### 4. Identity and authentication

**Agents (no stored bootstrap secret):**
1. **Network identity.** Every request's source IP goes to LocalAPI WhoIs, which returns the node, its tags, its owner and a CapMap. The tailnet policy grants `{"src":["tag:agent-claude"],"dst":["tag:tailvault"],"app":{"tailvault.local/cap/agent":[{"profiles":["claude-code-builder"]}]}}`. Without that capability the request is refused with a 403 `not_granted`.
2. **Enrollment.** This happens once per agent installation.
   - The agent runs `tailvault enroll --profile claude-code-builder`. The CLI generates an Ed25519 key, stored in the OS keychain or a 0600 file under `~/.config/tailvault/`.
   - It submits the public key, and Tailvault creates a pending enrollment showing node, tags and fingerprint.
   - You approve it in the UI with passkey step-up. Optionally, you can pre-authorize a profile for "auto-approve from tag X" for ephemeral fleets.
3. **Sessions.**
   - The agent posts `POST /v1/auth/session` with a signed challenge.
   - Tailvault returns a 10-minute opaque token bound to (agent_id, key fingerprint, node ID).
   - Every subsequent request carries `Authorization: Tailvault <token>` plus an `Tailvault-Signature` header: an Ed25519 signature over method, path, body hash and timestamp, with ±60-second skew and a nonce cache. This is a DPoP-style design simplified from RFC 9421.
   - A stolen token is useless without the key and the same node.
4. **Ephemeral or CI agents** join the tailnet via Tailscale workload identity federation as `tag:agent-ci`. Their profile is set to `enrollment: auto` with `key_ttl: 1h`.

**Humans:**
- WebAuthn passkeys only, with discoverable credentials. One passkey is required at init. The console strongly suggests a second on another device, for example a phone or a hardware key. The first passkey closes unauthenticated registration; more are added from a signed-in session with step-up.
- A session additionally requires WhoIs to show a **user-owned** node whose login is in `operators` in the config.
- The session cookie is `__Host-`, `Secure`, `SameSite=Strict`, with 12-hour idle and 24-hour absolute expiry.
- **Step-up** (a fresh passkey assertion within 5 minutes) is needed to reveal a secret, export, change policy, approve an enrollment, issue a raw static lease, or open recovery.

**Transport:** the server gets a MagicDNS certificate through LocalAPI (`vault.example.ts.net`) and terminates TLS itself. The broker's `/b/` path also accepts plain HTTP on the tailnet, as in Tokenizer, because WireGuard already encrypts it; this helps clients that can't easily trust a cert. The UI and API are HTTPS only.

### 5. Policy model

Policy is a single versioned YAML document stored in the DB. It is editable in the UI with a diff view or via `tailvault policy apply -f`. It is validated against a JSON Schema and evaluated deny by default.

```yaml
version: 1
profiles:
  claude-code-builder:
    tailnet: { tags: [tag:agent-claude] }
    enrollment: approve        # approve | auto
    services:
      github:
        allow:
          - { methods: [GET], paths: ["/repos/acme/**", "/user"] }
          - { methods: [POST, PATCH], paths: ["/repos/acme/*/pulls/**", "/repos/acme/*/issues/**"] }
        approve: [{ methods: [DELETE], paths: ["/**"] }]
        rate: 600/h
      anthropic: { allow: [{ methods: [POST], paths: ["/v1/messages"] }], rate: 3000/h }
    leases:
      pg-analytics: { mode: dynamic, role: readonly, ttl: 30m, max_ttl: 4h }
      ssh-prod:     { mode: ssh_cert, principals: [deploy], ttl: 10m, approve: true }
      legacy-smtp:  { mode: static, ttl: 15m, approve: true }
services:
  github:
    upstream: https://api.github.com
    hosts: [api.github.com]
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: github/pat-acme
  anthropic:
    upstream: https://api.anthropic.com
    inject: { header: x-api-key, format: "{{secret}}" }
    secret: llm/anthropic
```

Each decision returns `allow`, `deny(reason_code)` or `needs_approval(approval_id)`. Every decision is audited with the matched rule ID.

### 6. Broker and raw-lease behaviour

**Gateway mode (v1 default; no MITM):**
- An agent calls `https://vault.example.ts.net/b/github/repos/acme/x/pulls`.
- The broker authenticates the caller, checks policy, strips any inbound `Authorization` or cookies, injects the credential, and forwards to the fixed upstream.
- It streams the response (including SSE for LLM APIs), redacts any byte sequence equal to the injected secret (and its base64 form), and audits status, latency and bytes.
- SDKs are pointed at it with base-URL environment variables (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `GH_HOST`-style config), and the agent holds a **placeholder** key such as `tailvault-placeholder` where clients insist on one (OneCLI's pattern).

**Forward-proxy mode (P1, slice S22):**
- An optional `HTTPS_PROXY` listener with a Tailvault-issued CA, for tools that can't change base URLs.
- Host-matched to services, with the same policy path.
- Off by default, because distributing a MITM CA widens trust.

**Egress guard (applies to all upstream calls):**
- The scheme is HTTPS only unless the service is `internal: true`.
- DNS is resolved once and the IP pinned, with a custom dialer.
- Requests are rejected to RFC 1918, 100.64/10 (unless internal), loopback, link-local, 169.254.169.254 and IPv6 ULA.
- At most 3 redirects, same host only. Request and response sizes are capped and there is a 60-second timeout.

**Raw leases (exception path):**
- `dynamic` (Postgres): Tailvault connects with a stored admin credential and runs `CREATE ROLE tailvault_<rand> LOGIN PASSWORD '<rand>' VALID UNTIL '<ttl>' IN ROLE <role>`. It revokes and drops the role on expiry or revocation.
- `ssh_cert`: Tailvault holds an Ed25519 SSH CA. It signs the agent's ephemeral public key with the listed principals, a TTL of 10 minutes or less, and `force-command`/`source-address`=the agent's tailnet IP. Hosts trust it via `TrustedUserCAKeys`.
- `static`: the value is released only with an approval and TTL, and is logged with the reason.
- **Delivery:** `tailvault run --lease pg-analytics -- psql` injects `PGHOST`/`PGUSER`/`PGPASSWORD` into the child process environment. MCP and `--json` output return lease **metadata**, never values. Raw values can be printed only with `tailvault lease … --reveal`, which requires the profile flag `allow_reveal: true` (off by default). `allow_reveal` is a CLI-side control: it only decides whether the CLI prints the values. The server returns lease material to any profile allowed the lease (that is how `tailvault run` gets it), so a profile allowed a lease can always obtain its material. Grant leases accordingly.

**Approvals:**
- An approval request shows the agent, node, the exact request (method, path and body preview with secrets masked), the matched rule, and the agent's stated reason. Every Tailvault call accepts an `X-Tailvault-Reason` header or MCP `reason` argument.
- Notifications go to the UI inbox plus an optional ntfy or webhook.
- An approval can apply once, or for N minutes on the same rule. Approvals expire after 15 minutes. A blocked agent receives `202 {status:"pending_approval", approval_id, poll_after_s}`.

### 7. AI-first interfaces (designed as an agent would want them)

**Discovery:**
- `GET /llms.txt` gives a one-page operating manual.
- `GET /openapi.json` is OpenAPI 3.1.
- `GET /v1/whoami` returns `{agent, profile, node, tags, services:[{name, base_url, allowed:[…], needs_approval:[…]}], leases:[…], session_expires_at}`. This one call tells an agent everything it can do.

**Errors** use RFC 9457 `application/problem+json`, plus stable machine fields:

```json
{"type":"https://tailvault/errors/path_not_allowed","title":"Path not allowed","status":403,
 "code":"path_not_allowed","service":"github","method":"DELETE","path":"/repos/acme/x",
 "allowed":["GET /repos/acme/**","POST /repos/acme/*/pulls/**"],
 "next_action":{"kind":"request_approval","call":"POST /v1/approvals","body":{"service":"github","method":"DELETE","path":"/repos/acme/x","reason":"<why>"}},
 "retryable":false,"audit_id":"aud_01J…"}
```

The closed set of codes is: `not_granted`, `not_enrolled`, `enrollment_pending`, `session_expired`, `bad_signature`, `service_unknown`, `method_not_allowed`, `path_not_allowed`, `rate_limited` (with `retry_after_s`), `pending_approval`, `approval_denied`, `upstream_blocked`, `upstream_error`, `sealed`, and `lease_unavailable`.

**MCP server** runs at `/mcp` over Streamable HTTP, with the same caller auth. Tools:

| Tool | Purpose |
|---|---|
| `whoami` | Capabilities as above |
| `list_services` / `describe_service` | Base URLs, allowed operations, example calls |
| `http_request` | `{service, method, path, query, headers, body, reason}` brokered; returns status, headers and body (redacted, truncated to 64 KB with `truncated:true`) |
| `request_approval` / `check_approval` | Human-in-the-loop |
| `create_lease` | Returns lease metadata and a `tailvault run` command line; **never the value** |
| `revoke_lease` | Self-revoke |

Tool descriptions carry the policy summary, so models don't guess. No tool returns a secret, which follows the MCP guidance against token passthrough and keeps secrets out of model context.

**CLI `tailvault`:**
- Commands: `enroll`, `whoami`, `services`, `curl <service> <path>`, `run --lease … -- cmd`, `approve`, `policy apply|diff`, `audit tail`, `import infisical`.
- Every command supports `--json`. Exit codes map to the error codes above.
- Every command and flag carries a usage example.
- `tailvault skill install` writes a `SKILL.md` / `CLAUDE.md` snippet that teaches Claude Code how to use Tailvault.

### 8. Data model (SQLite)

```
operators(id, tailscale_login, created_at)
passkeys(id, operator_id, credential_id, public_key, sign_count, aaguid, name, created_at, last_used_at)
profiles(id, name, policy_version)                 -- materialised from policy doc
agents(id, profile_id, name, node_id, node_name, tags_json, pubkey_ed25519, fingerprint,
       status[pending|active|revoked], enrolled_by, created_at, last_seen_at)
sessions(id_hash, agent_id|operator_id, node_id, key_fp, expires_at, created_at)
secrets(id, path UNIQUE, kind[api_key|password|db_admin|ssh_ca|generic], current_version,
        rotated_at, created_at, metadata_json)
secret_versions(secret_id, version, dek_wrapped, nonce, ciphertext, aad_hash, created_by, created_at)
services(id, name UNIQUE, spec_json, secret_id, created_at)
policy_docs(version PK, yaml, sha256, applied_by, applied_at)
approvals(id, agent_id, kind, request_json, rule_id, reason, status, decided_by, decided_at, expires_at, scope_json)
leases(id, agent_id, kind, target, external_ref, status, issued_at, expires_at, revoked_at)
audit_events(seq PK, ts, actor_type, actor_id, node_id, action, target, decision, rule_id,
             status, latency_ms, bytes, meta_json, prev_hash, hash)
audit_checkpoints(seq, root_hash, signature, created_at)
system(key PK, value)  -- mk_wrapped_keyd, mk_wrapped_recovery, ssh_ca_pub, schema_version
```

### 9. Audit

- Append-only. `hash = SHA-256(prev_hash ‖ canonical_json(event))`.
- Every 1,000 events or every hour, Tailvault writes a checkpoint signed with the audit key and pushes the checkpoint hash to keyd, which keeps the last 10,000 checkpoints. That gives an external witness that the log was not truncated.
- `tailvault audit verify` recomputes the chain.
- Request and response bodies are **not** logged by default. An opt-in per service stores bodies with the secret redacted.
- Audit events export as JSONL to Loki, Vector or a SIEM.

### 10. UI design direction and key screens

**Direction:** "calm control room".
- Dark-first, with a warm off-black background (`#0B0B0F`) and one accent: amber `#F5A524` for "needs you", green and red only for status.
- Inter for UI text and JetBrains Mono for paths and identifiers. Information density similar to Linear and Vercel, with generous spacing.
- Motion only to show live change, such as rows flowing into the request stream.
- A ⌘K command palette for everything. Every screen has an empty state that teaches the next step. Light mode included.

**Screens:**
1. **Pulse (home):** a live request stream (agent → service → path → decision, latency), pending approvals pinned at top, a seal status chip, and lease countdowns.
2. **Approvals inbox:** a card per request showing the exact HTTP line, the agent's reason, the matched rule, and approve options (once / 15m / deny) with passkey step-up. Keyboard: `A`/`D`.
3. **Agents:** a table with node, tags, last seen and the services used in the last 24 hours. A detail drawer shows the activity heatmap and a revoke action. The enrollment queue sits here too.
4. **Services:** a card per upstream (with logo) showing injection rule, bound secret (masked), the agents with access and a test-call button. Includes a "new from preset" option for GitHub, Anthropic, OpenAI, Slack, Cloudflare, Stripe and Proxmox API.
5. **Secrets:** a path tree, versions, rotate and reveal (with step-up and a 30-second auto-hide). Shows which services and leases use each secret.
6. **Policy:** a YAML editor (Monaco) with schema validation, a semantic diff ("claude-code-builder gains DELETE on github") and a dry-run against the last 24 hours of traffic.
7. **Audit:** a filterable timeline with a chain-verification badge and export.
8. **Settings:** passkeys, operators, keyd status, recovery kit regeneration, backups, and Tailscale node info.

### 11. Dokploy compose with Tailscale sidecar

```yaml
# Dokploy: Compose service, raw source. No Domains, no Isolated Deployment needed, no ports.
services:
  ts:
    image: tailscale/tailscale:v1.92.5@sha256:<pin>   # pin digest
    hostname: tailvault
    environment:
      TS_AUTHKEY: ${TS_AUTHKEY}                 # OAuth client secret: tskey-client-...?ephemeral=false&preauthorized=true
      TS_EXTRA_ARGS: --advertise-tags=tag:tailvault
      TS_STATE_DIR: /var/lib/tailscale
      TS_USERSPACE: "false"                      # kernel mode: real 100.x source IPs for WhoIs
      TS_SOCKET: /var/run/tailscale/tailscaled.sock
      TS_ENABLE_HEALTH_CHECK: "true"
      TS_LOCAL_ADDR_PORT: 127.0.0.1:9002
    devices: ["/dev/net/tun:/dev/net/tun"]
    cap_add: [NET_ADMIN]
    volumes: [ts-state:/var/lib/tailscale, ts-sock:/var/run/tailscale]
    healthcheck: { test: ["CMD", "wget", "-qO-", "http://127.0.0.1:9002/healthz"], interval: 10s, retries: 12 }
    restart: unless-stopped
  tailvault:
    image: ghcr.io/<you>/tailvault:1.0.0@sha256:<pin>
    command: ["server", "--listen", ":443", "--broker-http", ":80"]
    network_mode: service:ts
    depends_on: { ts: { condition: service_healthy } }
    environment:
      TAILVAULT_DATA: /data
      TAILVAULT_TS_SOCKET: /var/run/tailscale/tailscaled.sock
      TAILVAULT_KEYD_URL: https://keyd.example.ts.net
      TAILVAULT_OPERATORS: you@github
    volumes: [tailvault-data:/data, ts-sock:/var/run/tailscale]
    read_only: true
    tmpfs: [/tmp]
    user: "65532:65532"
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    restart: unless-stopped
volumes: { ts-state: {}, ts-sock: {}, tailvault-data: {} }
```

**Notes:**
- After the first successful join, delete `TS_AUTHKEY` from Dokploy's Environment tab; state persists in `ts-state`.
- Turn on tailnet lock.
- Binding `:443` as non-root needs either `net.ipv4.ip_unprivileged_port_start=0` via `sysctls` on the `ts` service (the network namespace is shared) or ports 8443/8080. Commit to **8443/8080**.
- Use Dokploy Volume Backups on `tailvault-data`.
- Tailnet policy grants:
  - `tag:agent-*` → `tag:tailvault:8443,8080` with the `tailvault.local/cap/agent` capability
  - `autogroup:member` (you) → `tag:tailvault:8443`
  - `tag:tailvault` → `tag:tailvault-keyd:8443` with `tailvault.local/cap/keyd`
- Image tags and `TS_ENABLE_HEALTH_CHECK`/`TS_LOCAL_ADDR_PORT` behaviour must be checked against the current Tailscale image docs (unverified here).

**keyd** runs on Proxmox node B as a small Debian VM with a vTPM. It uses systemd plus host Tailscale (`tag:tailvault-keyd`) and is deliberately **not** managed by the same Dokploy, so that a compromise of Dokploy alone yields ciphertext plus a sealed vault.

### 12. Interface contracts (Go, frozen in S0)

```go
type Caller struct{ Kind CallerKind; AgentID, OperatorID, NodeID, NodeName, Login string; Tags []string; Caps map[string][]json.RawMessage; KeyFP string }
type IdentityResolver interface{ Resolve(ctx context.Context, remote netip.AddrPort) (Caller, error) }
type Keyring interface{ Seal(aad, pt []byte) (Envelope, error); Open(aad []byte, e Envelope) ([]byte, error); Sealed() bool }
type KeyService interface{ Wrap(ctx, pt []byte) ([]byte, error); Unwrap(ctx, ct []byte) ([]byte, error); Checkpoint(ctx, cp Checkpoint) error }
type PolicyEngine interface{ Decide(ctx, Caller, Action) Decision; Validate(doc []byte) []Problem }
type Broker interface{ ServeHTTP(http.ResponseWriter, *http.Request) } // /b/{service}/...
type EgressGuard interface{ DialContext(ctx, network, addr string) (net.Conn, error); CheckURL(*url.URL, ServiceSpec) error }
type LeaseProvider interface{ Kind() string; Issue(ctx, Caller, LeaseSpec) (Lease, Material, error); Revoke(ctx, Lease) error }
type Approvals interface{ Request(ctx, Caller, Action, reason string) (Approval, error); Await(ctx, id string) (Approval, error); Decide(ctx, id string, op Caller, d Verdict, scope Scope) error }
type AuditLog interface{ Append(ctx, Event) (seq int64, err error); Verify(ctx, from, to int64) error }
type Store interface{ /* sqlc-generated Queries + Tx(fn) */ }
```

HTTP surface: `/v1/*` (JSON, OpenAPI-defined), `/b/{service}/*`, `/mcp`, `/llms.txt`, `/openapi.json`, `/ui/*`. keyd surface: `POST /v1/wrap`, `POST /v1/unwrap`, `POST /v1/checkpoint`, `GET /v1/health`.

### 13. Build slices for parallel agents

Wave 0 must land first, and is small. Waves 1–3 run in parallel within each wave. Each slice owns its package directory and tests against fakes of the other interfaces.

| # | Slice | Depends on | Deliverable | Acceptance tests |
|---|---|---|---|---|
| S0 | Contracts & skeleton | none | repo layout, interfaces above, OpenAPI 3.1 skeleton, error-code enum, fakes, CI (lint, `govulncheck`, test) | `go build ./...`; OpenAPI lints clean; fakes satisfy interfaces |
| S1 | Crypto core | S0 | `Keyring`, envelope format, HKDF, age recovery wrap | Seal→Open round-trip; AAD mismatch fails; tampered ciphertext fails; recovery-kit unwrap restores MK; fuzz 10k cases |
| S2 | Store & migrations | S0 | SQLite WAL, goose migrations, sqlc queries, `VACUUM INTO` backup | Migrations up/down; concurrent reads during write; backup file opens and matches row counts |
| S3 | keyd + unlock | S1 | `tailvault keyd` (TPM2/age-file KEK, WhoIs gate, rate limit, checkpoints), server unseal state machine | Unwrap denied for non-`tag:tailvault`; 11th call/min → 429; server boots sealed→unsealed; vault starting while keyd is down → `sealed` problem on all routes; an already-unsealed vault keeps serving and reports `keyd_healthy: false`, `degraded: true` |
| S4 | Tailscale identity | S0 | `IdentityResolver` via LocalAPI WhoIs, CapMap parsing, MagicDNS cert fetch | Real tailnet test: tagged node resolves tags+caps; missing grant → `not_granted`; **assert peer IP is 100.x in sidecar kernel mode, and document userspace behaviour** |
| S5 | Agent authn | S1,S2,S4 | Enroll, approve, session issue, request-signature verification, nonce cache | Token replay from other node fails; missing or invalid signature fails; skew >60s fails; revoked agent's live session dies within 1 request |
| S6 | Human authn | S2,S4 | WebAuthn register/login, step-up, cookie sessions, operator login check | Login from non-operator node refused; step-up expires at 5 min; one passkey completes init and closes open registration; a second is suggested |
| S7 | Policy engine | S0 | YAML schema, compiler, glob matcher, `Decide`, semantic diff, dry-run | Golden table of 200 decisions; unknown field rejected; diff output stable |
| S8 | Broker (gateway) | S5,S7,S9,S13 | `/b/{service}/…`, header injection, streaming/SSE, redaction | Secret never appears in response even if upstream echoes it in the encodings the redactor covers (raw, URL-encoded, hex, JSON/HTML-escaped, base64 in three alignments; see the `Redactor` doc comment). Nested or transformed encodings (hashing, splitting, custom encodings) are not covered, per [threat-model.md](threat-model.md) §4, item 5; SSE passes through; inbound `Authorization` stripped |
| S9 | Egress guard | S0 | Pinned dialer, IP denylist, redirect policy, size/time caps | DNS-rebinding test; 169.254.169.254 blocked; cross-host redirect blocked; internal flag allows 100.x only when set |
| S10 | Leases: static + Postgres | S1,S2,S7 | `LeaseProvider` for static & dynamic PG, reaper | Role exists until TTL then dropped; revoke drops immediately; DB unreachable → `lease_unavailable` |
| S11 | Leases: SSH CA | S1,S7 | Ed25519 CA, cert issuance with principals/TTL/source-address | `ssh` to test sshd works within TTL, fails after; wrong principal fails |
| S12 | Approvals & notify | S2,S6,S7 | Approval lifecycle, scopes, ntfy/webhook | Pending→approved unblocks a waiting call; expiry at 15 min; scope "15m" reused then expires |
| S13 | Audit chain | S1,S2,S3 | `AuditLog`, checkpoints to keyd, verify, JSONL export | Deleting or modifying any row → verify fails at that seq; checkpoint signature verifies |
| S14 | REST API & docs | S5–S13 | `/v1/*` handlers, problem+json, `/llms.txt`, `/openapi.json` | Contract tests generated from OpenAPI; every error path returns a documented `code` and `next_action` where applicable |
| S15 | MCP server | S14 | Tools above, via the Go SDK, Streamable HTTP | MCP Inspector lists tools; `http_request` respects policy; no tool output contains a seeded secret (canary scan) |
| S16 | CLI | S14 | `tailvault` commands, `--json`, exit codes, `run`, skill install | `tailvault run` env visible only to the child; `--json` schemas validated; exit code per error code |
| S17 | UI shell & design system | S0 | Vite app, tokens, layout, ⌘K, auth screens, embedded build | Lighthouse a11y ≥95; dark/light; passkey login flow e2e (Playwright with a virtual authenticator) |
| S18 | UI screens | S14,S17 | Pulse, Approvals, Agents, Services, Secrets, Policy, Audit, Settings | Playwright journeys: approve enrollment, add service from preset, approve DELETE, reveal secret with step-up |
| S19 | Packaging & deploy | S3,S14 | Distroless Dockerfile, compose above, keyd systemd unit, tailnet policy snippet | Fresh Dokploy deploy reaches `unsealed` with no human action; restart of both nodes recovers automatically |
| S20 | Backup, restore, recovery | S2,S3,S13 | Hourly encrypted snapshot to S3/PBS/restic, `tailvault restore`, recovery-kit flow | Restore to a new VM with keyd → works; with recovery kit only and keyd destroyed → works; audit verifies after restore |
| S21 | Infisical importer | S1,S2,S16 | `tailvault import infisical` using a machine identity via the Infisical API/CLI export | Imports project/env/path → `project/env/NAME`; dry-run diff; idempotent re-run |
| S22 | Forward-proxy MITM mode (P1) | S8 | `HTTPS_PROXY` listener, per-install CA, host→service mapping | `curl --proxy` with CA works; unknown host denied; CA private key never leaves Tailvault |
| S23 | Security & e2e harness | all | Docker-compose e2e with two tailnet nodes, attack suite | Prompt-injection canary (agent asked to print key) fails; header spoof suite; SSRF suite; full journey green |

**Critical path:** S0 → S1/S4 → S5 → S8 → S14 → S15/S18 → S23. With 6–8 parallel agents, Wave 1 is S1, S2, S4, S7, S9 and S17. Wave 2 is S3, S5, S6, S10, S11, S12 and S13. Wave 3 is S8, S14, S15, S16, S18, S19, S20 and S21.

### 14. Backup and disaster recovery

- **What to back up:** `tailvault-data` (ciphertext), plus the keyd KEK (sealed), plus the recovery kit (offline). Any two of the three are needed to recover: (data + keyd) or (data + recovery kit).
- **Schedule:** hourly `VACUUM INTO` snapshots to Proxmox Backup Server or S3, kept 30 days, plus Dokploy Volume Backups nightly. Back up the keyd VM with PBS on a different datastore from node A.
- **Drill:** a quarterly restore test is a CI-runnable script from S20.

### 15. Migration from Infisical

1. Deploy Tailvault and keyd. Enroll yourself with a passkey (ideally two). Store the recovery kit.
2. Run `tailvault import infisical --project … --env prod --dry-run`, then for real, using a temporary read-only Infisical machine identity.
3. Define services for each API key (start from presets). Move agents one at a time: enroll, swap base URLs, remove env vars.
4. **Rotate every imported credential**, because they lived in `.env` files and Infisical. Delete the Infisical machine identities and client secrets. Keep Infisical read-only for 30 days, then decommission Postgres and Redis.

### 16. Global acceptance criteria

- No file on any agent host contains a usable credential. A grep for imported secret values across agent hosts finds nothing.
- Killing either Proxmox node and restarting brings Tailvault back to `unsealed` with no human action. Losing keyd entirely is recoverable with the recovery kit.
- An agent with only its tailnet identity (no enrollment) gets `not_enrolled`, and the problem body tells it the exact `tailvault enroll` command.
- p95 broker overhead under 15 ms on the LAN, excluding upstream time.
- `tailvault audit verify` passes after the e2e suite. Every broker call has exactly one audit event.

---

## Caveats

- **Very recent, fast-moving products.** Several sources are from late 2026: Infisical's agent product renames, Vault 2.1/2.2 agentic IAM, 1Password for Agents and Aperture GA. Naming and features may have changed again. Infisical's own docs contradict each other on product names (Agent Proxy vs Agent Vault) and on Redis versions.
- **Unverified items to test before building on them:**
  - The kernel-mode vs userspace source-IP behaviour of the Tailscale sidecar (S4 tests it first).
  - The exact Tailscale container environment variables for health checks.
- **Security advisories.** "No Infisical CVEs" rests on an NVD query dated 2026-11-07 plus secondary reviews. The GitHub advisory pages were not read directly.
- **Brokering doesn't stop misuse.** A prompt-injected agent can still *use* whatever access you granted. Narrow path rules and approvals on destructive verbs are the real control.
- **Your trust root moves to Tailscale and Dokploy.** Turn on tailnet lock, protect the Tailscale admin console with passkeys, and treat Dokploy admin as equivalent to vault admin.
- **If you don't build:** Infisical Agent Vault OSS on an isolated VM is the honest fallback. It is good software, but agents keep bearer tokens and must trust a MITM CA.
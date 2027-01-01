# Tailvault threat model

This page tells you what Tailvault defends, what it does not, and what you must do yourself, so you
can decide whether it fits your risk tolerance. It is a plain-language summary. The design is in
[`SPEC.md`](SPEC.md) and its addenda; the internal review is in
[`security/REPORT.md`](security/REPORT.md). Where this page and the code disagree, the code wins and
this page has a bug: please report it.

All hostnames and addresses here are placeholders (`vault.example.ts.net`, `100.64.0.1`).

> **Status: alpha, internal review only.** No independent audit has been done. The review in
> `security/REPORT.md` lists findings that were open when it was written; some are fixed, some are
> not (see its remediation table). Judge Tailvault against the *current* tree, not this page alone.

## 1. Scope and system overview

**v1 is single-operator: one human with one or more passkeys, one vault.** Multi-operator and
multi-tenant use are non-goals (section 5.9).

Tailvault is a credential broker for AI agents on a tailnet. Agents normally never hold a secret:
they send HTTP requests to the vault's broker, which adds the credential and redacts it from the
reply. Raw values go out only in narrow, audited cases (leases and `tailvault run`).

Components (one binary, `tailvault`, several roles):

| Component | Role |
|---|---|
| **Vault server** | API, broker, MCP server, embedded UI, policy engine, audit log. Holds the master key (MK) in RAM once unsealed. Stores data in SQLite. |
| **keyd** | Small key service on a separate host. Holds the key-encryption key (KEK) and wraps/unwraps the MK for the vault. Has no database and never sees secret values. |
| **`tailvault` CLI** | Used by agents (enroll, broker calls, leases, `run`) and by the operator (import, backup, restore, recovery). |
| **tailscaled** | On the vault and keyd hosts. Tailvault asks its LocalAPI "who is this source address?" (WhoIs). |
| **Recovery kit** | Offline age identity that can unwrap the MK without keyd. |

### Trust boundaries

```text
                       Tailscale control plane / tailnet admins   (TRUSTED: defines identity)
                                         │ tags, grants, node keys
  ┌──────────────────────┐   WireGuard   │          ┌──────────────────────────────────┐
  │ Agent host           │   tailnet     ▼          │ Vault host (tag:tailvault)       │
  │  agent / LLM         │──────────────────────────►  tailscaled ─ WhoIs ─┐            │
  │  tailvault CLI       │  broker HTTP(S) / API /   │  tailvault server    │            │
  │  Ed25519 agent key   │  MCP                      │   policy · broker · audit        │
  │  `run` child env  ◄──┼── raw secret (lease/run   │   SQLite (secrets encrypted)     │
  └──────────────────────┘   only) ─────────────────┤   MK in RAM when unsealed        │
   [B1] agent ⇄ vault                                └───────┬───────────────┬─────────┘
                                                             │ [B3]          │ [B4]
  ┌──────────────────────┐  passkey + node-bound               │ unwrap MK     ▼ upstream HTTPS
  │ Operator device      │  session cookie                     ▼               (fixed host per service,
  │  browser / CLI       │──────────────────────►        ┌───────────┐          injected credential)
  └──────────────────────┘  [B2] operator ⇄ vault        │ keyd host │
                                                         │ (tag:tailvault-keyd)
                                                         │ KEK: TPM2 or age-passphrase file
                                                         └───────────┘
        Offline: recovery kit (age key) ·  Backups: .tvbk files (encrypted)
```

| Boundary | What crosses it | What enforces it |
|---|---|---|
| **B1** agent ⇄ vault | Broker requests, API calls, lease metadata; raw values only for `run`/leases | Tailnet ACL, WhoIs tag plus `tailvault.local/cap/agent` grant, per-agent Ed25519 signature, short-lived session token bound to the node, policy engine |
| **B2** operator ⇄ vault | UI/API actions, reveal, policy edits, approvals | WhoIs on a user-owned node whose login is in `TAILVAULT_OPERATORS`, passkey, node-bound session cookie, step-up passkey for sensitive actions |
| **B3** vault ⇄ keyd | Wrapped MK | keyd is authenticated by the vault (WhoIs tag `tag:tailvault-keyd`, or a pinned certificate SPKI via `TAILVAULT_KEYD_PIN`); keyd requires `tag:tailvault` plus a `tailvault.local/cap/keyd` grant, rate-limited to 10 unwraps/min/node |
| **B4** vault ⇄ upstream | Request with injected credential, response | Egress guard: DNS resolved once and pinned, private/link-local/metadata ranges blocked unless the service is marked `internal`, bounded redirects, size and time limits |

## 2. Assets

| Asset | Where it lives | Notes |
|---|---|---|
| **Secret values** (API keys, passwords, DB admin credentials, SSH CA key) | SQLite as AES-256-GCM envelopes, one data key (DEK) per secret version, DEKs wrapped by the MK. Briefly in vault RAM, in the broker's injection buffer, and in a `run` child's environment. | The primary asset. |
| **Master key (MK)** | RAM of the unsealed vault server. On disk only as `MK_wrapped_keyd` and `MK_wrapped_recovery` (also embedded in backup headers). | Decrypts everything. Compared with a stored key-check value (`mk_check`) on every load. |
| **KEK** | keyd only: sealed to a TPM2, or a `0400` file encrypted with an age passphrase. | Alone it unwraps the MK but decrypts no data. |
| **Recovery kit** | Printed once at init; you store it offline. | A bearer credential: anyone holding it plus the database can recover the MK without keyd. |
| **Policy** | `policy_docs` table (YAML), compiled in the vault process. | Decides what each agent may do. Editing it needs a step-up passkey. |
| **Audit log** | `audit_events` table, hash-chained, with Ed25519 checkpoints signed by a key derived from the MK and also pushed to keyd as an external witness. | Tamper-evident, not tamper-proof (host root can defeat it, section 5.2). |
| **Agent Ed25519 key and session token** | `~/.config/tailvault/` on the agent host (`0600` file or OS keychain). | Useful only from the enrolled node. |
| **Operator passkeys and session cookie** | Operator's authenticator and browser. | Cookie is bound to the operator node. |
| **Backups** (`.tvbk`) | Wherever you send them. | Whole snapshot is encrypted (chunked AES-256-GCM, key derived from the MK). |

**Not encrypted at rest inside the live database file:** secret *paths*, kinds, service definitions,
policy YAML, agent and profile records and audit event metadata are stored as ordinary SQLite
columns. Only secret *values* (and the key material above) are ciphertext. There is no SQLCipher or
whole-file encryption in the live database (`internal/store`). Treat these names and rules as
readable by anyone who gets the file. Backups, by contrast, are fully encrypted.

## 3. Adversaries and assumptions

### Adversaries considered

| Adversary | Capability assumed |
|---|---|
| **A1. Passive network observer** | Sees traffic between nodes, or on the LAN/Internet. |
| **A2. Unauthorized tailnet node** | Is on the tailnet, can open TCP to the vault, has no grant. |
| **A3. Policy-denied or low-privilege identity** | An enrolled agent (or one attempting to enroll) requesting more than its profile allows. |
| **A4. Prompt-injected or misbehaving agent** | Has an enrolled agent's full legitimate access and tries to leak or misuse credentials. |
| **A5. Hostile upstream or import source** | An upstream that echoes the injected credential; a malicious `.env`/export file parsed by the importer. |
| **A6. Thief of a database file or backup** | Gets `vault.db` or a `.tvbk`, but not the MK sources. |
| **A7. Attacker on an agent host** | Code running as the agent's user or as another user on that host. |
| **A8. Writer of the database file** | Can edit `vault.db` (a compromised backup or sidecar container, a bad restore, a stolen volume handle) but has neither the MK nor a running vault. See [5.11](#511-an-attacker-who-can-write-the-database-file). |

### Assumptions (if any is false, the guarantees below do not hold)

1. The tailnet's control plane and every tailnet admin are honest. Node identity (WhoIs, tags,
   grants) is the root of agent authentication.
2. Your tailnet policy actually restricts who can reach the vault and what grants they hold. A
   recommended policy is in [`deploy/tailnet-policy.hujson`](../deploy/tailnet-policy.hujson).
3. The vault host and its operating system are not under attacker control (no root, no Docker
   socket access).
4. The vault and keyd hosts are separate, and an attacker does not hold both, or one plus the
   recovery kit, at once. Any two of {database, keyd KEK, recovery kit} recover the vault.
5. The operator keeps the recovery kit offline and protects their passkeys.
6. Go standard library, `golang.org/x/crypto`, `age`, `go-tpm` and the Tailscale libraries are
   correct. CI runs `govulncheck`; that reduces, not removes, supply-chain risk.
7. One human operates the vault (single operator, section 5.9).

## 4. What Tailvault protects against

Each item names the mechanism so you can check it.

1. **Passive network attacker.** Node-to-node traffic rides WireGuard. Agent-facing requests are
   also signed. *Caveat:* the default broker listener (`:8080`) and keyd's default URL are plain
   HTTP on the tailnet, so they are protected by WireGuard only. This is a deliberate default for
   keyd: WireGuard already gives authenticated encryption, and keyd gates every call on the caller's
   WhoIs identity. keyd refuses to start on a wildcard or non-tailnet `--listen` address, so it cannot
   be exposed on a LAN by mistake. For defence in depth, serve keyd over TLS with the node's Tailscale
   certificate (`--tls-tailscale`, optionally pinned with `TAILVAULT_KEYD_PIN`) or disable the plain
   broker listener (`TAILVAULT_BROKER_HTTP=off`).
2. **Unauthorized tailnet node.** Deny by default: an agent request needs a WhoIs match, the
   `tailvault.local/cap/agent` grant, an approved enrolment and a valid signature. A node without
   the grant gets `403 not_granted`. A few routes are reachable by any node that the tailnet ACL
   lets connect: `/llms.txt`, `/openapi.json`, `/ui/`, `/v1/system/status`, `/v1/system/unseal`
   (rate-limited) and the passkey/enrolment entry points. Restrict this with the ACL.
3. **Stolen agent session token.** Tokens last 10 minutes and are bound to the agent's Ed25519 key
   and to the node WhoIs reports. Replaying one from another node, or without the key, fails.
4. **Policy-denied identity.** Policy is evaluated per request on the request-line method. The
   broker rejects method-override headers and `deny_query` parameters (default `_method`), `approve`
   rules match loosely on path variants (case, percent-escapes, `;param`), and a once-approval is
   bound to the SHA-256 and length of the full request body and to the forwarded headers. Other profiles' services, leases and
   secrets are not visible to an agent. For agent-written secrets released by `use`
   (`tailvault run --secret`), the value must have been written by the caller's own profile; the
   writer's profile is recorded on each version and cannot be changed without the MK (it is part of the
   envelope AAD). A profile receives another profile's values only if policy lists it under
   `secrets.use.from_profiles`, and applying a policy warns when `use` globs overlap another
   profile's write globs. An operator-written version (for example an operator's rotate of an
   agent-created secret) is never released through `use`. An agent's `GET /v1/agent/secrets` shows a
   fingerprint only for versions that agent wrote, and fingerprints include the version number, so a
   rotate cannot be used to test guesses against another writer's value.
5. **Leakage of secrets into logs and replies via the broker.** The broker injects the credential
   itself and scans upstream responses, replacing the secret with `[REDACTED]` in raw, URL-encoded,
   hex, JSON-escaped (including `\uXXXX`), HTML-escaped and base64 (three alignments, standard and
   URL-safe, also when escaped or line-wrapped) forms; nested encodings are not covered in general,
   and the `Redactor` doc comment has the exact set. It strips `Range`
   and `Accept-Encoding` from agent requests and rejects compressed upstream bodies it cannot scan,
   so slicing and encoding cannot hide a secret. Redaction runs on streamed bodies. Every call
   writes one audit event. The server never logs secret values; leases and MCP/`--json` output
   return metadata, not values. *Limit:* redaction is pattern matching on known encodings. The
   security review lists redaction completeness as its highest-value unreviewed area; assume an
   upstream that transforms the secret (hashing, splitting, custom encoding) can defeat it.
6. **SSRF and confused deputy through the broker.** The upstream host is fixed per service,
   DNS is resolved once and pinned, private and metadata ranges are blocked unless the service is
   flagged `internal`, redirects are bounded and credentials are not carried across hosts, and an
   agent's own token is never forwarded upstream.
7. **Theft of the database file or a backup.** Secret values are ciphertext under keys that need the
   MK, which exists only wrapped by keyd's KEK and by the recovery kit. A stolen `vault.db` or
   `.tvbk` is not enough on its own (but see the plaintext metadata note in section 2).
8. **keyd alone compromised.** keyd holds the KEK but no data. It hands out the wrapped MK only
   to `tag:tailvault` nodes carrying the keyd grant, at 10 per minute per node.
9. **Fake keyd.** The vault checks the keyd it connects to (WhoIs tag, or pinned certificate) and
   checks the unwrapped MK against `mk_check` before unsealing. A mismatch leaves the vault sealed.
10. **Audit tampering by a casual database writer.** Events are hash-chained and periodically
    signed checkpoints are also sent to keyd. A full-log `tailvault audit verify` reads keyd's
    witnessed head and fails if the local chain is shorter than it or diverges from it, so deleting
    the tail, or the local checkpoint rows, is detected. keyd accepts checkpoints only from the
    wrapping node, signed by the pinned audit key. *Limits:* events after the last witnessed
    checkpoint (up to 1000 events or 1 hour by default) can still be dropped or rewritten
    undetected. keyd's pin is trust on first use, and before the vault registers its audit key keyd
    does not check signatures. A range-limited verify skips the witness. Someone who can also
    rewrite keyd's checkpoint and pin files is out of scope.
11. **Hostile import files.** Importers diff by fingerprint, never by value, and parse untrusted
    files on the operator host. Import reports show only the mask (`****(<length>)`), never a value
    hash. Parser hardening has had limited review (see REPORT.md coverage gaps).
12. **Revoked agents.** Revoking an agent deletes its sessions, revokes its leases (Postgres
    roles are dropped), and expires its approvals. An already-issued SSH certificate cannot be recalled
    and stays valid up to 10 minutes.
13. **Operator account takeover.** Passkeys only, no passwords. The request must also come from a
    node owned by a login listed in `TAILVAULT_OPERATORS`, and the cookie is node-bound. Reveal,
    export and policy changes need a step-up passkey. Removing a passkey needs a different passkey and
    the last one cannot be removed.

## 5. What Tailvault does not protect against

Each entry gives the reason and what you can do about it.

### 5.1 A compromised tailnet admin or Tailscale control plane

*Why:* agent identity is whatever Tailscale says it is. Someone who can edit the tailnet policy,
add tags or grants, or mint auth keys can create a node that WhoIs reports as `tag:tailvault`,
an agent tag, or an operator device, or can grant themselves capabilities. The same applies to a
stolen auth key.

*Mitigation:* enable [Tailnet Lock](https://tailscale.com/kb/1226/tailnet-lock) so new nodes need
signing by a key you hold; protect the admin console with passkeys; keep `tagOwners` narrow; use
ephemeral, tag-scoped auth keys; review the node list. Note that Tailnet Lock does not protect
against an admin who edits ACLs and grants. The per-agent Ed25519 key and the passkey still stop
an impersonator who has a node but not those keys. A malicious admin who also steals them wins.

*Opt-in exception:* with path-B enrollment the vault may hold one Tailscale OAuth client whose only
scope is `auth_keys`, assigned only the enrollment tag (validated against Tailscale when it is set;
sealed in the database; never returned or logged; mints capped and audited). It cannot read or change
the policy, devices or DNS. A compromised vault host with it configured can add nodes that carry only
the knock-only enrollment tag, which cannot read anything without a passkey-approved key; the operator
undoes that by revoking the client in Tailscale. See
[`docs/design/agent-enrollment-one-request.md`](design/agent-enrollment-one-request.md) §6.4.

### 5.2 Root on the vault host (or the Docker socket / orchestrator)

*Why:* the unsealed MK is in process memory. Root can read it, read decrypted secrets mid-request,
replace the binary, or edit the database and the audit log. The spec calls this out of scope, as
with any vault. The same goes for whoever controls the container platform or the Docker socket (for example Dokploy).
Process hardening narrows what an unprivileged local user can do, but does not stop root. At start
the vault and keyd set `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0` (Linux), so they write no core file
and a same-uid process cannot ptrace them or read `/proc/<pid>/mem`; the compose services also set
`ulimits: {core: 0}`. The MK is held in an `mlock`ed buffer and one AES-GCM is built per unlock and
dropped at lock. `GET /v1/system/status` reports `memory_locked`; if it is `false`, `mlock` failed
(for example `RLIMIT_MEMLOCK` is too low) and the MK may reach swap. The Go standard library keeps the
AES key schedule on the heap, outside the locked buffer, so it is dropped rather than zeroed.

*Mitigation:* run the vault on a dedicated host or VM; keep the orchestrator reachable only via
the tailnet with strong auth; check `memory_locked` is `true` (or disable swap); keep leases short and use rotation runbooks so a
breach has a bounded window. After a suspected host compromise, rotate every secret the vault held
and replace the recovery kit.

### 5.3 A same-user process reading `/proc/<pid>/environ` of `tailvault run` children

*Why:* `tailvault run --secret ...` and `--lease ...` put the credential in the child's environment
(and lease files in a `0600` file in a `0700` temp dir), and the CLI deliberately keeps it out of its
own stdout, logs and `--json` output. Linux lets any process of the same user (or root) read
`/proc/<pid>/environ`, `ptrace` the child, or read its temp files. The server and `keyd`
set `PR_SET_DUMPABLE=0` and a zero core limit (`internal/hardening`), but the CLI and the `run` child do
not, and nothing applies ptrace restrictions or a private namespace to the child.

*Mitigation:* run agents and `run` children as dedicated users; set `kernel.yama.ptrace_scope` to
`1` or higher (blocks ptrace but not same-user environ reads); put untrusted code in a separate
user, container or VM; prefer the broker, which never releases the value, over `run`; use short
Postgres/SSH leases rather than static secrets.

Related: the child inherits the parent's environment, minus the operator cookie. The child's own
stdout and stderr are **not** redacted; a child that prints its secret leaks it.

### 5.4 Malicious code inside a child that legitimately receives a secret

*Why:* once `run` hands a value to a process, Tailvault cannot control what that process does with
it: send it elsewhere, write it to disk, log it. Redaction applies to broker replies, not to child
processes. The same holds for anyone who is granted `reveal`.

*Mitigation:* grant raw-value access only to tools you trust; gate it with `approve` rules; use
short-lived or least-privilege credentials on the upstream side (scoped tokens, read-only DB
roles); restrict the child's network egress; rotate after suspicious use. Raw values are never
returned over MCP or `--json`, and `lease --reveal` needs the profile flag `allow_reveal: true`
(off by default). That flag is not a server-side boundary. It only controls whether the CLI prints
a value. The API returns lease material to any profile that is allowed the lease, because
`tailvault run` has to pass it to the child process, so a profile allowed a lease can always obtain
its material. Decide who gets a lease on that basis, not on `allow_reveal`.

### 5.5 Physical theft of an unencrypted disk

*Why:* Tailvault encrypts secret values and backups, but not the live SQLite file as a whole, and not
the host's other data. A thief with the vault disk gets plaintext metadata (secret paths, service
and policy definitions, agent records, audit rows) and ciphertext values. Values stay protected only
while the MK is not recoverable: the MK is wrapped by keyd (separate host) and the recovery kit
(offline). For keyd, a stolen disk exposes the KEK if it is protected only by a guessable passphrase. The
TPM-sealed KEK is sealed under `PolicyPCR AND PolicyAuthValue` (PCRs 0, 2, 4 and 7 by default): it
unseals only when the platform firmware, boot manager and Secure Boot state match what they were at
`keyd init` and the authValue is presented. This stops the blob and disk being used in a different
machine or vTPM, a firmware swap, changed Secure Boot keys, and booting a different boot manager.
It does **not** stop an attacker who boots other media that leaves those PCRs unchanged: PCR 7
records the Secure Boot state and the signing *authority*, not the image, so another image signed
under the same chain (for example the same distribution's live ISO via the same shim) leaves 0, 2
and 7 as they were, and with Secure Boot off at seal time any media does; PCR 4 only narrows this
to the same boot manager. The default authValue is a file next to the blob, so such an attacker
who copies the data directory also has it. Closing that needs the authValue off the disk
(`--tpm-auth-file` from a credential that the other boot cannot read) or full-disk encryption whose
key is not released to an unattended boot; a systemd credential bound only to the same PCRs
protects a stolen disk or backup without the TPM, not an alternate boot on the same TPM.
Secure Boot must be enabled for PCR 7 to mean anything. After a firmware or boot-manager update
that changes a bound PCR, the KEK must be re-sealed or re-provisioned (see
`deploy/KEYD-INSTALL.md`). Residuals: `keyd reseal` keeps the same KEK, so an older copy of the
v1 blob (for example in a VM backup that also holds the vTPM state) still unseals it until the KEK
is rotated; and until keyd runs with `--reject-legacy-wrap`, an old backup header (v1 wrapped key)
can be unwrapped by another node with a keyd unwrap grant.
An unsealed, running vault keeps the MK in RAM; a stolen powered-on machine or a cold-boot or
swap capture is out of scope.

*Mitigation:* use full-disk encryption on the vault and keyd hosts; choose a strong keyd
passphrase if you use the age file store; keep keyd and the vault on different hardware; disable or
encrypt swap; treat secret path names as sensitive.

### 5.6 Misuse of access that policy allows

*Why:* a prompt-injected agent can still do anything its policy lets it do (for example, delete
repositories through an allowed `DELETE`). Tailvault stops it from *taking* the credential, not from
*using* it within granted scope. Rate limits are shared across all agents of a profile.

*Mitigation:* narrow method and path allow-lists; `approve` rules for destructive verbs; low upstream
privilege; read the audit log.

### 5.6a A folder export releases many values for one passkey

*Why:* `secret export-folder --apply` opens every secret in a folder and seals them to an age key the
operator names, for one fresh passkey. A stolen operator session that also gets a passkey assertion
(or a coerced operator) obtains a whole folder at once instead of one secret per reveal, and the file
can be decrypted offline by whoever holds the identity. Tailvault limits this: operator-only (agents are
refused), a passkey for each export, a limit of 1000 secrets and 8 MiB, `restricted/` never exported,
an audit entry before any value is opened and a second one with the file's SHA-256 before it is sent
(no entry, no file), and an alert on the configured notification channels for every export (count and
folder only). The file is encrypted, so it stops edits and reading by anyone without the identity, but
it does not prove who made it: anyone who knows the public key can make a valid file with other values.
The destination operator must compare the file's SHA-256 with the source screen before applying. Its
expiry (at most 72 hours) is checked by the importing CLI after decryption and is a guard against
mistakes, not against someone holding the identity file; deleting the identity file is the real
protection. An imported secret is reachable at once through any rule that already matches its new
path; the import dry run lists those profiles. The key is an age X25519 key made for one transfer, not
a post-quantum one: a copy of the file recorded in transit or kept for years could be opened by a future
quantum computer from the file and the public key alone, without the identity, so do not keep or
archive transfer files, and delete both files when the transfer is done.

*Mitigation:* treat an export alert you did not expect as an incident (revoke the session, rotate the
folder); keep identity files off shared disks and delete them when the transfer is done; compare the
SHA-256 on the source screen; write policy for imported paths deliberately.

### 5.7 The recovery kit, if stolen

*Why:* it is a bearer credential. With the kit and a copy of the database or a backup, anyone can
recover the MK and decrypt the secrets it protects, bypassing keyd. Use of the kit against a live
vault is logged (`system.unseal` with method `recovery_kit`, plus alerts), but a copy used offline
leaves no trace.

A leaked kit can be revoked. `tailvault recovery regenerate` (and `tailvault rotate mk`) rotates the
master key: every secret version is re-sealed under a new MK, a new kit is issued, and the old kit
stops working against the live database and against every snapshot taken afterwards. Two limits
remain:

- **Snapshots from before the rotation** carry the old MK copies. The old kit opens them until they
  age out (30 days) or you delete them. Only deleting them, together with the old kit and the retired
  keyd KEK, crypto-shreds them.
- **Deleted and superseded values** are removed from the live database (`secure_delete`, a WAL
  truncate after each destroy, and a reaper that purges superseded versions once their 30-day
  rollback window, counted from `rotated_at`, is over), but they stay in
  existing snapshots, and so are exposed to an old kit, until the same condition holds. A rotation
  needs the server stopped (a database lock refuses it otherwise), and the audit log authenticates
  every key transition, so a database writer cannot fake one to rewrite history.
- **The trash.** A deleted secret is not removed at once: it stays sealed in the live database, and so in every new
  snapshot, for the trash retention (7 days by default) or until **Destroy now**. A credential that leaked should be
  destroyed, not trashed, and then rotated at its source. The retention adds to the snapshot age above (up to
  30 days plus the retention). `rotate mk` re-seals trashed values like live ones, so rotating the master key
  shreds them in old snapshots as it does everything else.

*Mitigation:* store the kit offline and separately from the database, keyd and its backups. After any
exposure of the kit or of an MK-bearing process image, run `tailvault rotate mk` and then take a
fresh snapshot. If the kit **and** a database copy from before the rotation leaked, secrets that
existed then are exposed: rotate them upstream. A suspected keyd KEK exposure also needs
`tailvault keyd rotate`.

### 5.8 Denial of service and availability

*Why:* the vault is a single node with no HA. A sealed vault, a down keyd or a dead tailnet stops
every agent. Resource limits exist (request and response size caps, timeouts, rate limits) but
Tailvault is not hardened against a determined flood from an authorised node.

*Mitigation:* keep backups and the recovery kit tested (`recovery verify`, restore drills); monitor
`GET /v1/system/status`.

### 5.9 Multi-operator and multi-tenant use

*Why:* v1 is single-operator: one human, one or more passkeys. There is no org model, no per-human
roles, no SSO/SAML, no separation of duties between operators and no tenant isolation. Anyone
who can authenticate as an operator can approve, reveal and change policy. "Other tenants" are only
other agents or profiles on the same vault, which are separated by policy, not by independent trust
domains.

*Mitigation:* run one vault per trust domain. Do not share operator login or passkeys between
people.

*What this means for teams:* "single operator" means one accountable human, who may enroll several
passkeys (laptop, phone, security key) and sign in from several devices. `TAILVAULT_OPERATORS` can
list more than one tailnet login, but they are equal: each can approve any request, reveal, apply
policy and read every notification channel, and there is no two-person rule. A team that needs
approver groups, roles or SSO should not treat v1 as meeting that need. Multi-operator support is a
non-goal for v1 ([roadmap](roadmap.md)).

*Notification channels:* approval notifications and the audit syslog feed leave the vault for a
third party (a chat service, a mail relay, a collector). They carry identifiers, action and path
names and a console link, never a secret value ([notifications](notifications.md),
[audit forwarding](audit-forwarding.md)). Path names can still be sensitive; use a channel you trust
with them, and note that a notification is never an approval: approving needs a passkey in the
console.

### 5.10 Other things out of scope

- **Compromise of the agent host.** An attacker on an agent host who reads `agent.key` and the session
  file can act as that agent from that node, and can read anything the agent can read, including
  rewritten `.env` backups left by `import scan --rewrite`.
- **Compromise of the operator device,** including the browser session cookie or import password files.
- **Upstream compromise.** An upstream service that stores or leaks the credential it receives.
- **Supply chain.** Dependencies and build tools, beyond pinning, `govulncheck` and SBOM.
- **The unreviewed forward proxy.** The optional forward proxy (`broker/fwdproxy`, off by default) has
  not been reviewed. Leave it disabled unless you accept that.
- **Memory-safety attacks on Go dependencies** and side channels.
- **A public-internet listener.** There is none; do not publish one.

### 5.11 An attacker who can write the database file

*What is defended:* a writer of `vault.db` who lacks the MK cannot read values, and (for versions
written since AAD v2) cannot change which path, origin, author or profile a value belongs to: those are
bound into the envelope, so a relabelled row fails to open instead of being released to an agent.
Legacy v1 envelopes bind only the secret id, version, kind and creation time, so `use` never releases a
v1 agent-written version. An agent rotate writes a new value (sealed as v2), not the old one, and a
profile without `rotate` rights cannot make a pre-upgrade secret usable again. The backup container mounts `/data`
read-only and opens the database read-only.

*Not defended:* legacy v1 *operator* rows can still be relabelled (path, origin) into an agent's
`use.operator_paths` match, because v1 binds neither; only versions written since AAD v2 are protected.
Such a writer can also delete rows or secrets, restore an older version of a secret
(rollback), edit unauthenticated columns (metadata, approval and policy rows, service routing to a
different secret), and cut or rewrite the audit log tail (detectable by `audit verify`, see item 10
in section 4, but not preventable). If your threat model
includes a database writer, treat the host, its volumes and every container that mounts them as
fully trusted, and verify the audit log after any suspected incident.

*Mitigation:* mount `/data` read-only anywhere it is not needed for writes, keep `tailvault audit
verify` in your routine, and restore only from backups you made.

## 6. Operator responsibilities

| Area | What you must do |
|---|---|
| **Tailnet policy** | Use tags, not user-owned nodes, for the vault, keyd and agents. Grant `tailvault.local/cap/agent` only to the agent tags that need it, scoped to profiles, and `tailvault.local/cap/keyd` only from `tag:tailvault` to `tag:tailvault-keyd`. Allow the minimum ports. Turn on Tailnet Lock. Protect the admin console. |
| **Operator identity** | Set `TAILVAULT_OPERATORS` to your own login. One passkey is required; register a second on a different authenticator (strongly recommended). With only one, losing it means using the recovery kit. |
| **File permissions** | Data dir `0700`; keyd KEK file `0400` and owned by the keyd service user; agent config dir `0700` and `agent.key`/`session.json` `0600`. The CLI and server create files with these modes; do not loosen them. Do not put secrets in command-line arguments. |
| **Separate hosts** | Run keyd on different hardware from the vault, and keep keyd backups in a different datastore than vault backups. |
| **Disk and swap** | Full-disk encryption on vault and keyd hosts; no core dumps from the vault container; encrypted or no swap. |
| **Keyd KEK** | Prefer TPM sealing; otherwise a strong passphrase. Use an authenticated URL: WhoIs tag check or `TAILVAULT_KEYD_PIN`. Never use `--insecure-keyd` outside tests. |
| **Backups** | Run `tailvault backup` on a schedule and off-site. Test restores in a fresh path (`restore`, `scripts/restore-drill.sh`). Check the kit with `recovery verify`. Backups are encrypted but need the kit or keyd to restore. |
| **Recovery kit** | Store offline, separately, and test it. Regenerate it after any exposure. Never email, chat or screenshot it. |
| **Policy** | Start from deny. Add `approve` rules for destructive operations. Review `policy diff` before applying. Set `allow_reveal` only where needed. |
| **Audit** | Run `tailvault audit verify` regularly, keep logs, and forward alerts to ntfy/webhook. Remember the log is tamper-evident, not tamper-proof. |
| **Agents** | Run agents as dedicated users; rotate secrets that were ever in a `run` child; revoke agents you stop using. Sweep hosts with `import scan` and rewrite plaintext credentials. |
| **Updates** | Pre-1.0 releases may break things. Pin a version and read the changelog. Keep the server and keyd on the same release. |

## 7. Reporting issues

Report suspected vulnerabilities **privately** through GitHub Security Advisories, as described in
[`SECURITY.md`](../SECURITY.md). Do not open a public issue, pull request or discussion for a
vulnerability, and never include real secrets, tokens or hostnames in a report.

If you find that a statement on this page is wrong, that is a security-relevant documentation bug.
Report it the same way if it overstates a protection.

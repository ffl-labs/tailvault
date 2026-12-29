# Tailvault security review: consolidated report

> **Historical snapshot, not the current status.** This is an internal pentest report dated 2026-12-05 (UTC), written against product commit `3518d3b`. The **NO-GO** verdict and the "currently deployed instance" mitigations in it applied to that snapshot and to the deployment that existed then. Every finding is tracked with its current status in [`../security-review-2026.md`](../security-review-2026.md); use that file, not this one, to judge the present state. The text below is kept unchanged for history.

| | |
|---|---|
| Product code reviewed | `3518d3b` (S29). `main` at `f45a320` adds only docs and `securityaudit`-tagged tests: `git diff 3518d3b f45a320` touches 20 `zz_*_test.go` files and 4 files under `docs/security/`, no product code |
| Inputs | [`threat-model.md`](threat-model.md), [`findings-crypto-storage.md`](findings-crypto-storage.md) (the card body calls it `findings-crypto.md`), [`findings-access-input.md`](findings-access-input.md), [`findings-supply-chain.md`](findings-supply-chain.md) |
| Date | 2026-12-05 (UTC) |

This is the authoritative report. Where it disagrees with a source findings file (severity, wording, deduplication), this report wins, and the reason is given in the finding.

> **Point-in-time snapshot.** Everything below (the NO-GO verdict, "every finding is open", the §7 remediation drafts) describes the tree at `f45a320`. Remediation commits have merged since; see [Remediation status](#remediation-status-as-of-9f2a993). The verdict has **not** been re-evaluated: that needs a fresh review pass.

### Remediation status as of `9f2a993`

Taken from the merged commit messages and their tests. The `securityaudit` PoCs were re-run on `7497cca` (`go test -tags securityaudit -run 'SecurityAudit|TestAudit' ./...`): every PoC that still fails belongs to a finding not listed here (CRYPTO-3 to CRYPTO-6, STORE-1 to STORE-4, AUTH-4 to AUTH-7, INPUT-2 to INPUT-4; the CRYPTO-2 PoC needs swtpm and was not re-run). "Addressed" means a fix is merged, not that a security reviewer has re-reviewed it. Findings not listed are still open.

| Finding | Status | Commit(s) |
|---|---|---|
| CRYPTO-1 (and SUPPLY-7, client side) | Addressed: unwrapped master key is verified (`mk_check`), keyd is authenticated by WhoIs tag or `TAILVAULT_KEYD_PIN`; `--insecure-keyd` is for tests only | `263acb7`, `5980821` |
| SUPPLY-1 | Addressed: build tools pinned in `tools/`, SHA-pinned least-privilege CI, fail-closed `make ci` | `361fb47`, `ade9eb2` |
| SUPPLY-9 | Addressed: Dependabot configured; `make ci` fails when a scanner is missing instead of skipping it | `361fb47`, `ade9eb2` |
| AUTH-1 | Addressed: method-override headers and `deny_query` (default `[_method]`) refused | `4decf38`, `5453047`, `4a6289c`, `b881176` |
| AUTH-2 | Addressed: once-approvals bound to the full-body SHA-256 and length | `4decf38` |
| INPUT-1 | Addressed: approve rules match loosely on path variants | `4decf38` |
| AUTH-3 | Addressed: agent revoke revokes leases and expires approvals; the reaper finishes leases of inactive agents | `135fe9f`, `5bc5ec1` |
| AUTH-9 | Addressed: JSON stderr logger honouring `TAILVAULT_LOG_LEVEL`, audited `system.unseal`, rejected-attempt counter | `ad715e2` |
| SUPPLY-3 | Addressed: dompurify >= 3.5.0 override | `db0bac6` |
| CRYPTO-3, CRYPTO-4, STORE-5 | Addressed together (SEC-8): `audit.Verify`, `tailvault audit verify` and restore read keyd's witnessed head and fail on truncation or divergence, including when local checkpoint rows were deleted; keyd verifies checkpoint signatures under a pinned audit key and accepts them only from the pinned wrapping node; `tailvault restore` refuses an older snapshot without `--accept-rollback` and lists what reverts; the vault refuses to push a checkpoint for a chain that does not contain keyd's witnessed head (so a truncation or database swap cannot be laundered into the witness), and an accepted rollback re-baselines keyd's head with a signed record. The PoCs now run untagged. Design: [SPEC addendum §7](../SPEC-addendum-security-hardening.md). Residual: trust-on-first-use pin, and a party that can also rewrite keyd's checkpoint file | SEC-8 |
| (operator lockout, not a numbered finding) | Passkey management, kit-gated recovery and security-alert inbox added | `1736536`, `5aa4342`, `21e3d16`, `08e4316`, `9f2a993` |

CRYPTO-2, CRYPTO-5, STORE-4, SUPPLY-4 to SUPPLY-6, the server side of SUPPLY-7, and the Low/Info findings other than SUPPLY-9 have no remediation commit in this range.

---

## 1. Executive summary

**Overall risk: HIGH. Release recommendation: NO-GO** for production use with real credentials until the "must-fix before release" items in §8 are closed. The currently deployed instance (`tailvault.example.ts.net`) should apply the interim mitigations in §8.3 now.

The core design holds up. Authentication cannot be skipped on any route, WhoIs fails closed, request signatures cover method, target, body, token, timestamp and nonce, the envelope crypto is sound (fresh DEK per seal, random nonces, length-prefixed AAD, constant-time KeyID check), the egress guard blocks SSRF, and 8 fuzz campaigns (about 20 M executions) found no crash. No Critical finding was found.

The problems sit at the trust boundaries the product exists to defend:

1. **CRYPTO-1 (High, reproduced).** The vault accepts any 32 bytes keyd returns as the master key, and never checks who keyd is. Whoever controls keyd, or anything answering at `TAILVAULT_KEYD_URL`, makes the vault seal every new or rotated secret under a key the attacker knows. It also silently makes new backups and a regenerated recovery kit useless. This breaks the spec's central claim that keyd compromise does not yield secret plaintext.
2. **SUPPLY-1 (High, reproduced).** The build path executes unpinned, unlocked third-party code (`npx --yes @redocly/cli@latest`, `go install …@latest`, GitHub Actions by tag). `make ci` has already done so on the build host, which is also where the keyd binary is built, and nothing signs that binary (SUPPLY-5). A compromised tool can therefore plant a rogue keyd, which is CRYPTO-1.
3. **The human-approval control is unreliable** (chain C2): three independent Medium bypasses (AUTH-1 method-override headers, INPUT-1 case and `;` path variants, AUTH-2 approval spent on a different body) let a prompt-injected agent run approval-gated destructive calls.
4. **Detection and response are weak** (chain C4): the server sends every log line to `io.Discard` (AUTH-9), break-glass unseal writes no audit event, the audit witness is never read back (CRYPTO-3), revoking an agent leaves its leases live (AUTH-3), and neither the MK nor the KEK can be rotated (CRYPTO-5).

Counts after verification and deduplication: **0 Critical, 2 High, 14 Medium, 19 Low, 2 Info** (37 findings). One source High (**SUPPLY-2**) **did not reproduce** as stated and is downgraded to Low (§5).

---

## 2. Independence of the review

Every slice was built and reviewed by AI agents. The recon and supply-chain reviews ran on a different model family from the builder. The two product-logic attack reviews and this consolidation ran on the same vendor as the builder, and on the same model that approved the slices during the build. Their findings are real (each has a failing PoC), but blind spots shared with the build-time reviewer cannot be ruled out. See §9.

---

## 3. Scope and methodology

**In scope:** everything at `3518d3b`: Go server, keyd, CLI, importers, MCP, embedded UI, `deploy/`, CI and Makefile, Go and npm dependency graphs.

**Method of the source cards**

| Card | Method | Evidence |
|---|---|---|
| Threat model | Read-only recon. Every entry point mapped to code, STRIDE per component, top 10 hypotheses | `threat-model.md` |
| Crypto / storage | Cold code read; 14 failing PoC tests (`//go:build securityaudit`), CRYPTO-2 run against swtpm 0.7.1 | `internal/{unseal,audit,keyd,backup,store,secretwrite,importer}/zz_securityaudit_test.go`, `cmd/tailvault/zz_securityaudit_test.go` |
| Access / input | Read every handler; 12 failing PoCs against the real `api.Server` stack; 8 × 3-minute fuzz campaigns | `internal/{api,authn,authn/human,policy,importer,egress}/zz_audit_*_test.go` |
| Supply chain | govulncheck, osv-scanner, npm audit, trivy, gitleaks, gosec, `go mod verify`, registry digest checks, manual review | `findings-supply-chain.md` |

**What this consolidation did**

1. Re-ran **every** tagged PoC, not only the High ones, on `f45a320` (Go 1.27.4, `GOFLAGS=-p=2 GOMAXPROCS=2`):
   `go test -tags securityaudit -count=1 -run 'SecurityAudit|TestAudit' ./internal/... ./cmd/tailvault/` → **25 FAIL** (expected: 13 crypto/storage + 12 access/input), nothing else failed. CRYPTO-2 against a fresh swtpm 0.7.1 socket → **FAIL** (reproduces).
2. **CRYPTO-1:** re-ran its 3 PoCs, then added a stronger probe of my own (not committed). The probe drives the **real** `keyd.Client` over HTTP against an `httptest` impostor that returns an attacker MK. `TryKeyd` unsealed the vault and the attacker opened a secret sealed afterwards (`"pat-after-unseal"`). The source PoC used an in-process fake; this probe shows the network client performs no identity check either.
3. **SUPPLY-1:** confirmed `ci.yml` and the Makefile as described. Confirmed that `make ci` has executed registry-resolved `@redocly/cli@latest` (v2.87.0) on this build host: npx cache `~/.npm/_npx/dfb62dab4341508f`, created 2026-12-04 02:29, last touched 22:45. No lock or integrity pin is committed for it.
4. **SUPPLY-2:** tried to reproduce "CI cannot build this tree" with a real Go 1.25.0 toolchain. **It does not reproduce** under `actions/setup-go@v5`'s default (see SUPPLY-2).
5. Re-checked SUPPLY-3 (`npm audit --package-lock-only` → dompurify 3.4.17, 1 high + 1 moderate) and SUPPLY-6 (compose `tailscale/tailscale:v1.98.10` vs `tailscale.com v1.106.3`) against the tree.
6. Deduplicated, re-rated, and built cross-category chains.

Nothing was run against the production instance. No product code was changed.

---

## 4. Findings table (sorted by severity)

Status key: **Repro** = failing PoC re-run by this card on `f45a320`; **Confirmed** = verified against the tree by inspection or tooling in this card; **Reported** = from a source card and not independently re-executed here (Low/Info only). Every finding was **open** at `f45a320`; see the remediation status above for what has merged since.

| ID | Title | Severity | Status | File(s) |
|---|---|---|---|---|
| CRYPTO-1 | Unwrapped MK never verified; keyd peer never authenticated (absorbs SUPPLY-7's client side) | **High** | Repro (3 PoCs + real-HTTP-client probe) | `internal/unseal/unseal.go:176-192`, `internal/crypto/keyring.go:62-78`, `internal/keyd/client.go:30-102`, `internal/backup/recovery.go:45-56`, `cmd/tailvault/backup.go:125-141` |
| SUPPLY-1 | Unpinned, unlocked third-party code in the build path (GHA tags, `go install @latest`, `npx @latest`) | **High** | Confirmed (config + npx cache on build host) | `.github/workflows/ci.yml:10-17`, `Makefile:40` (openapi-lint), `Makefile:18-22` |
| AUTH-1 | Broker forwards HTTP method-override headers, bypassing the method allow-list and approve rules | Medium | Repro | `internal/broker/broker.go:87-109,371-380` |
| AUTH-2 | Once-approvals bind only a 512-byte redacted body preview | Medium | Repro | `internal/broker/broker.go:184-191,584-620`, `internal/approval/approval.go:448-451` |
| AUTH-3 | Revoking an agent leaves its leases (live PG roles) active | Medium | Repro | `internal/authn/agent.go:304-323` |
| AUTH-9 | Server logs go to `io.Discard`; break-glass unseal not audited; `TAILVAULT_LOG_LEVEL` unused | Medium | Repro | `cmd/tailvault/server.go:30-61`, `internal/api/run.go:80-114,157-160`, `internal/unseal/unseal.go:200-222` |
| INPUT-1 | Case, `%xx` and `;param` path variants skip `approve` rules | Medium | Repro | `internal/policy/glob.go:103-106,173-204`, `internal/policy/engine.go:156-173` |
| CRYPTO-2 | TPM-sealed KEK: empty authValue, no PCR policy | Medium | Repro (swtpm 0.7.1) | `internal/keyd/tpm.go:126-132,181-186` |
| CRYPTO-3 | keyd checkpoint witness never read back; audit truncation or rewrite undetected | Medium | Repro | `internal/audit/audit.go:361-393`, `internal/keyd/server.go:88-96`, `internal/backup/restore.go:125` |
| CRYPTO-5 | `rotate mk` / `keyd rotate` unimplemented; kit regeneration keeps the MK | Medium | **Fixed (SEC-9)** | `cmd/tailvault/main.go:76,113-115`, `internal/backup/recovery.go:35-41`, `internal/backup/format.go:42-43` |
| STORE-4 | Envelope AAD omits path, origin and author; a DB writer relabels an operator secret and `secret-env` releases it | Medium | Repro | `internal/contract/crypto.go:56-67`, `internal/secretwrite/secretwrite.go:948-969` |
| SUPPLY-3 | dompurify 3.4.17 (CVE-2026-144292, CVE-2026-140391) in the embedded UI via monaco | Medium | Confirmed (`npm audit`) | `ui/package-lock.json:2262`, `internal/ui/dist/assets/yaml-editor-*.js` |
| SUPPLY-4 | CI never installs, audits or rebuilds the UI; committed `dist` can drift | Medium | Confirmed | `.github/workflows/ci.yml`, `Makefile` (`ci` target) |
| SUPPLY-5 | No signed releases; keyd installed by copying an unsigned binary | Medium | Reported | `deploy/KEYD-INSTALL.md:23-30`, `deploy/RUNBOOK.md:36-43` |
| SUPPLY-6 | Tailscale sidecar v1.98.10 lags the `tailscale.com` v1.106.3 module | Medium | Confirmed | `deploy/compose.yaml:12`, `go.mod:20` |
| SUPPLY-7 | keyd defaults to plaintext HTTP; `KEYD_LISTEN` not validated at start (server side; client side merged into CRYPTO-1) | Medium | Reported | `deploy/tailvault-keyd.service:18-19`, `internal/keyd/run.go:173-180`, `deploy/KEYD-INSTALL.md:81-85` |
| AUTH-4 | One global replay cache: one agent can lock out all agents | Low | Repro | `internal/authn/agent.go:54-56,96,565-590` |
| AUTH-5 | One global 1024-entry passkey ceremony table | Low | Repro | `internal/authn/human/human.go:46,181-200` |
| AUTH-6 | `use` (secret-env) not bound to the writing agent or profile | Low | Repro | `internal/secretwrite/secretwrite.go:948-969` |
| AUTH-7 | Operator creates or rotates injected credentials without step-up | Low | Repro | `internal/api/admin.go:529-534,585-590` |
| INPUT-2 | `import file` blocks forever on a FIFO | Low | Repro | `internal/importer/files.go:70-81,709-726` |
| INPUT-3 | Internal-mode egress allows metadata and quad-100 addresses | Low | Repro | `internal/egress/guard.go:60-62,122-124` |
| INPUT-4 | Pre-auth routes answer non-tailnet sources; listeners bind all interfaces | Low | Repro | `internal/contract/names.go:35-36`, `internal/api/api.go:198-213`, `internal/unseal/http.go:132-153` |
| INPUT-5 | No `ReadTimeout` / body deadline (slow-body resource hold) | Low | Reported (no PoC exists) | `internal/api/run.go:345-358` |
| CRYPTO-4 | keyd accepts unsigned checkpoints from any keyd-cap node; one seq jump wedges the witness | Low | Repro | `internal/keyd/server.go:142-157,227-246`, `internal/keyd/checkpoints.go:64-75` |
| CRYPTO-6 | keyd wrap AAD constant; not bound to the wrapping caller | Low | Repro | `internal/keyd/server.go:23,195,213` |
| CRYPTO-7 | MK memory hygiene: key schedules and JSON buffers not zeroed; vault container can core dump | Low | Reported (inspection) | `internal/crypto/keyring.go:111-116,152-197`, `internal/keyd/client.go:65-75`, `deploy/compose.yaml` |
| STORE-1 | Fingerprint equality oracle on operator values via agent rotate | Low | Repro | `internal/secretwrite/secretwrite.go:538,697-699,860-872` |
| STORE-2 | Import report prints an unkeyed `sha256(path‖value)[:12]` | Low | Repro | `internal/importer/core.go:151,174-177,512-513`, `internal/importer/cmd.go:173-174` |
| STORE-3 | Delete and rotate never destroy ciphertext (no `secure_delete`, no version purge) | Low | **Fixed (SEC-9)** | `internal/store/queries/queries.sql:138`, `internal/store/store.go:82-89` |
| STORE-5 | Restore accepts any older authenticated snapshot (no freshness check) | Low | Reported (inspection) | `internal/backup/restore.go:56-156` |
| SUPPLY-2 | CI declares Go 1.25 while `go.mod` requires 1.27.4 (**downgraded from High: did not reproduce**) | Low | Did not reproduce as stated; residual confirmed | `.github/workflows/ci.yml:13`, `go.mod:3` |
| SUPPLY-8 | `restic` inherits the full server environment and puts the repo URL on argv (absorbs CRYPTO-8's restic note) | Low | Reported | `internal/backup/restic.go:19-37` |
| SUPPLY-9 | No Dependabot/Renovate; Makefile silently skips missing scanners | Low | Confirmed | `Makefile:18-22` |
| SUPPLY-10 | Six nested npm packages lack `integrity` | Low | Reported | `ui/package-lock.json` (`@tailwindcss/oxide-wasm32-wasi/node_modules/*`) |
| AUTH-8 | `allow_reveal` is a CLI-side control; the API returns lease material to any agent allowed the lease | Info | Reported (existing test passes) | `internal/api/leases.go:94-108,199-202` |
| CRYPTO-8 | Key separation, nonce budget, two non-constant-time compares | Info | Reported | `internal/crypto/keyring.go:129-133,162,222`, `internal/authn/human/passkey.go:405` |

### Deduplication decisions

- **SUPPLY-7 ∩ CRYPTO-1.** Both report that keyd is reached over unauthenticated plaintext HTTP. The vault-side half (the client never authenticates the responder) is part of CRYPTO-1 and is fixed by CRYPTO-1's task. SUPPLY-7 keeps only the keyd-side deploy default (TLS off, wildcard `KEYD_LISTEN`).
- **SUPPLY-8 ∩ CRYPTO-8.** Both report restic env inheritance and repo URL on argv. Tracked once, as SUPPLY-8. CRYPTO-8 keeps only key separation, nonce budget and timing.
- **STORE-3 → CRYPTO-5.** STORE-3 becomes material only because the MK is permanent. Both stay listed, but STORE-3's crypto-shredding is delivered by CRYPTO-5.
- **CRYPTO-3 / CRYPTO-4 / STORE-5.** One witness subsystem. CRYPTO-4 must be fixed together with CRYPTO-3, or CRYPTO-3's fix fails closed (DoS). STORE-5 is a consumer of the fixed witness.
- **AUTH-9 and threat-model hypothesis 4.** The unauthenticated break-glass endpoint itself is by design (the kit is a 256-bit secret, rate-limited per peer). The finding is that its use is invisible. Tracked as AUTH-9.
- **Corrections to source text.** SUPPLY-1's rationale cites "the default `GITHUB_TOKEN` (see SUPPLY-3)". SUPPLY-3 is dompurify, so that cross-reference is wrong, and the token claim is re-scoped below. The source table lists SUPPLY-2 as High; it is re-rated Low.

---

## 5. Detailed findings

Critical and High findings are given in full. Medium and Low findings are summarised here; the source files hold the full write-ups, PoC output and fix detail, and the anchors are linked.

### CRYPTO-1 (High): the vault trusts any MK from any responder at the keyd URL

**Verified.** Three source PoCs fail as designed:
- `TestSecurityAudit_CRYPTO1_UnsealAcceptsAttackerChosenMK`: the vault unseals, and the attacker opens `"new-db-password"`.
- `…_BackupUnderWrongMKIsUnrestorable`: the real kit cannot restore, with `snapshot is corrupt, tampered or encrypted under a different key`.
- `…_RegenerateKitWrapsWrongMK`: `VerifyKit(new kit)=nil`, but restoring with it fails.

My additional probe put the **real `keyd.Client`** in front of an HTTP impostor. It unsealed, and the attacker opened `"pat-after-unseal"`.

**Root cause.**
- `TryKeyd` passes `keyd.Unwrap`'s output straight to `ring.Unlock` (`unseal.go:176-192`).
- `Keyring.Unlock` derives a KeyID from whatever it is given and compares it with nothing (`keyring.go:62-78`). Each envelope already carries the KeyID of the MK that sealed it, and `Open` checks it, so the information needed for a check exists; it is simply never consulted at unlock.
- `keyd.Client` is a bare `http.Client` against `TAILVAULT_KEYD_URL`, which compose sets to `http://100.x.y.z:8443`. It does no WhoIs on the responder and uses no TLS by default.

**Who can trigger it.** Anyone controlling the keyd host or process (via CRYPTO-2, an unsigned binary swap per SUPPLY-5, or a build-host compromise per SUPPLY-1), or anyone answering at that tailnet IP: a tailnet admin, a stolen auth key plus IP reassignment, or a stale IP after a keyd rebuild.

**Impact.** On the next vault restart:
- The vault reports *unsealed*. Old secrets fail to open.
- Every new or rotated secret is sealed under the attacker's MK. The natural operator response to "secrets fail to decrypt" is to rotate them, which hands them to the attacker. That includes agent-generated secrets, the SSH CA key and `db_admin`.
- The audit, fingerprint and backup subkeys derive from the attacker's MK.
- Backups become unrestorable with the real kit, and after 30 days prune has deleted every good snapshot.
- `recovery regenerate` overwrites the only working recovery copy.
- With AUTH-9, none of this is logged.

This breaks SPEC §1/§3: "a keyd compromise must not yield secret plaintext".

**Why High, not Critical.** It needs control of keyd or of the keyd address, plus a vault restart, and it cannot read secrets that existed before the attack.

**Fix:** remediation task **R-1** (§7).

### SUPPLY-1 (High): unpinned, unlocked third-party code runs in the build path

**Verified.**
- `.github/workflows/ci.yml` uses `actions/checkout@v4`, `actions/setup-go@v5` and `actions/setup-node@v4` (tags, not SHAs), has no `permissions:` block, and runs `go install …/staticcheck@latest` and `…/govulncheck@latest`.
- `Makefile`'s `openapi-lint` runs `npx --yes @redocly/cli@latest`. npx resolves `@latest` and its dependency tree from the registry at run time, with no committed lock or integrity hash.
- `make ci` has executed this on the build host: the npx cache holds `@redocly/cli` 2.87.0 resolved from `@latest`.
- The Makefile silently skips staticcheck and govulncheck when they are missing (SUPPLY-9).

**Re-scoped impact** (the source rationale overstated the CI part):
- **Today, on the build host.** Each `make ci` executes whatever npm serves as `@redocly/cli@latest`, with the developer's privileges. This is the host that builds and copies the keyd binary (`deploy/KEYD-INSTALL.md`: "build … or `docker cp` … verify its SHA-256 against the release", with no signed release; see SUPPLY-5). It also holds operator e2e passkeys and agent keys. One compromised npm release gives an attacker a path to a backdoored keyd, which is CRYPTO-1 and full compromise of every future secret. The Go `@latest` installs carry somewhat less risk, because the Go checksum database makes a published version immutable and public, but a compromised maintainer can still publish a new version.
- **GitHub Actions: latent.** The repository has **no git remote**, so the workflow runs nowhere today. Once it is pushed, a moved action tag or a malicious `@latest` runs with the job's `GITHUB_TOKEN`. That token is read-only by default on repositories created since 2023 unless the org default was changed. The job holds no other secrets and publishes no release artefacts, so the main CI risk is a forged green check rather than repository takeover.

**Why still High.** The vulnerable step runs on the machine that produces the most trusted artefact (keyd), and nothing downstream (signing, attestation, reproducible-build comparison) would detect a tampered output. Severity rests on that chain (C1), not on GitHub Actions.

**Fix:** remediation task **R-2** (§7).

### SUPPLY-2 (downgraded High → Low): CI declares Go 1.25 while `go.mod` requires 1.27.4

**Did not reproduce as stated.** The source said "`go build` / `govulncheck` on GHA will refuse the module … CI cannot pass on `main`". With a real Go 1.25.0 toolchain:
- In the repo with the default `GOTOOLCHAIN=auto`, `go version` printed `go: downloading go1.27.4` and then `go version go1.27.4`. Go's toolchain switching fetches the required toolchain, checksum-verified via `sum.golang.org`.
- Only `GOTOOLCHAIN=local` fails: `go.mod requires go >= 1.27.4 (running go 1.25.0; GOTOOLCHAIN=local)`.
- `actions/setup-go@v5` does not set `GOTOOLCHAIN` (checked in `src/main.ts`), so CI would build.

**Residual (Low).** The workflow's declared version is fiction. The toolchain is fetched implicitly at build time, and setup-go's cache key uses the wrong version. Fix with `go-version-file: go.mod`; fold it into R-2.

### Medium findings (summary)

- **AUTH-1 — method-override headers forwarded.** `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override` (and `_` spellings, re-canonicalised) reach the upstream; policy decided on the request-line method. On upstreams honouring overrides (Google APIs, Rails, Laravel, Symfony, ASP.NET, Express) an agent allowed POST/GET runs DELETE without meeting `approve`. [Source](findings-access-input.md#auth-1--broker-forwards-http-method-override-headers-medium).
- **AUTH-2 — once-approval body binding.** Approval compares a 512-byte, key-redacted preview, so an approved body can be swapped for another with the same prefix and any tail (PoC deletes `refs/heads/main` after approval for `feature-123`). [Source](findings-access-input.md#auth-2--once-approvals-bind-only-a-512-byte-redacted-body-preview-medium).
- **AUTH-3 — agent revoke is not a kill switch.** Leases (PG roles `VALID UNTIL` up to `max_ttl`, SSH certs) survive revocation; contradicts SPEC §6. [Source](findings-access-input.md#auth-3--agent-revocation-does-not-revoke-the-agents-leases-medium).
- **AUTH-9 — no server logs, unaudited break-glass.** `runServer` never sets `Options.Log`; `Wire` falls back to `io.Discard`. Break-glass unseal, audit-append failures (after the upstream call was made), deny-all policy fallback are invisible. [Source](findings-access-input.md#auth-9--the-server-discards-all-logs-break-glass-unseal-leaves-no-trace-medium).
- **INPUT-1 — approve rules are byte-exact.** `DELETE /repos/ACME/prod`, `/repos/acme/prod;x=1`, `%41cme` etc. miss `approve` and hit a broad `allow`; GitHub resolves them to the gated resource. 5/5 variants bypass. [Source](findings-access-input.md#input-1--upstream-equivalent-path-variants-skip-approve-rules-medium).
- **CRYPTO-2 — TPM seal has no policy.** Anyone with TPM access on the keyd host plus the 0400 blob, or an offline boot of the VM with its vTPM, unseals the KEK. [Source](findings-crypto-storage.md#crypto-2-the-tpm-sealed-kek-has-an-empty-authvalue-and-no-pcr-policy).
- **CRYPTO-3 — witness never consulted.** Delete tail + local checkpoint rows, or rewrite history after dropping checkpoints: `Verify` returns nil. [Source](findings-crypto-storage.md#crypto-3-the-keyd-checkpoint-witness-is-never-consulted).
- **CRYPTO-5 — no key rotation.** MK is permanent; a leaked kit plus any older snapshot header yields the current MK forever. [Source](findings-crypto-storage.md#crypto-5-mk-and-kek-rotation-are-not-implemented-and-kit-regeneration-does-not-revoke).
- **STORE-4 — authorization columns not integrity-protected.** A DB writer (e.g. the `backup` container, which mounts `/data` rw, or a Docker-volume holder) relabels an operator PAT as an agent-written secret; `secret-env` decrypts it for an agent. [Source](findings-crypto-storage.md#store-4-the-envelope-aad-omits-path-origin-and-author).
- **SUPPLY-3 — dompurify 3.4.17 in the operator UI.** Known SAFE_FOR_TEMPLATES bypasses; no demonstrated XSS (React + CSP `script-src 'self'`), but it ships in the origin that holds the operator cookie. [Source](findings-supply-chain.md#supply-3--known-vulnerable-dompurify-shipped-in-the-operator-ui).
- **SUPPLY-4 — UI not built or audited in CI.** [Source](findings-supply-chain.md#supply-4--ci-never-installs-audits-or-rebuilds-the-ui).
- **SUPPLY-5 — unsigned binaries/images.** [Source](findings-supply-chain.md#supply-5--no-signed-updates-install-path-is-copy-the-binary).
- **SUPPLY-6 — sidecar/module skew on the identity plane.** [Source](findings-supply-chain.md#supply-6--tailscale-sidecar-image-lags-the-go-module-by-several-minors).
- **SUPPLY-7 — keyd plaintext HTTP default (server side).** [Source](findings-supply-chain.md#supply-7--keyd-default-is-plaintext-http-listen-address-is-unsanitized-env).

### Low and Info findings

See the table in §4 and the source files: [access/input](findings-access-input.md#findings), [crypto/storage](findings-crypto-storage.md#summary), [supply chain](findings-supply-chain.md#findings). None of them changes the release decision on its own. Several of them are links in the chains in §6: AUTH-8, INPUT-4, CRYPTO-4, CRYPTO-6, STORE-3 and STORE-5.

---

## 6. Exploit chains (cross-category)

| ID | Chain | Links | Resulting impact | Chain rating |
|---|---|---|---|---|
| **C1** | **Build host → rogue keyd → silent key substitution** | SUPPLY-1 (unlocked `npx @latest` on build host) → SUPPLY-5 (unsigned keyd binary copied to node B) → CRYPTO-1 (vault accepts keyd's MK, never authenticates keyd) → AUTH-9 (no log of anything) → CRYPTO-5 (no rotation to recover) | Every secret created or rotated after the next restart is readable by the attacker from any DB copy or backup. Backups and the regenerated kit become useless. Detection only through "old secrets fail to decrypt", and the natural response (rotate) feeds the attacker. Alternative entry: CRYPTO-2 (local foothold on keyd host → KEK) | **High** (Critical if keyd host is shared or weakly administered) |
| **C2** | **Approval gate is not a security boundary** | AUTH-1 (method override) ∥ INPUT-1 (case/`;`/`%xx` path variants) ∥ AUTH-2 (approval spent on altered body) | A prompt-injected agent with a typical "allow broad, approve destructive" policy runs approval-gated DELETE/PUT/POST with the vault's credential, three independent ways. The operator either never sees a request, or approves one body and another is sent | **High** (aggregate of three Mediums against one advertised control) |
| **C3** | **DB-write foothold → plaintext release + erased trail** | STORE-4 (relabel operator PAT as agent-written under an agent's `use` path) → `POST /v1/agent/secret-env` returns plaintext → CRYPTO-3 (delete audit tail and checkpoint rows; `Verify` passes) → CRYPTO-4 (poison witness so the CRYPTO-3 fix wedges) → STORE-5 (restore of an older snapshot not flagged) | A party with write access to `vault.db` but **no MK** (compromised `backup` container: same image, `/data` mounted rw, shared tailnet identity) extracts operator credentials through a legitimate agent and removes the evidence | **Medium-High** (precondition is host-adjacent) |
| **C4** | **Incident response is blind and toothless** | AUTH-9 (no logs) + break-glass not audited + CRYPTO-3 (audit can be rewritten) + AUTH-3 (revoke leaves PG roles/SSH certs alive) + AUTH-8 (any lease-allowed agent gets raw material) + CRYPTO-5 (no MK/KEK rotation) + STORE-3 (deleted values persist) | After a detected agent compromise the operator's revoke does not stop DB access for up to `max_ttl`. After a suspected key exposure there is no rotation. During the incident there are no server logs to scope it | **Medium-High** |
| **C5** | **Leaked recovery kit is permanent and silent** | Unauthenticated break-glass (by design) + INPUT-4 (answers non-tailnet sources on non-sidecar deploys) + AUTH-9 (unseal unlogged) + CRYPTO-5 (regeneration keeps MK) + STORE-3 (superseded and deleted versions never purged) | A kit leak cannot be revoked. Every snapshot in the 30-day window plus the old header yields the current MK, including values "deleted" since | **Medium** |
| **C6** | **Keyd-plane lateral movement** | A second `tag:tailvault` node (staging vault, mis-granted node) + CRYPTO-6 (wrap AAD not caller-bound) + CRYPTO-4 (unsigned checkpoints) + snapshot headers carry `mk_wrapped_keyd` in plaintext | The staging/second vault node unwraps the production MK from a backup header and poisons the production witness | **Medium** (needs grant misconfiguration) |

---

## 7. Remediation task drafts (Critical and High)

Each draft can be filed as an issue as is. Each one ends with the standard implementer workflow from AGENTS.md: build, vet and `test -race` green, then request review.

### R-1 — `SEC-1: verify unwrapped MK and authenticate keyd (CRYPTO-1, SUPPLY-7 client side)`

**Owned paths:** `internal/unseal`, `internal/crypto` (keyring only), `internal/keyd` (`client.go`), `internal/backup` (`recovery.go`, `restore.go`), `internal/api/run.go` (keyd client wiring), `cmd/tailvault/backup.go`, `deploy/` docs. Contract change allowed only if needed: one new `system` key name. Explain it in the commit message.

**Spec**
1. **Key-check value.**
   - At `Initialize`, store `mk_check = HMAC-SHA256(HKDF(MK, "tailvault/mk-check/v1"), "tailvault mk check")` in `system`.
   - Add `crypto.Keyring.Check(mk []byte, want []byte) error` (constant time). Call it **before** `Unlock` on every path that loads an MK: `TryKeyd`, `UnsealWithRecovery`, `backup` unseal (`cmd/tailvault/backup.go`), `backup.Restore`/`recoverMK`, `RegenerateKit` and `unsealFromDB`.
   - On mismatch: stay sealed with reason `unwrapped key does not match this vault`, zero the candidate, and return `sealed`.
2. **Backfill for existing vaults (no break-glass required).** If `mk_check` is absent, accept the candidate MK only if it opens at least one existing envelope: the KeyID in `secret_versions` must equal the candidate's KeyID **and** one `Open` must succeed. Alternatively, it must verify the latest stored audit checkpoint signature. Then store `mk_check`. If the vault has no envelopes and no checkpoints, store `mk_check` from the candidate and log a warning. Never backfill from a candidate that fails these checks.
3. **Authenticate keyd.**
   - `keyd.Client` gets an optional peer verifier. In the server and backup wiring, resolve the dialled peer via LocalAPI WhoIs (the vault already has the socket) and require tag `tag:tailvault-keyd` before sending a request body or accepting a response. Do this with a custom `DialContext` that checks the remote address after connect.
   - Also accept `https://` keyd URLs with an optional pinned SPKI hash (`TAILVAULT_KEYD_PIN`).
   - If neither WhoIs nor a pin is available, refuse to start unless `--insecure-keyd` is given (tests only).
4. `RegenerateKit` must refuse an MK that fails step 1, whatever path recovered it.
5. Log every unseal attempt with its method and result. This depends on R-3/AUTH-9 having a real logger, so if AUTH-9 is not fixed yet, at least return the reason in `/v1/system/status`.
6. Docs: `deploy/KEYD-INSTALL.md` and `deploy/RUNBOOK.md`. Say what "unwrapped key does not match this vault" means and how to recover (break-glass with the real kit).

**Acceptance**
- Remove `//go:build securityaudit` from `internal/unseal/zz_securityaudit_test.go` and from the CRYPTO-1 tests in `internal/backup/zz_securityaudit_test.go` (move them to normal test files if the file also holds other findings' tests). All three must **pass**.
- New tests:
  - (a) A real `keyd.Client` against an `httptest` impostor returning a random MK leaves the vault sealed. This is the consolidation probe from §3, step 2.
  - (b) A WhoIs fake returning `tag:agent-x` for the keyd address makes `TryKeyd` fail before any key material is sent. Assert the impostor received no request body.
  - (c) An existing vault without `mk_check` backfills from the real keyd and refuses a wrong MK.
  - (d) A vault with no envelopes backfills on first unseal.
  - (e) `RegenerateKit` with a wrong MK fails and leaves `mk_wrapped_recovery` unchanged.
- Mutation check: make the `Check` call a no-op, and tests (a), (c) and (e) must fail.
- `go build ./... && go vet ./... && go test -race ./...` green. `go test -tags securityaudit -run CRYPTO1 ./internal/...` passes.

### R-2 — `SEC-2: pin and lock every build-path tool; least-privilege CI (SUPPLY-1, SUPPLY-2 residual, SUPPLY-9)`

**Owned paths:** `.github/workflows/ci.yml`, `Makefile`, new `tools/` (separate `go.mod`/`go.sum` and `package.json`/`package-lock.json`), `deploy/RUNBOOK.md` ("Updating pins"), `.github/dependabot.yml`.

**Spec**
1. **GitHub Actions.**
   - Pin every `uses:` to a full 40-character commit SHA with a version comment (`actions/checkout@<sha> # v4.x.y`).
   - Add top-level `permissions: contents: read`.
   - Set `go-version-file: go.mod` (replaces `'1.25'`) and `GOTOOLCHAIN: local` in the job env, so a version mismatch fails loudly instead of downloading.
   - Set `persist-credentials: false` on checkout.
2. **Go tools.** Create `tools/go.mod` (a separate module, so the product module graph and govulncheck scope are unchanged) with `tool` directives for `honnef.co/go/tools/cmd/staticcheck` and `golang.org/x/vuln/cmd/govulncheck` at explicit versions, plus the committed `tools/go.sum`. The Makefile runs them as `go tool -modfile=tools/go.mod staticcheck ./...`. Remove `go install …@latest` from CI.
3. **npm tool.** Move `@redocly/cli` to an exact-version devDependency in `tools/package.json` with a committed `tools/package-lock.json` (integrity hashes). `openapi-lint` runs `npm ci --prefix tools --ignore-scripts` and then `tools/node_modules/.bin/redocly lint api/openapi.yaml`. Remove every `npx --yes …@latest` from the repo (`grep -rn '@latest' Makefile .github scripts e2e` must be empty, except docs explaining the ban).
4. **Fail closed.** `make ci` fails if staticcheck or govulncheck cannot run (SUPPLY-9); it does not skip them.
5. Add `.github/dependabot.yml` for `gomod` (root and `tools/`), `npm` (`ui/`, `tools/`), `github-actions` and `docker` (`deploy/compose.yaml`, `Dockerfile`).
6. RUNBOOK: build keyd binaries only from a clean checkout with `make ci` already run from locked tools, and record `sha256sum` of the binary next to the release tag until SUPPLY-5 signing lands.

**Acceptance**
- `deploy/deploy_test.go` (or a new `ci_test.go` in the `deploy` package) parses `ci.yml` and fails if:
  - (a) any `uses:` ref is not a 40-hex SHA;
  - (b) `permissions` is missing or grants more than `contents: read`;
  - (c) `go-version` is hard-coded instead of `go-version-file: go.mod`;
  - (d) the Makefile or the workflow contains `@latest`;
  - (e) `tools/package-lock.json` has an entry without `integrity`.
- `make ci` passes from a clean clone with an empty npx cache and with no network access after `go mod download` and `npm ci` have run. This proves nothing is fetched at lint time.
- Mutation check: change one action back to `@v4`, and the deploy test must fail.
- Existing `go build/vet/test -race ./...` stays green.

### Drafts for the other must-fix items (Medium, release-blocking per §8)

These are shorter, but each can be filed as written.

- **R-3 `SEC-3: server logging + audited break-glass (AUTH-9)`.** Owned paths: `cmd/tailvault/server.go`, `internal/api/run.go`, `internal/unseal`. Default `Options.Log` to a JSON handler on stderr at `TAILVAULT_LOG_LEVEL` (default `info`). Append a `system.unseal` audit event (`method=keyd|recovery_kit`, peer address) once the audit chain is available after unseal. Count rejected break-glass attempts in `/v1/system/status`. Make the broker log at `error` level when an audit append fails. Acceptance: `TestAuditServerLogsByDefault` passes untagged, plus a test that break-glass unseal leaves one audit row.
- **R-4 `SEC-4: approval integrity in the broker and policy (AUTH-1, AUTH-2, INPUT-1)`.** Owned paths: `internal/broker`, `internal/approval`, `internal/policy`.
  - Refuse requests that carry any method-override header (`invalid_request`). Add a per-service `deny_query`, default `[_method]`.
  - Bind once-approvals to `BodySHA256` of the full body and show the hash and length in the UI.
  - Evaluate `approve` rules against a case-folded, `;param`-stripped, fully percent-decoded path, while `allow` stays strict.
  - Acceptance: `TestAuditBrokerDropsMethodOverrideHeaders`, `TestAuditOnceApprovalBindsWholeBody` and `TestAuditApproveRuleNotBypassedByPathVariants` pass untagged, and `FuzzGlobMatch` still passes.
- **R-5 `SEC-5: agent revoke revokes leases and approvals (AUTH-3)`.** Owned paths: `internal/authn`, `internal/lease`, `internal/api`. After the revoke transaction commits, revoke the agent's active leases using `context.WithoutCancel` with a timeout, and expire its approvals. The reaper also finishes leases whose agent is not active. Acceptance: `TestAuditAgentRevokeRevokesLeases` passes untagged, and the provider revoke is called against an embedded PG (the existing `lease/pg` test harness).

---

## 8. Prioritised remediation plan

### 8.1 Must-fix before release (go/no-go gate)

| Order | Item | Findings | Why it gates release |
|---|---|---|---|
| 1 | R-1 | CRYPTO-1 (+ SUPPLY-7 client side) | Breaks the keyd trust-domain separation that the whole key hierarchy rests on |
| 2 | R-2 | SUPPLY-1 (+ SUPPLY-2, SUPPLY-9) | Entry point of chain C1; the fix is cheap |
| 3 | R-3 | AUTH-9 | Without logs no other control can be monitored; it is a one-line default plus one audit event |
| 4 | R-4 | AUTH-1, AUTH-2, INPUT-1 | Chain C2: the advertised human-approval control can be bypassed by the actor it exists to stop (a prompt-injected agent) |
| 5 | R-5 | AUTH-3 | Chain C4: revoke must be a kill switch, as SPEC §6 promises |
| 6 | SUPPLY-3 | dompurify | `overrides: {"dompurify": ">=3.5.0"}`, rebuild `internal/ui/dist`. Cheap, and it ships in the cookie-holding origin |

**Release decision.** NO-GO now. GO when items 1–6 are merged and their PoC tests pass untagged on `main`, and a re-review on a **non-Anthropic** provider (§9) of R-1 and R-4 raises no new High.

### 8.2 Follow-up (next milestone, in order)

1. **CRYPTO-3 + CRYPTO-4 + STORE-5:** keyd witness read-back, signed checkpoints, freshness on restore. Fix together. *Done in SEC-8; see the remediation status table.*
2. **CRYPTO-5 + STORE-3:** implement `rotate mk` and `keyd rotate`, purge superseded versions, `secure_delete`.
3. **STORE-4:** AAD v2 with path, origin and created_by; mount `/data` read-only in the backup container.
4. **CRYPTO-2:** PCR policy on the TPM seal (needs `keyd rotate` for re-seal after firmware updates).
5. **SUPPLY-5 + SUPPLY-7 server side:** cosign-signed image and keyd binary; keyd TLS by default and refuse a non-tailnet listen address.
6. **SUPPLY-4, SUPPLY-6, SUPPLY-10:** UI build and audit in CI, sidecar version bump, nested integrity.
7. **Low and Info batch:** AUTH-4/5 (per-principal quotas), AUTH-6 (profile-bound `use`), AUTH-7 (step-up on credential rotate), INPUT-2..5, CRYPTO-6/7/8, STORE-1/2, SUPPLY-8, AUTH-8 docs.

### 8.3 Interim mitigations for the running instance (no code change)

- **CRYPTO-1:**
  - After every vault restart, check that a known canary secret still opens (operator reveal with step-up, or an agent-written canary through `run --secret`). If it fails, **do not rotate anything**: seal the vault and investigate keyd.
  - Confirm that `TAILVAULT_KEYD_URL`'s IP belongs to the keyd node (`tailscale whois <ip>` shows `tag:tailvault-keyd`).
  - Enable Tailnet Lock if available.
- **SUPPLY-1:** stop running `make ci` and `make openapi-lint` on the operator or build host until R-2 lands. Build keyd binaries from a clean checkout and record their hashes.
- **AUTH-9:** watch `/v1/system/status` for unexpected seal and unseal transitions.
- **AUTH-1 / INPUT-1:** until R-4 lands, write policies that **allow** only non-destructive methods and paths, rather than relying on `approve` nested inside a broad `allow`.
- **AUTH-3:** after revoking an agent, revoke its leases by hand (`DELETE /v1/leases/{id}`) and drop its PG roles.

---

## 9. Coverage gaps and residual risk

### 9.1 Coverage gaps (not reviewed, or reviewed weakly)

1. **Vendor independence.** Crypto/storage, access/input and this consolidation ran on the same model family that built the product and approved every slice during the build. Only recon and supply chain ran on a different one. **Recommendation:** re-run the crypto and broker/authn review, at minimum against the R-1 and R-4 fixes, on a different model family before GA.
2. **Broker response redaction completeness** (threat-model hypothesis 1: URL-encoding variants, base64url, `Range`/206, SSE, compression). The access card marked it out of scope as belonging to another card, but no card covered it. This is the highest-value unreviewed area.
3. **No live or dynamic testing.** No card probed the production instance (read-only was permitted) or ran the live throwaway-vault script (not shipped in this repo). INPUT-5 has no executed PoC.
4. **Lease providers.** SSH CA certificate constraints (`force-command`, `source-address`, principals) were not reviewed. Postgres was reviewed only for DDL quoting.
5. **Forward proxy** (`broker/fwdproxy`, unsigned `AuthenticateProxy`). Off by default and not attacked. Treat it as unreviewed if anyone enables it.
6. **MCP.** `create_secret.value` entering model context was accepted as a design residual. There was no adversarial prompt-injection exercise against `llms.txt` and the tool descriptions.
7. **gosec G115 (34 integer-overflow hits)** in the importers (KeePass/argon2 parameters, tfvars, git index). The supply-chain card flagged them as "possible product bugs, out of scope", and nobody triaged them. Fuzzing found no crash, but fuzzing does not cover the argon2 parameter paths with large values.
8. **UI.** No dynamic XSS testing of the YAML editor or audit viewer. The dompurify exposure is assessed only statically.
9. **Tooling gaps.** semgrep, trufflehog and a container-image CVE scan (no Docker daemon) were not run. Gitleaks covered only the 106 commits of this clone.
10. **WhoIs and userspace networking** (threat-model hypothesis 3) was verified by code reading and existing tests only. Nothing ran on a real second tailnet node.

### 9.2 Residual risk accepted by design (SPEC §1, unchanged)

- Root on the vault host, or the Dokploy/Docker socket, means full compromise (MK is in RAM). CRYPTO-7 slightly widens this to crash dumps.
- A prompt-injected agent misusing operations that policy **allows** is accepted. This report only treats *bypasses* of approve and allow as defects.
- Trust in the Tailscale control plane and tailnet admins (WhoIs truth). Tailnet Lock is the mitigation.
- The recovery kit is a bearer credential for break-glass. That is accepted, provided its use is logged (R-3) and it can be revoked (CRYPTO-5).
- Profile-wide service rate limits are shared by all agents in a profile.

### 9.3 Residual risk after the must-fix items

Once §8.1 is complete, the remaining exposure is Medium. The biggest pieces are:
- the audit trail can still be rewritten by a DB writer (C3) until CRYPTO-3/4 land;
- the MK cannot be rotated (C5) until CRYPTO-5 lands;
- keyd's KEK has no PCR binding (CRYPTO-2);
- the redaction-completeness gap above, which is unknown rather than low.

---

## Appendix: reproduction commands (this card)

```sh
cd <worktree on main@f45a320>; export PATH=$HOME/.local/go/bin:$PATH GOFLAGS=-p=2 GOMAXPROCS=2
# all tagged PoCs: expect 25 FAIL (13 crypto/storage + 12 access/input), CRYPTO-2 skipped
go test -tags securityaudit -count=1 -run 'SecurityAudit|TestAudit' ./internal/... ./cmd/tailvault/
# CRYPTO-2 against swtpm (setup as in e2e/tpm/swtpm-live.sh): expect FAIL
TAILVAULT_E2E_TPM=1 TAILVAULT_TPM_DEVICE=<swtpm.sock> go test -tags securityaudit -count=1 -run SecurityAudit_CRYPTO2 ./internal/keyd
# SUPPLY-2 re-check: Go 1.25.0 auto-switches to the go.mod toolchain; only GOTOOLCHAIN=local fails
G=$(go env GOMODCACHE)/golang.org/toolchain@v0.0.1-go1.25.0.linux-amd64/bin/go   # fetched via GOTOOLCHAIN=go1.25.0 go version
$G version                     # -> go: downloading go1.27.4 ... go version go1.27.4
GOTOOLCHAIN=local $G build ./...   # -> go.mod requires go >= 1.27.4 (running go 1.25.0; GOTOOLCHAIN=local)
# SUPPLY-1 evidence on the build host
cat ~/.npm/_npx/*/package.json   # {"dependencies":{"@redocly/cli":"^2.87.0"},"_npx":{"packages":["@redocly/cli@latest"]}}
```

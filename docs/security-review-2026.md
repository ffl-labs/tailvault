# Security review summary (2026)

This is the public summary of Tailvault's first internal security review and of the remediation work
that followed. It lists what was found, by class and severity, what has been fixed, what is accepted
as a design limit, and what is still open. It contains no deployment details.

For the protections Tailvault claims and the ones it does not, read the
[threat model](threat-model.md). For how to report a vulnerability, read
[`SECURITY.md`](../SECURITY.md).

> **Status: internal review only.** The review was done by AI agents working for the maintainer, not
> by an independent firm. An external review is planned before 1.0 (see `SECURITY.md`). Judge
> Tailvault against the current tree; this page is a snapshot.

## Scope and method

- **What was reviewed:** the whole product tree as of early December 2026: Go server, keyd, CLI,
  importers, MCP server, embedded web UI, deployment files, CI and Makefile, and the Go and npm
  dependency graphs.
- **How:** four review tracks (threat-model recon, crypto and storage, authentication/authorization and
  input handling, supply chain), then a consolidation pass that re-ran every proof of concept,
  removed duplicates and re-rated severities. Each confirmed finding has a proof-of-concept test in
  the tree behind the `securityaudit` build tag. The test asserts the *secure* behaviour, so it fails
  while the finding is open and passes once it is fixed. A further 8 fuzz campaigns (about 20 million
  executions) found no crash.
- **Closure audit:** in December 2026 every finding was re-checked against the current tree. Every
  `securityaudit` PoC was re-run (TPM ones against a software TPM), the regression tests of every
  fix were run, and several fixes were mutation-tested: the fix was disabled and the regression test
  confirmed to go red.
- **Not reviewed or reviewed weakly:** see [Coverage gaps](#coverage-gaps).

Run the open-finding PoCs yourself:

```sh
go test -tags securityaudit -count=1 -run 'SecurityAudit|TestAudit' ./...
```

Every test that fails is an open finding from the table below. The TPM tests, including the
CRYPTO-2 PoC (now a normal test, no build tag), skip unless `TAILVAULT_E2E_TPM=1` and
`TAILVAULT_TPM_DEVICE` point at a (software) TPM; `e2e/tpm/swtpm-live.sh` starts one and runs them.

## Results at a glance

37 findings: 0 Critical, 2 High, 14 Medium, 19 Low, 2 Info.

| Severity | Total | Fixed | Accepted risk | Open |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 2 | 2 | 0 | 0 |
| Medium | 14 | 13 | 0 | 1 |
| Low | 19 | 18 | 1 | 0 |
| Info | 2 | 0 | 2 | 0 |
| **Total** | **37** | **33** | **3** | **1** |

Both High findings and every item the review marked "must fix before release" are fixed. 1
finding (Medium) is still open, and it is tracked for remediation. None of the open
findings lets a party with no foothold reach secret values. Each needs at least one of:
- write access to the vault database;
- control of a tailnet node with a keyd grant;
- an operator session or an operator-owned device;
- influence over the DNS of a service marked `internal`;
- control of the release or distribution channel;
- physical access to the keyd machine, and then only if the machine was booted in a state that
  leaves the bound PCRs (firmware, boot manager, Secure Boot state) unchanged *and* the attacker also
  has the authValue. The default authValue file sits next to the blob, and PCR 7 records the Secure
  Boot authority rather than the image, so booting other media signed by the same chain defeats the
  policy unless the authValue is kept off the disk or the disk is encrypted.

## What was found and how it was addressed

### Key management and keyd trust (High, fixed)

**Issue.** The vault accepted whatever 32 bytes its key service returned as the master key, and it
did not check *who* the key service was. Anyone who could answer at the key-service address could
make the vault seal new and rotated secrets under a key the attacker knew.

**Fix.** Every master key the vault loads (from keyd, the recovery kit, a backup, a restore or kit
regeneration) is now checked against a key-check value stored at initialisation. A mismatch leaves
the vault sealed. Before it sends a byte, the vault authenticates keyd by its Tailscale tag (WhoIs) or
by a pinned TLS public key, and it refuses to start when neither is available. Regression tests:
`internal/unseal/verify_test.go`, `internal/unseal/crypto1_test.go`, `internal/backup/crypto1_test.go`.

### Build and supply chain (High plus Medium/Low, mostly fixed)

**Issue.** The build path ran unpinned third-party code: GitHub Actions by tag, `go install …@latest`,
and `npx …@latest`. The Makefile also silently skipped missing scanners, and the CI file declared the
wrong Go version.

**Fix.** Build tools are pinned in a separate `tools/` module with a lockfile. Every CI action is pinned
to a commit SHA, with least-privilege permissions. The Go toolchain comes from `go.mod`, and a mismatch
fails instead of downloading another toolchain. `make ci` fails closed when a scanner is missing, and
Dependabot covers every ecosystem. `deploy/ci_test.go` enforces all of this. A vulnerable DOMPurify
copy that the code editor bundled into the web UI was replaced, and
`internal/ui/dompurify_test.go` checks the shipped bundle.

**Also fixed.** The CI `ui` job runs `npm audit` on the UI dependencies, rebuilds the committed UI
bundle from a clean install and fails on drift; `deploy/ci_test.go` enforces both (with a mutation
table). The sample compose file's Tailscale sidecar tag and digest now match the Tailscale library
version, and `deploy/sidecar_skew_test.go` fails when they drift more than one minor apart. The
optional restic backup target now runs restic with an allow-listed environment (never `TAILVAULT_*`
or `TS_*`) and passes the repository as `RESTIC_REPOSITORY`, not on the command line.
`internal/backup/restic_env_test.go` checks both with a fake restic binary.

**Still open.** Release binaries and images are not signed yet (planned with the release pipeline).

### Human-approval integrity (Medium, fixed)

**Issue.** Three independent ways let an agent get past an `approve` rule:
- method-override headers such as `X-HTTP-Method-Override`, which many upstreams honour;
- path spellings an upstream treats as equal, such as case changes, `%xx` escapes and `;param`;
- spending a once-approval on a different request body, because only a short preview was compared.

**Fix.** The broker refuses requests that carry a method-override header or a denied query parameter
(default `_method`, compared after PHP-style name decoding). `approve` rules match loosely on path
variants while `allow` rules stay strict. A once-approval is bound to the SHA-256 and length of the
full body. Regression tests: `internal/api/approval_integrity_test.go`,
`internal/broker/approval_integrity_test.go`, `internal/policy/approve_path_variants_test.go`.

### Detection and response (Medium, fixed)

**Issue.** The server discarded all of its own logs. A break-glass unseal left no trace. Revoking an
agent left its leases (database roles) alive.

**Fix.** The server logs JSON to stderr (`TAILVAULT_LOG_LEVEL`). Every unseal writes a `system.unseal`
audit event, and rejected break-glass attempts are counted in `/v1/system/status`. Revoking an agent
now revokes its leases and expires its approvals, and the lease reaper finishes any lease of an
inactive agent. An SSH certificate already issued cannot be recalled; it expires within 10 minutes at
most.

The same wave added operator passkey management (list, rename, remove, sign out everywhere), a
recovery-kit-gated lockout recovery, and a security-alert inbox in the console. These were not
numbered findings.

### Audit-log tamper evidence (Medium/Low, fixed)

**Issue.** The audit log is hash-chained and its signed checkpoints are also sent to keyd, but the
vault never read keyd's copy back. A party who can write the database could cut the tail off the log
or rewrite it and delete the local checkpoint rows, and `tailvault audit verify` still passed. keyd
also accepted unsigned checkpoints from any node with the keyd grant, so a misused grant could wedge
the witness. A restore did not check whether the snapshot was older than the witnessed audit head.

**Fix.**
- A full-log `audit verify` reads keyd's latest witnessed checkpoint and fails when the local chain
  is shorter than it or has a different hash at that sequence, even with every local checkpoint row
  deleted. If keyd cannot be reached, verify fails (a typed upstream error) rather than passing.
- keyd takes checkpoints only from the node that wraps the vault, verifies the Ed25519 signature
  against the audit public key pinned at first registration, and refuses regressions and
  same-sequence forks without moving its head.
- The vault checks the witness before every checkpoint push, so a shortened or swapped database
  cannot launder itself into the witness with a later checkpoint.
- `tailvault restore --keyd` compares the snapshot's audit head with the witnessed head. A snapshot
  behind it is refused unless `--accept-rollback` is given, and the report lists the agents and
  approvals that revert. An accepted rollback sends keyd a signed re-baseline record, so the restored
  vault can witness again. Without a reachable keyd, `--accept-rollback` is refused.

**Still open (residuals).**
- Events after the last witnessed checkpoint (up to 1000 events or one hour by default) can still be
  dropped or rewritten undetected.
- keyd's pin of the node and audit key is trust on first use. Before the vault registers its audit
  key, keyd accepts checkpoints from the pinned node without checking signatures.
- A range-limited `audit verify` does not consult the witness.
- A party who can write keyd's own checkpoint and pin files is out of scope.

Evidence: the CRYPTO-3 and CRYPTO-4 PoCs
(`TestSecurityAudit_CRYPTO3_TruncationHiddenByDeletingLocalCheckpoints`,
`TestSecurityAudit_CRYPTO3_FullRewriteAfterDroppingCheckpoints`,
`TestSecurityAudit_CRYPTO4_CheckpointWitnessPoisonedByWrapOnlyNode`) now run as normal tests, and
the restore, push-guard and re-baseline tests cover the rest.

### keyd and key-memory hardening (Medium/Low, fixed)

**Issue.** Six related weaknesses around keyd and the master key in memory:
- the TPM-sealed key-encryption key (KEK) had an empty authValue and no PCR policy, so any process
  with access to the TPM device plus the blob file, or another OS booted on the same host, could
  unseal it;
- keyd's wrap was bound to a constant, so any node with a keyd unwrap grant could unwrap a master key
  wrapped by a different vault node, including one copied out of a backup header;
- keyd would listen on a wildcard or non-tailnet address, and TLS was undocumented as a choice;
- the master key's cipher was rebuilt on every call, the keyd client left responses in memory,
  `mlock` failure was invisible, and the vault and keyd containers could write core dumps;
- two secret-adjacent comparisons were not constant-time.

**Fix.**
- The KEK is sealed under `PolicyPCR AND PolicyAuthValue` (PCRs 0, 2, 4 and 7 by default,
  `--tpm-pcrs` to change). The authValue lives in a separate file or a systemd credential, never in the
  blob. A wrong PCR makes the TPM itself refuse (`TPM_RC_POLICY_FAIL`); a wrong authValue is refused
  too. Both are tested against a software TPM (`e2e/tpm/swtpm-live.sh`).
- Wrapped keys are now version 2 and bound to the wrapping node's stable ID. A different node's unwrap
  fails. Existing version 1 blobs still unwrap and the vault re-wraps them on its next unseal;
  `--reject-legacy-wrap` closes the compatibility window.
- keyd refuses a wildcard (`:8443`, `0.0.0.0`, `[::]`), a hostname or any `--listen` address that
  tailscaled does not report as this node's own tailnet address (a bare `100.64.0.0/10` address is
  not enough: ISP CGNAT uses that range on WAN links), and defaults to tailscaled's tailnet IPv4.
  `--tls-tailscale` serves TLS with the node's
  Tailscale certificate. Plain HTTP over the tailnet stays the default; the reasoning is in
  `deploy/KEYD-INSTALL.md`.
- One AES-GCM is built per unlock and dropped at lock. The keyd client zeroes its response buffer.
  `/v1/system/status` reports `memory_locked`, and the server warns when `mlock` failed. The vault and
  keyd set `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0` at start, and every compose service has
  `ulimits: {core: 0}`.
- The session-hash and master-key comparisons use `crypto/subtle`.

**What it does not do.** A PCR policy ties the KEK to firmware and boot-manager state, not to a
person or to the OS image: root on the keyd host while it runs in the sealed state can still ask the
TPM, and booting other media that leaves the bound PCRs unchanged (same-authority signed image, or
anything with Secure Boot off) reaches the KEK if it can also read the authValue file on the disk.
Keep the authValue off the disk or use full-disk encryption to close that. `keyd reseal` keeps the
same KEK, so old v1 blob copies (for example in VM backups with the vTPM state) still unseal; rotate
the KEK (SEC-9) for full closure. Old backup headers (v1 wrapped keys) stay unwrappable by other
keyd-cap nodes until `--reject-legacy-wrap` is set, and after it a pre-upgrade restore needs the
recovery kit. After a firmware update that changes a bound PCR, the KEK no longer unseals; see the
re-seal steps in `deploy/KEYD-INSTALL.md`. The Go standard
library keeps the AES key schedule on the heap, so it is dropped, not zeroed. Regression tests:
`internal/keyd/crypto_hardening_test.go`, `internal/crypto/keyring_aead_test.go`,
`internal/unseal/crypto7_test.go`, `internal/hardening`, `deploy/deploy_test.go`.

### Key lifecycle (Medium/Low, fixed)

**Fixed (CRYPTO-5, STORE-3).** `tailvault rotate mk` generates a new master key, re-seals every
stored secret version under it, issues a new keyd copy and a new recovery kit, and records the
transition in the audit log. The transition is authenticated (a signature by the retired audit key, a
pin checkpoint under the new key, chaining, and a match with the current key), so a forged
`system.mk_rotate` event cannot launder rewritten history. keyd's audit-key pin (SEC-8) moves only along
that same transition, signed by the retired key, so the witness keeps working after a rotation and a
forged re-pin is refused. Pending agent writes keep their approvals: the approval's fingerprint is
re-keyed in the same transaction. It is crash-safe: all database changes commit in one transaction, so an
interrupted rotation leaves a vault that unseals with either the old or the new key. It, `recovery
regenerate` and `keyd rotate --rewrap` refuse to run while a server holds the database. `tailvault keyd
rotate` provisions a new key-encryption key and re-wraps the master key. `recovery regenerate` now
rotates the master key (and fails rather than silently re-wrapping the same key when `--keyd` is
given), so a leaked kit stops working against the live database and against every
snapshot taken afterwards. The database runs with `secure_delete` (and truncates the WAL after deletes), and a background job purges
superseded secret versions once their 30-day rollback window is over. Snapshots taken *before* a rotation still
open with the old kit and the old keyd copy until they age out or are deleted. Only deleting them
(and the old kit, and the retired KEK) crypto-shreds them. See the
[operator guide](guide/operator.md#key-rotation-and-crypto-shredding).

### Database-writer integrity (Medium/Low, fixed)

**Issue.** Secret values were authenticated against their row, but the columns that decide *who may
receive* a value (path, origin, author) were not. A party with write access to the database file, but
without the master key, could relabel an operator secret so that an enrolled agent's `use` path
released it. Related Low findings: `use` did not check that the caller's profile wrote the secret, so
overlapping policies leaked generated values between profiles; an agent allowed to rotate a secret
could confirm guesses of its value through the fingerprint; import reports printed an unkeyed value hash.

**Fix.** Versions written from now on use envelope AAD v2, which also binds the secret path, origin,
the version author and the writer's profile, so editing any of those columns makes the value fail to
open. Older (v1) envelopes still open for operators, leases and the broker, but `use` never releases
a v1 agent-written version: its author cannot be verified (a rotate by an agent writes a NEW value sealed as v2; a profile without `rotate` rights cannot recover a pre-upgrade agent-written secret, an operator must re-create it). `use`
now releases an agent-written value only when the writer's profile is the caller's own, or the policy
lists it under `secrets.use.from_profiles`; applying a policy warns when a `use` glob overlaps another
profile's write globs. Fingerprints include the version, and `GET /v1/agent/secrets` shows one only for
versions the calling agent wrote. Import reports print the mask only. The backup container now mounts
`/data` read-only. Regression tests: `internal/secretwrite/zz_securityaudit_test.go`,
`internal/secretwrite/aad_v2_test.go`, `internal/importer/zz_securityaudit_test.go`,
`internal/api/secrets_use_profile_test.go`.

**Still open (by design).** An attacker who can write the database can still delete rows or roll a secret
back to an older version it already had, and v1 rows keep only their old binding. See
[threat model §3](threat-model.md#3-adversaries-and-assumptions) (A8) and
[§5.11](threat-model.md#511-an-attacker-who-can-write-the-database-file).


### Availability and exposure hardening (Low, fixed)

**Issue.** Several limits were global, so one misbehaving principal could deny service to the rest, and
several inputs and listeners trusted more than they should.

**Fix.** Each item has a regression test that runs in every build (no `securityaudit` tag):

- *Replay cache (AUTH-4).* Every agent has its own quota of live nonces (20,000, about 165 signed
  requests per second sustained). An agent over its quota is refused alone. The global cap
  (1,000,000) stays only as a memory backstop. `TestAuditNonceCacheIsPerAgent`.
- *Passkey ceremonies (AUTH-5).* Each node may hold 8 pending ceremonies and each operator login 32. A
  node over its limit evicts its own oldest ceremony and never refuses anyone else.
  `TestAuditCeremonyCapIsPerNode`.
- *Credential create and rotate (AUTH-7).* Rotating a secret needs a fresh passkey step-up. Creating
  one needs it too when the kind is `db_admin` or `ssh_ca`, or when a service injects the path or a
  lease provisions from it. The UI prompts for the passkey on demand, and the mock server enforces
  the same rule. `TestAuditCredentialRotateNeedsStepUp`, `TestCreateSecretStepUpScope`.
- *`import file` (INPUT-2).* `importer.ReadFile` opens with `O_NONBLOCK`, checks the opened descriptor
  with `fstat`, refuses anything that is not a regular file and honours the context. Compose
  `env_file` entries are also opened with `O_NOFOLLOW`. `TestAuditImportFileDoesNotBlockOnFIFO`.
- *Internal-mode egress (INPUT-3).* `100.100.100.0/24`, `fd00:ec2::/64` and `fd7a:115c:a1e0::53` are
  denied before the `internal` early return, so services marked `internal` cannot reach them.
  `TestAuditInternalModeStillDeniesMetadata`.
- *Source addresses (INPUT-4).* Every route on both listeners refuses a source outside `100.64.0.0/10`
  and `fd7a:115c:a1e0::/48` before routing. A listen address with no host (the default `:8443` and
  `:8080`) now binds only the node's tailnet IPs. `--allow-non-tailnet` turns both off and is for
  tests only. `TestAuditPublicRoutesRefuseNonTailnetSources`, `TestTailnetSourceGate`.
- *Read deadline (INPUT-5).* Both HTTP servers set a 30 s `ReadTimeout`. There is no `WriteTimeout`, so
  SSE streams still work, and the broker clears the read deadline before it streams a response.
  `TestHTTPServerReadTimeoutCutsSlowBody`, `TestStreamOutlivesServerReadTimeout`.

**Test gap closed.** Mutation testing showed that `TestAuditOnceApprovalBindsWholeBody` stayed green
when the full-body SHA-256 was dropped from the approval action, because its two bodies differ in
length. `TestOnceApprovalBindsBodyHashSameLength` swaps two bodies of the same length that differ only
past the 512-byte preview and goes red under that mutation.

## Accepted risks

| Finding | Severity | Rationale |
|---|---|---|
| `allow_reveal` is enforced by the CLI, not the server | Info | `tailvault run` must hand the credential to the child process, so a profile allowed a lease can always obtain its material. `allow_reveal` only controls whether the CLI prints it. The SPEC, the operator guide and the threat model now say so. See threat model §5.4 |
| No dedicated DEK-wrap key; random-nonce budget | Info | The two non-constant-time comparisons are now constant-time. A separate wrap key would need a versioned envelope plus a dual-read migration, and the master key already only wraps DEKs and feeds HKDF-separated subkeys, so the gain is small. The 2^32 random-nonce bound is far beyond a single vault's write volume |
| Six nested npm packages have no `integrity` in the UI lockfile | Low | All six are bundled inside an optional WASM package whose own tarball is integrity-checked, so they are covered by that check. They are used only at UI build time |

The design-level residuals from the threat model also apply:
- root on the vault host;
- a compromised tailnet admin or control plane;
- misuse of access that policy allows;
- a stolen recovery kit.

See [threat model §5](threat-model.md#5-what-tailvault-does-not-protect-against).

## Open items

| Area | Findings (severity) |
|---|---|
| Supply chain | unsigned releases (Medium; SUPPLY-5): the keyless signing, SLSA provenance and SBOM pipeline (`.github/workflows/release.yml`) and the signature and provenance check in `deploy/KEYD-INSTALL.md` are in the tree; the finding closes once the first signed release candidate has been run and verified on GitHub (`docs/VERIFYING.md`) |

## Coverage gaps

The review recorded these as not covered or covered weakly. Treat them as unknown, not as safe:

1. **Broker response-redaction completeness** against encodings beyond those listed in the threat
   model. This is the highest-value unreviewed area.
2. No dynamic testing against a running deployment.
3. SSH CA certificate constraints, and the optional forward proxy (off by default).
4. Adversarial prompt-injection against the MCP tool descriptions.
5. Integer-overflow warnings from static analysis in the importers, which were not triaged.
6. Dynamic XSS testing of the web UI.
7. Vendor independence. Most review tracks ran on the same model family that wrote and reviewed the
   code. An external review is planned.

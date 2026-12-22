# Tailvault security findings: cryptography, key management, secret storage

> Snapshot at `a828709`. Some findings below have since been fixed; see the [remediation status in REPORT.md](REPORT.md#remediation-status-as-of-9f2a993).

| | |
|---|---|
| Code audited | `main` at `a828709` (product code identical to `3518d3b`; later commits are docs only) |
| Input | `docs/security/threat-model.md` §2 A2–A5/A12, §6.7–6.8, hypotheses 2, 4, 5 |
| Method | Read the code cold (no reliance on earlier slice approvals). Every finding with a test was reproduced locally. The TPM finding was run against swtpm 0.7.1. Nothing ran against production. |

## How to run the proofs

Every proof is a Go test named `TestSecurityAudit_<ID>_*` in a `zz_securityaudit_test.go` file behind the build tag `securityaudit`. Without the tag they are excluded, so `go test ./...` and CI on `main` are unaffected. Each test asserts the **secure** behaviour, so it **fails today** and passes once the issue is fixed.

```sh
export GOFLAGS=-p=2 GOMAXPROCS=2
go test -tags securityaudit -count=1 -run SecurityAudit ./internal/... ./cmd/tailvault/
# CRYPTO-2 and CRYPTO-6 are fixed (SEC-11); their PoCs are ordinary tests now. The TPM one needs a
# TPM; swtpm works (e2e/tpm/swtpm-live.sh starts one and runs it):
TAILVAULT_E2E_TPM=1 TAILVAULT_TPM_DEVICE=/path/to/swtpm.sock \
  go test -count=1 -run SecurityAudit_CRYPTO2 ./internal/keyd/
```

Observed on `a828709`, as expected: 14 tests. Without a TPM, 13 fail and CRYPTO-2 skips. Against swtpm 0.7.1, CRYPTO-2 fails too.

## Summary

| ID | Severity | Title | Proof |
|---|---|---|---|
| CRYPTO-1 | **High** | The unwrapped MK is never verified, and keyd is never authenticated by the vault | `internal/unseal`, `internal/backup` |
| CRYPTO-2 | Medium | The TPM-sealed KEK has an empty authValue and no PCR policy | `internal/keyd` (swtpm) |
| CRYPTO-3 | Medium | The keyd checkpoint witness is never consulted, so truncating or rewriting the audit log goes undetected | `internal/audit` |
| CRYPTO-4 | Low | keyd accepts unsigned checkpoints from any keyd-cap node, and one seq jump wedges the witness | `internal/keyd` |
| CRYPTO-5 | Medium | `rotate mk` and `keyd rotate` are not implemented, and regenerating the kit does not revoke a leaked kit | `internal/backup`, `cmd/tailvault` |
| CRYPTO-6 | Low | The keyd wrap is not bound to the wrapping caller (constant AAD) | `internal/keyd` |
| CRYPTO-7 | Low | MK memory hygiene: AES key schedules and JSON buffers are left in the heap, the vault container can core dump, and mlock status is never surfaced | code inspection |
| CRYPTO-8 | Info | Key separation, nonce budget and timing notes | code inspection |
| STORE-1 | Low | Fingerprint equality oracle on operator-written values through agent rotate | `internal/secretwrite` |
| STORE-2 | Low | Import reports print an unkeyed `sha256(path‖value)[:12]` | `internal/importer` |
| STORE-3 | Low | Delete and rotate never destroy ciphertext (no secure_delete, no version purge, no MK rotation) | `internal/store` |
| STORE-4 | Medium | The envelope AAD omits path, origin and author, so a DB writer relabels operator secrets and `secret-env` decrypts them | `internal/secretwrite` |
| STORE-5 | Low | Restore accepts any older authenticated snapshot (no freshness or witness check) | code inspection |

Checked areas with no defect found are listed at the end, under "Verified OK".

---

## CRYPTO-1: the unwrapped MK is never verified, and keyd is never authenticated by the vault

**Severity: High.** SPEC §1/§3 makes keyd a separate trust domain: a keyd compromise must not yield secret plaintext. This bug breaks that. A malicious keyd silently makes the vault seal every **new** secret under a key the attacker chose. The same flaw bricks backups and the recovery kit without any visible error.

**Where**
- `internal/unseal/unseal.go:176-192`: `TryKeyd` passes whatever `keyd.Unwrap` returns straight to `ring.Unlock`.
- `internal/crypto/keyring.go:62-78`: `Unlock` accepts any 32 bytes. `KeyID` is derived from the new MK and never compared with anything stored.
- `internal/keyd/client.go:30-35, 96-102` and `internal/api/run.go:332`: plain `http.Client` against `TAILVAULT_KEYD_URL`. There is no WhoIs check of the responder (`tag:tailvault-keyd`), and keyd serves plain HTTP by default (`keyd/run.go:173-180`).
- `internal/backup/recovery.go:45-47`: `RegenerateKit` uses the keyd-returned MK. The disagreement guard at `:56` only runs when the current kit is also supplied.
- `cmd/tailvault/backup.go:125-141`: the compose `backup` service unseals through the same `TryKeyd`.

**When it matters.** An attacker who controls keyd's host or process, or anything that answers at the configured keyd URL, can trigger this. That includes a tailnet admin reassigning the IP or name, or a stale IP left after a keyd rebuild. After the next vault restart:
1. The vault reports *unsealed*. Old secrets fail to open (KeyID mismatch), but every create and rotate seals new values under the attacker's MK. That covers agent `generate`, operator rotations and the SSH CA key. The attacker can decrypt all of them from a DB copy or backup.
2. The audit checkpoint key, the fingerprint key and the backup key are all derived from the attacker's MK.
3. The backup service writes snapshots that the real recovery kit cannot restore. After 30 days, prune has deleted every good snapshot.
4. `tailvault recovery regenerate` (keyd only) replaces the working recovery copy with one that wraps the wrong MK. `recovery verify` still says OK.

**Proof**
- `internal/unseal/zz_securityaudit_test.go` `TestSecurityAudit_CRYPTO1_UnsealAcceptsAttackerChosenMK`: a real vault is initialised, then a rogue `KeyService` returns a fresh MK. `TryKeyd` succeeds and the attacker decrypts a secret sealed afterwards (`"new-db-password"`).
- `internal/backup/zz_securityaudit_test.go` `TestSecurityAudit_CRYPTO1_BackupUnderWrongMKIsUnrestorable`: restoring the snapshot with the real kit fails with `snapshot is corrupt, tampered or encrypted under a different key`.
- `internal/backup/zz_securityaudit_test.go` `TestSecurityAudit_CRYPTO1_RegenerateKitWrapsWrongMK`: `VerifyKit(new kit)` returns nil, but a restore with the new kit fails.

**Fix**
1. At `Initialize`, store a key-check value in `system`, for example `mk_check = HMAC-SHA256(HKDF(MK,"tailvault/mk-check/v1"), "tailvault mk check")`, or simply the KeyID. On every unlock path (`TryKeyd`, `UnsealWithRecovery`, `backup.Restore`/`recoverMK`, `RegenerateKit`, `unsealFromDB`), compare it in constant time **before** `Unlock`, and refuse to unseal on a mismatch. For vaults that already exist, derive and store the value on the first successful unseal from the recovery kit. Do not use the keyd answer for this, because it can be wrong.
2. In `keyd.Client`, resolve the peer by WhoIs (the vault already has LocalAPI) and require `tag:tailvault-keyd` before sending or accepting key material. Alternatively, make `--tls-cert` with a pinned certificate mandatory.
3. In `RegenerateKit`, require that the recovered MK matches the key-check value, whatever path recovered it.

---

## CRYPTO-2: the TPM-sealed KEK has an empty authValue and no PCR policy

**Status: fixed by SEC-11 (with residuals).** The KEK is sealed under `PolicyPCR(0,2,4,7) AND PolicyAuthValue` (`--tpm-pcrs`, `--tpm-auth-file`); a wrong PCR or authValue is refused by the TPM (`TestTPMStoreWrongPCRUnsealFails`, `TestTPMStoreWrongAuthValueFails`, run by `e2e/tpm/swtpm-live.sh`). `keyd reseal` upgrades old blobs in place. Residuals: booting other media that leaves the bound PCRs unchanged still reaches the KEK if the on-disk authValue is readable (keep it off the disk, or use FDE); `reseal` keeps the KEK, so old v1 blob copies in VM backups still unseal until the KEK is rotated (SEC-9). Operator notes: `deploy/KEYD-INSTALL.md`. The text below is the original finding.

**Severity: Medium.** The TPM only prevents the blob from being copied to another machine. Anyone on the keyd host who can open the TPM device (root, or the `tss` group for `/dev/tpmrm0`) and read the 0400 blob unseals the KEK. A different OS booted on the same VM can do the same. The KEK plus a copy of `vault.db` or a backup gives every secret.

**Where.** `internal/keyd/tpm.go:126-132`: the KeyedHash object has `UserWithAuth: true`, `NoDA: true`, an empty `AuthPolicy`, and `InSensitive.UserAuth` is not set. `Load` (`:181-186`) unseals with an HMAC session that carries no auth.

**When it matters.** A local foothold on the keyd VM, through a compromised service account in `tss` or root, or an offline boot of the VM disk under another OS with the same vTPM (Proxmox vTPM state travels with the VM).

**Proof.** `internal/keyd/zz_securityaudit_test.go` `TestSecurityAudit_CRYPTO2_TPMSealedKEKHasNoPolicy`, run against swtpm: a second, independent `TPMStore{Path, Device}` loads the KEK with no secret at all, and the public area shows `authPolicy` empty, `userWithAuth=true`, `noDA=true`.

**Fix.** Seal with a `PolicyPCR` digest over the boot-measurement PCRs (for example 7, or 0/2/4/7, as Proxmox OVMF and secure-boot allow), with `UserWithAuth: false`. Optionally add `PolicyAuthValue` with an authValue taken from a systemd credential, and turn off `NoDA` in that case. Document re-sealing after firmware or kernel updates (this is the job `keyd rotate` should do; see CRYPTO-5).

---

## CRYPTO-3: the keyd checkpoint witness is never consulted

**Severity: Medium.** SPEC §9 says the checkpoint push to keyd "gives an external witness that the log was not truncated". Nothing ever reads the witness back. `audit.Verify` trusts only the checkpoints stored in the same SQLite file it is verifying. The chain itself is unkeyed SHA-256.

**Where**
- `internal/audit/audit.go:361-371`: `Verify` uses `store.ListCheckpoints`. keyd has no read endpoint (`internal/keyd/server.go:88-91`), and `Server.Checkpoints()` (`:96`) is only called from tests.
- `internal/audit/audit.go:388-393`: while the vault is sealed, signatures are skipped silently.
- `internal/backup/restore.go:125`: restore runs the same local-only verify.

**When it matters.** Anyone with write access to `vault.db` can trigger this. In the shipped compose, the `backup` container also mounts `/data` rw (`deploy/compose.yaml:75-94`), and anyone holding the Docker volume or the vzdump images has the file too. Deleting the tail plus the checkpoint rows above it passes verification. So does deleting all checkpoints and rewriting history with recomputed hashes. This hides the attacker's own `secret.reveal`, `secret.use` and broker events, which defeats the audit trail.

**Proof.** `internal/audit/zz_securityaudit_test.go`:
- `TestSecurityAudit_CRYPTO3_TruncationHiddenByDeletingLocalCheckpoints`: 25 events, with checkpoints at 10 and 20 witnessed by keyd. Deleting events ≥15 and checkpoints ≥15 leaves `Verify` returning nil, although keyd witnessed seq 20.
- `TestSecurityAudit_CRYPTO3_FullRewriteAfterDroppingCheckpoints`: event 3 is forged, every hash recomputed and every checkpoint dropped. `Verify` returns nil.

(The existing tests `TestTruncationAfterCheckpointDetected` and `TestFullRewriteCaughtByCheckpoint` pass only because they leave the local checkpoint rows in place.)

**Fix.** Add `GET /v1/checkpoints/latest` (and a range query) to keyd, behind the same WhoIs gate. Make `audit.Verify`, `POST /v1/audit/verify` and `backup.Restore` fetch the witnessed head, then require local head seq ≥ witnessed seq and a matching root hash at that seq. Report a missing local checkpoint row that keyd witnessed as tampering. While sealed, return "signatures not verified" instead of nil.

---

## CRYPTO-4: keyd accepts unsigned checkpoints from any keyd-cap node

**Severity: Low.** This needs a second node carrying `tag:tailvault` plus a `tailvault.local/cap/keyd` grant. The shipped policy gives that only to the vault node (the backup service shares that identity). If such a node exists, it can forge witnessed history or permanently stop the witness from recording the real vault. That makes CRYPTO-3's fix fail closed (DoS) or lie.

**Where**
- `internal/keyd/server.go:142-157`: `/v1/checkpoint` needs only the tag plus any grant; `unwrap:false` is enough.
- `internal/keyd/server.go:227-246`: no signature verification, and keyd does not know the audit public key.
- `internal/keyd/checkpoints.go:64-75`: any forward seq jump is accepted.

**Proof.** `internal/keyd/zz_securityaudit_test.go` `TestSecurityAudit_CRYPTO4_CheckpointWitnessPoisonedByWrapOnlyNode`: a wrap-only node posts `seq=2^62` with junk root and signature and gets 204. The vault's real `seq=1000` is then refused (`checkpoint seq regresses or conflicts with witnessed history`). After that, the vault's pending queue never drains (`audit.go:312-327`).

**Fix.** Pin the audit Ed25519 public key in keyd: trust on first use, or better, the vault registers it when it unwraps. Verify `CheckpointMessage` signatures. Accept checkpoints only from the node that holds the unwrap grant (same NodeID). Bound the seq jump against the previous head, for example ≤ 10× `CheckpointEvery` per hour.

---

## CRYPTO-5: MK and KEK rotation are not implemented, and kit regeneration does not revoke

> **Status: fixed (SEC-9).** `tailvault rotate mk`, `tailvault keyd rotate` and an always-rotating `recovery regenerate` are implemented; the PoC tests run untagged and pass. The text below describes the audited state.

**Severity: Medium.** SPEC §3 promises `rotate mk` (re-wrap all DEKs) and `keyd rotate`. Both are registered commands with no `Run` function and print "not implemented". The MK is therefore permanent. `recovery regenerate` re-wraps the **same** MK, and its own doc comment admits that older backups still open with the old kit. Every snapshot in the 30-day retention window carries the old `mk_wrapped_recovery` in its header. So a leaked kit plus any older snapshot gives the current MK, which decrypts the live DB, newer snapshots, and everything written later. The only remedy is rebuilding the vault and re-entering every secret.

**Where**
- `cmd/tailvault/main.go:76` (`keyd rotate`) and `:113-115` (`rotate mk`): no `Run`.
- `internal/backup/recovery.go:35-41`: `RegenerateKit` keeps the MK.
- `internal/backup/format.go:42-43`: snapshots embed both wrapped copies.

**When it matters.** A leaked recovery kit (it is a printed or password-manager artefact, and break-glass is unauthenticated, see threat model #4), a suspected MK exposure (for example a core dump, see CRYPTO-7), or a KEK exposure (CRYPTO-2).

**Proof**
- `internal/backup/zz_securityaudit_test.go` `TestSecurityAudit_CRYPTO5_LeakedKitSurvivesRegeneration`: snapshot, regenerate kit, snapshot again. The old kit plus the **old** snapshot header recovers the MK, which decrypts the **new** snapshot (212,992 plaintext bytes).
- `cmd/tailvault/zz_securityaudit_test.go` `TestSecurityAudit_CRYPTO5_KeyRotationCommandsUnimplemented`: both commands report "not implemented".

**Fix**
- Implement `rotate mk`: generate MK′, re-wrap every DEK (open each wrapped DEK under MK, re-seal under MK′, keep the same AAD), and rewrite `mk_wrapped_keyd`/`mk_wrapped_recovery` and the key-check value from CRYPTO-1 in one transaction. Issue a new recovery kit. Re-sign the latest checkpoint under the new audit key and record the key change in the chain, so `Verify` can check old checkpoints with the old public key.
- Implement `keyd rotate` (new KEK, re-wrap MK).
- Make `recovery regenerate` offer, or by default perform, an MK rotation, and tell the operator that old snapshots stay decryptable with the old kit until retention expires.

---

## CRYPTO-6: the keyd wrap is not bound to the wrapping caller

**Status: fixed by SEC-11 for new blobs.** Wrap blobs are v2 and the AEAD AAD includes the caller's node ID; v1 blobs still unwrap (and the vault re-wraps them) unless `--reject-legacy-wrap`. Residuals: until that flag is set, old backup headers (v1) remain unwrappable by any other keyd-cap node; after it is set, a pre-upgrade restore through keyd fails and needs the recovery kit. The PoC now passes as an ordinary test (`internal/keyd/crypto_hardening_test.go`). The text below is the original finding.

**Severity: Low.** The wrap AAD is the constant `tailvault/keyd/wrap/v1`. Any node with `tag:tailvault` and `unwrap:true` can unwrap any blob this keyd ever wrapped: a staging vault, a second vault sharing one keyd, or a blob lifted from a backup header (snapshot headers are plaintext). The per-node rate limit does not help.

**Where.** `internal/keyd/server.go:23, 195, 213`.

**Proof.** `internal/keyd/zz_securityaudit_test.go` `TestSecurityAudit_CRYPTO6_UnwrapNotBoundToWrappingNode`: node A wraps an MK, and node B (another `tag:tailvault`) unwraps it.

**Fix.** Make the AAD `wrapAAD ‖ caller StableNodeID`, or a vault ID in the grant (`{"unwrap":true,"vault":"…"}`), and check it on unwrap. Provide a re-wrap migration for existing blobs, which `keyd rotate` could do.

---

## CRYPTO-7: MK memory hygiene

**Status: fixed by SEC-11** (one AEAD per unlock, zeroed client buffers, `memory_locked` in status, `PR_SET_DUMPABLE=0` + `RLIMIT_CORE=0` at start, compose `ulimits.core: 0`). The AES key schedule is still on the Go heap (dropped, not zeroed). The text below is the original finding.

**Severity: Low.** This defeats the zeroise-on-seal intent in SPEC §3 ("mlock, zero buffers after use"). The MK can be recovered from process memory or a crash dump even after `Lock()`. Exploiting it requires reading the vault's memory or core files, which is close to the accepted "vault host root" residual. It still matters for crash dumps that leave the host.

**Where**
- `internal/crypto/keyring.go:162, 188`: `newGCM(k.mk)` runs on every `Seal` and `Open`. Each call builds a fresh AES-256 key schedule on the GC heap that is never zeroed or mlocked. The first two round keys of an AES-256 schedule *are* the key. DEK schedules (`:152, :197`) leak the same way. `Lock()` (`:81-95`) zeroes only `k.mk`.
- `internal/keyd/client.go:65-75`: the response body `raw` (base64 MK in JSON) and the JSON decoder's buffers are never cleared. `internal/keyd/server.go:217-218` clears `pt` but not the encoder's buffer, which holds the base64 MK.
- `internal/crypto/keyring.go:111-116`: `MemoryLocked()` has no caller, so an mlock failure is invisible.
- `deploy/compose.yaml:42-66, 75-95`: the vault and backup containers do not set `ulimits: core: 0`. The keyd unit sets `LimitCORE=0` (`deploy/tailvault-keyd.service:53`). No `prctl(PR_SET_DUMPABLE,0)`.

**Proof.** Code inspection. A Go-level heap scan would be flaky and unrepresentative, so no test is provided.

**Fix.** Cache one `cipher.AEAD` for the MK, created in `Unlock` and dropped in `Lock`. Better, keep the MK only inside an object whose key schedule lives in an mlocked, explicitly zeroed buffer, for example a small AES-GCM wrapper over `crypto/internal`-free code, or accept the stdlib schedule but create it once. Zero the client's `raw` buffer after decoding and decode into a caller-owned slice. Call `prctl(PR_SET_DUMPABLE, 0)` and set `RLIMIT_CORE=0` at server start, and add `ulimits: {core: 0}` to both compose services. Log and expose `memory_locked` in `/v1/system/status`.

---

## CRYPTO-8: informational notes

**Status: partly fixed by SEC-11.** The two comparisons (`passkey.go` session hash, `backup/recovery.go` MK) use `subtle.ConstantTimeCompare`. A dedicated DEK-wrap key is not derived: it needs a versioned envelope and a dual-read migration (`Open` rejects any version but 1), the MK already only wraps DEKs and feeds HKDF-separated subkeys, so the gain does not justify a format change now.

- **Key separation.** The MK is used directly as the AES-GCM key that wraps DEKs (`keyring.go:162`) and as the HKDF IKM for every subkey (`keyring.go:222`). There is no known attack, but deriving a dedicated wrap key, `HKDF(MK,"tailvault/dek-wrap/v1")`, is cleaner and costs nothing at rotation time. (Today the `dek-wrap` label is used only as an AAD prefix, `keyring.go:129-133`.)
- **Nonce budget.** DEK wraps use random 96-bit nonces under one MK that never rotates (CRYPTO-5). The NIST bound is 2³² wraps per key. This is not reachable at the vault's scale, but rotation would reset it.
- **Timing.** `internal/authn/human/passkey.go:405` compares `hashToken(cookie)` with `!=`. Both sides are SHA-256 of a 256-bit token, so this is not exploitable. `internal/backup/recovery.go:58` compares two MKs with `bytes.Equal` inside a local CLI, so there is no remote observer. Changing both to `subtle.ConstantTimeCompare` would be consistent with the rest of the code.
- **Restic.** `ResticTarget` puts the repository URL on argv (`backup/restic.go:34`), which `/proc/*/cmdline` exposes, and it inherits the whole server environment (`:35-37`). Prefer `RESTIC_REPOSITORY` and an allow-listed environment.

---

## STORE-1: fingerprint equality oracle on operator-written values

**Severity: Low.** An agent that holds only `secrets.rotate` on a path where an operator or an import wrote the value can confirm guesses of that value. The oracle is online, rate-limited, and noisy: each guess is a real rotation or an approval request. The same oracle is deliberately placed behind operator **step-up** in `POST /v1/imports/check` (`internal/api/imports.go:62-67`). The operator console also offers it without step-up: `GET /v1/secrets` shows `current_fingerprint`, and operator rotate needs no step-up.

**Where**
- `internal/api/admin.go:561, 622`: operator create and rotate store a keyed fingerprint.
- `internal/secretwrite/secretwrite.go:860-872`: `List` returns the current version's fingerprint for any secret the agent may rotate, use or create in, whoever wrote it.
- `internal/secretwrite/secretwrite.go:538, 697-699`: `Rotate` returns `HMAC(secret_id, guess)` under the **same** secret id.

**When it matters.** A policy that grants `rotate` on a shared or operator-seeded path, combined with a low-entropy operator value (a human password reused elsewhere). In auto mode, each rotation also overwrites the value, but the agent compares against the fingerprint it recorded before the first rotation.

**Proof.** `internal/secretwrite/zz_securityaudit_test.go` `TestSecurityAudit_STORE1_FingerprintOracleOnOperatorValue`: the operator value `Summer2026!` is confirmed on the third guess.

**Fix.** Return `fingerprint` in agent `List` only for versions with `CreatedBy` = an agent, ideally only for that caller's own agent ID. Mix the version number into the fingerprint (`HMAC(secret_id‖version‖value)`), so a rotate response can never equal an earlier version's fingerprint. Show `current_fingerprint` in the console only after step-up, or derive it per version in the same way.

---

## STORE-2: import reports print an unkeyed value hash

**Severity: Low.** Every import report line carries `sha256(target ‖ 0x00 ‖ value)[:12]` (48 bits): `sha256:<fp>` in text, `"fingerprint"` in `--json`. The path is public, so for a low-entropy value this is an offline dictionary oracle wherever the report lands: CI logs, tickets, terminal scrollback. The server refuses to persist this exact value for this reason (`internal/api/imports.go:225-227`), and `scan` hides it (`importer/scan.go:36`), but `import file|infisical|bitwarden|…` prints it.

**Where.** `internal/importer/core.go:151, 174-177, 512-513`; `internal/importer/cmd.go:173-174`.

**Proof.** `internal/importer/zz_securityaudit_test.go` `TestSecurityAudit_STORE2_ImportReportPrintsUnkeyedValueHash`: the report fingerprint for `app/DB_PASSWORD` is recovered from a five-word dictionary (`hunter2`).

**Fix.** Keep the fingerprint internal (`json:"-"`) and print only the mask. If users need a "which value is this" handle, use an HMAC under a random per-run key that is discarded afterwards, or the vault's keyed fingerprint returned by the server after the write.

---

## STORE-3: deletes and rotations never destroy ciphertext

> **Status: fixed (SEC-9).** `secure_delete=ON`, a reaper for superseded versions, and MK rotation (documented as the only way to crypto-shred existing backups). The text below describes the audited state.

**Severity: Low.** On its own the retained data is ciphertext. Combined with a permanent MK (CRYPTO-5), "deleted" and "rotated away" values stay decryptable indefinitely by anyone who later gets the MK or a kit: from DB free pages and the WAL, from every superseded version (kept forever), and from backups (30 days).

**Where**
- `internal/store/queries/queries.sql:138`: `DeleteSecret` is a plain `DELETE`.
- `internal/store/store.go:82-89`: no `secure_delete`, no `auto_vacuum`/`VACUUM` after delete.
- `internal/secretwrite/secretwrite.go:49-50` and `internal/api/secrets_agent.go:270`: `RollbackWindow` (30 d) is enforced only as an API rule. No job ever purges superseded `secret_versions`.

**Proof.** `internal/store/zz_securityaudit_test.go` `TestSecurityAudit_STORE3_DeletedSecretEnvelopeRemainsInDBFile`: after `DeleteSecret` and `Close` (WAL checkpointed), the raw ciphertext and the wrapped DEK are still present byte for byte in `tv.db`.

**Fix.** Set `PRAGMA secure_delete=ON` (cheap at this scale). Add a reaper that deletes superseded versions older than `RollbackWindow`. Document that only MK rotation (CRYPTO-5) actually crypto-shreds backups.

---

## STORE-4: the envelope AAD omits path, origin and author

**Severity: Medium.** The AAD (`contract/crypto.go:56-67`) binds `secret_id ‖ version ‖ kind ‖ created_at`. That stops envelopes being swapped between rows, but it leaves out exactly the columns `/v1/agent/secret-env` uses to decide that a value is agent-written and may be released: `secrets.path`, `secrets.origin`, and `secret_versions.created_by` (`secretwrite.go:957, 967`). A party with write access to `vault.db` but **no MK** can relabel an operator secret (a GitHub PAT, a DB admin password) as an agent-written secret under an enrolled agent's `use` path. The vault then decrypts it for that agent.

**When it matters.** DB write without a vault-process compromise. In the shipped deployment this includes the `backup` container, which mounts `/data` rw and shares the tailnet identity (`deploy/compose.yaml:75-94`). It also includes anyone who can write the named volume or a restored vzdump image. The same precondition also allows editing `policy_docs` and `agents`, so this is one instance of a broader gap: **authorization-relevant rows are not integrity-protected**. The envelope design suggests DB tampering is in scope, so the claim that "AAD stops ciphertext being swapped between rows" overstates the guarantee.

**Proof.** `internal/secretwrite/zz_securityaudit_test.go` `TestSecurityAudit_STORE4_RelabelledOperatorSecretReleasedBySecretEnv`: an envelope sealed for an operator secret is re-inserted with `path=agents/me/stolen`, `origin=agent`, `created_by=agt_1`. `Env` returns the plaintext.

**Fix**
1. For new versions, extend `SecretAAD` with `path`, `origin` and the version's `created_by`. Bump the envelope or AAD version and keep the v1 AAD readable. A path rename then needs a re-seal, which is acceptable because renames are rare.
2. Optionally, MAC the security-relevant rows (`policy_docs`, `agents.status/fingerprint`, `secrets.origin`) under `HKDF(MK,"tailvault/row-mac/v1")` and verify them on read.
3. Mount `/data` read-only in the backup container (use `VACUUM INTO` through `?mode=ro&immutable=0`, or have the server push snapshots), so the second process cannot write the DB.

---

## STORE-5: restore accepts any older authenticated snapshot

**Severity: Low.** This needs an operator action (`tailvault restore`). `backup.Restore` checks authenticity: AEAD, header MK copies, `integrity_check`, and a local-only audit verify. It does not check freshness. Restoring a snapshot that is older than necessary, or one an attacker with target access selects, silently brings back agents, sessions and policy that were revoked after it was taken, and drops audit history. Nothing compares the snapshot head against the keyd-witnessed audit head.

**Where.** `internal/backup/restore.go:56-156`. The only warning concerns `--rewrap-keyd` (`:144-146`).

**Proof.** Code inspection. Restoring an older snapshot succeeds by design: see the existing `TestKitVerifyAndRegenerate` (`backup_test.go:468`).

**Fix.** After the CRYPTO-3 fix, fetch the witnessed checkpoint head from keyd during restore. If the snapshot's audit head is behind it, warn loudly and require `--accept-rollback`. In the result, list agents and approvals whose status differs from the witnessed state, where that is known.

---

## Verified OK (no finding)

- **Envelope.** There is a fresh 256-bit DEK per `Seal` from `crypto/rand` (`keyring.go:143-147`), the content nonce is random 96-bit, and the DEK wrap uses its own random nonce. Nonce reuse under a DEK is structurally impossible. `Open` checks the version, KeyID (constant time), nonce, wrapped-DEK and tag lengths, and returns one uninformative `ErrDecrypt` (`keyring.go:181-205`). The AAD is length-prefixed and therefore unambiguous (`contract/crypto.go:56-67`). The DEK wrap AAD is `label ‖ AAD`, which binds the wrapped DEK to the row. All write paths (`api/admin.go:558,619`, `secretwrite.go:395,569`, `lease/sshca/sshca.go:90`) and read paths use `contract.SecretAAD` with the stored `created_at`.
- **HKDF labels.** Every label is distinct and versioned: `tailvault/keyid/v1`, `tailvault/audit/v1`, `tailvault/backup/v1` (+ salted `tailvault/backup/file/v1`), `tailvault/secret-fingerprint/v1`. There is no leftover legacy naming. The audit checkpoint message is domain-separated (`tailvault/audit/checkpoint/v1\0`).
- **Recovery kit.** It is an age X25519 identity, shown once and never stored, and it is printed to the `docker exec` client rather than the container logs. Unwrap reads at most 33 bytes. Errors never echo kit material (`unseal.go:211-213`, `restore.go:171-173`). Break-glass is rate-limited per peer, and a server-wide lockout is impossible (`unseal/http.go:80-123`). The sealed gate rejects non-canonical paths (`http.go:48-61`).
- **Unseal state machine.** Attempts are serialised (`attempt` mutex). `Initialize` writes the recovery copy before the keyd copy. A keyd outage after unseal does not re-seal. One minor point: the "already initialized" check is per process, so two concurrent `server --init` runs against one DB could leave the keyd and recovery copies wrapping different MKs. The CRYPTO-1 key-check value would catch this.
- **keyd gate.** WhoIs on `RemoteAddr` only (no headers). It requires `tag:tailvault`, a `tailvault.local/cap/keyd` grant and `unwrap:true` for unwrap, and fails closed on any resolver error. The unwrap limit is 10/min per StableNodeID, and rejected calls are not counted. Bodies are never logged. The age-file KEK requires mode 0400, uses scrypt, and is created through exclusive link.
- **Backup format.** Per-file salt → HKDF file key, header authenticated as AAD, counter nonces with a final-frame flag. Truncation, reorder, extension and trailing data are all rejected (`format.go:177-216`). The restore output is published by hard link only after every check passes.
- **S26 write-only.** `SecretWriteResponse` and `AgentSecret` carry no value, and generated values are never returned. `Generate` uses unbiased rejection sampling over `crypto/rand` (`secretwrite.go:205-217`). Metadata that contains the value is refused (`:285-289`). `secret-env` is audited before any `Open`, refuses operator, imported and operator-rotated versions (for a DB that has not been tampered with; see STORE-4), and sends `Cache-Control: no-store`.
- **Plaintext in logs, audit and errors.** No log, audit or problem path in crypto, unseal, keyd, backup, secretwrite or store carries a value. Audit meta holds only ids, versions, keyed fingerprints and reasons. Import events deliberately drop client fingerprints (`api/imports.go:225`).
- **Randomness.** The repository has no `math/rand` import (`grep -rn '"math/rand'` → none). Every key, nonce, salt and ID comes from `crypto/rand`.
- **Constant-time comparisons on secret material.** The KeyID check (`keyring.go:182`), the import fingerprint (`api/imports.go:121`), and the importer MACs (`keepass`, `bitwarden`) all use `subtle` or `hmac.Equal`. The remaining non-constant-time comparisons are covered under CRYPTO-8.

## Files on this branch

- `docs/security/findings-crypto-storage.md` (this report)
- `internal/{unseal,audit,keyd,backup,store,secretwrite,importer}/zz_securityaudit_test.go` and `cmd/tailvault/zz_securityaudit_test.go`: failing regression tests, build tag `securityaudit`

No implementation code was modified.

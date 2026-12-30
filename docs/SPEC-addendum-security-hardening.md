# SPEC addendum: security hardening (SEC-1 to SEC-8)

Status: implemented on `main` as of `9f2a993`. Read with `docs/SPEC.md` §5 to §7, §10 and §14, and
with the review that triggered it, [`docs/security/REPORT.md`](security/REPORT.md). This file records behaviour the frozen SPEC does not describe. The
operator-facing steps are in [`docs/guide/operator.md`](guide/operator.md) and
[`deploy/RUNBOOK.md`](../deploy/RUNBOOK.md); this addendum is the design record.

## 1. keyd is authenticated, and the master key is checked (CRYPTO-1)

- The vault, and the `backup`, `restore` and `recovery regenerate` commands, do not trust whatever
  answers at `TAILVAULT_KEYD_URL`. Before sending a request byte they ask tailscaled (LocalAPI, via
  `TAILVAULT_TS_SOCKET`) who owns the address they connected to and require the tag
  `tag:tailvault-keyd`; or, with an `https://` URL, the certificate's SPKI SHA-256 must equal
  `TAILVAULT_KEYD_PIN`. With neither available they refuse to start. `--insecure-keyd` skips this and
  exists for tests only.
- Every master key the vault loads (keyd, recovery kit, backup, restore, kit regeneration) is compared
  with `mk_check`, a key-check value stored at init. A vault created before the check backfills it on
  first unseal, only after the candidate key opens an existing envelope or verifies the latest audit
  checkpoint signature. A mismatch leaves the vault sealed with
  `seal_reason: "unwrapped key does not match this vault"` and writes nothing.

## 2. Break-glass and logging (AUTH-9)

- The server logs JSON to stderr; the level is `TAILVAULT_LOG_LEVEL` (`debug|info|warn|error`,
  default `info`).
- A successful unseal appends a `system.unseal` audit event (`method`: `keyd` or `recovery_kit`, plus
  the peer address). Rejected `POST /v1/system/unseal` attempts are counted and reported as
  `breakglass_rejected` in `GET /v1/system/status`.
- If the broker cannot append the audit event for a rejected request it logs the failure.

## 3. Brokered requests and approvals (AUTH-1, AUTH-2, INPUT-1)

- Policy decides on the request-line method, so the broker refuses (`invalid_request`) any request
  carrying a method-override header (`X-HTTP-Method-Override`, `X-Method-Override` and the similar
  names) or a query parameter named in the service's `deny_query` (default `[_method]`). Query names
  are compared after PHP-style decoding.
- A **once** approval is bound to the SHA-256 and length of the **full** request body (not the redacted
  preview). The same call with a different body needs a new approval; the approval card in the console
  shows the body hash.
- A **once** approval is also bound to the agent headers that are forwarded, except `User-Agent`,
  `Traceparent`, `Tracestate`, `X-Request-Id` and `X-Correlation-Id`. The card shows the bound headers
  with credentials masked, and their hash.
- `approve` rules match loosely on path variants (case, percent-escapes, `;param`), so a variant of a
  gated path cannot skip approval.

## 4. Revoking an agent (AUTH-3)

`POST /v1/agents/{id}/revoke` deletes the agent's sessions, revokes its active leases (Postgres roles
dropped; an issued SSH certificate cannot be recalled and stays valid until it expires, 10 minutes at
most) and expires its pending and approved approvals. A lease whose revoke
fails is finished by the lease reaper, which also ends the leases of any agent that is not active or
whose key has expired.

## 5. Operator passkey lifecycle (SEC-7)

Extends SPEC §5 (Humans) and §6 (Settings); the `sessions` table of the data model gains `cred_id`
(the passkey the session signed in with) and `step_up_cred_id` (the passkey of the last step-up)
(migration `0003_session_cred.sql`).

- **Manage.** `GET /v1/operator/passkeys` lists metadata only (never a public key or credential ID);
  `PATCH`/`DELETE /v1/operator/passkeys/{id}` rename (step-up) and remove. Removal needs a step-up made
  with a **different** passkey than the one removed, can never remove the last one, warns when fewer
  than two would remain, and revokes every session whose `cred_id` or `step_up_cred_id` is the removed
  credential.
- **Sign out everywhere.** `POST /v1/operator/sessions/revoke-others` (step-up) ends every other
  session of the login.
- **Recovery.** `POST /v1/system/operator-recovery` is the only way to reopen registration once
  passkeys exist. It accepts the recovery kit from a user-owned node whose login is in `operators`,
  only while unsealed, at 5 attempts per minute per peer. The kit is unwrapped and compared with the
  vault key in constant time. On success all of the operator's passkeys and sessions are revoked and a
  one-time 15-minute registration window opens for that login on that node only; the first new passkey
  closes it.
- **Audit and alerts.** Every action writes an audit event (`operator.passkey.added|renamed|removed`,
  `operator.sessions.revoked_others`, `operator.recovery`). Removal, sign-out-everywhere and recovery
  also go to ntfy / the webhook. The console inbox (`GET /v1/operator/alerts`,
  `POST /v1/operator/alerts/ack`) is derived from those audit rows minus a per-operator acknowledged
  position; an ack never covers a row the list did not return (`ack_through`), and a successful recovery
  is always listed until acknowledged.

## 6. Build and supply chain (SUPPLY-1, SUPPLY-3, SUPPLY-9)

Build-path tools (staticcheck, govulncheck, redocly) are pinned in the `tools/` module and its npm lock;
`make ci` fails closed when one is missing. CI actions are pinned by SHA with least-privilege
permissions, and `deploy/ci_test.go` enforces it. `GOVULNCHECK_DB` points govulncheck at an offline
database. The embedded UI forces dompurify >= 3.5.0.

## 7. The audit witness is read back, signed and bound to the vault node (CRYPTO-3, CRYPTO-4, STORE-5)

The three changes ship together: reading the witness (CRYPTO-3) without authenticating it
(CRYPTO-4) would let one bogus checkpoint turn verification into a permanent failure.

**keyd side (`internal/keyd`).**

- `GET /v1/checkpoints/latest` returns the witnessed checkpoint with the highest seq (`404
  not_found` when none). Same WhoIs gate as the other routes (`tag:tailvault` plus a keyd grant);
  a wrap-only node may read.
- `POST /v1/audit-key` registers the vault's Ed25519 audit public key. First registration wins;
  re-registering the same key is a no-op, a different key is refused.
- `POST /v1/audit-key/rotate` moves the pinned key after an MK rotation (CRYPTO-5). The body is the
  vault's `system.mk_rotate` transition (`seq`, `prev_hash`, `old_pub`, `new_pub`, `signature`);
  the signature is by the **old** key over `audit.TransitionMessage`. keyd accepts it only when
  `old_pub` equals the pinned key and the signature verifies (same unwrap grant and pinned node as
  `/v1/audit-key`). A transition already applied is a no-op; anything else is `invalid_request`
  and the pin does not move. The vault replays recorded transitions if keyd missed one.
- `POST /v1/checkpoint` and `POST /v1/audit-key` now need the **unwrap** grant, i.e. the wrapping
  vault node. keyd pins that node's ID the first time it accepts either call
  (`<checkpoint file>.pin`, mode 0600, next to the checkpoint log). Another node, even one with
  an unwrap grant, gets `not_granted`.
- Once a key is pinned, a checkpoint is accepted only if its signature verifies under it
  (`audit.CheckpointMessage`). A forged or junk checkpoint is refused before it can move the
  head, so a bogus seq jump cannot wedge the witness. Seq regressions and same-seq forks with a
  different root are still refused; an identical resend is a no-op.
- The audit server registers its key before it pushes checkpoints. If registration fails (for
  example an older keyd without the route) it is reported and retried, and pushes still go
  through.

**Limits of the pin.** The pin is trust-on-first-use. Until the vault has registered its key,
keyd accepts checkpoints from the pinned node without verifying signatures (a fresh vault
registers on its first push, so the window is one append after upgrade). To move the vault to a
new node, an operator deletes the `.pin` file on the keyd host, and restarts keyd (the pin is read at startup), which re-pins on the next call. The
witness is also tamper-evident only against a party without write access to keyd's host.

**Verify side (`internal/audit`).** `Log.Verify` over the full log, and therefore `POST
/v1/audit/verify`, `tailvault audit verify` and restore, first fetches the witnessed head and
then requires, after recomputing the chain:

- the local head seq is at least the witnessed seq, else `log truncated below witnessed
  checkpoint`;
- the local event at the witnessed seq has the witnessed root hash, else `chain diverges from
  witnessed checkpoint`.

This holds even when the local `audit_checkpoints` rows were deleted, because the evidence is
keyd's copy. If keyd cannot be reached, `Verify` fails with `ErrWitnessUnavailable` instead of
passing; that is not reported as tampering. A range verify (`to` set) does not consult the witness.
A vault with no keyd configured (tests) skips the comparison. Only the **latest** witnessed
checkpoint is compared; the hash chain makes it cover every earlier event. An attacker who also
controls keyd's checkpoint file is out of scope (see `docs/security/threat-model.md`).

**The vault never witnesses a forked chain.** keyd orders checkpoints by seq only, so a vault that
signs and pushes whatever chain is in its database would launder a truncation or a database swap
into the witness one checkpoint interval later (for example, tail deleted at seq 14 with witnessed
head 20, then 16 ordinary events: a checkpoint at seq 30 on the forked chain would be accepted and
`Verify` would pass again). Before every push, `flushPending` therefore runs the same witness
comparison as `Verify`. If the local chain is behind keyd's head or has a different hash at the
witnessed seq, the pending checkpoints are dropped, nothing is pushed, and a `ChainError` is reported
through `OnError` on every attempt; `audit verify` keeps failing and keyd's head does not move. If
keyd cannot be read, the push waits and is retried. A checkpoint keyd refuses permanently
(`invalid_request`: regression, fork, bad signature) is reported once and dropped instead of
blocking the queue behind it. keyd itself does not know the chain, so this guard lives in the vault;
a party that controls the vault process is out of scope (it holds the audit key anyway).

**Accepted rollback re-baselines the witness.** Restoring an older snapshot on purpose
(`--accept-rollback`) would otherwise leave keyd's head ahead of the restored chain forever: every
new checkpoint would be a regression and `audit verify` would alarm on a change the operator
sanctioned. So an accepted rollback ends with a signed *rebase record* (`POST
/v1/checkpoints/rebase`, `audit.RebaseMessage`, domain `tailvault/audit/rebase/v1`) that names the
witnessed head it replaces (`prev_seq`, `prev_root`) and the snapshot head it moves to. keyd
accepts it only from the pinned node, only when an audit key is pinned and the signature verifies
under it, and only when `prev_*` is exactly the current head (a replay or a stale record is
refused). It then starts a new epoch in its checkpoint file (a line with a `rebase` member) and logs
the move; checkpoints above the new head are accepted, anything below it is still a regression.
The record is built before the restored database is published and sent right after; if keyd
refuses it, the restored file is removed and restore fails, so the live database never ends up
diverged from the witness. Only someone who can run restore with access to the master key (via
keyd or the recovery kit on the pinned vault node) can produce the record; a plain database file
swap cannot, and stays detectable. Run the restore on the vault node that keyd pins, otherwise keyd
answers `not_granted`.

**Restore (`tailvault restore`).** After the snapshot's own chain verifies, restore compares its
head with the witnessed head (needs `--keyd`):

- Behind the witness, or a different history at the witnessed seq: refused with an `invalid_request` error and
  a report (`--json` prints `{"refused":"rollback", ...}`). Nothing is written.
- `--accept-rollback` proceeds, prints `ROLLBACK ACCEPTED` with the same report in the warnings,
  sets `rollback` in the `--json` result, and re-baselines keyd's witnessed head to the snapshot
  head (see above).
- The report gives snapshot seq, witnessed seq and the number of lost audit events. With
  `--current-db <live.db>` (opened read-only) it lists the agents and approvals whose status
  differs between the live database and the snapshot, so a revoked agent that comes back is
  named. Without it, it lists the snapshot's active agents and pending/approved approvals, which
  are the ones a revocation or decision after the snapshot may have changed.
- keyd unreachable: refused, even with `--accept-rollback`. An accepted rollback must re-baseline
  keyd's witnessed head, which needs keyd reachable; without it the restored vault would refuse to
  checkpoint for good. Fix keyd access and re-run. No `--keyd` (kit-only recovery): restore
  succeeds with a warning that freshness was not compared.

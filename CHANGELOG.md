# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Until 1.0, minor releases may include breaking changes. Stability classes and
the deprecation policy are in [docs/stability.md](docs/stability.md); its
guarantees take effect at 1.0.

Sections used per release: **Added**, **Changed**, **Deprecated** (stable
items only; names the replacement and earliest removal), **Removed**,
**Fixed**, **Security**, and **Experimental** (changes to experimental
surfaces, which may be breaking).

## [Unreleased]

## [0.4.0] - 2027-01-01

One database migration (schema 8, the trash tables): take a backup before the upgrade, because 0.3.0 refuses the
upgraded database. The backup format stays at TVBK1 format 1.

### Security

- Database driver updated to pgx 5.14.1, which fixes simple-protocol SQL argument sanitising and `verify-ca` host-name
  checking. The lease store uses the simple protocol.
- CodeQL action updated to 4.39.7 (fixes exposure of registry tokens passed to `init`).

### Added

- One folder picker for write access. **Let this agent write here** (agent **Access** section) replaces the own-folder button: choose
  the agent's own folder, a folder from the secrets tree, or type one, and choose whether new versions go live after you approve
  them (default) or at once. One passkey touch sets create, rotate and use for the folder; the preview names every agent that shares
  the profile, since rules belong to the profile. New access-change action `write_folder` (`agent_id`, `folder`, optional
  `activate`; a tier is refused); `own_folder` is unchanged. It refuses `restricted/`, a whole project, wildcards, a folder that
  overlaps another profile's create, rotate or use paths, a folder that already holds operator-written or protected secrets (a rotate
  rule lets an agent replace any existing secret; the message gives the count), and a profile that already writes elsewhere with the
  other activation (with a message in the picker).
- Agents can ask for a write folder: `tailvault access request --write-folder FOLDER --reason "..."`, alone or with paths (one of the
  10 entries). The approval card has a **Wants to write here** block with the same checks and the agents that would get it; you
  choose the activation; the folder and any grants are applied in one policy version with one passkey touch. Filing is shape-only, so
  the answer does not reveal whether the folder exists or conflicts. The new request field is decoded strictly: a server without
  this release answers `400` to it, and the CLI says so; stored records without it still load. New fields `write_folder` and
  `write_granted` on the operator's request view, `write_folder` in the request plan, `activate` on the plan and approve calls.
- A secret an operator creates or imports (including an encrypted folder transfer) into a folder an agent may rotate in now comes with
  a warning that names the profile: the secret is still created, and the agent could replace it. `POST /v1/secrets` carries
  `warnings`, `tailvault import` prints each as a `warning:` line in its report, and the encrypted folder transfer dry run lists one. Moving a secret into such a folder was already refused because it changes who can
  rotate it.
- The write-folder preview and the write block of an access request name each policy service, stored service and lease whose
  secret path is under the folder, even when no secret exists there yet: an agent that writes the folder could supply the value
  they send. It is a note and does not block the grant (`secret_users` in the request plan).
- The access-change audit event for a write folder records the folder, the agent and the activation, and `access.request.approve`
  records `write_folder` and `activate` when a folder was given.
- Trash and restore for secrets. Deleting a secret (console, `tailvault secret delete`, `DELETE /v1/secrets/{id}`,
  `POST /v1/secrets/delete`) now moves it, with every version, to a trash that keeps it for 7 days (`tailvault server
  --trash-retention`, default `168h`; `0` turns the trash off and a delete destroys at once, as before). Secrets ▸ **Trash**
  and `tailvault secret trash ls` list it; **Restore** and `tailvault secret restore PATH` put a secret back at its original
  path with its id, created time and every version, after a preview and with one passkey. A restore never overwrites a
  live secret or lands on the live grace alias of a moved secret, warns when an
  operator's secret lands where an agent may write new versions, and settles a pending version from its approval. The
  policy entries removed with the secret are listed in the preview and come back only if ticked (`--regrant ENTRY`), in
  the same transaction and policy version, with the policy `If-Match`, the reach check and the `protected_immediate`
  and `wide_reach` acknowledgements; one whose profile or set is gone, or under `restricted/`, cannot be ticked. A ticked
  entry that would allow immediate use is refused unless the approval entry that covered the same path is ticked too
  (judged from what applied at delete time, so an approval from a set that is gone or no longer used still counts), and
  a ticked rotate entry on an operator's secret shows the same agent-write warning as a create. **Destroy
  now** (`tailvault secret trash destroy`, and `--destroy` or `destroy: true` on the delete) removes a secret for good and
  truncates the write-ahead log; its real run needs the `plan_digest` of the preview, so a copy trashed after the preview
  is not destroyed unseen. `--trash-retention` refuses a negative value, and `0` also destroys what is already in the
  trash at the first reaper pass after start-up. An hourly reaper destroys expired entries. New audit events `secret.restore`,
  `secret.destroy` and `secret.trash.purge`; `secret.delete` records `trashed`. New routes `GET /v1/secrets/trash`,
  `POST /v1/secrets/trash/restore` and `POST /v1/secrets/trash/destroy`.
- `tailvault backup verify` opens the secrets in the trash too, and reports how many there are.
- Deleting a secret now takes the policy entries that name it along. The delete preview lists, per profile and per
  secret set, every exact-path entry in `use.operator_paths`, `use.approve_operator_paths`, `use.paths`, `rotate.paths`,
  `create.paths` and the secret sets' lists, and one passkey touch deletes the secrets and writes the new policy version in
  one transaction. Before, a secret created or moved to a deleted path later was granted again by the leftover entry.
  A folder or `*` entry is never removed unasked: one the delete leaves covering no secret is offered, unticked. A
  create or rotate block that loses its last path also loses its `activate` setting. An approval entry that still holds back
  a wildcard grant is kept and listed. The server proves no profile gains use, create or rotate, and plans again inside
  the transaction. The preview says when the edit drops YAML comments (only when the policy has any). Works the same for bulk delete,
  single delete and the console. CLI: `tailvault secret delete --keep-create`, `--clear-empty ENTRY`.
- `tailvault policy cleanup` and `POST /v1/policy/cleanup` remove leftover entries that point at no secret, with a
  preview, a tick per entry and one passkey. An entry is ticked by default only when its path appeared as a secret in the
  audit history and it is not a `create.paths` entry. Audited as `policy.cleanup`.

### Changed

- **Database schema 8** adds the trash tables (migration `0008_trash`). An older binary refuses the upgraded database with
  `schema_too_new`, so going back to 0.3.0 needs the backup taken before the upgrade. See `docs/upgrading.md`.
- A deleted value now stays in the live database and in new backups until its trash entry is destroyed (7 days by default),
  where it was removed at once. Use **Destroy now** for a credential that leaked. `rotate mk` re-seals trashed versions,
  and an unseal proves the key against them when no live secret can. The threat model and operator guide say so.
- `policy cleanup` leaves the entries of trashed secrets alone; an import to a path that only the trash holds is an
  ordinary create, and "already imported" looks at live secrets only.
- The secret use report and the delete preview now name the stored policy
  version they could not read, and still fail rather than report partial use.
- The folder-transfer import dry run now also names a stored service (one created with `PUT /v1/services`) that points
  at a path as "already referenced by", when no policy service or lease names that path.
- Dependency updates: tailscale.com 1.106.8, the Tailscale sidecar image 1.106.6 (digest-pinned in every compose file),
  busybox 1.38.0-musl in the release image, @tanstack/react-router 1.172.1, @vitejs/plugin-react 6.4.0, @types/react 19.3.4,
  @redocly/cli 2.99.0 and the semantic-pull-request action 6.1.4.
- Dynamic database leases now need PostgreSQL 15 or later on the target server: pgx 5.14 dropped support for
  PostgreSQL 14.

### Experimental

- `POST /v1/secrets/delete` takes `plan_digest`, `keep_create` and `clear_empty`, and answers with the policy entries, the
  policy ETag and a digest. A real run that edits the policy needs `If-Match` with that ETag and the digest
  (`428`, `400`, `409` otherwise). `DELETE /v1/secrets/{id}` needs `If-Match` when the policy names the secret. A delete that
  edits no policy entry is unchanged.
- `secret.delete` audit events carry `entries_removed`, `policy_entries` and the policy versions.

## [0.3.0] - 2027-01-01

No database migration: the schema stays at 0007 and the backup format at TVBK1 format 1.

### Added

- Move a folder of secrets to another vault as an encrypted file. `tailvault transfer keygen` (destination) makes a
  per-transfer key, `tailvault secret export-folder FOLDER/ --to KEY --out FILE [--expires 24h] [--include-agent-written]`
  (source) seals the current value of every secret in the folder to it, and `tailvault import transfer FILE --identity-file ID
  --strip FOLDER/` (destination) imports them all or none in one transaction. Both sides are dry runs by default and need a
  fresh passkey with `--apply`; agents are refused. The import is planned by the destination (a live grace alias or a
  collision refuses the whole batch) and lists which profiles could use or rotate each new path through rules that already
  exist there. The source prints the file's SHA-256 and the import needs it back with `--sha256` (compare it with the source
  screen, not with a note sent along with the file). Imported secrets get origin `import` and the metadata keys `source`,
  `import_origin` and `transfer_id`; running the same import again after a lost reply answers "already imported". Restricted
  paths, secrets with a pending version and agent-written secrets (unless `--include-agent-written`) are refused. The source is
  not changed. An export writes an audit entry before any value is opened and another with the file's SHA-256 before the
  file is sent, and alerts the notification channels (count and folder only). API `POST /v1/secrets/export` and
  `POST /v1/secrets/import-batch` (its own 8 MiB body limit; the global 1 MiB limit is unchanged). Both vaults need a release
  that has it.
- Real use of each secret. The secret page shows when it was last used, by which agent and how (`run` or an operator reveal), with the number of uses in 90 days, and the secret list has a **Not used in 90 days** filter. The data is read from the audit log (no new column, nothing written on use). Only allowed releases and reveals count; filed-but-not-approved requests, denials and old-path markers do not, a moved secret keeps its history, and a secret created again at an old path does not inherit the earlier one's use. A secret that a service or lease references is labelled **Used by a service** and is never shown as unused, because the broker audit records the service, not the secret. If the audit log is younger than 90 days the console says "no use recorded since <date>". The bulk delete preview now lists each secret's last use and the profiles that can use it, and asks for a tick (**Delete anyway**) when a profile can use it or it was used in the last 30 days. New operator-only route `GET /v1/secrets/use` (`?idle_days=N`); `secret.use` audit events now carry `secret_ids`, and `service.upsert` / `service.delete` events record the secret's id and path. A secret a service or lease referenced at any time in the period (earlier policy versions, stored services changed or removed since this release) is not listed as unused; removals recorded before this release cannot be known. A secret a service was switched away from, or a lease or service removed from the policy before the secret was moved, still counts as referenced; the policy history is read in full, and the report fails if it cannot be (a vault whose versions all fall in the period is fine). Changing the secret of a stored service, or deleting one, is refused if it cannot be audited. A move that failed is ignored when rebuilding a secret's path history. Deleting a secret is now refused, and the delete preview fails, when the stored services cannot be read (before, they were skipped). The single-secret delete shows a failed preview and needs a retry or **Delete anyway**.
- Update check. The server looks for a newer release on GitHub on a schedule and Settings has a new **Updates** section: the running and latest versions, when it was last checked, the last error, the interval (Off, every 6 hours, daily by default, weekly) and **Check now** (at most one a minute). A newer vault or keyd shows a notice with links to the release notes and `docs/upgrading.md`, and a small mark on the Settings menu entry. It only checks: nothing is downloaded, installed or restarted. The request is one anonymous HTTPS `GET` to a fixed GitHub endpoint with the User-Agent `tailvault` and nothing about the installation (GitHub sees the vault's public IP address); Off sends no automatic requests. Only a strict `vX.Y.Z` tag of a non-draft, non-pre-release is accepted, a `dev` build shows "cannot compare", and a failed check, including no internet, is shown in Settings only. New routes `GET`/`PUT /v1/system/updates` and `POST /v1/system/updates/check` need an operator session; changing the interval is audited as `system.update_check.interval`.
- Console **Secrets → Delete secrets** works by clicking too: tick secrets or a whole folder (the list can be filtered), or switch to pasting paths. The preview, the all-or-nothing batch, deleting exactly the previewed secrets and the single passkey are unchanged; `restricted/` is not offered.
- A new agent access request now sends one alert on every configured notification channel (ntfy, Telegram, email,
  webhook): agent, node, number of paths, expiry and a link to the Approvals screen. Paths are not included and the
  reason is cut to 80 characters. A repeat of an identical pending request sends nothing. Webhook event
  `access.requested` is added within `tailvault.notification/1` (new fields `agent_name` and `path_count` on that event
  only). Approving still needs a passkey.

### Fixed

- tsnet mode: the server no longer starts a node that was first started with tags when `TAILVAULT_TS_TAGS` is now
  empty. It exits before contacting the control server and names the setting and the stored tags. The check reads the
  tags saved in `tailscaled.state` read-only; an unreadable state file only logs a warning and the server starts.
  Headscale setups, which store no tags, are not affected.
- The tsnet login error now distinguishes a node with no stored state from one with stored state that is logged out or
  whose key expired. The second says a new single-use tagged auth key is needed and the tags setting must stay.
- Links in approval, secret-written and security alerts open the right console page.

### Changed

- A running, unsealed vault keeps serving while keyd is down; it only stays sealed if it restarts in that window.
  The docs now say so (upgrade guide, agent quickstart, `llms.txt`, spec, `docs/keyd.md`, operator guide), including
  that stopping keyd is not an emergency stop (stop the vault instead), that backups through keyd, audit checkpoints
  and key rotation fail meanwhile, and that operators should watch `degraded` and `keyd_healthy`, not only `sealed`.
  The status warning now reads "keyd is unreachable; the vault keeps serving but will stay sealed if it restarts".
  `deploy/e2e-restart-check.sh` gained a scenario that stops keyd under an unsealed vault.
- Docs: keep `TAILVAULT_TS_TAGS` set for the life of the node; only the auth key is first-join only. Recovery steps for a
  logged-out node are in the operator guide.
- Structured policy writes (console access changes, profile and service forms, moves, splits) now store secret path lists
  sorted and without exact repeats. Access is unchanged, the policy diff shows no rows for the reorder, service rules keep
  their order, and a policy applied from the Advanced editor or `tailvault policy apply` is stored as typed.
- Console: access rows now read **Remove access** (the confirm line says the secret stays) and the secret page keeps **Delete secret**. **Delete secret** now asks for confirmation first, showing the secret path and that it is gone for every agent, before the passkey prompt. The `secret delete` help and the operator guide use the same words.
- README opens with how secrets are handled: brokered calls, the `run --secret` and lease exceptions, redaction limits and
  encryption at rest.
- Operator guide and docs brought up to date with 0.2.1. `deploy/KEYD-INSTALL.md` section 5b now has the steps for a planned
  firmware, Secure Boot or boot loader change (reseal without the affected PCRs, change, reseal to the full set) and uses
  `rewrap-keyd` to recover after an unplanned one.

### Security

- Deleting a secret (single or bulk) writes its audit event first and fails closed: if the audit log
  cannot be written nothing is deleted, and a delete that then fails is recorded as `secret.delete.failed`.
- A bulk delete now truncates the database's write-ahead log once the batch has committed (it was skipped
  inside the transaction), and the truncate is retried and logged if a reader keeps it busy. The wait is
  bounded to about a second and does not change the normal database busy timeout.

## [0.2.1] - 2026-12-30

The first published 0.2 release. The `v0.2.0` tag exists, but its release build failed and no `0.2.0` archives or
image were published.

### Added

- Console **Secrets → Move secrets** works by clicking: tick secrets or a whole folder, pick or name the destination,
  optionally rename a single secret, and see every old → new pair before the preview. Typed paths are still available.
- Bulk secret delete: `tailvault secret delete PATH|FOLDER/ ... [--file LIST] [--apply]`, Console **Secrets → Delete secrets**, and `POST /v1/secrets/delete`. All or nothing in one transaction; a dry run by default that lists what would go and anything still referenced; applying takes one passkey step-up for the whole batch and deletes exactly the previewed secrets. Each deletion is audited as `secret.delete` (`bulk: true`).

- `tailvault server --init` prints a one-time **setup code** next to the recovery kit. Registering the first passkey needs it (`setup_code`) and uses it up.
- Scheduled backups inside the server, for tsnet mode: `TAILVAULT_BACKUP_TARGET`, `_EVERY`, `_RETENTION` and `_KEEP`. Off by default; an invalid setting stops the start; the outcome is in the `backup` block of `/v1/system/status`. The separate `tailvault backup --every` process is unchanged.
- `tailvault rewrap-keyd` and `POST /v1/system/keyd-rewrap`: after a restore onto a different node and a recovery-kit unseal, wrap the master key for the current node so the next restart unseals by itself.
- After each unseal the database is compared once with the audit head keyd has witnessed. A rolled-back or replaced database shows in the status warnings, `degraded` and `audit_witness.rollback`.
- A notification is sent when a passkey is added, and each operator sign-in is audited as `operator.session.create`.

### Changed

- When no profile is known, enrollment hints point to `tailvault enroll <vault-url> --template builder-namespace-only --reason "..."`, and `enroll` says on stderr which flow it uses.
- `not_found` tells an agent when its own secret is still waiting for operator approval.
- Recovery-kit registration also works for a vault that has no passkey yet.
- Setup and operator recovery need **one** passkey instead of two, so a hardware key is no longer a prerequisite. The
  setup screen strongly suggests a second on another device, and Settings → Passkeys keeps reminding you while there is
  only one. The first passkey now closes unauthenticated registration; adding another needs a signed-in session with a
  fresh step-up. `POST /v1/auth/passkey/register/finish` and
  `POST /v1/system/operator-recovery` also return `recommended`.

### Fixed

- The published container image now contains the CLI binaries, so `GET /download/<name>` works on it. Before, only images
  built from the root `Dockerfile` had them and the published image answered `not_found`.
- A deleted, already used `TAILVAULT_TS_AUTHKEY_FILE` no longer stops a vault that has stored tsnet state.
- `enroll` removes the join identity file on hosts that needed no join step.
- The sealed reason for keyd `invalid_request` names a changed vault node and the way back; keyd's wrong-tag refusal names the expected tag and `TAILVAULT_TAG_SERVER`.

### Security

- First-run setup now requires the setup code above. Vaults that already have a passkey are not affected. A vault that was initialised by an older version and has no passkey yet needs its recovery kit to open registration.

### Documentation

- The server does not run on Headscale today, and the docs now say why.
- README quickstart: no secret on a command line, `--wait` in the smoke test, custom tag settings, and a warning that the tsnet state is the vault's identity.
- systemd upgrade commands for the vault and keyd, and a guide to restoring a whole machine.

## [0.1.1] - 2026-12-29

### Added
- `tailvault backup verify <file>`: checks a backup with your recovery kit in memory only (hidden kit input, no disk writes) — SQLite integrity, audit chain, decrypts every stored version — and prints counts and RESULT: PASS/FAIL.
- Version stamping on every build; `/v1/system/status` warns when the server or keyd version is unknown (`dev`) instead of silently skipping the skew check.

### Changed

- Release workflow: the CI re-run on a tag is skipped when the tagged commit already passed `ci` on `main`
  (new `ci-check` job; any doubt runs CI as before), and the post-release `reproduce` job is removed because
  CI's `repro` job already covers reproducible builds. `scripts/reproduce-release.sh` remains as a manual check.

### Fixed
- `/v1/system/status` reported `keyd_healthy: true` while the audit witness (audit-key registration / checkpoint push) was failing; status now has `audit_witness` health and reports `degraded`.
- The repeated witness-failure warning is rate-limited (first failure, then periodic with a suppressed count, and one recovery line).

## [0.1.0] - 2026-12-29

First public release. Everything below is new in this release; nothing was shipped before it.

### Known limitations

- **Beta:** tsnet mode and the MagicDNS-certificate quickstart steps are not yet live-verified on a public tailnet.
- The release workflow's signing, provenance and image steps were rehearsed on release candidates before this tag; check any artifact yourself with `docs/VERIFYING.md`.
- Alpha: single operator and single vault (no multi-user roles, SSO or HA); experimental surfaces listed in `docs/stability.md` can change in any release; the security review so far is internal only (`docs/security-review-2026.md`).
- The macOS build runs in a separate, non-gating workflow (`ci-macos`); the server and keyd are supported on Linux only; the Helm chart is experimental.

### Added

- Release engineering: `.goreleaser.yaml` builds the `tailvault` binary for linux, darwin
  and windows on amd64 and arm64 (reproducible archives, `checksums.txt`), `make snapshot` for a local
  rehearsal, and `docs/RELEASING.md` (semver policy and the release steps).
- Signed releases: keyless cosign signature of `checksums.txt`, SLSA build provenance, a CycloneDX SBOM per
  archive and a multi-arch distroless image on GHCR; check them with `docs/VERIFYING.md`. The `release`
  workflow only runs for a `vX.Y.Z[-pre]` tag that is reachable from `main` and whose CI and leak gate
  passed, and a post-release `reproduce` job rebuilds the tag and compares SHA-256 with the published files.
- CI: the `test` job runs `CGO_ENABLED=1 go test -race -timeout 30m ./...` against a `postgres:18.3` service container (`TAILVAULT_TEST_PG_DSN`) for the lease tests; the macOS build moved to the separate non-gating `ci-macos` workflow; a `dependency-submission` workflow reports the Go modules actually built to GitHub's dependency graph. See `CONTRIBUTING.md`.
- `tailvault version` now prints the commit and build date (and `--json` gains `commit`,
  `date`, `go`, `os`, `arch`; `version` is unchanged). `go install` builds report the module
  version or VCS revision instead of `dev`.
- Schema versions in this release: 0001 init, 0002 agent secrets, 0003 session credentials, 0004 envelope AAD v2,
  0005 enrollments, 0006 access requests, 0007 secret aliases. Each has a fixture in `internal/store/testdata/fixtures/`; see `docs/RELEASING.md`.
- Reference deployments: `deploy/compose/` (minimal and production-shaped compose, sidecar and
  keyd variants, `.env.example`), `deploy/systemd/` (vault, keyd and backup units with env files),
  `deploy/helm/tailvault/` (experimental chart), and `docs/deploy.md` as an index with a decision
  guide. Dokploy and the Proxmox vTPM/PBS setups are now examples under `docs/examples/`.
- `deploy/compose.yaml` moved to `deploy/compose/compose.sidecar.yaml`; `deploy/env.example` to
  `deploy/compose/.env.example`; the keyd unit and env file to `deploy/systemd/`.
- Console: a passkey-gated **Copy** button next to Reveal on a secret. It uses the same step-up path as Reveal, writes to the
  clipboard from the click (a `ClipboardItem` promise, with a copy-event fallback) and never renders the value in the page.
- Reference compose files pass the optional approval-alert variables (Telegram, ntfy, webhook) into the vault container; empty means off.
- Approval notifications over Telegram and SMTP (`TAILVAULT_TELEGRAM_*`, `TAILVAULT_SMTP_*`) alongside the signed webhook, with
  retry and a `notify.delivery` audit event per attempt; outbound connections use the tsnet dialer in the default (embedded tsnet)
  mode and the stdlib dialer in sidecar mode. See `docs/notifications.md`.
- Syslog audit forwarding (RFC 5424 over `tcp+tls`, `tcp` or `udp`; `TAILVAULT_AUDIT_SYSLOG_*`). See `docs/audit-forwarding.md`.
- keyd evaluation mode (`keyd --eval`, software seal) for trying Tailvault without a TPM; `/v1/health` and `/v1/system/status` report
  `seal`/`mode` and `keyd_seal`/`keyd_mode` (additive fields).
- Generic backup targets with an S3 credentials file and count-based retention. See `docs/backup.md`.
- Headscale support (OSS-5): `make headscale-test` runs a pinned, checksummed Headscale v0.29.8 on loopback and checks WhoIs, tags, ACLs and app-capability grants in tsnet and sidecar mode, and that `policy generate --headscale` output is accepted. Results, setup and limits are in `docs/headscale.md`. The generator's Headscale output is now documented as verified on v0.29.8 (comments only).
- Policy UX C12 and C13: the operator guide's policy section (§4, §12) is rewritten around the console's click flows (Who can use this,
  Grant and Remove, Same access as…, Tidy up, split, access requests, secret sets, `precondition_required`), with the YAML editor and CLI as
  Appendix A; README quickstart step 5 and `docs/upgrading.md` (§2.7) follow. `internal/api/policy_ux_suite_test.go` adds the cross-route
  journey canary (every `/v1/access/*` and agent access-request route and every policy-UX audit event, no value in any body or the log) and
  the attack suite (agent token on every operator route, stale digests, approval after the policy moved, forged acknowledgements, narrowing
  without a passkey, dedupe that would change reach, the request existence oracle, request flood limits).
- `split_profile` apply (experimental; `docs/design/policy-ux.md` card C4b, §3.1): "Give this agent its own copy" on an enrollment agent's Access
  section moves that one agent to a new profile that starts as a copy of its shared one. `Store.SetAgentProfile` is a compare-and-set on the old
  profile and runs in the same transaction as the policy document (`applyPolicyDoc` takes extra in-Tx steps), so a failure partway changes nothing.
  Enrollment-origin agents only; a legacy (ACL-bound) agent is refused and the console shows the tailnet grant snippet. A concurrent change is
  `409 conflict`. New audit event `agent.profile.change` (before `policy.apply`, audit first) carries the agent, from, to, the cached profile id
  and name, origin, status and the plan digest prefix. Sessions need no revoking: they hold no profile, which is re-read from the agent row on
  every request. Profile-name-keyed state does not move with the agent: an approval granted before the split (rule id `<profile>/…`) no longer
  matches, so the moved agent asks again (fail closed); its secret-write and service rate windows start fresh under the new name; static
  leases already issued run to expiry. A split is refused (`409 conflict`) while the agent has a pending secret write or approval, because
  approving it afterwards would release the value to the old profile and not to its writer. No new error code.
- Agent access requests (experimental; `docs/design/policy-ux.md` card C10, §8): an enrolled agent files exact secret paths and a reason
  (`POST /v1/agent/access-requests`, polled with `GET /v1/agent/access-requests/{id}`), never policy text and never a tier. The operator
  lists, plans (`GET /v1/access/requests[/{id}[/plan]]`), approves with a tier and a fresh passkey (`POST .../approve`) or rejects
  (`POST .../reject`). Approval is the C4 `grant` apply under the policy lock, bound to the request, the tier, the policy version and sha256
  and the exact document written; a policy that moved since the operator looked is `409 conflict` with a re-plan, never a different apply.
  Folders are expanded to the literal children that exist at approval. The filing endpoint is lexical only, so existing, absent,
  `restricted/`, `ssh_ca`/`db_admin` and already-granted paths all get the same `202` (no existence or kind oracle); at most 3 pending and
  20 filed per hour per agent (`rate_limited`), 15 minute expiry with a sweep. Audit: `access.request.create|approve|reject|expire`.
  New table `access_requests` (migration 0006, schema fixture v6). No new error code.
- Access-request inbox and CLI (experimental; `docs/design/policy-ux.md` card C11, §8): the console's Approvals inbox shows each pending
  request as a card (the agent's reason as plain text in an untrusted quote, tier chooser defaulting to *Ask me each time*, the server's
  plan preview, **Approve with passkey** and **Deny**), and an agent with a pending request gets a badge on the Agents screen.
  `tailvault access request <path|folder/>... --reason "..." [--wait]` files a request, prints the id and the one sentence to tell the
  operator; `--wait` polls until the operator decides (approved 0, rejected 20 `approval_denied`, expired or timed out 19 `pending_approval`).
  `llms.txt` and the agent quickstart say when to request access instead of stopping on `path_not_allowed`. No new error code.
- "Same access as…" and dedupe intents (experimental operator API; `docs/design/policy-ux.md` card C8): `same_as` (share: the agent follows
  profile Z's secret set, extracted from Z when needed; copy: a snapshot of Z's effective entries, narrower tier wins, write namespace re-derived as
  `agents/<agent>/**`) and `dedupe` (the entries several profiles share move into a named secret set) on `POST /v1/access/changes/preview|apply`.
  `dedupe` asserts `ReachDiff == ∅` for every profile before the audit write and refuses the plan otherwise; the plan gains `no_access_change`.
  The console adds **Same access as…** (agent Access section) and **Tidy up: share a list** (profile form). No new error code.
- Read-only access views (experimental operator API; `docs/design/policy-ux.md` card C2): `GET /v1/access/secret?path=&scope=`
  (who can use this secret or folder, per profile, by tier, with the deciding entry, protected flag and agents),
  `GET /v1/access/agent/{id}` (everything an agent can reach, grouped by tier, with shared-profile agents and its binding origin) and
  `GET /v1/access/protected` (the stored protected list plus entries inferred from `approve_operator_paths`).
  Built on `policy.Reach`; paths, kinds and counts only, never a value. No new error code.
- Access changes by intent (experimental operator API; `docs/design/policy-ux.md` card C4): `POST /v1/access/changes/preview` turns an intent
  (`grant` with an explicit tier, `revoke`, `own_folder`) into a server-computed plan (diff, reach delta, affected agents, flags, `plan_digest`), and
  `POST /v1/access/changes/apply` applies exactly that plan under the policy lock with a fresh passkey assertion (narrowing included),
  refusing a stale digest, a missing or forged `acknowledge` (protected path made immediate, 50 or more newly usable secrets) and a revoke whose planned
  document would still reach a named secret in any class (an agent-written secret released through `use.paths` counts). `own_folder` is refused when
  `agents/<name>` overlaps another profile's create, rotate or use paths, and leaves kinds, rate and cap unset when the template equals the defaults.
  `split_profile` previews a plan (new profile copied, `ReachDiff == ∅` asserted) and applies it (C4b): see the next entry. Writes `access.change` then `policy.apply`. `restricted/` is refused. No new error code.
- `tailvault rotate mk` and `tailvault keyd rotate` (`--rewrap`, `--drop-retired`): master-key and KEK rotation, crash-safe, with an audit transition (`system.mk_rotate`, `system.kek_rewrap`). `recovery regenerate` now always rotates the master key (CRYPTO-5). Experimental operator commands.
- Superseded secret versions are purged after the 30-day rollback window and the database runs with `secure_delete=ON` (STORE-3).
- One-request agent enrollment (experimental; design in `docs/design/agent-enrollment-one-request.md`).
  An agent host runs `tailvault enroll <vault-url>` and files one signed request; the operator reviews
  the server-computed plan and approves with a passkey in the console (Agents → Enrollment requests).
  Profile, agent record and identity binding are applied in one step, with no per-agent tailnet ACL edit.
  New API: `POST/GET /v1/enrollments`, `GET /v1/enrollments/{id}`, `…/plan`, `…/approve`, `…/reject`,
  `POST …/join`; new error codes `profile_unknown` and `join_unavailable`; one shared enrollment tag
  (`TAILVAULT_ENROLL_TAG`, default `tag:tailvault-agent`) and request lifetime (`TAILVAULT_ENROLL_TTL`,
  default `15m`); see `docs/configuration.md`. Legacy `POST /v1/enroll` is unchanged.
- Enrollment approval card: a read-only "show raw policy diff" toggle reveals the profile YAML approval writes. The server sends it as `profile_yaml` on the enrollment plan (create-profile plans only; bound into `plan_digest`).
- Enrollment of untagged, user-owned hosts (path B): the vault mints one single-use, 15-minute,
  enrollment-tagged Tailscale auth key per approved host and returns it age-sealed to the host's
  `join.recipient`. It uses one opt-in Tailscale OAuth client with the `auth_keys` scope only, set in
  Settings → Agent enrollment (or `PUT /v1/enrollment-join-credential`, passkey step-up, audited), checked
  against Tailscale at configure time, stored sealed in a settings row (not a secret path) and never
  returned, logged or placed in argv. Capped at 20 mints per hour; every mint is audited and announced
  by key id. One-time tailnet setup: `docs/tailnet-policy.md#agent-enrollment-setup`.
  The approved agent binds to its new node on its first signed session (`agent.bind` in the audit log,
  once, inside the one-hour window and only after the join key was claimed); `rotate mk` re-seals the
  join credential with the secrets; the `ci` template's 24 h bound is set on the agent record and shown
  in the approval summary.
- `tailvault policy generate --enrollment` (`--enroll-tag`): the one-time knock-tag block with the
  allow-all and tag-ownership warnings and a policy `tests` entry.
- `tailvault enroll <vault-url> (--template N | --same-as P | --profile P)`: one-command host
  enrollment (CLI/host side of `docs/design/agent-enrollment-one-request.md`). Files one request,
  waits for the operator's passkey approval (`--no-wait`, `--resume <id>`, `--timeout`), then, on a
  host that is not itself a tagged agent node, supervises a private userspace `tailscaled`
  (`internal/hostnode`; own state dir, 0600 socket, shields up, no SOCKS/HTTP listener, vault traffic via
  LocalAPI `/dial`; the sealed join key stays in memory). `--leave --yes`, `--install-service`.
  Later commands route through the managed node. The system `tailscaled` is never touched.
  Uses the server contract; fixed agent-readable
  messages in `contract.EnrollMessage`. The legacy `enroll --profile P --url U` is unchanged.
- Apache-2.0 `LICENSE` and `NOTICE`, SPDX headers on first-party sources, a `make license-check` gate in `make ci`, and a DCO sign-off rule in CONTRIBUTING.md.

- Agent self-setup from `/llms.txt`: a new section 0 "Getting set up (new host)" (prerequisites,
  the hard rule never to touch the host's own Tailscale, a separate userspace agent node, the
  `tv` wrapper, enroll, approval wait, skill and MCP setup, and a message to send the operator);
  long form in `docs/guide/agent-quickstart.md`.
- `GET /download/tailvault-{linux,darwin,windows}-{amd64,arm64}` and `/download/SHA256SUMS`:
  unauthenticated, read-only, 128 MiB per file, served from `TAILVAULT_DOWNLOAD_DIR` (the
  Docker image builds the matrix). The CLI now cross-compiles for Windows.
- Error code `not_agent_node` (HTTP 403, CLI exit 31, `next_action.kind: bootstrap`): an agent
  endpoint called from an untagged, user-owned device, instead of `session_expired`.
- Console **Add agent** wizard (Policy → Profiles): minimal profile through the policy API with
  step-up, the tailnet policy snippet, one-off auth key steps and the prompt for the agent.
- `tailvault secret move` (and Console **Secrets → Move**): bulk rename that keeps the secret id, versions, rotation state and audit history, re-seals path-bound envelopes, and rewrites the policy, protected paths and stored services in one transaction, proving no profile's access changes. Dry run by default; applying takes one passkey step-up bound to the plan. Old paths keep working for a grace period (default 7 days, `--secret-move-grace`) with every use audited, then return `not_found` (migration 0007, secret aliases). See `docs/guide/operator.md`.
- Console: responsive layout for phones and tablets (drawer navigation, stacked table cards, bottom-sheet dialogs, 44 px touch targets) and a multi-profile **Give access** dialog on a secret or folder that applies only the plan the operator read.
- Copy-paste integration templates in `integrations/` (Claude Code, Codex, generic MCP, GitHub Actions, systemd) and guides in `docs/integrations/`; `tailvault skill install --framework ...` writes or prints them.
- `docs/stability.md`: stable/experimental classification of the HTTP API,
  CLI (including `--json`), MCP tools and error codes, plus the deprecation
  policy. `x-stability` on every operation in `api/openapi.yaml`.
- Snapshot tests for CLI commands/flags, `--json` shapes, error codes,
  OpenAPI operations and MCP tool schemas.
- Single `tailvault` binary providing the server, the key daemon (`keyd`) and the CLI.
- Broker-first upstream calls with server-side credential injection, response
  redaction and per-call audit records.
- Agent identity based on Tailscale node identity plus a locally held Ed25519 key.
- Policy engine with profiles and services, a form-based and YAML editor, a JSON
  API with ETag preconditions, and `tailvault policy diff|apply`.
- On-demand secrets delivered into a child process, with optional operator approval.
- Agent-written secrets (create, rotate, generate) with namespaces and optional approval.
- Short-lived leases: Postgres roles, SSH certificates and audited static leases.
- Operator-only importers for common secret file formats and several external secret managers.
- Operator console: secrets tree, approvals inbox, audit log with hash-chain
  verification, services page, passkey management and a security-alert inbox.
- Encrypted snapshots, a recovery kit and a restore drill.
- Agent discovery surfaces: `/llms.txt`, an OpenAPI document and a stdio MCP bridge.
- Security review documentation under `docs/security`.
- End-to-end proof and documentation for one-step enrollment (`e2e/suite/enroll_test.go`, `ui/e2e-journey/enrollment-journey.spec.ts`,
  `internal/hostnode/shields_testcontrol_test.go`): the real CLI on a clean host against the real server, with a real passkey
  approval in the console. New agent-facing instructions with a fixed-message error table
  (`docs/guide/agent-enrollment.md`) and an operator flow of one tailnet setup plus one approval per agent
  (`docs/guide/operator.md` §2). The old four-step manual flow (tag, grant, profile, hand-made auth key) is
  labelled legacy in the operator guide, the agent guide, `/llms.txt` section 0 and the README.

### Changed

- **Breaking default:** the tailnet mode now defaults to `tsnet` (embedded node) instead of `sidecar`.
  Deployments that relied on the old default must set `TAILVAULT_TAILNET_MODE=sidecar`. Exception: if
  `--ts-socket` or `TAILVAULT_TS_SOCKET` is set and no mode is given, the mode is `sidecar`, so those
  deployments need no change. An explicit `TAILVAULT_TAILNET_MODE` always wins. The reference
  deployments already set the mode explicitly. See `docs/deploy.md` and `docs/decisions/tsnet-default.md`.

- Policy writes now require a precondition (experimental operator API; breaking for scripts). `PUT /v1/policy`
  and the structured `POST|PUT|DELETE /v1/policy/profiles*` and `/v1/policy/services*` need `If-Match` (the
  `ETag` of `GET /v1/policy`), or `If-None-Match: *` for the first policy; without one the answer is the new
  error `428 precondition_required` (exit 34). `If-Match: *` on `PUT /v1/policy` now means "overwrite whatever
  is active" (audited as `unconditional`); before it was compared literally and returned `409`. `POST /v1/policy/diff`
  returns the `ETag` of the document it diffed against, and `tailvault policy apply` diffs, shows the changes
  and applies against that `ETag`; `--base <sha256>` and `--force` are new. Scripts: send the header or pass `--force`.

- Policy YAML `version` is now the schema version and must be `1`; it is required.
  Documents with a missing, non-positive or newer version are rejected on
  validate/apply with an actionable message. Already-stored policies that used
  the old free-form counter (e.g. `version: 8`) keep loading with a warning and
  are normalised to `version: 1` on the next edit. See `docs/policy-schema.md`.

- The Go module path is `github.com/ffl-labs/tailvault`, and the toolchain is Go 1.27.5 (govulncheck standard-library fixes). Dependencies, UI packages and GitHub Actions were bumped.

### Fixed

- `tailvault enroll` on an untagged host: the private node now actually registers. The supervisor sent the
  join key with LocalAPI `Start` only; a node without a node key stays in `NeedsLogin` until a login is
  requested, as `tailscale up --auth-key` does. `Join` now calls `StartLoginInteractive` too. Found by the
  testcontrol shields test; before it the join had only run against fakes.

### Security
- Once-approvals are bound to the forwarded request headers as well as the body; the console shows them with credentials masked.
  Approvals requested ahead of time cover only a request without body, query string and bound headers. One header sent under two spellings
  (`X-Mode`, `X_Mode`) is refused with `invalid_request`.

- Hardening work is tracked in `docs/security` and the security-hardening addendum.
- Broker redaction: the redactor is now incremental and also catches a secret echoed JSON-escaped, HTML-escaped or as wrapped base64, including matches split across writes; every `Content-Encoding` token of a reply is checked (the broker undoes gzip itself, so a stacked `gzip` then `br` encoding no longer hides a secret); the approval body preview is masked before it is cut to length, form fields are masked by name and a body that claims to be JSON but does not parse is not shown.
- HSTS (`max-age=31536000`, no `includeSubDomains` or `preload`) is sent on the HTTPS listener only; the plain-HTTP broker listener does not send it, and an upstream's HSTS header is no longer relayed to the agent.
- Supply chain: GitHub Actions are pinned to commit SHAs with least-privilege `permissions`, the release workflow is tag-gated (tag format, reachable from `main`, `ci` and `leak-gate` green on the tagged commit) and publishes keyless-signed, provenance-attested artifacts (see Added); the leak gate scans history for secrets and private identifiers.
- SEC-10 (STORE-4, AUTH-6, STORE-1, STORE-2): schema 0004. New versions use envelope AAD v2 (binds path,
  origin, author and writer profile); v1 envelopes still open. `use` releases an agent-written value only
  when the writer's profile is the caller's or is listed in the new `secrets.use.from_profiles`; v1
  agent-written versions are no longer released by `use` (an agent rotate writes a new value, so a profile without `rotate` rights has no way to make an old one usable again; see docs/upgrading.md). Policy apply warns on
  cross-profile `use` overlap (`use_overlap`). `GET /v1/agent/secrets` shows a fingerprint only for the
  caller's own versions, and fingerprints now include the version number. Import reports (text and
  `--json`) no longer carry a value hash (the `fingerprint` item field is removed). The backup container
  mounts `/data` read-only and opens the database with `store.OpenReadOnly`.
- Access and input Low findings (AUTH-4, AUTH-5, AUTH-7, INPUT-2 to INPUT-5): per-agent replay-cache
  quota; per-node and per-login passkey-ceremony limits that evict the same node's oldest ceremony;
  step-up for rotating a secret and for creating `db_admin`, `ssh_ca` and service- or lease-bound
  secrets; `import file` no longer blocks on a FIFO; internal-mode egress always denies metadata and
  quad-100 addresses; every route refuses non-tailnet sources and the default listen binds the
  node's tailnet IPs only (`--allow-non-tailnet` is for tests); both HTTP servers have a read timeout.
  `allow_reveal` is documented as a CLI-side control.

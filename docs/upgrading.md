# Upgrading Tailvault

Operator runbook for moving a running vault (server on node A, keyd on node B) to a new
release. Hostnames and addresses below are placeholders (`example.com`, `192.0.2.0/24`);
substitute your own.

Related documents:

- [`docs/stability.md`](stability.md): what is stable across releases and what may change.
- [`docs/backup-format.md`](backup-format.md): the TVBK1 snapshot format you are restoring from.
- [`docs/policy-schema.md`](policy-schema.md): policy document schema; read its changes before upgrading.
- [`docs/guide/operator.md`](guide/operator.md): day-2 operations, backups, break-glass.

## 0. tsnet is now the default

The tailnet mode now defaults to `tsnet` (embedded node) instead of `sidecar`.
Deployments that relied on the old default must set `TAILVAULT_TAILNET_MODE=sidecar`. Exception: if
`--ts-socket` or `TAILVAULT_TS_SOCKET` is set and no mode is given, the mode is `sidecar`, so those
deployments need no change. An explicit `TAILVAULT_TAILNET_MODE` always wins. The reference
deployments already set the mode explicitly. See [`docs/deploy.md`](deploy.md) and
[`docs/decisions/tsnet-default.md`](decisions/tsnet-default.md).

### Notes for 0.4.0

This release has one database migration (schema 8: the trash tables). Check the first two points before you upgrade.

- **Take a backup first if you may want to go back.** An older binary refuses a database it does not know: after the
  upgrade, starting 0.3.0 on the same `vault.db` stops with `schema_too_new`. Going back to 0.3.0 therefore means
  restoring the backup you took before the upgrade (`tailvault backup`, then check it with `tailvault backup verify`);
  anything written after the upgrade is not in it. There is no down migration for a live vault.
- Deleting a secret now moves it to the trash for 7 days instead of destroying it. If you delete to remove a leaked
  credential, use **Destroy now** (`tailvault secret delete --destroy`), and add the retention to the snapshot ageing
  in [Key rotation and crypto-shredding](guide/operator.md#key-rotation-and-crypto-shredding). `--trash-retention 0`
  keeps the old behaviour: a delete destroys at once. It also destroys everything already in the trash, at the first
  reaper pass after the server starts, so restore what you need first. A negative value is refused at start-up.
- Dynamic database leases need PostgreSQL 15 or later on the target server.
- Newer agents and older vaults:
  - `tailvault access request --write-folder` sends a new request field. A vault without it decodes requests strictly and answers
    `400` (unknown field), and the command says the vault is too old; requests for paths are unaffected. Upgrade the vault first.
  - Access requests already stored load as before (they have no write folder).

### Notes for 0.3.0

There is no database migration. Check the first point before you upgrade.

- tsnet mode: a node that was first started with tags no longer starts when `TAILVAULT_TS_TAGS` is empty. Keep the
  setting for the life of the node; the auth key is the only first-join value.
- The server asks GitHub once a day whether a newer release exists (one anonymous request, nothing about the
  installation). Turn it off under Settings → Updates.
- Moving a folder between two vaults (`tailvault transfer`, `secret export-folder`, `import transfer`) needs 0.3.0 on
  both.

### Notes for 0.2.1

From the changelog; nothing here needs action on an existing vault.

- First-run setup now needs the one-time **setup code** that `server --init` prints. A vault that already has a
  passkey is not affected. A vault initialised by an older version that has no passkey yet needs its recovery
  kit to open registration.
- After each unseal the server compares the database with the audit head keyd has witnessed. A rolled-back or
  replaced database shows in the status `warnings`, as `degraded` and in `audit_witness.rollback`.
- Scheduled backups inside the server (`TAILVAULT_BACKUP_TARGET` and related variables) are off unless set; see
  [`docs/backup.md`](backup.md).
- The published container image now carries the CLI binaries served at `GET /download/<name>`.

Settings → Updates tells you when a newer release exists (it only checks; see the
[operator guide](guide/operator.md#10-day-2-operations)). Upgrading itself is manual, as below.

## 1. Server / keyd version skew

The server and keyd are separate processes, usually on separate machines, and cannot always
be upgraded at the same instant. Versions are `MAJOR.MINOR.PATCH`; patch levels never matter.

| Server vs keyd | Supported? | What happens |
|---|---|---|
| Same `MAJOR.MINOR` (any patch) | Yes | Normal. |
| Server **one minor ahead** of keyd (e.g. server 1.5, keyd 1.4) | Yes | The upgrade window. Use it only for the duration of the upgrade. |
| Server **two or more minors ahead** of keyd | No | Warning logged by the server. |
| keyd **ahead** of the server (any minor) | No | Warning logged by both sides. |
| Different `MAJOR` | No | Warning logged; follow the release notes for that major. |
| Either side is a `dev` build or reports no version | Cannot be checked | **Warning** (logged once, and listed in `warnings` of `GET /v1/system/status`). Deploy stamped builds on both sides; an old keyd that reports no version triggers it too. |

"Unsupported" means untested and unpromised, not blocked: the check never refuses a request,
because refusing keyd traffic would seal the vault. It only warns.

### Required order: server first, then keyd

1. Upgrade the **server** (node A) first.
2. Upgrade **keyd** (node B) second, within one minor version.

Why:

- The server is keyd's only client, and the server is the side that gets new features. A new
  server is built and tested against the previous minor of keyd, so the "server one ahead"
  state is the one we support. keyd newer than the server is never tested.
- keyd is the trust root (it holds the KEK). It changes rarely and is the more costly one to
  restart: it must unseal itself again (TPM, credential or passphrase). A running, unsealed
  server keeps serving while keyd is down, but a server that restarts in that window stays
  sealed until keyd returns. Doing it last, once the server is verified, keeps the window where
  the vault depends on a freshly restarted keyd short.
- If the server upgrade goes wrong you can still roll back (section 4) without ever having
  touched keyd.

If a release needs a different order or a skew wider than one minor, its release notes say so
and override this table.

### How skew is detected

There is no negotiation and no refusal; the check is advisory.

- keyd answers `GET /v1/health` with `{"ok":true,"version":"<keyd version>"}`. The server
  checks it on the 30-second keyd health loop and logs one warning per distinct keyd version
  when the pairing is unsupported:
  `unsupported version skew: server 1.6.0 is more than one minor version ahead of keyd 1.4.0; upgrade keyd`.
- Skew never relaxes keyd's own checks (caller identity, unseal state); an unsealed-keyd
  problem is not a version problem.
- Every server request carries a `Tailvault-Version` header. keyd logs one warning per
  distinct server version outside the window.
- Release builds get their version from `-ldflags "-X main.Version=1.5.0 -X main.Commit=<sha>"`
  (GoReleaser sets them for release builds; the `Dockerfile` takes
  `--build-arg VERSION=... --build-arg COMMIT=...`). `tailvault version` prints them and warns on an unstamped build;
  `GET /v1/system/status` carries `version`, `commit`, `keyd_version` and the skew `warnings`.
  Check both nodes before and after the upgrade.

The wrapped-key blob format has its own version byte (`wrapVersion`, currently 1) so blobs
written by any supported keyd stay readable by any other supported keyd.

## 2. Upgrade procedure

Plan a short maintenance window. Agents holding leases keep working only until their lease or
the server stops; broker traffic fails while the server is down.

Each step below shows the Docker Compose commands and the systemd commands (units
`tailvault` and `tailvault-keyd`, binary `/usr/local/bin/tailvault`, as in
[`deploy/systemd/`](../deploy/systemd/README.md)). Commands marked "your device" need an
operator session and run on your own device, not on the vault host.

### 2.1 Before you start

1. Read the release notes and [`docs/stability.md`](stability.md) for anything marked
   breaking, and [`docs/policy-schema.md`](policy-schema.md) if the policy schema changed.
2. Check the current versions and the skew table:
   ```sh
   tailvault version                # on node A (server)
   tailvault version                # on node B (keyd)
   ```
   Do not start if the pair is already outside the supported window.
3. Confirm the vault is healthy: `curl -s https://vault.example.ts.net:8443/v1/system/status`
   shows `"sealed": false`, and `tailvault audit verify --cookie-file ~/.tailvault-cookie` passes
   (your device: it needs your console session cookie, see
   [operator guide §8](guide/operator.md#8-read-the-audit-log-and-run-audit-verify)).
4. Confirm you can unseal after restart: keyd's KEK backend is working, and the recovery kit
   is somewhere you can reach (see [`docs/guide/operator.md`](guide/operator.md#11-break-glass-with-the-recovery-kit)).
5. Check your stored policy for `use.operator_paths` or `use.approve_operator_paths` entries
   that start with `restricted/`. Earlier builds accepted them (despite the docs) and released
   those secrets; this release rejects them, as the docs always said. Releases never rewrite a
   stored policy, so a stored document that still names one **fails to compile at boot and the
   server runs deny-all** (`stored policy does not compile; running deny-all` in the log) until
   you apply a valid one. Before upgrading, inspect the stored document (`GET /v1/policy`, or the
   console), remove those entries, and `tailvault policy apply -f` the result; the old server
   accepts it. If you already upgraded and see the deny-all log line, apply the corrected
   document the same way (this works while deny-all). Only these two lists are
   affected: `use.paths` and `create`/`rotate` paths are unchanged.

### 2.2 Take a backup (TVBK1)

Always take a fresh snapshot immediately before the upgrade. The server runs schema
migrations automatically when it opens the database, so after the first start of the new
binary the old schema is gone. The snapshot is your only way back.

```sh
tailvault backup --db /var/lib/tailvault/vault.db \
  --target dir:/srv/backups --keyd http://192.0.2.10:8443
```

Snapshots are TVBK1 files (see [`docs/backup-format.md`](backup-format.md)). Then **prove it
restores**, to a scratch path and not over the live database:

```sh
tailvault restore --from dir:/srv/backups --db /srv/restore-check/vault.db \
  --keyd http://192.0.2.10:8443
```

Expect `unsealed via: keyd` and `audit verified: true`. Do not run the restored copy against
the live keyd (it would checkpoint against it); delete it afterwards. Also copy the snapshot
off node A, and keep the pre-upgrade binary or image digest at hand.

These `--keyd` commands work in sidecar mode. In tsnet mode (the default) the host's `tailscaled`
is a different node from the vault, so keyd refuses them: take and test the snapshot as
[`docs/backup.md`](backup.md) describes for tsnet. On a systemd install the commands are the same
as above, run as the `tailvault` user or with read access to `/var/lib/tailvault/vault.db`.

### 2.3 Stop or drain

1. Tell users and agents there is a window. Stop scheduled jobs that call the broker.
2. Stop the server (Compose: stop the whole stack, including the `ts` sidecar and the
   `backup` job, so nothing writes to `vault.db`):
   ```sh
   docker compose -p tailvault stop
   ```
   systemd:
   ```sh
   sudo systemctl stop tailvault-backup 2>/dev/null || true     # only if you use the backup unit
   sudo systemctl stop tailvault
   systemctl is-active tailvault                                # prints "inactive"
   ```
3. Take one more snapshot if any write could have happened since 2.2 (optional but cheap).

### 2.4 Upgrade the server (node A)

1. Pull the new release by digest, never by `:latest`.
2. Set `TAILVAULT_IMAGE` (or replace the binary) to the new version and start the stack:
   ```sh
   docker compose -p tailvault up -d
   ```
   systemd: verify the new archive ([`docs/VERIFYING.md`](VERIFYING.md)), unpack `tailvault`, keep
   the old binary for a rollback and install the new one:
   ```sh
   sudo cp -p /usr/local/bin/tailvault /usr/local/bin/tailvault.prev
   sudo install -m 0755 tailvault /usr/local/bin/tailvault
   /usr/local/bin/tailvault version                             # the new version
   sudo systemctl start tailvault
   ```
3. **Migrations run now.** There is no separate migrate command: on startup the server opens
   `vault.db` and applies every pending embedded migration, then records the schema version in
   the `system` table. Watch the log for the migration to finish and for the server to
   unseal through keyd:
   ```sh
   docker logs tailvault-tailvault-1 2>&1 | tail -50            # Compose
   journalctl -u tailvault -n 50 --no-pager                     # systemd
   ```
   A migration error aborts startup and leaves the vault down; go to section 4.

4. **AAD v2 (secret-release integrity).** Versions written after this release bind the secret path,
   origin, author and writer profile into the envelope. Versions written before it keep the old
   (v1) envelope and still open, but `use` no longer releases a v1 **agent-written** version: its
   author and profile cannot be verified. An agent `rotate` writes a *new* value (it does not
   re-seal the old one), and a profile without `rotate` rights cannot recover such a secret: an
   operator must rotate or re-create it. v1 operator-written secrets are still released under
   `use.operator_paths`. Also, `use` now requires the writer's profile to equal the caller's unless
   the policy lists it under `secrets.use.from_profiles`.
5. **Backup container.** `/data` is now mounted read-only there and opened read-only, so the
   server must have started and migrated first (compose `depends_on` handles the order). Until
   then a backup cycle fails and retries an hour later.

### 2.5 Verify the server

```sh
curl -s https://vault.example.ts.net:8443/v1/system/status   # "sealed": false
tailvault audit verify --cookie-file ~/.tailvault-cookie       # chain intact (your device)
tailvault whoami                                               # from an enrolled agent
```

On systemd, also check `systemctl is-active tailvault` on the vault host. `audit verify` needs
your operator console session cookie (`--cookie-file`, see the
[operator guide](guide/operator.md#8-read-the-audit-log-and-run-audit-verify)); the other two
commands need none of it, and `whoami` runs on an enrolled agent host.

Check that a known secret can be used by an agent, and that the operator console loads.
The log must show no `unsupported version skew` line. The server checks keyd's version once
each time it unseals, then every 30 s while unsealed; nothing is logged while it is sealed.
A server one minor ahead of keyd is inside the window and logs nothing. Soak for as
long as you are comfortable (a few minutes to a day) before touching keyd.

### 2.6 Upgrade keyd (node B)

1. Upgrade the keyd binary and restart it. The KEK stays the same; keyd keeps no schema.
   systemd, on the keyd host (after verifying the archive as in 2.4):
   ```sh
   sudo cp -p /usr/local/bin/tailvault /usr/local/bin/tailvault.prev
   sudo install -m 0755 tailvault /usr/local/bin/tailvault
   sudo systemctl restart tailvault-keyd
   systemctl is-active tailvault-keyd                           # active
   journalctl -u tailvault-keyd -n 20 --no-pager | grep 'keyd listening'
   /usr/local/bin/tailvault version
   ```
2. keyd must unseal itself again. TPM and systemd-credential backends do this
   automatically; the age-passphrase backend waits for the passphrase (see
   [`deploy/KEYD-INSTALL.md`](../deploy/KEYD-INSTALL.md)).
3. The server retries keyd and re-unseals by itself. Re-run the checks in 2.5 (on systemd also
   `journalctl -u tailvault -n 50 --no-pager` on the vault host), then confirm both nodes report
   the same `MAJOR.MINOR` with `tailvault version`.

Skipping minors is allowed only if the pair is inside the window at every step. To go from
1.3 to 1.5 on both nodes: server 1.4, keyd 1.4, server 1.5, keyd 1.5 (server 1.5 against keyd
1.3 would be two minors ahead). Check release notes for skipped migrations.

### 2.7 Release with the click-flow policy UX: what operators and scripts notice

- **Policy writes need a precondition.** `PUT /v1/policy` and the structured profile and service
  writes now answer `428 precondition_required` when they carry no `If-Match` (or, for the very
  first policy, `If-None-Match: *`). A stale one is `409 conflict`. The console and `tailvault
  policy apply` already send it. Update any script or CI job that calls the API directly: `GET
  /v1/policy`, send its `ETag` as `If-Match`. Dry runs are unaffected.
- **New operator routes**, all additive: `GET /v1/access/{secret,agent/{id},protected}`,
  `POST /v1/access/changes/{preview,apply}`, `/v1/access/requests…`, and for agents
  `POST /v1/agent/access-requests` with its poll. An agent credential is refused on every operator
  route. New audit events: `access.change`, `agent.profile.change`, `access.request.create`,
  `.approve`, `.reject` and `.expire`.
- **A migration.** `0006_access_requests` adds the table for agent access requests. Like every
  migration it is forward-only: take the snapshot in 2.2 first (see section 3).
- **Nothing changes for existing policy.** The schema version stays 1 (`secret_sets` is an additive field); no rule is rewritten
  and no secret set is created by upgrading. Using **Same access as… → Keep following it** or **Tidy up** in the console
  creates secret sets, which an older release cannot read (section 3).
- The policy section of the operator guide is now organised around the console's click flows; the
  YAML editor and CLI are in its [Appendix A](guide/operator.md#appendix-a-policy-as-yaml-advanced).

## 3. Rollback limits

Schema migrations are forward-only. **A database migrated forward cannot be opened by an
older binary**: the older server refuses to start and tells you so:

```
schema_too_new: database schema version 5 is newer than the newest version this binary
supports (3); run a Tailvault release that supports schema 5 or newer, or restore a backup
taken before the upgrade; nothing was changed (see docs/upgrading.md)
```

The error code is `schema_too_new` (HTTP 503, not retryable; the CLI exits with status 30).
The check is read-only: the refused database is left byte-for-byte unchanged, so a refused
start is harmless. Never edit `goose_db_version` by hand to get past it.

This is deliberate: older code would not know the new columns or constraints and could
corrupt data. There is no `migrate down`. Every released schema version is covered by an
upgrade-from-fixture test (`internal/store/testdata/fixtures`), so upgrading forward from any
release is expected to work; if it does not, that is a bug, so please report it. Consequences:

- Rolling the **binary** back is only safe if the new server never opened the database
  (it failed before migrating, or you stopped before 2.4). Then set the previous image
  digest and start it.
- Once the new server has migrated the database, going back means **restoring the pre-upgrade
  TVBK1 snapshot**. Everything written after that snapshot (new secrets, audit events,
  approvals, lease history) is lost. That is why 2.3 allows a second snapshot, and why the
  window should be quiet.
- Policy documents written under a newer schema may not load in an older server; see
  [`docs/policy-schema.md`](policy-schema.md).
- **Secret sets.** A policy that uses `secret_sets` / `secrets.use.sets` (schema 1, additive)
  is refused by a release that predates them: the older server rejects the unknown key and
  runs deny-all. Upgrading never creates a set; you do, by applying a document that has one.
  If you use sets, run `tailvault policy export --expand > policy-expanded.yaml` **before**
  rolling back, and apply that document (same meaning, sets inlined) to the older server.
  A pre-upgrade snapshot restores the old document unchanged.
- keyd has no database to roll back. Reverting keyd to the previous binary is safe as long as
  the pair stays in the supported window (so roll the server back first, or at the same time).

## 4. Rolling back

Decide quickly: the longer the new server runs, the more you lose by restoring.

**Case A: new server never migrated the database** (it crashed before opening it, image pull
failed, config error):

1. Stop the stack.
2. Set `TAILVAULT_IMAGE` to the previous digest and start it.
3. Verify as in 2.5.

**Case B: the database was migrated, or you are unsure.** Check with the log or
`sqlite3 vault.db "select value from system where key='schema_version'"`.

1. Stop the stack (server and backup job).
2. Move the migrated database aside; do not delete it until you are sure:
   ```sh
   mv /var/lib/tailvault/vault.db /var/lib/tailvault/vault.db.failed-upgrade
   rm -f /var/lib/tailvault/vault.db-wal /var/lib/tailvault/vault.db-shm
   ```
3. Restore the pre-upgrade snapshot to the live path (restore refuses to overwrite, hence
   step 2). **Run `restore` with the previous release's binary or image, not the new one.**
   `restore` opens the snapshot through the normal store path, which applies pending
   migrations; the new binary would migrate the snapshot forward and the previous server
   would then refuse it as a newer schema.
   ```sh
   docker run --rm -v /var/lib/tailvault:/var/lib/tailvault -v /srv/backups:/srv/backups:ro \
     <previous-image-digest> restore --from dir:/srv/backups --db /var/lib/tailvault/vault.db \
     --keyd http://192.0.2.10:8443
   ```
   **keyd will probably refuse this restore.** keyd remembers the newest audit head it has
   witnessed, and a pre-upgrade snapshot is older than the audit records written since. The
   restore then stops with `restore refused` and a report of what would revert (agents,
   approvals, audit history). Add `--current-db /var/lib/tailvault/vault.db.failed-upgrade`
   (read-only) to list exactly what reverts, review it, then re-run with `--accept-rollback`
   if the loss is acceptable. `--accept-rollback` still needs keyd reachable, because keyd's
   head is re-baselined with a signed record. See [`docs/guide/operator.md`](guide/operator.md).
   Use `--name <snapshot>` to pick the exact pre-upgrade snapshot instead of the newest, since
   hourly jobs may have written newer snapshots from the migrated database. If keyd is gone,
   use `--kit-file kit.txt` instead (see [`docs/guide/operator.md`](guide/operator.md)).
4. Set `TAILVAULT_IMAGE` to the **previous** digest and start the stack.
5. Verify as in 2.5. `tailvault audit verify` must report the chain intact.
6. If you already upgraded keyd, roll keyd back to the previous binary so the pair is inside
   the window again.
7. Keep `vault.db.failed-upgrade` and the failing logs for the bug report. Do not run it
   against keyd again.

Hourly backup snapshots taken **after** the upgrade contain the newer schema. Do not select
them when restoring for a rollback, and prune or label them.

## 5. Quick reference

| Question | Answer |
|---|---|
| Upgrade order | Server first, then keyd |
| Supported skew | Same minor, or server one minor ahead of keyd |
| Unsupported skew | Warning in logs only; requests are not refused |
| Migrations | Automatic at server start; forward-only |
| Older binary on migrated DB | Refuses to start |
| Roll back after migration | Restore the pre-upgrade TVBK1 snapshot |

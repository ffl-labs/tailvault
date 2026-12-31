# Backup and restore

Tailvault writes encrypted snapshots of the vault database to a **target**. Three generic targets
are built in, and any of them works with a scheduler of your choice. Proxmox Backup Server (PBS)
is covered as one example at the end.

| Target | `--target` spec | Typical use |
|---|---|---|
| Local directory | `dir:/path` (or a bare path) | local disk, NFS/SMB mount, any mounted datastore |
| S3-compatible | `s3://bucket/prefix?endpoint=URL&region=R` | AWS S3, MinIO, Backblaze B2, Garage, Wasabi |
| restic | `restic:<repository>` | restic repo on any backend restic supports |

## What is backed up

| Item | In the snapshot? | Notes |
|---|---|---|
| Vault database | yes | secrets (as sealed envelopes), policies, services, approvals, audit log and its checkpoints, passkey registrations |
| Two wrapped copies of the master key (MK) | yes | one wrapped by keyd, one wrapped to the recovery kit; stored in the database and repeated in the snapshot header |
| keyd KEK / keyd state directory | **no** | see [keyd material](#keyd-material-and-what-is-lost-without-it) |
| Recovery kit | **no** | shown once at init; store it offline |
| Server environment/config (`TAILVAULT_*`, compose file, tailnet policy) | **no** | keep these in your own config management |
| Tailscale node state | **no** | the restored host re-joins the tailnet |

**Consistency.** A snapshot is a SQLite `VACUUM INTO` copy taken through the store, so it is a
transactionally consistent point-in-time image with no WAL or `-shm` files to worry about. It is
safe to take while the server is running. (Copying `vault.db` with `cp` or a filesystem snapshot
is only crash-consistent; prefer the snapshots.)

**Encryption.** The copy is encrypted with chunked AES-256-GCM under a key derived (HKDF) from the
MK before it leaves the machine, so every target only ever holds ciphertext. The plaintext copy
exists briefly in a `0700` temp directory (`TempDir`, default the system temp dir) and is removed
afterwards. Details: [`backup-format.md`](backup-format.md).

Snapshot file names are `tailvault-<UTC timestamp>.tvbk`, e.g. `tailvault-20260102T030405Z.tvbk`.
Only names of that shape are ever listed, read or deleted by Tailvault; other files in the same
directory, bucket prefix or restic repo are left alone.

## Taking snapshots

```sh
tailvault backup --db /var/lib/tailvault/vault.db --target <spec> \
  --keyd http://keyd.example.ts.net:8443            # or --kit-file kit.txt when keyd is down
```

| Flag | Meaning |
|---|---|
| `--every 1h` | scheduler mode: snapshot immediately, then every interval, until SIGTERM. Omit for a single run (cron/systemd timer). |
| `--retention 720h` | delete snapshots older than this (default 30 days). |
| `--keep N` | additionally keep at most the `N` newest snapshots (default off). |
| `--prune=false` | never delete anything. |

Retention always keeps the newest snapshot, even if it is older than the window, so a stalled
backup can never delete the last good copy. A sealed vault or an unreachable keyd fails that cycle;
scheduler mode logs it and retries on the next tick. `deploy/compose/compose.sidecar.yaml` ships a `backup` service that
runs `--every 1h` into a `tailvault-backups` volume. `deploy/compose/compose.yaml` has the same job as an opt-in
`backup` profile (volume `vault-backups`); it needs `tailscaled` on the host, so with the embedded node use the
in-server schedule below.

Secrets never go on the command line. The recovery kit is read from `--kit-file` (a path, or `-`
for stdin); target credentials come from the environment or a file as below.

## Scheduled backups inside the server (tsnet mode)

In tsnet mode the embedded node is the vault's keyd identity, and a separate backup container or unit
is a different tailnet node that keyd may not accept. The server can therefore take the snapshots
itself, with the identity and keyd client it already has. It is **off by default**. The separate
`tailvault backup --every` container above keeps working unchanged and is still the reference
deployment; use one or the other, not both into the same target.

| Env | Meaning |
|---|---|
| `TAILVAULT_BACKUP_TARGET` | `dir:/path`, `s3://...` or `restic:<repo>` as for `--target`. Setting it turns the feature on. |
| `TAILVAULT_BACKUP_EVERY` | interval, `1m` or longer (default `1h`). |
| `TAILVAULT_BACKUP_RETENTION` | delete snapshots older than this (default `720h`). The newest is always kept. |
| `TAILVAULT_BACKUP_KEEP` | additionally keep at most this many newest snapshots (default off). |

Target credentials come from the environment exactly as in the sections below. The settings are
validated at start and **fail closed**: `TAILVAULT_BACKUP_EVERY`, `_KEEP` or `_RETENTION` without a
target, an interval under a minute, a negative number or an unusable target stops the server with
the reason instead of running without the backups you asked for. Do not pass these variables to
both the server and the backup container.

The snapshot is the same file `tailvault backup` writes, with the same header (the stored keyd and
recovery wrapped keys), and needs no recovery kit. While the vault is sealed the cycle is skipped.
`GET /v1/system/status` carries a `backup` block (`last_success`, `last_snapshot`, `last_error`);
a failing backup also sets `degraded` and adds a warning. Repeated failures are logged once per
10 minutes with a count, and once when it recovers.

## After a restore onto a different node: re-wrap the key

keyd binds the wrapped master key to the node that wrapped it. When a vault comes back as a
different tailnet node (restored onto a new VM, or the tsnet state directory was lost), keyd refuses
the stored blob and the vault stays sealed with `keyd refused unwrap: invalid_request ... may have
joined as a different node`. Recover in two steps:

1. Unseal with the recovery kit (console, or `POST /v1/system/unseal`).
2. Re-wrap the in-memory key as the current node, as an operator with a fresh passkey step-up:

```sh
tailvault rewrap-keyd --url https://vault.example.ts.net --cookie-file ~/.config/tailvault/session
```

The server wraps the key through keyd, has keyd unwrap the new blob and checks it is the same key
**before** it replaces the stored one in one write; on any failure the stored blob is unchanged. It
is recorded in the audit log as `system.keyd_rewrap`, and the key is never logged. The next
restart unseals by itself. The API is `POST /v1/system/keyd-rewrap` (operator, step-up).
Take a fresh snapshot afterwards: older snapshots carry the previous node's blob.

## Verify a snapshot

`tailvault backup verify <file>` proves a snapshot file is restorable using only the recovery kit. It
needs neither keyd nor a free disk path:

```sh
tailvault backup verify tailvault-20260101T000000Z.tvbk     # prompts: Recovery kit (input hidden)
```

The kit is read with hidden input from the terminal (a piped stdin also works for automation) and is
never accepted as an argument or environment variable. The snapshot is decrypted and loaded into
memory only (no plaintext is written to disk). The command then runs SQLite `integrity_check`, checks
the stored master-key copies, verifies the audit chain and decrypts every stored secret version,
discarding the values. It prints the number of paths, versions and audit events, then `RESULT: PASS`,
or `RESULT: FAIL: <reason>` with exit status 3. Older snapshot formats are migrated in memory. It does
not compare the snapshot with keyd's witnessed audit head (use `restore --keyd` for that) and never
touches a live database. Run it on every new off-site copy and in the quarterly drill.

## Target: local directory

```sh
tailvault backup --db vault.db --target dir:/srv/tailvault-backups --keep 14 --retention 720h --keyd ...
```

- Directory is created `0700`; each snapshot is written `0600` via temp file + fsync + rename, so
  a crash never leaves a half-written snapshot with a valid name.
- Put it on a different disk or host (NFS, an external drive) than the vault, otherwise it
  protects against corruption but not against losing the machine.

**Restore.**

```sh
# newest snapshot in the directory (use --name tailvault-<ts>.tvbk for a specific one)
tailvault restore --from dir:/srv/tailvault-backups --db /srv/restore/vault.db --keyd http://keyd.example.ts.net:8443
# keyd lost: use the recovery kit instead
tailvault restore --from dir:/srv/tailvault-backups --db /srv/restore/vault.db --kit-file kit.txt
```

`--from` also accepts a path to a single `.tvbk` file. The database path must not already exist.
Success prints `unsealed via: keyd` or `recovery-kit` and `audit verified: true`.

## Target: S3-compatible object storage

```sh
export AWS_ACCESS_KEY_ID=...        # from your secret store, never the command line
export AWS_SECRET_ACCESS_KEY=...
tailvault backup --db vault.db --keyd ... \
  --target 's3://example-bucket/tailvault?endpoint=https://s3.example.com&region=us-east-1'
```

| Setting | Where |
|---|---|
| bucket | host part of the spec |
| prefix | path part (optional; objects live at `<prefix>/tailvault-<ts>.tvbk`) |
| endpoint | `endpoint=` query parameter; defaults to `https://s3.<region>.amazonaws.com` |
| region | `region=` query parameter, else `AWS_REGION`, else `us-east-1` |
| credentials | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` (+ optional `AWS_SESSION_TOKEN`) in the environment, **or** an AWS-style credentials file named by `AWS_SHARED_CREDENTIALS_FILE` (profile `AWS_PROFILE`, default `default`). Environment wins if both are set. Credentials in the spec are not supported. |

The client signs requests with SigV4 and uses path-style addressing, which AWS, MinIO, Backblaze
B2 (use the endpoint and region shown for your bucket, e.g. `https://s3.<region>.backblazeb2.com`)
and other S3 implementations accept. The bucket must already exist. Give the key only
`s3:PutObject`, `s3:GetObject`, `s3:ListBucket` and `s3:DeleteObject` on the bucket/prefix; if you
use bucket versioning or object lock for ransomware protection, pruning will leave delete markers
or fail by design, so manage expiry with a bucket lifecycle rule and run with `--prune=false`.

**Restore.**

```sh
export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=...
tailvault restore --from 's3://example-bucket/tailvault?endpoint=https://s3.example.com&region=us-east-1' \
  --db /srv/restore/vault.db --keyd http://keyd.example.ts.net:8443      # or --kit-file kit.txt
```

**Trying it with MinIO.** Any S3 server works; this one needs no account:

```sh
docker run -d --name tv-minio -p 127.0.0.1:9000:9000 \
  -e MINIO_ROOT_USER=example-access-key -e MINIO_ROOT_PASSWORD=example-secret-key-0123 \
  minio/minio server /data
# create the bucket once, e.g. with the mc client:
mc alias set local http://127.0.0.1:9000 example-access-key example-secret-key-0123
mc mb local/example-bucket
```

The integration test `TestS3MinIORoundTrip` (`internal/backup/targets_test.go`) takes real
snapshots to MinIO, prunes, and restores. It is skipped unless `TAILVAULT_E2E_S3=1`. With a `minio`
binary on `PATH` it starts a throwaway server itself; to use the container above instead:

```sh
TAILVAULT_E2E_S3=1 TAILVAULT_TEST_S3_ENDPOINT=http://127.0.0.1:9000 TAILVAULT_TEST_S3_BUCKET=example-bucket \
AWS_ACCESS_KEY_ID=example-access-key AWS_SECRET_ACCESS_KEY=example-secret-key-0123 \
go test -count=1 -run MinIO ./internal/backup
```

## Target: restic

Two supported patterns.

### A. Tailvault drives restic

```sh
export RESTIC_PASSWORD_FILE=/etc/tailvault/restic-password     # 0600; or RESTIC_PASSWORD
export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=...         # only for an s3: repo
restic -r s3:https://s3.example.com/example-bucket/tailvault init          # once
tailvault backup --db vault.db --keyd ... \
  --target 'restic:s3:https://s3.example.com/example-bucket/tailvault'
```

Tailvault shells out to the `restic` binary on `PATH` (no shell is involved; names and snapshot
IDs are validated first). Each Tailvault snapshot is stored as one restic snapshot of a stdin
stream named `/<name>.tvbk`, tagged `tailvault-backup`. The repository must be initialised
beforehand and the repo password supplied through restic's normal environment
(`RESTIC_PASSWORD_FILE`, `RESTIC_PASSWORD`, `RESTIC_PASSWORD_COMMAND`) as for any restic use. The
repo is encrypted by restic on top of Tailvault's own encryption. Retention (`--keep`,
`--retention`) runs `restic forget --prune` on the snapshots Tailvault created; it does not touch
other snapshots in the repo. Because the payload is already encrypted, restic deduplication gains
little here; the benefit is the backend support and credential handling you already run.

**Restore.**

```sh
export RESTIC_PASSWORD_FILE=/etc/tailvault/restic-password
tailvault restore --from 'restic:s3:https://s3.example.com/example-bucket/tailvault' \
  --db /srv/restore/vault.db --keyd ...                          # or --kit-file kit.txt
```

Or by hand: `restic -r <repo> snapshots --tag tailvault-backup`, then
`restic -r <repo> dump <snapshot-id> /tailvault-<ts>.tvbk > snap.tvbk`, then
`tailvault restore --from snap.tvbk --db ...`.

### B. Pre/post hook: restic backs up a directory of snapshots

If you already run restic for the whole host, take Tailvault snapshots into a local directory right
before restic runs and let restic include that directory:

```sh
#!/bin/sh
set -eu
tailvault backup --db /var/lib/tailvault/vault.db --target dir:/var/backups/tailvault \
  --keep 3 --keyd http://keyd.example.ts.net:8443
restic -r "$RESTIC_REPOSITORY" backup /var/backups/tailvault
```

Do **not** point restic at the live `vault.db`: a file-level copy of a WAL database can be
inconsistent. Restore by `restic restore latest --target /srv/restore --include /var/backups/tailvault`
and then `tailvault restore --from dir:/srv/restore/var/backups/tailvault ...` as for a directory.

## keyd material and what is lost without it

keyd holds the key-encryption key (KEK). The vault's master key is stored in the database only in
wrapped form: once wrapped by keyd and once to the recovery kit. A snapshot therefore contains
nothing that can decrypt it on its own. To restore you need **the snapshot plus either keyd or the
recovery kit**:

| You have | Result |
|---|---|
| snapshot + keyd with the original KEK | restore with `--keyd`; the normal path |
| snapshot + recovery kit, keyd gone | restore with `--kit-file`; add `--rewrap-keyd <new keyd URL>` to bind the vault to a replacement keyd. Everything is recovered. |
| snapshot + original keyd KEK **not backed up**, kit present | same as the row above: nothing is lost, but you must re-provision keyd and rewrap |
| snapshot only (no keyd KEK, no kit) | **everything is lost**: secrets, policies and audit log are ciphertext and cannot be decrypted. Neither the target's own encryption nor the target credentials help. |
| keyd + kit but no snapshot | nothing to restore: the data lives only in the snapshots |

What to back up for keyd, because the kit is your last resort and should not be the only plan:

- **TPM backend:** the KEK is sealed to the TPM and cannot be exported. It is not recoverable if
  the VM's TPM state is lost; the recovery kit is the fallback. A VM-level backup that includes the
  vTPM state disk (see PBS below) can bring it back on compatible hardware.
- **age backend:** back up `/var/lib/tailvault-keyd` (encrypted KEK file) and the passphrase
  (`/etc/tailvault/creds/*.cred` is bound to that host's `credential.secret`, so keep the raw
  passphrase offline).
- Store the recovery kit offline, separately from the snapshot target. Check it while keyd still
  exists: `tailvault recovery verify --db vault.db --kit-file kit.txt`.

Audit checkpoints are also witnessed by keyd. A restored copy that is booted against the **live**
keyd and checkpoints there can poison the witness for the live vault, so restore and verify against
a replacement keyd (or with the offline `restore` command only) unless the live vault is dead. See
[`e2e/backup/README.md`](../e2e/backup/README.md).

Restore always goes into a **fresh** database path, never over the live deployment. Do a drill every
quarter (`scripts/restore-drill.sh`).

## Restore the whole machine

Two kinds of restore behave differently. Know which one you are doing.

| Restore | Keeps the vault's node identity | Unseals by itself |
|---|---|---|
| **Whole machine** (a full backup of the VM, container or disk, including the tsnet state directory `<data>/tsnet`) | yes | yes, through keyd, without the recovery kit |
| **Database restore** (`tailvault restore` from a snapshot into a fresh data directory, or onto a new node) | no: the vault joins as a new node | not through keyd: keyd ties the wrapped master key to the old node. Use the recovery kit; the sections above on tsnet mode cover what comes next |

keyd binds the wrapped master key to the vault's tailnet node ID. A whole-machine restore brings
back the same node state, so keyd sees the same node and answers. This was proven once with the
vault and keyd in one container, including a reboot after the restore.

To restore the whole machine:

1. **Keep the original off.** Stop it and leave it off. Two copies of one node identity must never
   run together. Do not delete the vault's device in the Tailscale admin console; the restored
   machine uses it.
2. Restore the machine from the backup (for example under a new VM or container ID) and start it.
   If keyd runs on another machine, keyd must be up first. The shipped keyd unit starts after
   `tailscaled` ([`deploy/systemd/`](../deploy/systemd/README.md)); a keyd unit without that ordering
   can leave the vault sealed after a cold boot.
3. Check `GET /v1/system/status` shows `"sealed": false`, then run `tailvault audit verify` on your
   own device.

Anything written after the backup is lost: new secrets, audit events and approvals. keyd may have
witnessed audit checkpoints newer than the restored database; if so, `audit verify` reports
`log truncated below witnessed checkpoint`. That is expected after a rollback. Read
the paragraph on audit checkpoints in [keyd material](#keyd-material-and-what-is-lost-without-it) before running the restored copy
against a live keyd. For Proxmox, see [Proxmox vzdump to PBS](examples/proxmox-pbs-backup.md#restore-the-whole-guest).

## Example: Proxmox Backup Server

PBS is one possible home for snapshots; Tailvault has no special PBS support.

- **Mounted datastore.** Mount a PBS-backed or other network datastore on the host and use the
  directory target: `--target dir:/mnt/backup/tailvault`. Restore with `--from dir:...`.
- **Guest backup.** If the compose host is a Proxmox guest, the scheduled vzdump job to PBS captures
  the `tailvault-backups` volume along with everything else. Restore the volume or file from the
  PBS snapshot (File Restore in the web UI, or `proxmox-file-restore` on the PVE host), copy the
  `.tvbk` file(s) to a machine with the `tailvault` binary and restore as for a directory.
- Back up the keyd VM to a **different** datastore than the vault host. Do not rely on a guest
  backup of the vault host alone; keep the recovery kit offline.

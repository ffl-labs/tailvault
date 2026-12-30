# Example: backups with Proxmox vzdump and Proxmox Backup Server (PBS)

Tailvault writes **encrypted** snapshots (`tailvault-<UTC>.tvbk`) to a backup target
(a directory, an S3-compatible bucket, or restic; the [operator guide §10](../guide/operator.md) covers `dir` and S3). This page shows one
way to carry those files off the Docker host when that host is a Proxmox guest: let the hypervisor's
`vzdump` job send the guest to a Proxmox Backup Server datastore. If you do not run Proxmox, use an S3
or restic target, or any backup tool that copies a directory; see
[docs/deploy.md](../deploy.md#which-backup-target).

Nothing here is required by Tailvault, and snapshots are ciphertext either way: the storage never sees
plaintext, and restoring one needs keyd **or** the recovery kit.

## What gets captured

A nightly vzdump job (snapshot mode, storage `<pbs-storage>`) of the guest that runs the Docker host captures:

- the backup volume, e.g. `/var/lib/docker/volumes/<project>_tailvault-backups/_data/`, with its hourly `.tvbk`
  files (use these);
- the live `tailvault-data` volume: a crash-consistent copy of a database in WAL mode (prefer the snapshots).

Back up the **keyd** VM to a *different* datastore than the Docker host's. Any two of
{data, keyd KEK, recovery kit} recover the vault. VM backups of a keyd VM that uses a vTPM include the vTPM
state: see [proxmox-vtpm-keyd.md](proxmox-vtpm-keyd.md).

## Restore the whole guest

Restoring the entire guest from PBS (not just the `.tvbk` files) keeps the vault's node identity, so the
vault unseals by itself without the recovery kit. Leave the original guest off, because two copies of one
identity must never run together, and expect to lose anything written after the backup. The steps and the
difference from a database restore are in [Restore the whole machine](../backup.md#restore-the-whole-machine).

## Restore path (never over the live deployment)

1. Proxmox UI → Datacenter → Storage `<pbs-storage>` → Content → pick the guest backup → **File Restore** →
   browse to `/var/lib/docker/volumes/<project>_tailvault-backups/_data/` → download the wanted
   `tailvault-<ts>.tvbk` (or the whole directory). CLI equivalent on the PVE host:
   `proxmox-file-restore list|extract ...` against the `ct/<id>/<timestamp>` (or `vm/...`) snapshot, with a path
   inside the backups volume.
2. Put the file(s) in a directory on a machine with the `tailvault` binary, for example `/srv/restore/`.
3. Restore into a **fresh** database path:
   `tailvault restore --from dir:/srv/restore --db /srv/restore/vault.db --keyd http://<keyd-tailnet-ip>:8443`
   (newest snapshot; `--name tailvault-<ts>.tvbk` selects one). If keyd is gone, use the kit:
   `--kit-file kit.txt` (a file or stdin, never an argument). Add `--rewrap-keyd http://<new-keyd-ip>:8443` to
   bind the vault to a replacement keyd. Expect `unsealed via: keyd` or `recovery-kit`, and `audit verified: true`.
4. Boot a server on that data directory only against a keyd that is **not** the live one, unless the live vault
   is dead: a restored copy that checkpoints against the live keyd poisons its witness.
5. Run `scripts/restore-drill.sh` quarterly with `TV_DRILL_TARGET=dir:<restored dir>`.

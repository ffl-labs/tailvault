# S20 live check: backup/restore against real restic + MinIO

`live-check.sh <data-dir-with-vault.db> <kit-file> <keyd-url>` runs on a host that can create
netns nodes (see `e2e/tailnet/netns-nodes.sh`). It creates a node `s20` tagged `tag:tailvault`,
copies the vault.db, adds a canary secret + audit checkpoint (`vaultprobe seed`, **no keyd witness
push**), then exercises restic, MinIO (inside the node netns on 127.0.0.1), kit-only restore with
keyd blocked, a real `tailvault server` booted on the restored DB, and `scripts/restore-drill.sh`
(pass, wrong kit, stale snapshot). Prerequisites: `restic`, `minio`, `mc` in `~/.local/bin`; build
`tailvault` and `vaultprobe` into `$TV_BIN_DIR` (default `~/.cache/tv-s20`).

Binary provenance (MinIO stopped publishing release binaries; `dl.min.io` returns 410):
`restic` 0.20.0 from the GitHub release, SHA256SUMS-verified; `minio` RELEASE.2025-10-15T17-29-55Z and
`mc` RELEASE.2025-08-13T08-35-41Z built with `go install github.com/minio/<x>@<tag>` (module checksums
verified by sum.golang.org).

## Do not push forked checkpoints to the live keyd
keyd witnesses audit checkpoints monotonically. A restored/forked copy that checkpoints against the
live keyd poisons the witness (the live vault's later, lower-seq checkpoints are then rejected as
"regresses or conflicts"). The probe therefore never gives the audit log a keyd client. Restoring an
older snapshot and running a *server* against the same keyd has the same effect; use `--rewrap-keyd`
to a replacement keyd for a real recovery.

## Gated (cannot run here)
* **Real AWS S3 (SigV4)**: dropped (no AWS; SigV4 verified against MinIO). Original: no AWS credentials on this host. Run:
  `AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_REGION=<r> tailvault backup --db vault.db --target 's3://<bucket>/tv' --keyd <url>`
  then `tailvault restore --from 's3://<bucket>/tv' --db /tmp/r.db --kit-file kit.txt`; expect
  `unsealed via: recovery-kit`, `audit verified: true`.
* **Proxmox Backup Server**: done via the Dokploy LXC vzdump, see `deploy/RUNBOOK.md` Backups. On a host with a PBS datastore mounted at
  `/mnt/pbs`: `tailvault backup --db vault.db --target dir:/mnt/pbs/tailvault --keyd <url>`, restore with
  `--from dir:/mnt/pbs/tailvault`, or back the PBS path with restic.
* **Operator `tailvault audit verify`** (HTTP, needs a passkey console session cookie): start the restored DB
  under a server (as in step 3), sign in at `/ui/`, `export TAILVAULT_OPERATOR_COOKIE=...`,
  `tailvault audit verify --url https://<node>:8443` -> `audit chain ok`. The same chain is verified
  in-process by every restore (`audit verified: true`) and by `vaultprobe check`.

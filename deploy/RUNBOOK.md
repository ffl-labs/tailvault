# Deploy runbook: kernel-mode sidecar compose + keyd on a second host

This runbook walks the **sidecar** variant (`deploy/compose/compose.sidecar.yaml`) end to end and
holds the operations procedures that apply to every deployment (first boot, restart acceptance,
lockout recovery, pin updates). For the embedded-tsnet variants, the systemd units and the Helm
chart, start at [docs/deploy.md](../docs/deploy.md); the first-boot and recovery sections below
apply to them too.

Files: `Dockerfile`, `deploy/compose/` (`compose.sidecar.yaml`, `.env.example`), `deploy/tailnet-policy.hujson`,
`deploy/systemd/tailvault-keyd.service`, `deploy/KEYD-INSTALL.md`, `deploy/sbom.sh`.

Status: the static checks are automated (`go test ./deploy/`). Steps 3 to 8 were run live with plain
`docker compose` plus an emulated second host; see "Live check procedure" at the end. Platform
integrations such as [Dokploy](../docs/examples/dokploy.md) are examples, not requirements.

## 0. Prerequisites

- Tailnet with MagicDNS **and HTTPS certificates** enabled; tailnet lock on; admin console behind passkeys.
- If a deployment platform manages your containers, it can reach the Docker socket, so its admin is
  effectively the vault admin (it can exec into the container). Keep its UI on the tailnet only.
- The Docker host has `/dev/net/tun` (`ls -l /dev/net/tun`; `modprobe tun` if missing).
- A registry you can push to.

## 1. Tailnet policy

Print the policy for your tag names and merge it into the tailnet policy (tagOwners, grants):
`tailvault policy generate` ([docs/tailnet-policy.md](../docs/tailnet-policy.md), including Headscale). `deploy/tailnet-policy.hujson` is the same snippet for
the default names. Replace `tag:agent-example` / `example-profile` with real agent tags and profile
names. Save, and check the policy preview: `tag:tailvault` → `tag:tailvault-keyd:8443` must carry
`tailvault.local/cap/keyd`.

Create a Tailscale OAuth client (Settings → OAuth clients) with scope `auth_keys: write`, tag
`tag:tailvault`. The secret is the `TS_AUTHKEY` value:
`tskey-client-<id>-<secret>?ephemeral=false&preauthorized=true`.

## 2. keyd (separate host)

Follow `deploy/KEYD-INSTALL.md` through step 4 (or `deploy/systemd/README.md`). Result:
`tailvault-keyd` active, node `tailvault-keyd` in the tailnet tagged `tag:tailvault-keyd`.

## 3. Build, pin and publish the image

Releases publish a signed image, so you do not have to build one. Verify it as in
[docs/VERIFYING.md](../docs/VERIFYING.md#4-verify-the-container-image), then use
`TAILVAULT_IMAGE=ghcr.io/ffl-labs/tailvault:X.Y.Z@sha256:<digest>` (version without a leading `v`) and skip
to step 4. To build your own image instead:

```sh
VERSION=1.0.0
docker buildx build --build-arg VERSION=$VERSION --build-arg COMMIT=$(git rev-parse HEAD) -t registry.example.com/tailvault:$VERSION --push .
docker buildx imagetools inspect registry.example.com/tailvault:$VERSION   # copy the Digest
IMAGE=registry.example.com/tailvault:$VERSION@sha256:<digest> VERSION=$VERSION deploy/sbom.sh   # SBOMs
hadolint Dockerfile                                              # lint (optional)
```
Attach `deploy/sbom/*.cdx.json` to the release.

## 4. Run the stack

```sh
cd deploy/compose
cp .env.example .env && $EDITOR .env   # TS_AUTHKEY, TAILVAULT_IMAGE (with the digest from step 3 or the verified release),
                                       # TAILVAULT_KEYD_URL, TAILVAULT_OPERATORS
docker compose -f compose.sidecar.yaml config -q
docker compose -f compose.sidecar.yaml up -d
```
`TAILVAULT_KEYD_URL` is `http://<keyd tailnet IP>:8443` (IP, not MagicDNS: the sidecar has accept-dns off).
Note: the compose file sets `TS_PERMIT_CERT_UID=65532` on `ts`; without it tailscaled refuses the non-root
vault its HTTPS cert (403) and every :8443 handshake fails. Keep it equal to the vault service `user`.

Do not add domains, published ports or proxy networks. Check: `ts` becomes healthy and the node
`tailvault` appears with `tag:tailvault`. Then **delete `TS_AUTHKEY`** from `.env` and
`docker compose -f compose.sidecar.yaml up -d` again (state persists in `ts-state`; the compose uses
`${TS_AUTHKEY:-}`, so this is valid).

## 5. First-boot initialisation (the only human step, once ever)

A fresh vault has no master key. On the Docker host:

```sh
docker compose -f compose.sidecar.yaml exec tailvault /usr/local/bin/tailvault server --init
```
(sidecar mode: the node already exists, so exec into the running container is fine; in tsnet mode run
`docker compose run --rm vault server --init` **before** the first `up`, see `deploy/compose/README.md`.)
It wraps a new master key under keyd and prints the **recovery kit once**, so store it offline. It also prints a
one-time **setup code**; the console asks for it when you register the first passkey. Then
restart the service if the console still shows sealed. Open `https://tailvault.<tailnet>.ts.net:8443/ui/`
from an operator device and register a passkey, entering the setup code. A second one on another device is strongly recommended:
with only one, losing it means using the recovery kit.

## 6. Acceptance A: a fresh deploy reaches unsealed with no human action

After step 5 (init is a one-time bootstrap, not part of a deploy):
1. Delete the stack's containers and bring it up again (`docker compose ... down && up -d`; volumes stay).
2. Without touching anything, from an agent/operator node:
   `curl -s https://tailvault.<tailnet>.ts.net:8443/v1/system/status` → `sealed: false`
   (the sealed state shows the `sealed` problem on every route).
3. keyd journal shows one `unwrap` for the vault node; audit log has the unseal event.

## 7. Acceptance B: restart of both hosts recovers automatically

1. Reboot the keyd host, then the Docker host, in that order, then also in the reverse order.
2. Do nothing. Within ~2 minutes of both being up, `/v1/system/status` reports unsealed again. (If the
   Docker host comes up first, the server stays sealed and retries keyd until it is reachable.)
3. Also restart only the `ts` container on its own. The vault shares its netns and stays on the dead one
   (Docker does not recreate dependents), so recover with `docker compose up -d --force-recreate`.
4. Record the time to unsealed and any restart loops (`docker ps`, `journalctl -u tailvault-keyd`).

## 8. Negative checks

- From an untagged / non-`tag:tailvault` node: `curl http://<keyd-ip>:8443/v1/unwrap` → denied.
- Hosted ports: `ss -ltn` on the Docker host shows nothing on 8443/8080 (only inside the sidecar netns).
- `docker inspect` of the vault container: `ReadonlyRootfs=true`, `CapDrop=[ALL]`,
  `User=65532:65532`, `NetworkMode=container:<ts>`.

## Operator locked out (lost every passkey)

Do not edit the database. With the recovery kit and an operator node (a user-owned tailnet device whose
login is in `TAILVAULT_OPERATORS`; the vault must be unsealed):

1. Open `https://tailvault.<tailnet>.ts.net:8443/ui/login` on that device and choose **Lost all
   passkeys?**, paste the kit. (Or: `jq -Rs '{recovery_kit: .}' kit.txt | curl -fsS -X POST
   https://tailvault.<tailnet>.ts.net:8443/v1/system/operator-recovery -H 'Content-Type: application/json'
   --data-binary @-`, from that node.)
2. The server revokes all of that operator's passkeys and sessions and opens a one-time 15-minute
   registration window bound to that login **and node**. Register a new passkey from the same device,
   which closes the window, then sign in and add a second one (strongly recommended; see
   docs/guide/operator.md).
3. Limits: 5 attempts per minute per peer. A wrong kit is audited as `operator.recovery` with
   decision `deny`; success writes `operator.recovery` (`allow`, with node and peer) and fires
   ntfy / the webhook. Treat an unexpected `operator.recovery` event as a compromise: regenerate the kit
   (`tailvault recovery regenerate`) and review the audit log.
4. If the window lapses before a passkey is registered, repeat recovery (it opens a fresh window). Nothing else re-opens registration.

## Sealed with "unwrapped key does not match this vault"

`/v1/system/status` → `sealed: true, seal_reason: "unwrapped key does not match this vault"`
means the master key keyd returned fails the vault's key check (`mk_check`), or, for a vault that
predates the check, does not open any existing secret. The vault refused it and stayed sealed;
nothing was written or re-wrapped. Likely causes: keyd was rebuilt with a new KEK, the host answering is not
the real keyd (check it is tagged `tag:tailvault-keyd`), or `mk_wrapped_keyd` came from a different database.

Recover: do **not** run `--init` again. Unseal with the real recovery kit (break-glass, UI unseal
page or `POST /v1/system/unseal`), then fix keyd (restore the right KEK) or re-wrap the key under the
new keyd with `tailvault restore --rewrap-keyd`. `recovery regenerate` and `backup` refuse the same
mismatching key. The vault, `backup`, `restore` and `recovery` commands also refuse to start when keyd
cannot be authenticated (no tailscaled socket and no `TAILVAULT_KEYD_PIN`); see KEYD-INSTALL.md §5.

## Updating pins

Tailscale image: `docker buildx imagetools inspect tailscale/tailscale:vX.Y.Z` → update the tag and digest in every `deploy/compose/compose*.yaml` that uses it.
Keep the tag within one minor of the `tailscale.com` version in `go.mod`: `TestTailscaleSidecarMatchesModule` fails past that. Bump both together.
Build/runtime bases: update the `ARG GO_IMAGE` / `ARG RUNTIME_IMAGE` digests in `Dockerfile` and the `FROM` digests in
`deploy/release/Dockerfile` (keep the distroless digest identical in both)
(`docker buildx imagetools inspect gcr.io/distroless/static-debian13:nonroot`). `go test ./deploy/`
fails when a reference is not digest-pinned. Do not use `:latest`.

Build-path tools are pinned and locked; never use `@latest` or `npx --yes` (`go test ./deploy/` enforces it):

- GitHub Actions: every `uses:` is a full 40-hex commit SHA with a `# vX.Y.Z` comment. To bump:
  `git ls-remote https://github.com/actions/checkout 'refs/tags/v4*'` → copy the SHA of the new tag
  (use the `^{}` line if the tag is annotated) and update the comment. Dependabot proposes these.
- Go tools: `cd tools && go get -tool honnef.co/go/tools/cmd/staticcheck@vX.Y.Z golang.org/x/vuln/cmd/govulncheck@vX.Y.Z`
  (or `go get -u`), commit `tools/go.mod` + `tools/go.sum`. Run via `go tool -modfile=tools/go.mod <tool>`.
- npm: edit the exact version in `tools/package.json`, run `npm install --prefix tools --ignore-scripts`,
  commit `tools/package-lock.json` (every entry must carry `integrity`).
- `make ci` fails (does not skip) if staticcheck, govulncheck or redocly cannot run.

### Offline CI (no network after `go mod download` and `npm ci`)

govulncheck ignores `GOVULNDB`; only `-db` selects the database, which the Makefile exposes as `GOVULNCHECK_DB`:

```sh
go mod download && go mod download -modfile=tools/go.mod   # warm module caches
npm ci --prefix tools --ignore-scripts
curl -sSfLo vulndb.zip https://vuln.go.dev/vulndb.zip && unzip -q vulndb.zip -d vulndb
make ci GOVULNCHECK_DB=file://$PWD/vulndb                    # may run under `unshare -rn`
```

### Building keyd release binaries

Build keyd only from a clean checkout of the release tag, **after** `make ci` has passed using the locked
tools above. Prefer the signed release archive (cosign signature and provenance, see
[docs/VERIFYING.md](../docs/VERIFYING.md) and `KEYD-INSTALL.md` section 2). A binary you build yourself
needs its digest recorded next to the release tag. It will NOT match the SHA-256 of the signed release: a plain
`go build` lacks the release flags (`-s -w`, version stamps), and `checksums.txt` lists archives. To check that
the signed release is reproducible, use the goreleaser rebuild and `scripts/reproduce-release.sh` instead
(`KEYD-INSTALL.md` section 2):

```sh
git status --porcelain            # must be empty
make ci
go build -trimpath -o tailvault ./cmd/tailvault
sha256sum tailvault | tee tailvault-vX.Y.Z.sha256   # your own build's digest; verify on the keyd host before install
```

## Live check procedure

How the acceptance steps above were exercised without any platform UI, with two hosts on a real
tailnet (a Docker host and a second host standing in for keyd). Repeat them on your own hosts:

1. keyd host: either the real thing (`deploy/systemd/` plus TPM or age backend) or the emulation in
   `deploy/node-b-emulation/` (its README): own `tailscaled` in a network namespace tagged
   `tag:tailvault-keyd`, swtpm as the vTPM, `tailvault-keyd.service` unchanged plus a drop-in.
   KEK sealed to the TPM (`kek_backend=tpm2`), so reboots need no passphrase.
2. Docker host: build the image (`docker build -t tailvault:e2e .`), then
   `deploy/e2e-compose-up.sh up` (`HOST`, `KEYD_IP`, `OPERATORS` in the environment; the auth key
   travels over ssh stdin into a 0600 `.env`, never argv) and `deploy/e2e-compose-up.sh clean` after
   the node joined. It runs `docker compose -p tailvault up -d` with `compose.sidecar.yaml` unchanged.
3. `docker exec <vault container> /usr/local/bin/tailvault server --init`, kit saved 0600 outside the
   repo, then restart the vault container. (A running server loaded "not initialized" at boot and does
   not re-read the key; every later start unseals by itself.)
4. `deploy/e2e-restart-check.sh all` (9 scenarios, below) and `ts-only`.

Observed:

- The first HTTPS request after the very first start takes ~1 minute: tailscaled orders the
  MagicDNS certificate from Let's Encrypt on the first handshake. Later starts reuse it (`ts-state`).
- Scenarios (all unsealed again with no input, time to `sealed:false` in brackets):
  vault container restart [<3 s]; ts then vault restart [<3 s after vault up]; `compose down`+`up -d`
  [~20 s]; keyd restart + vault restart [<3 s]; vault starts while keyd is stopped: `sealed:true,
  seal_reason:"keyd unreachable"`, `/v1/whoami` 503, then unsealed within 3 s of keyd start; vault up
  first and keyd last [15 s]; swtpm+bridge+keyd restart (TPM-sealed KEK survives); restart of the
  keyd host's tailscaled, keyd and vault.
- Scenario 5b (keyd stopped under a running, unsealed vault) was added later and has not been run
  live yet; its expected result (keeps serving, `degraded:true`, recovers without a restart) is
  covered in-process by `TestUnsealedVaultKeepsServingWhileKeydDown`.
- `ts-only` confirms the known limit: restarting only the sidecar leaves the vault in the dead netns
  (connection refused) until `docker compose up -d --force-recreate`.
- From a tagged agent node: `/v1/system/status` `sealed:false` with a publicly trusted cert,
  `/v1/whoami` and `:8080/b/x/y` return `not_enrolled` problem+json with the enroll `next_action`.
- keyd `:8443/v1/unwrap` from the agent node and from an untagged node: connection times out. The
  tailnet grant blocks it before keyd's WhoIs check, which is covered by
  `TestUnwrapDeniedForNonTagTailvault` (not re-proven live).
- `docker inspect`: `ReadonlyRootfs=true`, `CapDrop=[ALL]`, `User=65532:65532`, no port bindings,
  `NetworkMode=container:<ts>`, `no-new-privileges`; nothing listens on 8443/8080 on the Docker host;
  `.env` is 0600 with no `TS_AUTHKEY`.

Optional variables such as `TAILVAULT_KEYD_PIN` (SPKI pin, see KEYD-INSTALL.md) and
`TAILVAULT_LOG_LEVEL` (`debug|info|warn|error`, default `info`) are not listed in the compose files, so
setting them in `.env` alone does nothing: add them to the `environment:` block of the
`tailvault` service (and `TAILVAULT_KEYD_PIN` also to `backup`), e.g.
`TAILVAULT_LOG_LEVEL: ${TAILVAULT_LOG_LEVEL:-info}`. Platform-managed compose (for example
[Dokploy](../docs/examples/dokploy.md)): same rule, in that platform's environment tab.

## Backups: hourly snapshots, restore

**What runs.** The `backup` service in `deploy/compose/compose.sidecar.yaml` runs `tailvault backup --every 1h`:
it opens `vault.db`, unseals via keyd, takes a `VACUUM INTO` copy (app-consistent, no live WAL),
encrypts it (`tailvault-<UTC>.tvbk`, key derived from the master key, header carries both wrapped
copies of it) and writes it to the target (default: the named volume **`tailvault-backups`**,
`/backups`). Snapshots older than 30 days are pruned; the newest is always kept. A failed cycle (e.g. keyd down) is
logged and retried next hour: `docker compose logs backup`. It has the same hardening as the
vault (read-only rootfs, non-root 65532, `cap_drop: ALL`, digest-pinned image). The service needs
`TAILVAULT_TS_SOCKET` and the read-only `ts-sock` volume (both set in the compose file; copy them
if you use your own) because the backup job authenticates keyd through tailscaled the same
way the vault does. `/data` is mounted read-only (the job opens the database with a read-only
store); only this service mounts `tailvault-backups`.

**Off-site targets.** The volume is only a local copy. Local directory, S3-compatible and restic
targets (and PBS as an example, [Proxmox PBS](../docs/examples/proxmox-pbs-backup.md)) are in [`docs/backup.md`](../docs/backup.md), together with
retention flags (`--keep`, `--retention`) and what is lost without keyd material. The files are
encrypted; restoring one needs keyd **or** the recovery kit.

**Restore path (never over the live deployment):**

1. Fetch the wanted `tailvault-<ts>.tvbk` (or the whole directory) from your target; per-target
   steps are in [`docs/backup.md`](../docs/backup.md).
2. Put the file(s) in a directory on a machine with the `tailvault` binary, e.g. `/srv/restore/`.
3. Restore into a **fresh** database path:
   `tailvault restore --from dir:/srv/restore --db /srv/restore/vault.db --keyd http://<keyd>:8443`
   (newest snapshot; `--name tailvault-<ts>.tvbk` selects one). If keyd is gone or unreachable,
   use the kit: `... --kit-file kit.txt` (key via file/stdin, never argv); add
   `--rewrap-keyd http://<new keyd>:8443` to bind the vault to a replacement keyd. Expected output:
   `unsealed via: keyd` or `recovery-kit`, `audit verified: true`.
4. Boot a server on that data dir (`TAILVAULT_DATA=/srv/restore`) only against a keyd that is
   **not** the live one unless the live vault is dead: a restored/forked copy that checkpoints
   against the live keyd poisons its checkpoint witness (see `e2e/backup/README.md`).
5. Operator check over HTTP: `export TAILVAULT_OPERATOR_COOKIE=<console session cookie>;
   tailvault audit verify --url https://<node>:8443` → `audit chain ok`.

Drill (quarterly): `scripts/restore-drill.sh` with `TV_DRILL_TARGET=dir:<restored dir>`.

### Restic backup environment

With a `restic:<repository>` target (`--target` / `--from`), `tailvault` runs the restic binary with
a filtered environment, not its own. The child sees only these variables, taken from the
process that runs `tailvault backup`:

- `RESTIC_*` (password, password file/command, compression, cache and so on), except
  `RESTIC_REPOSITORY` and `RESTIC_REPOSITORY_FILE`, which are ignored: the target's repository wins.
- Backend credentials: `AWS_*`, `B2_*`, `AZURE_*`, `GOOGLE_*`, `OS_*` and `ST_*` (Swift), `RCLONE_*`.
- `SSH_AUTH_SOCK` (sftp with an ssh agent).
- Proxy settings: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, in upper or lower case.
- `PATH`, `HOME`, `TMPDIR`, `SSL_CERT_FILE`, `SSL_CERT_DIR`.

`TAILVAULT_*` and `TS_*` never reach restic. Anything else is dropped; if a backend needs another
variable, set a `RESTIC_*`-prefixed equivalent or open an issue. The repository is passed as
`RESTIC_REPOSITORY` in the child's environment, never on the command line, so it does not appear in
`ps` or `/proc/*/cmdline`, and it is masked in error messages.

## Known limits (verify live)

- Distroless has no shell, so the vault service has no compose healthcheck; `depends_on` gates
  on the sidecar's health only. The server is considered healthy at `/v1/system/status`.
- `TS_ENABLE_HEALTH_CHECK`/`TS_LOCAL_ADDR_PORT` and the `wget` healthcheck in the tailscale
  image are as per SPEC §11 and unverified against the pinned sidecar version here.
- Named volume `tailvault-data` is seeded from the image's `/data` (owned by 65532). On an
  existing volume with root ownership, `chown -R 65532:65532` it once.
- keyd is plain HTTP inside the tailnet unless you configure TLS.

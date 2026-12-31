# Example: Tailvault on Dokploy

[Dokploy](https://dokploy.com) is a self-hosted deployment platform that runs Docker Compose
stacks. This page is **one example** of running the reference compose files through such a
platform; nothing in Tailvault depends on it. Any platform that takes a raw compose file and an
environment block works the same way. Start from [docs/deploy.md](../deploy.md) if you have not yet
picked a layout.

Status: the compose files were run with plain `docker compose` (the engine Dokploy drives). Adopting
them through the Dokploy UI is the steps below, written from its documented behaviour and **not
re-run end to end**; report differences.

## What to know before you start

- **Dokploy admin is vault admin.** Anyone who can open a shell in Dokploy's containers or reach its Docker
  socket can exec into the vault container. Keep the Dokploy UI on your tailnet only and give it a
  small set of admins. This is also why keyd belongs on a different machine that Dokploy does not manage.
- **No Domains, no published ports, no Isolated Deployment.** The vault is reachable over the tailnet
  only. In the sidecar variant, Dokploy's proxy labels and its overlay network conflict with
  `network_mode: service:ts`.
- Dokploy names its own compose project, so volumes of an earlier plain-`docker compose` stack are not
  reused. Tear that stack down first (`docker compose -p <old> down`, keep volumes) so the two do not
  fight over the node hostname.

## Variant A: embedded tsnet (single service)

1. Dokploy → project → **Create Service → Compose** → source **Raw** → paste
   `deploy/compose/compose.yaml`.
2. **Environment** tab: the variables of `deploy/compose/.env.example` that apply:
   `TAILVAULT_IMAGE` (the signed release image, digest-pinned: `ghcr.io/ffl-labs/tailvault:X.Y.Z@sha256:<digest>`), `TAILVAULT_OPERATORS`, `TAILVAULT_KEYD_URL`, `TS_AUTHKEY_VAULT`
   (first join only).
3. First boot: the master key must be created before the first `up`, in a one-off container
   (a console on the Dokploy host): `docker compose -p <project> run --rm vault server --init`, or deploy
   once, stop the service, and run it from the host's Docker CLI against the same volumes. The recovery
   kit and a one-time setup code are printed once; store the kit offline. The console asks for the setup
   code when you register the first passkey.
4. Deploy. The node `tailvault` appears in the tailnet admin console with `tag:tailvault`.
5. **Delete `TS_AUTHKEY_VAULT`** from the Environment tab and redeploy (state persists in the volume).

## Variant B: kernel-mode sidecar

1. Create the Compose service and paste `deploy/compose/compose.sidecar.yaml`.
2. **Environment** tab: `TAILVAULT_IMAGE`, `TAILVAULT_KEYD_URL=http://<keyd tailnet IP>:8443` (the IP, not a
   MagicDNS name: the sidecar runs with accept-dns off), `TAILVAULT_OPERATORS`, `TS_AUTHKEY` (first join only,
   an OAuth client secret or auth key). The compose file keeps `TS_PERMIT_CERT_UID=65532`, which must equal
   the vault service `user`.
3. Deploy; `ts` becomes healthy and the node appears. Then **delete `TS_AUTHKEY`** and redeploy.
4. First boot, once: on the Docker host,
   `docker exec <project>-tailvault-1 /usr/local/bin/tailvault server --init` (`docker ps` finds the name).
   Restart the service from Dokploy if the console still shows sealed.

Optional variables (`TAILVAULT_KEYD_PIN`, `TAILVAULT_LOG_LEVEL`) are not in the compose files, so adding them
to the Environment tab alone does nothing: add them to the `environment:` block too.

## Upgrades

1. Verify the new release image `ghcr.io/ffl-labs/tailvault:X.Y.Z` (no `v`) as in
   [docs/VERIFYING.md](../VERIFYING.md#4-verify-the-container-image) and copy its digest
   (`docker buildx imagetools inspect ghcr.io/ffl-labs/tailvault:X.Y.Z`).
2. Dokploy → the Tailvault compose service → **Environment**: set `TAILVAULT_IMAGE` to the new
   `...@sha256:<digest>`. Never `:latest`.
3. Take a manual backup first if it is a schema-changing release.
4. **Redeploy** the whole stack. Volumes persist and the vault unseals through keyd by itself. If you only
   restarted the `ts` sidecar the vault stays in a dead network namespace; always redeploy the stack.
5. Verify: `/v1/system/status` unsealed, `tailvault audit verify` ok, one `tailvault whoami` from an agent.

Roll back by setting the previous digest and redeploying.

## Backups

The `backup` service in the sidecar variant writes encrypted snapshots to the `tailvault-backups` volume
or any other target ([operator guide](../guide/operator.md)). If Dokploy runs on a Proxmox guest, the hypervisor
backup of that guest can also capture the volume:
[proxmox-pbs-backup.md](proxmox-pbs-backup.md).

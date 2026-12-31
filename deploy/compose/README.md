# Docker Compose reference deployments

Plain `docker compose`, no platform required. Pick one file, copy `.env.example` to `.env`, fill in the
placeholders. Choosing between them: [docs/deploy.md](../../docs/deploy.md).

| File | Shape | Tailnet attachment | keyd |
|---|---|---|---|
| `compose.minimal.yaml` | **quick start**, one host | embedded tsnet | in the same stack, own tiny Tailscale sidecar, age-sealed KEK |
| `compose.yaml` | **production-shaped** | embedded tsnet, one container | elsewhere (systemd + TPM, or `compose.keyd.yaml`); optional `backup` profile |
| `compose.sidecar.yaml` | production-shaped, alternative | kernel-mode Tailscale sidecar | elsewhere; includes the `backup` job |
| `compose.keyd.yaml` | keyd on its own host | keyd's own Tailscale sidecar | software-sealed (age) |

Every file pins the Tailscale image by digest, drops all capabilities, runs read-only as uid 65532 with core
dumps off, and publishes **no ports**: the vault is reachable over the tailnet only. Each sets
`TAILVAULT_TAILNET_MODE` explicitly.

## Common prerequisites

- Docker with the compose plugin. The sidecar and keyd-sidecar variants also need `/dev/net/tun` on the host.
- A tailnet with MagicDNS and HTTPS certificates enabled, and the Tailvault policy applied:
  `tailvault policy generate` ([docs/tailnet-policy.md](../../docs/tailnet-policy.md)).
- Tagged, preauthorized, non-ephemeral auth keys: `tag:tailvault` for the vault, `tag:tailvault-keyd` for keyd.
- The image. Releases publish a signed image, so you do not need to build one. Set
  `TAILVAULT_IMAGE=ghcr.io/ffl-labs/tailvault@sha256:<digest>`, using the digest of your release that you
  verified in [`docs/VERIFYING.md`](../../docs/VERIFYING.md#4-verify-the-container-image) (step 4).
  To build your own instead, push it to your registry and pin the digest:

```sh
docker buildx build --build-arg VERSION=1.0.0 -t registry.example.com/tailvault:1.0.0 --push .
docker buildx imagetools inspect registry.example.com/tailvault:1.0.0     # copy the Digest into TAILVAULT_IMAGE
```

## Quick start: `compose.minimal.yaml`

```sh
cd deploy/compose
cp .env.example .env && $EDITOR .env           # TAILVAULT_IMAGE, TAILVAULT_OPERATORS, TS_AUTHKEY_VAULT, TS_AUTHKEY_KEYD
docker compose -f compose.minimal.yaml config -q                     # validate (needs the .env values)

mkdir -p secrets && chmod 755 secrets
(umask 022; head -c 32 /dev/urandom | base64 > secrets/kek-passphrase)   # keep an offline copy of this passphrase
docker compose -f compose.minimal.yaml up -d keyd-ts                 # keyd's tailnet node joins as tag:tailvault-keyd
docker compose -f compose.minimal.yaml run --rm keyd keyd init --kek-backend age \
  --passphrase-file /run/secrets/kek-passphrase --data /data         # provision the KEK, once
docker compose -f compose.minimal.yaml up -d keyd
docker compose -f compose.minimal.yaml run --rm vault server --init  # joins the tailnet, creates the master key,
                                                                     # prints the recovery kit and a one-time setup code ONCE:
                                                                     # store the kit offline; the console asks for the code
docker compose -f compose.minimal.yaml up -d
```

Then remove `TS_AUTHKEY_VAULT` and `TS_AUTHKEY_KEYD` from `.env` (node state persists in the volumes) and
`docker compose -f compose.minimal.yaml up -d` again.

`TAILVAULT_KEYD_URL` in `.env` is `http://tailvault-keyd:8443` (the keyd node's hostname). The vault resolves tailnet node names through
its own node; if you prefer an address use keyd's tailnet IPv4 (`docker compose -f compose.minimal.yaml exec keyd-ts tailscale ip -4`).

## Production-shaped: `compose.yaml` (+ keyd elsewhere)

1. keyd on a separate machine: the systemd unit with a TPM ([`deploy/systemd/`](../systemd/README.md)), or
   `compose.keyd.yaml` on another host (steps are in the file header; software-sealed only).
2. On the vault host:

```sh
cd deploy/compose
cp .env.example .env && $EDITOR .env         # TAILVAULT_IMAGE, TAILVAULT_OPERATORS, TAILVAULT_KEYD_URL, TS_AUTHKEY_VAULT
docker compose config -q
docker compose run --rm vault server --init  # first boot only; prints the recovery kit once
docker compose up -d
```

Remove `TS_AUTHKEY_VAULT` from `.env` after the node appears. **Backups** (`--profile backup`) need tailscaled on the *host*
and are explained in the file; there is no embedded-node path for the backup job yet. For scheduled snapshots without a host tailscaled use `compose.sidecar.yaml`.

## Sidecar: `compose.sidecar.yaml`

The step-by-step is [`deploy/RUNBOOK.md`](../RUNBOOK.md) sections 1 to 8. In short:
`cp .env.example .env`, set `TS_AUTHKEY`, `TAILVAULT_IMAGE`, `TAILVAULT_KEYD_URL` (keyd's tailnet IP), `TAILVAULT_OPERATORS`;
`docker compose -f compose.sidecar.yaml up -d`; then `exec tailvault ... server --init`; remove `TS_AUTHKEY`.

## Verifying a deployment

Static (no tailnet needed), run from `deploy/compose`:

```sh
docker compose -f compose.minimal.yaml config -q       # also: compose.yaml, compose.sidecar.yaml, compose.keyd.yaml
go test ./deploy/                                     # digest pins, no ports, hardening, explicit mode, env placeholders
```

Live (needs your tailnet), from an operator device on the tailnet:

```sh
docker compose ps                                                  # all services running (keyd-ts healthy)
curl -s https://tailvault.<your-tailnet>.ts.net:8443/v1/system/status   # {"sealed": false, ...}
curl -s -o /dev/null -w '%{http_code}\n' http://tailvault-keyd:8443/v1/health   # from an UNTAGGED node: must not answer
docker inspect --format '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.PortBindings}}' <vault container>
                                                                   # true [ALL] map[]
docker compose restart vault && sleep 10 && curl -s https://tailvault.<your-tailnet>.ts.net:8443/v1/system/status
                                                                   # unsealed again with no input
```

The first HTTPS request after the very first start can take about a minute (the certificate is ordered on the first handshake).

## What has and has not been run

- `docker compose config` equivalent validation (the compose specification schema, through `compose-go`) passes for all four files with
  placeholder values, and `go test ./deploy/` checks the structure above.
- The sidecar stack and its keyd counterpart were run live earlier (see the runbook's "Live check procedure").
- The tsnet and keyd-in-compose variants were **not** brought up against a live tailnet by the author: the build
  host had no Docker daemon and no tailnet. Their command lines and flags were checked against the shipped
  binary (`tailvault keyd init --kek-backend age ...` provisions a KEK; the server flags and `TAILVAULT_TS_*`
  variables match the tsnet implementation), and the tsnet node itself is covered by in-process tests.
  A live tailnet check of the tsnet path is tracked separately. If something here does not work for you, please open an issue.

# systemd reference deployment

Run Tailvault as plain systemd services on any Linux box, no containers. Files:

| File | Purpose |
|---|---|
| `tailvault.service` | the vault server (embedded tsnet node by default; sidecar mode with a host tailscaled is a drop-in) |
| `tailvault.env.example` | its `EnvironmentFile` (`/etc/tailvault/tailvault.env`, root-only, holds the first-join auth key) |
| `tailvault-keyd.service` | keyd, the KEK holder; runs on a **different** machine from the vault |
| `keyd.env.example` | its `EnvironmentFile` (`/etc/tailvault/keyd.env`, no secrets) |
| `tailvault-backup.service` | optional scheduled encrypted snapshots |

Both main units run as a dedicated unprivileged user with `NoNewPrivileges`, an empty capability
set, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, kernel-protection switches, a syscall
filter, `LimitCORE=0` (a core file would contain a key) and a private state directory (`0700`).
The vault does not use `DynamicUser=`: in sidecar mode it needs a stable uid that the host
tailscaled can be told to trust for certificates.

Pick the layout first ([docs/deploy.md](../../docs/deploy.md)). A production shape is two hosts:
host V runs `tailvault.service`, host K runs `tailvault-keyd.service`. For a try-out both can be
one host: the vault in tsnet mode and keyd on the host's own tailscaled are two separate tailnet nodes.

## 0. Prerequisites

- A tailnet with MagicDNS and HTTPS certificates enabled, and the Tailvault policy
  applied: `tailvault policy generate` prints it ([docs/tailnet-policy.md](../../docs/tailnet-policy.md)).
  The server does not run on Headscale ([docs/headscale.md](../../docs/headscale.md)).
- The `tailvault` binary on each host: build it with
  `CGO_ENABLED=0 go build -trimpath -o tailvault ./cmd/tailvault`, or copy it out of the release
  image; verify the release signature and provenance (cosign, `gh attestation verify`) before
  installing: [deploy/KEYD-INSTALL.md](../KEYD-INSTALL.md) section 2, [docs/VERIFYING.md](../../docs/VERIFYING.md).
- Host K only: Tailscale installed and joined with the keyd tag
  (`sudo tailscale up --hostname tailvault-keyd --advertise-tags=tag:tailvault-keyd`), plus a TPM 2.0
  at `/dev/tpmrm0` if you want a hardware-sealed KEK.
- An auth key for the vault node: tag `tag:tailvault`, preauthorized, not ephemeral.

## 1. keyd (host K)

```sh
sudo install -m 0755 tailvault /usr/local/bin/tailvault
sudo useradd --system --home /var/lib/tailvault-keyd --shell /usr/sbin/nologin tailvault-keyd
getent group tss >/dev/null || sudo groupadd --system tss     # the unit lists it; harmless without a TPM
sudo usermod -aG tss tailvault-keyd
sudo install -d /etc/tailvault
sudo install -m 0644 deploy/systemd/keyd.env.example /etc/tailvault/keyd.env
sudoedit /etc/tailvault/keyd.env                              # KEYD_LISTEN=<`tailscale ip -4`>:8443
sudo install -m 0644 deploy/systemd/tailvault-keyd.service /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/tailvault-keyd.service
sudo install -d -o tailvault-keyd -g tailvault-keyd -m 0700 /var/lib/tailvault-keyd
```

Provision the KEK once. **With a TPM** (`--kek-backend auto` picks it when `/dev/tpmrm0` exists):

```sh
sudo -u tailvault-keyd -g tss /usr/local/bin/tailvault keyd init --data /var/lib/tailvault-keyd
```

**Without a TPM**, use the software-sealed age backend. The trust level and the passphrase handling
(systemd credentials) are described in [deploy/KEYD-INSTALL.md](../KEYD-INSTALL.md) section 3.

Then start it and check:

```sh
sudo systemctl daemon-reload && sudo systemctl enable --now tailvault-keyd
journalctl -u tailvault-keyd -b | grep 'keyd listening'        # shows the address and kek_backend
```

## 2. Vault (host V)

```sh
sudo install -m 0755 tailvault /usr/local/bin/tailvault
sudo useradd --system --home /var/lib/tailvault --shell /usr/sbin/nologin tailvault
sudo install -d /etc/tailvault
sudo install -m 0600 deploy/systemd/tailvault.env.example /etc/tailvault/tailvault.env
sudoedit /etc/tailvault/tailvault.env       # auth key, TAILVAULT_KEYD_URL, TAILVAULT_OPERATORS
sudo install -m 0644 deploy/systemd/tailvault.service /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/tailvault.service
sudo systemctl daemon-reload
```

Initialise the vault once (below), then `sudo systemctl enable --now tailvault` and watch
`journalctl -u tailvault -f`: the vault reports sealed or unsealed once keyd answers.

Delete the `TAILVAULT_TS_AUTHKEY` line from `/etc/tailvault/tailvault.env` once the node shows up
in the admin console, and `sudo systemctl restart tailvault` (state persists in `/var/lib/tailvault/tsnet`).

Keep the `TAILVAULT_TS_TAGS` line for the life of the node. Only the auth key is first-join only. If you
remove the tags line from a node that was started with tags, the vault refuses to start and names the setting;
put the line back and restart. (On Headscale the tag is on the pre-auth key and this line stays empty.) If the
node was logged out, create a new single-use, pre-authorised, non-ephemeral tagged auth key, keep the tags
line, add the key, restart, then remove the key again. Steps:
[operator guide](../../docs/guide/operator.md#keep-the-tags-setting-tsnet-mode).

First boot only: create the master key and print the **recovery kit once** (store it offline). Do this
before the first `start`, never next to the running service: `--init` also brings up a tailnet node
from the same state directory in tsnet mode. `systemd-run` applies the unit's user, environment
file and state directory:

```sh
sudo systemd-run --pty --wait --collect --property=User=tailvault \
  --property=EnvironmentFile=/etc/tailvault/tailvault.env --property=StateDirectory=tailvault \
  --property=StateDirectoryMode=0700 --property=UMask=0077 --property=LimitCORE=0 \
  /usr/local/bin/tailvault server --init
sudo systemctl enable --now tailvault
```

(keyd must already be running: the new master key is wrapped under it. `--init` prints the recovery kit
and a one-time setup code once; store the kit offline. The console asks for the code when you register the first passkey. The vault node joins the
tailnet during this step, so the auth key must still be in the environment file.)

### Sidecar mode (host tailscaled) instead of tsnet

1. In `/etc/tailvault/tailvault.env` set `TAILVAULT_TAILNET_MODE=sidecar`, drop the `TAILVAULT_TS_*`
   auth settings, and keep `TAILVAULT_TS_SOCKET`.
2. Tell tailscaled to hand certificates to the vault user: in `/etc/default/tailscaled` add
   `TS_PERMIT_CERT_UID=tailvault` and restart `tailscaled`.
3. `sudo systemctl edit tailvault` and add `[Unit]` `Wants=tailscaled.service` and `After=tailscaled.service`;
   in `[Service]` add `SupplementaryGroups=` only if your tailscaled socket is group-restricted.
4. Advertise the server tag on this host: `sudo tailscale up --advertise-tags=tag:tailvault`.

## 3. Optional: backups

The backup job needs a tailscaled LocalAPI socket on the host to verify keyd, even when the vault
runs in tsnet mode (the embedded node does not expose one). Join the host to the tailnet, then:

```sh
sudo install -d -o tailvault -g tailvault -m 0700 /var/backups/tailvault
sudo install -m 0644 deploy/systemd/tailvault-backup.service /etc/systemd/system/
sudoedit /etc/systemd/system/tailvault-backup.service        # target, see docs/guide/operator.md
sudo systemctl daemon-reload && sudo systemctl enable --now tailvault-backup
```

The vault user must be allowed to use the tailscaled socket for read-only WhoIs (`tailscale set --operator=tailvault`).
Keep snapshots off this host: use an S3-compatible, restic (`--target` only) or mounted-datastore target
(the [operator guide §10](../../docs/guide/operator.md) covers `dir` and S3).

In tsnet mode the vault can instead take the snapshots itself, with its own tailnet identity and keyd
client, so no second node and no host tailscaled are needed for backups. Set
`TAILVAULT_BACKUP_TARGET` (and optionally `TAILVAULT_BACKUP_EVERY`) in the vault unit's environment;
it is off by default and a bad value stops the vault at start. Use either this or the unit above for
one target, not both. See [docs/backup.md](../../docs/backup.md#scheduled-backups-inside-the-server-tsnet-mode),
which also covers `tailvault rewrap-keyd`: after a restore onto a different node and a recovery-kit
unseal it re-wraps the key so the next restart unseals by itself.

## 4. Verify

```sh
systemctl is-active tailvault tailvault-keyd          # on their respective hosts
curl -s https://tailvault.<your-tailnet>.ts.net:8443/v1/system/status    # from a tailnet device; "sealed": false once keyd answered
sudo systemd-analyze security tailvault.service       # hardening score
```

Reboot test: restart host K, then host V (and the reverse order); `/v1/system/status` reports unsealed
again with no human action.

Notes: the vault and keyd units ran on a real tailnet with v0.1.1. The backup unit was not tested in
tsnet mode; see [docs/backup.md](../../docs/backup.md). Report problems.

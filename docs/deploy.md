# Deploying Tailvault

Tailvault is a vault plus a small key daemon, both nodes on your tailnet. This page helps you pick a
layout and links to the reference deployment for each. Nothing here assumes a particular platform:
Docker Compose, plain systemd and Helm are the references; Dokploy and Proxmox are examples.

**The pieces**

| Piece | What it does | Where it runs |
|---|---|---|
| `tailvault server` (the vault) | API, broker, MCP, operator console, SQLite database | one container or service, a tailnet node tagged `tag:tailvault` |
| `tailvault keyd` | holds the key-encryption key (KEK); unwraps the vault's master key at boot | **a different machine**, a tailnet node tagged `tag:tailvault-keyd` |
| `tailvault backup` (optional) | scheduled encrypted snapshots; the server can also take them itself (`TAILVAULT_BACKUP_TARGET`) | next to the vault, or inside it |

Keeping keyd on a separate machine is what makes a compromise of the vault host yield only ciphertext
and a sealed vault. The [threat model](threat-model.md) explains what each separation buys you.

## Which deployment should I pick?

| You want | Pick | Files |
|---|---|---|
| to try it in an hour on one Docker host, no TPM | **Compose, minimal** | [`deploy/compose/compose.minimal.yaml`](../deploy/compose/compose.minimal.yaml) |
| a real install with Docker | **Compose, production-shaped** (vault container, keyd on another host) | [`compose.yaml`](../deploy/compose/compose.yaml) + keyd via systemd or [`compose.keyd.yaml`](../deploy/compose/compose.keyd.yaml) |
| a real install without containers | **systemd** (any Linux box) | [`deploy/systemd/`](../deploy/systemd/README.md) |
| Kubernetes | **Helm** (experimental, not run on a real cluster yet) | [`deploy/helm/`](../deploy/helm/README.md) |
| to keep a tailscaled sidecar | **Compose, sidecar** | [`compose.sidecar.yaml`](../deploy/compose/compose.sidecar.yaml), [runbook](../deploy/RUNBOOK.md) |
| to run it through a platform | an example | [Dokploy](examples/dokploy.md) |

A single host running everything (the minimal compose) is for evaluation and low-stakes use: root on
that host reaches the vault, keyd and the passphrase that seals the KEK. For anything that holds real
credentials, run keyd on its own machine.

All reference files set the tailnet mode explicitly, so they behave the same whatever the binary's built-in
default is. The commands to verify each one are in its README (compose:
[`deploy/compose/README.md`](../deploy/compose/README.md)).

## TPM or software sealing?

keyd seals its KEK one of two ways. The choice sets how much an attacker who steals keyd's disk or backups gets.

| | TPM 2.0 (`tpm2` backend) | Software (`age` backend, passphrase) |
|---|---|---|
| KEK protected by | the TPM, under a PCR policy and an authValue | a passphrase held in a file or systemd credential |
| Stolen disk or backup | useless without that TPM in the same boot state | the passphrase usually sits on the same machine; offline brute-force only if it was weak |
| Root on the keyd host | can unseal (the running system is legitimately allowed to) | can unseal |
| Reboots | unattended | unattended if the passphrase is delivered by a credential; otherwise someone types it |
| Needs | `/dev/tpmrm0` on bare metal, or a hypervisor vTPM ([example](examples/proxmox-vtpm-keyd.md)) | nothing |

Rule of thumb: use a TPM when you can; use software sealing on a separate, hardened host when you cannot,
and treat the passphrase as a secret in its own right. Software sealing is a real downgrade against disk theft
and VM-backup leakage, not against a compromise of the running keyd host. The software-sealed age backend, its
passphrase handling (systemd credentials) and its trust level are described in
[`deploy/KEYD-INSTALL.md`](../deploy/KEYD-INSTALL.md), which also has the install steps.

## tsnet or sidecar?

The vault must be a tailnet node, so that Tailscale `WhoIs` tells it who is calling. Two ways:

| | **tsnet** (embedded node) | **sidecar** (separate `tailscaled`) |
|---|---|---|
| How | the vault process joins the tailnet itself (`TAILVAULT_TAILNET_MODE=tsnet`) | a `tailscaled` container or host service; the vault talks to its LocalAPI socket |
| Moving parts | one container or one systemd unit; no `/dev/net/tun`, no `NET_ADMIN`, no shared network namespace | tailscaled plus the vault sharing a network namespace, a tun device, a socket with the right permissions |
| Auth | an auth key on first start, then state in the data volume | the same, handled by tailscaled |
| Best for | new installs; containers; Kubernetes | you already run tailscaled; you want the `backup` job wired to its socket; non-broker outbound clients that must reach tailnet-only hosts |
| Caveats | backups and restores need extra steps ([backup.md](backup.md)); notifiers and importers use the host network, so they cannot target tailnet-only hosts | more to get right; restarting only the sidecar strands the vault in a dead namespace |

Embedded tsnet is the built-in default and the sidecar stays supported as the
documented alternative ([decision note](decisions/tsnet-default.md)). Both give identical identity,
grants and data model. Each reference file sets `TAILVAULT_TAILNET_MODE` explicitly; set it yourself
if you write your own.

**Upgrading an existing sidecar deployment.** The default changed from `sidecar` to `tsnet` (a breaking
change, see the CHANGELOG). If you do nothing and neither `TAILVAULT_TAILNET_MODE` nor a tailscaled
socket is configured, the server starts an embedded node and needs an auth key. Deployments that pass
`--ts-socket` or set `TAILVAULT_TS_SOCKET` keep working unchanged: a socket with no explicit mode
implies `sidecar`. An explicit `TAILVAULT_TAILNET_MODE` always wins. Setting
`TAILVAULT_TAILNET_MODE=sidecar` is still the clearest option. A sidecar deployment that relies on the
tailscale default socket with no variable set must now add `TAILVAULT_TAILNET_MODE=sidecar`. Moving between them changes the node identity: see the migration steps in the decision note.

tsnet needs MagicDNS and HTTPS certificates enabled in the tailnet. tsnet mode and its MagicDNS
certificate were run on a real tailnet with the 0.1 releases.

**Headscale is not supported for the server.** `tailvault server` always asks for a MagicDNS HTTPS
certificate name when it starts (the console and passkeys need a secure origin), and Headscale has no
certificate service, so the server exits. This applies to tsnet and sidecar mode. See
[headscale.md](headscale.md) for what was tested.

## Which backup target?

`tailvault backup` encrypts every snapshot before it leaves the process, so the target only has to store
bytes. The operator guide covers the `dir` and S3 targets in [§10, Day-2 operations](guide/operator.md) (backups); `restic:` is supported through the `--target` flag only and has no detailed guide yet.

| Target | Use when | Notes |
|---|---|---|
| `dir:/path` | the simplest case; a mounted NFS share, a datastore mount, or a second disk | a directory on the same disk as the vault is *not* a backup |
| `s3://bucket/prefix?endpoint=...` | any S3-compatible object store | credentials come from the environment, never the command line; enable bucket versioning only if you accept old ciphertext lingering |
| `restic:<repository>` | you already run restic or want its dedup and retention backends (sftp, rclone, B2, ...) | the restic binary runs with a filtered environment |

Whatever you choose: keep copies off the vault host, back up keyd's host separately (any two of
data, keyd KEK and recovery kit recover the vault), store the recovery kit offline, and run a restore drill
(`scripts/restore-drill.sh`). In tsnet mode the separate job needs extra steps; the simpler route is the server's own schedule
(`TAILVAULT_BACKUP_TARGET`, off by default): see [backup.md](backup.md#scheduled-backups-inside-the-server-tsnet-mode).
A hypervisor-level example: [Proxmox vzdump to PBS](examples/proxmox-pbs-backup.md).

## Tailnet policy and Headscale

Whichever layout you pick, the tailnet policy must grant the vault, keyd and your agents what they need.
Do not hand-write it:

- **Generate it:** `tailvault policy generate` prints a ready-to-paste snippet for your tag names,
  capability prefix and ports; details and the enrollment variant in [tailnet-policy.md](tailnet-policy.md)
  and the names in [configuration.md](configuration.md).
- **Headscale:** the server does not run on it (see [headscale.md](headscale.md)). `tailvault policy
  generate --headscale` exists for identity and policy testing only; its notes are in
  [tailnet-policy.md](tailnet-policy.md).

## After deploying

1. Create the master key once (`server --init`) and store the printed recovery kit offline. Each reference README shows the exact command for its layout. `--init` also prints a one-time setup code for the first passkey (only its hash is stored); keep it until step 2.
2. Open `https://tailvault.<your-tailnet>.ts.net:8443/ui/` from an operator device and register a passkey, entering the setup code when asked (a vault initialised by an older version has none: open registration with the recovery kit, see the [operator guide](guide/operator.md#lost-every-passkey-recovery)); a second on another device is strongly recommended ([operator guide](guide/operator.md)).
   The first HTTPS request after the first start can hang or fail for about a minute while the certificate is issued; retry.
3. Check `GET /v1/system/status` returns `"sealed": false`, then reboot keyd and the vault host, in both orders, and confirm it comes back unsealed unattended
   ([runbook acceptance steps](../deploy/RUNBOOK.md)).

## All reference material

- Compose: [`deploy/compose/`](../deploy/compose/README.md): minimal, production-shaped, sidecar, keyd.
- systemd: [`deploy/systemd/`](../deploy/systemd/README.md): vault, keyd, backup units and env files.
- Helm (experimental): [`deploy/helm/`](../deploy/helm/README.md).
- Operations: [`deploy/RUNBOOK.md`](../deploy/RUNBOOK.md): first boot, restart acceptance, lockout recovery, updating pins.
- keyd: [`deploy/KEYD-INSTALL.md`](../deploy/KEYD-INSTALL.md).
- Examples: [Dokploy](examples/dokploy.md), [Proxmox vTPM keyd VM](examples/proxmox-vtpm-keyd.md), [Proxmox/PBS backups](examples/proxmox-pbs-backup.md).

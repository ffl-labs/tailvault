# Node-B emulation on the build host (not for production)

Real node B is a VM (for example Proxmox) with a vTPM and the **unchanged** `deploy/systemd/tailvault-keyd.service`
(`deploy/KEYD-INSTALL.md`). This directory emulates it on a host that has no such VM, so the
live deploy can be tested: the build host is an LXC container with no
`tpm_vtpm_proxy`/`cuse` kernel modules, so `/dev/tpmrm0` cannot exist there.

| Piece | Stands in for | File |
|---|---|---|
| netns `tv-nodeb` + veth/NAT | the VM's own network stack (keeps the host's `tailscaled` untouched) | `netns.sh`, `tv-nodeb-netns.service` |
| `tailscaled` inside it, tag `tag:tailvault-keyd` | Tailscale on the VM | `tv-nodeb-tailscaled.service`, `join.sh` |
| `swtpm` (TPM 2.0, persistent state) | Proxmox vTPM | `tv-vtpm-swtpm.service` |
| pty bridge swtpm socket -> char device | `/dev/tpmrm0` | `vtpm-bridge.py`, `tv-vtpm-bridge.service` |
| drop-in for `tailvault-keyd.service` | joins the netns, allows the pty, passes `--tpm-device` | `keyd-emulation.conf` |

The KEK is really sealed by a TPM 2.0 implementation (swtpm) through keyd's `TPMStore`; only
the transport differs. It carries no PCR policy, same as on a real vTPM.

## Steps (from the repo root, with `sudo -n`)

```sh
CGO_ENABLED=0 go build -trimpath -o tailvault ./cmd/tailvault
BIN=./tailvault bash deploy/node-b-emulation/install.sh       # 1. units + binary + services
bash deploy/node-b-emulation/join.sh                          # 2. one-time join (key via 0600 file, never argv)
bash deploy/node-b-emulation/provision.sh                     # 3. keyd.env, KEK sealed to swtpm, start keyd
```

`join.sh` reads `TS_DEPLOY_AUTHKEY_TAILVAULT_KEYD` from `$KEYFILE`
(default `~/.config/tailvault-e2e/deploy-authkeys.env`). Afterwards no key is on disk:
tailscaled state in `/var/lib/tv-nodeb-ts` is enough to rejoin after every restart.

## Restart behaviour

All services are `enable`d, `Restart=always`. After a host reboot: netns -> tailscaled
rejoins from state -> swtpm (state kept) -> bridge -> keyd binds the tailnet IP (retries every
5 s until `tailscale0` has it). `deploy/e2e-restart-check.sh` exercises these restarts.

## Teardown

```sh
sudo -n systemctl disable --now tailvault-keyd tv-vtpm-bridge tv-vtpm-swtpm tv-nodeb-tailscaled tv-nodeb-netns
sudo -n tailscale --socket=/run/tv-nodeb/tailscaled.sock logout   # before stopping tailscaled
sudo -n rm -rf /var/lib/tv-nodeb-ts /var/lib/tv-vtpm /var/lib/tailvault-keyd /etc/systemd/system/tv-*.service \
  /etc/systemd/system/tailvault-keyd.service* /etc/tailvault /usr/local/lib/tailvault-nodeb
```

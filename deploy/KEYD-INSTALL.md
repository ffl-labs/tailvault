# keyd install: a separate host (SPEC §11)

keyd holds the KEK and unwraps the vault's master key at boot. It runs on a **different machine
from the vault, and outside whatever manages the vault's containers**, so that a compromise of the
vault host alone yields ciphertext plus a sealed vault. It needs: a small Linux host (VM or bare
metal; a TPM 2.0 is strongly recommended, see "Provision the KEK" below), Tailscale on the host, and the
`tailvault` binary. Layout and sealing choices: [docs/deploy.md](../docs/deploy.md). The same install,
condensed, with the other systemd units: [deploy/systemd/README.md](systemd/README.md). A virtual-machine
example with a Proxmox vTPM: [docs/examples/proxmox-vtpm-keyd.md](../docs/examples/proxmox-vtpm-keyd.md).

## 1. Host and Tailscale

1. Prepare a Debian 12/13 (or similar) host. For a TPM-sealed KEK it must expose `/dev/tpmrm0`
   (bare-metal TPM 2.0 or a hypervisor vTPM); check with `ls /dev/tpmrm0` after boot. Install
   `tpm2-tools` only if you want to inspect it.
2. Install Tailscale and join with the keyd tag. Make sure the tag exists in the tailnet
   policy first (`tailvault policy generate`, or `deploy/tailnet-policy.hujson` for the defaults):

   ```sh
   sudo tailscale up --hostname tailvault-keyd --advertise-tags=tag:tailvault-keyd
   tailscale ip -4        # note it; goes into KEYD_LISTEN
   ```
   Approve/auth as an owner of `tag:tailvault-keyd`. Disable key expiry for tagged nodes
   (tagged nodes have none by default; verify in the admin console).
3. `sudo systemctl enable tailscaled` (the Debian package does this).

## 2. Install the binary and unit

keyd holds the KEK path, so install only a binary whose origin you have verified. A SHA-256
alone proves nothing about who built it: check the **signature and the build provenance** of the
release first (full explanation in [docs/VERIFYING.md](../docs/VERIFYING.md)). This needs
[`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) v3 and the GitHub CLI
(`gh`) on any machine; the verified archive can then be copied to the keyd host.

```sh
export ORG='<org>' VERSION='<version>'        # the repository owner and the release, no leading "v"
export TAG="v${VERSION}" ARCHIVE="tailvault_${VERSION}_linux_amd64.tar.gz"     # or _linux_arm64
for f in "$ARCHIVE" checksums.txt checksums.txt.sigstore.json; do
  curl -fsSLO "https://github.com/${ORG}/tailvault/releases/download/${TAG}/$f"
done
# 1. checksums.txt was signed by this repository's release workflow at a version tag:
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "^https://github\.com/${ORG}/tailvault/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\$" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
# 2. the archive is the one checksums.txt lists:
sha256sum -c checksums.txt --ignore-missing
# 3. SLSA provenance: built by that workflow from this repository:
gh attestation verify "$ARCHIVE" --repo "${ORG}/tailvault" \
  --signer-workflow "${ORG}/tailvault/.github/workflows/release.yml"
tar -xzf "$ARCHIVE" tailvault
```

Do not continue if any of the three commands fails. If you build from source instead, rebuild the release the
way CI does and compare against the signed `checksums.txt`. A plain `go build` never matches: the release
binary carries `-s -w`, version `-X` stamps and a fixed mod_timestamp, and `checksums.txt` lists the
ARCHIVES, not bare binaries.

```sh
git checkout vX.Y.Z && git status --porcelain        # clean checkout of the tag
make ci
GITHUB_REPOSITORY=<org>/tailvault GITHUB_REPOSITORY_OWNER=<org> \
  go tool -modfile=tools/go.mod goreleaser release --clean --skip=publish,sign,docker,sbom,announce
# the downloaded, verified release (steps 1-3 above) is in ./release-dl; this also compares the binaries:
scripts/reproduce-release.sh ./release-dl dist
```

The rebuilt `dist/checksums.txt` lines must equal the signed one (`docs/RELEASING.md`). From the container
image, verify the image by
digest first (`cosign verify`, VERIFYING.md step 4) and only then `docker create` + `docker cp`.
Then:

```sh
sudo install -m 0755 tailvault /usr/local/bin/tailvault
sudo useradd --system --home /var/lib/tailvault-keyd --shell /usr/sbin/nologin tailvault-keyd
sudo usermod -aG tss tailvault-keyd            # TPM access (group exists with tpm2 udev rules)
sudo install -d /etc/tailvault
sudo install -m 0644 deploy/systemd/keyd.env.example /etc/tailvault/keyd.env
sudoedit /etc/tailvault/keyd.env               # set KEYD_LISTEN=<tailscale ip>:8443
sudo install -m 0644 deploy/systemd/tailvault-keyd.service /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/tailvault-keyd.service
```

If your tag names differ from `tag:tailvault` (the vault) and `tag:tailvault-keyd` (keyd), uncomment
and set `TAILVAULT_TAG_SERVER` and `TAILVAULT_TAG_KEYD` in `/etc/tailvault/keyd.env` to the same
values the vault uses ([docs/configuration.md](../docs/configuration.md#tailnet-names)). Without
them keyd refuses the vault with `not_granted: peer must carry tag:tailvault`.

## 3. Provision the KEK (once)

With a TPM (`--kek-backend auto` picks `tpm2` when `/dev/tpmrm0` exists):

```sh
sudo -u tailvault-keyd -g tss /usr/local/bin/tailvault keyd init --data /var/lib/tailvault-keyd
```

The KEK is sealed in the TPM under a policy: `PolicyPCR` over PCRs 0, 2, 4 and 7 (platform firmware,
option-ROM/driver code, boot manager code, Secure Boot state) **and** `PolicyAuthValue`. The TPM
refuses to unseal it (`TPM_RC_POLICY_FAIL`) if any of those PCRs differs from what it was at `init`.
Choose the set with `--tpm-pcrs`, for example `--tpm-pcrs 7` to survive firmware and boot-loader
updates (much weaker, see below) or `--tpm-pcrs 0,2,4,7,11` on a unified-kernel-image system to
bind the kernel too (every kernel update then needs a re-seal). The default does not bind the
kernel. What does and does not trip the default set is in section 5b.

What the PCR policy does and does not stop. PCR 7 records the Secure Boot *state and the
authorities* (db certificates, shim vendor certificate) that verified each boot image, not the
images themselves, and PCRs 0 and 2 record firmware. On their own (`--tpm-pcrs 0,2,7`) they stay
unchanged when someone attaches and boots another image signed by the same authority (for example
the distribution's own live ISO through the same shim), and they stay unchanged for *any* boot
media if Secure Boot was already off when you ran `init`, so they do
not stop a different OS on the same VM or machine. PCR 4 measures the boot manager that was
actually executed, so a different loader changes it, but the same signed loader and a different
kernel or initrd still leaves it unchanged. So the policy reliably stops: the blob and disk used in
a **different** TPM or vTPM, a firmware swap, Secure Boot keys changed, or a **different boot
manager**. It does not stop root on the running, original system (that system legitimately unseals),
and it does not make a same-signed-loader alternate boot fail. **Secure Boot must be enabled** for
PCR 7 to mean anything. Closing the remaining gap needs the authValue (next paragraph) to be out of
reach of whoever boots that other image: keep it off the disk, or use full-disk encryption whose
key is not released to an unattended boot.

The authValue is not in the blob. By default `init` generates it as
`/var/lib/tailvault-keyd/kek.tpm.auth` (mode 0400, owner `tailvault-keyd`): this stops any other
local user or process that can merely open the TPM device, but it sits on the same disk as the
blob, so whoever copies the whole data directory and boots something that leaves the bound PCRs
unchanged can still unseal. Keeping the authValue in a systemd credential raises the bar, with
limits you should know. `systemd-creds encrypt` uses the host key stored on the same disk
(`/var/lib/systemd/credential.secret`) and/or the TPM; without `--tpm2-pcrs` nothing ties it to the
boot state. Binding it to PCRs makes the credential unreadable on a different TPM or after a
firmware change, but an attacker who boots the same-PCR alternate image described above gets it too.
It is therefore a defence against a stolen disk or backup *without* the TPM, not against an
alternate boot on the same TPM. Pass it on both `init` and at run time:

```sh
head -c 32 /dev/urandom | base64 | sudo systemd-creds encrypt --with-key=host+tpm2 --tpm2-pcrs=0+2+4+7 --name=tpm-auth - /etc/tailvault/creds/tpm-auth.cred
sudo systemctl edit tailvault-keyd   # add:
#   [Service]
#   LoadCredentialEncrypted=tpm-auth:/etc/tailvault/creds/tpm-auth.cred
# and in /etc/tailvault/keyd.env set TAILVAULT_KEYD_TPM_AUTH_FILE=/run/credentials/tailvault-keyd.service/tpm-auth
# For `init`, decrypt it to a 0400 file you delete afterwards and pass --tpm-auth-file <file>.
```

(`StateDirectory=` creates `/var/lib/tailvault-keyd` on first service start; if you run `init`
before that, `sudo install -d -o tailvault-keyd -g tailvault-keyd -m 0700 /var/lib/tailvault-keyd`.)

No TPM (or vTPM): age-file backend (`--kek-backend software`; this is a security downgrade, see
[`docs/keyd.md`](../docs/keyd.md) for the trade-offs). The KEK is encrypted under a passphrase, and an unattended
reboot needs that passphrase available to the service. Keep it out of plain files: encrypt it
to the VM with systemd credentials and load it with a drop-in.

```sh
# passphrase: any long random string; keep a copy offline (it is needed to move the KEK)
sudo install -d -m 0700 /etc/tailvault/creds
printf '%s' "$PASSPHRASE" | sudo systemd-creds encrypt --name=kek-passphrase - /etc/tailvault/creds/kek-passphrase.cred
sudo systemctl edit tailvault-keyd   # add:
#   [Service]
#   LoadCredentialEncrypted=kek-passphrase:/etc/tailvault/creds/kek-passphrase.cred
# and in /etc/tailvault/keyd.env uncomment TAILVAULT_KEYD_PASSPHRASE_FILE (path is
# /run/credentials/tailvault-keyd.service/kek-passphrase).
printf '%s\n' "$PASSPHRASE" | sudo -u tailvault-keyd /usr/local/bin/tailvault keyd init --kek-backend age --data /var/lib/tailvault-keyd
```

`systemd-creds` binds the credential to `/var/lib/systemd/credential.secret` (and the TPM if
present); anyone with root on this VM can still decrypt it. That is the same trust level as a
vTPM without PCR policy; prefer a vTPM.

## 4. Start and verify

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now tailvault-keyd
systemctl status tailvault-keyd
journalctl -u tailvault-keyd -b | grep 'keyd listening'      # shows addr + kek_backend
curl -s http://$(tailscale ip -4):8443/v1/health              # from a tagged node only
```

Run from the keyd host itself, that `curl` returns 403. This is expected: keyd answers only nodes
that carry the vault tag. Check from the vault host, or read the `keyd listening` log line.

### Listen address (refused unless it is a tailnet address)

keyd refuses to start when `--listen` is a wildcard (`:8443`, `0.0.0.0:8443`, `[::]:8443`), a host
name, or any address that is not one of **this node's own tailnet addresses as reported by
tailscaled** (LocalAPI `status`, `--ts-socket`). A bare `100.64.0.0/10` address is not enough: ISP
and Starlink CGNAT uses the same range on WAN interfaces. Loopback is allowed for local testing. It
exits with an error that names the flag, before it touches the KEK. Leave `--listen` unset to use
tailscaled's single tailnet IPv4 on port 8443 (never an interface scan); if tailscaled is not up or
reports no IPv4, keyd refuses rather than falling back to a wildcard. The unit's `Restart=always`
retries until tailscaled is ready. (Installs that relied on the old `:8443` default must set
`KEYD_LISTEN`, which the unit already passes.)

### TLS: opt-in, plain HTTP over the tailnet by default

Decision: **TLS is not the default.** The tailnet already gives mutually authenticated, encrypted
transport (WireGuard), keyd identifies every caller by tailscaled WhoIs, and the vault refuses a
keyd that is not `tag:tailvault-keyd`. TLS on top costs: it needs MagicDNS and HTTPS enabled in the
tailnet, it publishes the keyd host name to certificate-transparency logs, and the vault sidecar
runs with `--accept-dns=false`, so a `*.ts.net` name would not even resolve there without extra DNS
setup.

If you want it anyway, `--tls-tailscale` serves TLS with this node's Tailscale certificate
(fetched from tailscaled, renewed by it, TLS 1.3 only; keyd fails at start if it cannot obtain
one). Then `TAILVAULT_KEYD_URL` must be `https://<keyd MagicDNS name>:8443` and the vault must be
able to resolve that name; optionally set `TAILVAULT_KEYD_PIN`. `--tls-cert/--tls-key` still work
for a certificate you manage yourself. The plain-HTTP setup is:
`TAILVAULT_KEYD_URL=http://<keyd tailnet IP>:8443` (the `tailscale ip -4` value, same as
`KEYD_LISTEN`).

## 5. Authenticating keyd, and "unwrapped key does not match this vault"

The vault does not trust whatever answers at `TAILVAULT_KEYD_URL`:

- **WhoIs (default).** Before sending any request byte, the vault (and the `backup` /
  `restore` / `recovery regenerate` commands) asks tailscaled's LocalAPI who owns the address it
  just connected to and requires the tag `tag:tailvault-keyd`. The keyd host must therefore be tagged
  `tag:tailvault-keyd` (see `tailnet-policy.hujson`). The `backup` service mounts the `ts-sock`
  volume read-only for this. A node with any other tag gets nothing sent to it.
- **Pinned HTTPS (optional).** With `--tls-cert/--tls-key` on keyd, use an `https://` URL and set
  `TAILVAULT_KEYD_PIN` to the hex or base64 SHA-256 of keyd's certificate SubjectPublicKeyInfo:
  `openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | sha256sum`.
  A pin replaces chain validation and may be combined with WhoIs.
- If neither WhoIs (no LocalAPI socket) nor a pin is available, the server and the backup
  commands refuse to start. `--insecure-keyd` overrides this; it is for tests only.

Every master key the vault loads (keyd, recovery kit, backup, restore, kit regeneration) is
checked against `mk_check`, a key-check value stored in the database at init. Vaults created
before this check backfill it on the first unseal, but only after the candidate key opens an
existing secret envelope (or verifies the latest audit checkpoint signature).

If `GET /v1/system/status` shows `seal_reason: "unwrapped key does not match this vault"`, the
key that came back from keyd is **not** this vault's key: keyd was re-provisioned with a new KEK,
`mk_wrapped_keyd` belongs to another database, or something other than your keyd answered. The
vault stays sealed and nothing is written. Do **not** re-init. Recover with the real recovery kit
(break-glass: paste it into the unseal page or `POST /v1/system/unseal`), then repair keyd (restore
the correct KEK, or re-wrap with `tailvault restore --rewrap-keyd`). The logs show every attempt
as `unseal attempt method=... result=...`.

## 5a. Wrapped-key format and upgrading an existing keyd

The wrapped master key is bound to the node that wrapped it: keyd authenticates it under the
caller's tailnet node ID, so a different `tag:tailvault` node with an unwrap grant cannot unwrap a
vault's wrapped key, even one copied out of a backup header. **A vault restored onto a different
node therefore cannot unwrap through keyd**; use the recovery kit (`tailvault restore
--rewrap-keyd` re-wraps for the new node).

Existing (version 1, unbound) wrapped keys keep working after the upgrade and the vault re-wraps
them as version 2 on its next unseal (log line `re-wrapped the master key under the node-bound
keyd format`). Once every vault has done so, add `--reject-legacy-wrap` to keyd so version 1 blobs
are refused.

Limits to know about:

- **Until `--reject-legacy-wrap` is set,** every old backup header (a v1 blob) can still be
  unwrapped by any other node with a keyd unwrap grant. The node binding covers only blobs written
  after the upgrade; it covers old ones once you set the flag.
- **After `--reject-legacy-wrap` is set,** restoring a pre-upgrade backup (v1 header) through keyd
  fails by design. Restore it with the recovery kit and then `restore --rewrap-keyd`.
- Back-up copies of the *keyd* side are separate: see the `keyd reseal` note below.

An existing TPM blob from before this change (version 1: empty authValue, no PCR policy) still
loads, with a warning at every start. Upgrade it in place, keeping the same KEK (no vault re-wrap).
Stop keyd, then:

```sh
sudo -u tailvault-keyd -g tss /usr/local/bin/tailvault keyd reseal --data /var/lib/tailvault-keyd   # same --tpm-pcrs / --tpm-auth-file as at run time
```

and start keyd again. `keyd reseal` unseals the current blob, seals the same KEK under the current
policy, checks that the new blob returns the same KEK, and only then replaces the old one.

**Reseal keeps the KEK.** Any older copy of a v1 `kek.tpm.json` (a VM or disk backup, a
snapshot, a copied data directory) still opens that same KEK with no PCR check and no authValue, on
a TPM or vTPM that holds the matching storage hierarchy; and VM backups carry the vTPM state as well
as the blob. `keyd reseal` therefore protects the blob from now on, not copies already taken.

- After a reseal, **reboot the keyd host** and confirm keyd unseals with the new blob
  (`journalctl -u tailvault-keyd -b | grep 'keyd listening'`, and the vault unseals).
- Then **delete the old copies**: v1 backups of `/var/lib/tailvault-keyd`, and VM backups or
  snapshots taken before the reseal.
- To stop old copies from opening the KEK at all, provision a **new** KEK and re-wrap the vault's
  master key under it ([Key rotation](../docs/guide/operator.md#key-rotation-and-crypto-shredding)),
  then delete the old copies.

## 5b. Re-sealing the TPM KEK after a firmware update

### What changes the default PCRs (0, 2, 4, 7)

These change a bound PCR, so the TPM refuses the unseal:

- A firmware update. For a VM this is an OVMF (UEFI firmware) update. On a VM it takes effect at the
  next full stop and start of the guest, not at a reboot from inside it.
- A Secure Boot change: enabling or disabling it, or changing its keys or databases (db, dbx, KEK, PK).
- An update of the shim or GRUB packages, because the boot manager that runs is measured into PCR 4.

An ordinary kernel update normally does not change them when the host boots through shim and GRUB:
in that setup the kernel and initrd are not measured into PCR 4. Do not take this on trust for your
host. Read the TPM event log and see which events extend PCR 4 and PCR 7 on a boot of yours, for
example with `tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements` (from `tpm2-tools`).
A different boot path (a unified kernel image, systemd-boot) can measure the kernel.

### Plan these updates

When unattended upgrades are on, hold the shim and GRUB packages (`dpkg -l | grep -E 'shim|grub'`
lists them; use `apt-mark hold`, or the `Unattended-Upgrade::Package-Blacklist` setting) and
update them on a day you planned, with the recovery kit at hand. Otherwise they update on their own
and the next keyd start fails.

`keyd reseal` seals the KEK to the PCR values of the **running** boot. Resealing with the same PCR set
before an update therefore does not help: the update still changes those values. Leave the PCRs that
are about to change out of the seal, make the change, then seal to the full set again:

1. Pick the temporary set:

   | Planned change | Temporary `--tpm-pcrs` |
   |---|---|
   | shim or GRUB packages | `0,2` |
   | firmware (OVMF or a physical machine's) | `7` |
   | Secure Boot state, keys or databases | `0,2` |

   These are the PCRs such a change normally leaves alone, not a guarantee: keep the recovery kit at hand.
   Do not combine two kinds of change in one go.

2. Reseal to the temporary set, on the keyd host:

   ```sh
   sudo systemctl stop tailvault-keyd
   sudo -u tailvault-keyd -g tss /usr/local/bin/tailvault keyd reseal --data /var/lib/tailvault-keyd --tpm-pcrs 0,2
   sudo systemctl start tailvault-keyd
   ```

3. Make the change and reboot (for OVMF: stop the VM fully and start it). Check that keyd is running.
4. Reseal to the full set: the same three commands with `--tpm-pcrs 0,2,4,7`. Reboot once more to prove it.

keyd reads the PCR set from the blob, so its service configuration does not change. Between steps 2 and 4
the seal is weaker, so keep that time short, and delete any VM snapshot or backup taken in between.

### When a bound PCR has already changed

A running keyd (and so the vault) keeps working until its next restart. After a restart keyd exits
at start with `tpm unseal KEK (PCR policy or authValue not satisfied)` (`TPM_RC_POLICY_FAIL`). Do
not restart the vault while keyd is down. Reverting the change restores the unseal; if that is
not possible, `keyd reseal` cannot help. Provision a new KEK and re-wrap the vault's master key under
it. If the vault is still unsealed you do not need the recovery kit for this; if it is sealed, you do.

1. On the keyd host, stop keyd and move the old blob aside:

   ```sh
   sudo systemctl stop tailvault-keyd
   sudo mv /var/lib/tailvault-keyd/kek.tpm.json /var/lib/tailvault-keyd/kek.tpm.json.old
   ```

2. Provision a new KEK and start keyd (the generated `kek.tpm.auth` stays in place and is reused):

   ```sh
   sudo -u tailvault-keyd -g tss /usr/local/bin/tailvault keyd init --data /var/lib/tailvault-keyd
   sudo systemctl start tailvault-keyd
   ```

3. If the vault is sealed, unseal it with the recovery kit (console, or `POST /v1/system/unseal`).
4. Have the running vault wrap its master key under the new KEK, as an operator with a fresh passkey step-up:

   ```sh
   tailvault rewrap-keyd --url https://vault.example.ts.net:8443 --cookie-file ~/.tailvault-cookie
   ```

   The vault checks that keyd returns the same key before it replaces the stored copy. The next restart
   unseals through keyd.

5. Take a fresh backup, restart the vault to prove it unseals by itself, then delete `kek.tpm.json.old`.

`tailvault keyd rotate --rewrap --db ... --kit-file -` does the re-wrap offline, with the server stopped.
keyd binds the wrapped key to the tailnet node that asks, so use it only where the command reaches keyd as the
same node as the vault (the sidecar layout). In tsnet mode the vault is its own node: use `rewrap-keyd`.

For a planned rotation while the old blob still unseals, see
[Key rotation](../docs/guide/operator.md#key-rotation-and-crypto-shredding) in the operator guide.

To lessen how often this happens, bind fewer PCRs (`--tpm-pcrs 7`, or `0,2,7`): firmware
updates normally leave PCR 7 alone. The cost is real: as section 3 describes, those sets do not stop a
same-authority alternate boot, so only do this together with an authValue kept off the disk, or
full-disk encryption. Do not drop the PCR policy to avoid a re-seal.

## 6. Reboot behaviour

`Restart=always`, `StartLimitIntervalSec=0` and `After=tailscaled.service` mean keyd keeps
retrying until the tailnet interface holds `KEYD_LISTEN` (it fails to bind and restarts every
5 s until then). The first start after a reboot can fail once, with an error such as `cannot read
this node's tailnet addresses from tailscaled ... is tailscaled up?`, until tailscaled has an
address; keyd then starts on a retry. With the TPM or credential backend no human input is required. Test:
`sudo reboot`, then `systemctl is-active tailvault-keyd` once tailscale is up.

## 7. Backups

Back up the VM (or at least `/var/lib/tailvault-keyd`) somewhere other than the vault host's backup
location, and store the offline recovery kit shown at vault init. What is lost without keyd
material is in [`docs/backup.md`](../docs/backup.md#keyd-material-and-what-is-lost-without-it). Any two of {data, keyd KEK, recovery kit} recover the vault.

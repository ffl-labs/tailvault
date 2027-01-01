# keyd: the key daemon

Tailvault encrypts every secret under a master key. The master key itself is
stored only in wrapped (encrypted) form, and the key that wraps it, the **KEK**
(key-encryption key), lives in a separate small process called **keyd**. The
vault server boots sealed and asks keyd to unwrap the master key. Because the
KEK never sits next to the vault database, a stolen database or backup is
useless without keyd.

How well that holds depends on how keyd protects the KEK **at rest**. There are
three ways to run it:

| Mode | KEK protected by | Use for |
|---|---|---|
| **TPM mode** | A TPM 2.0 chip (physical, firmware or virtual) | Production |
| **Software-sealed mode** | An age passphrase file on keyd's disk | Production only if you accept the trade-offs below |
| **Evaluation mode** (`--eval`) | Software seal, passphrase stored beside it | Trying Tailvault out. **Never production.** |

> **WARNING: software sealing is a security downgrade.**
> With a TPM, the KEK cannot be copied off the machine, even by someone who
> reads the whole disk or becomes root. With software sealing, the KEK is
> protected only by a passphrase, and that passphrase has to be available to
> keyd every time it boots, so an attacker who gets the KEK file *and* the
> passphrase has the KEK, offline, forever. Choose software sealing
> deliberately, and read the [threat model](#threat-model-comparison) first.
> Evaluation mode is weaker still and must never hold real secrets.

## Contents

- [Where keyd runs](#where-keyd-runs)
- [When keyd is down](#when-keyd-is-down)
- [TPM mode](#tpm-mode)
- [Software-sealed mode](#software-sealed-mode)
- [Threat-model comparison](#threat-model-comparison)
- [Evaluation mode](#evaluation-mode)
- [Checking which mode you are in](#checking-which-mode-you-are-in)
- [Re-sealing, rotating and re-wrapping](#re-sealing-rotating-and-re-wrapping)
- [Switching modes](#switching-modes)

## Where keyd runs

For production, run keyd on a **different machine from the vault server**,
typically a small VM or host that does nothing else, reachable only over your
Tailscale network. The two halves then fail independently: someone who takes
over the vault host still cannot read the KEK. The vault proves who it is to
keyd with its Tailscale identity (a tag and a capability grant, see the
tailnet policy in [`deploy/`](../deploy)), so keyd needs `tailscaled` running
beside it.

Evaluation mode is the one exception: it runs on the vault's own host and
trusts local callers. See [Evaluation mode](#evaluation-mode).

## When keyd is down

The vault needs keyd to **unseal**, not to keep running. Once unsealed, the master
key is in the vault's memory, and a keyd outage does not seal it:

- **A running vault keeps serving** until its next restart. Reads, brokered calls
  and approvals continue. The vault probes keyd every 30 seconds; while the probe
  fails, `GET /v1/system/status` shows `sealed: false`, `keyd_healthy: false`,
  `degraded: true` and the warning `keyd is unreachable; the vault keeps serving
  but will stay sealed if it restarts`. The console turns amber and lists the same
  warning. It recovers by itself, without a restart, when keyd answers again.
- **A restart while keyd is down leaves the vault sealed** (`seal_reason: keyd
  unreachable`) until keyd returns, when it unseals by itself, or until you paste
  the recovery kit ([operator guide, section 11](guide/operator.md#11-break-glass-with-the-recovery-kit)).
  Do not restart the vault during a keyd outage.
- **Some work fails meanwhile:** backups that go through keyd, audit checkpoints
  (`audit_witness` turns unhealthy) and key rotation.

**Stopping keyd is not an emergency stop.** Agents keep reading on a running
vault. To cut agents off, stop the vault and keep it stopped: if it starts while
keyd is up, it unseals by itself within seconds and serves agents again. Values
already released stay with the programs that received them either way.

Watch `degraded` and `keyd_healthy` in the status, not only `sealed`: an operator
who checks only `sealed` sees `false` throughout a keyd outage.

## TPM mode

TPM mode needs a **TPM 2.0 device that Linux exposes as `/dev/tpmrm0`** (the
kernel's resource-managed node). Any of these work:

- the TPM chip or firmware TPM (fTPM) built into a server, mini-PC or laptop;
- a virtual TPM presented to a VM by the hypervisor, for example the vTPM
  device in Proxmox VE, QEMU/KVM with `swtpm`, or the vTPM options in other
  hypervisors and cloud providers.

How it works: at `keyd init`, keyd generates a random 256-bit KEK and has the
TPM seal it under a storage key that is derived inside the TPM (an ECC SRK in
the owner hierarchy). The file `kek.tpm.json` in the data directory holds only
the TPM-wrapped blob. That blob can be loaded **only by the same TPM**, so
copying it to another machine gets an attacker nothing. Commands to the TPM
travel in an encrypted, authenticated session, so the KEK does not cross the
bus in the clear.

The seal also carries two conditions. Unsealing needs the **PCR values** the blob was sealed to
(`--tpm-pcrs`, default `0,2,4,7`: firmware, Secure Boot state and the boot manager), and an **authValue** read
from `kek.tpm.auth` in the data directory (mode `0400`; or from `--tpm-auth-file` /
`TAILVAULT_KEYD_TPM_AUTH_FILE`, for example a systemd credential). The authValue is never stored in the blob.
A firmware, Secure Boot or boot-manager change moves a bound PCR and keyd then cannot unseal; what does and
does not do that, and what to do, is in [`deploy/KEYD-INSTALL.md`](../deploy/KEYD-INSTALL.md#5b-re-sealing-the-tpm-kek-after-a-firmware-update).
A blob from an older release (version 1) has neither condition; `tailvault keyd reseal` upgrades it in place
(see [section 5a](../deploy/KEYD-INSTALL.md#5a-wrapped-key-format-and-upgrading-an-existing-keyd)).

Set up:

```sh
# On the keyd host. Confirm the TPM is visible:
ls -l /dev/tpmrm0

# Provision the KEK once (auto picks the TPM when /dev/tpmrm0 exists;
# --kek-backend tpm2 makes it explicit and fails rather than falling back):
tailvault keyd init --kek-backend tpm2 --data /var/lib/tailvault-keyd

# Run it, bound to the host's Tailscale address:
tailvault keyd --kek-backend tpm2 --listen 100.64.0.5:8443 --data /var/lib/tailvault-keyd
```

Use a pinned `--kek-backend tpm2` in production units so a missing TPM stops
keyd instead of silently downgrading it to software sealing.

Things to know:

- **The KEK is tied to the TPM.** If the TPM is cleared, replaced, or the VM
  is rebuilt with a new vTPM, the blob cannot be loaded and keyd cannot unseal
  the vault. Recover with the [recovery kit](backup-format.md) (printed once at
  `tailvault server --init`) and re-provision. For a virtual TPM, back up the
  vTPM state according to your hypervisor's documentation, or accept that the
  recovery kit is your path back.
- A hypervisor administrator can usually read a VM's vTPM state. A vTPM
  protects against disk theft and a compromised guest file system, not
  against a hostile hypervisor.
- Tests that need a real TPM are gated behind `TAILVAULT_E2E_TPM=1`.

## Software-sealed mode

Use this when the keyd host has no TPM 2.0: a plain VPS, a Raspberry Pi, a
container, an older machine.

How it works: at `keyd init`, keyd generates a random 256-bit KEK and encrypts
it with [age](https://age-encryption.org) using a **passphrase** (scrypt key
derivation). The result is `kek.age` in the data directory, mode `0400`. At
every start keyd needs the passphrase to decrypt it, read from
`--passphrase-file` (or the `TAILVAULT_KEYD_PASSPHRASE_FILE` variable), or from
standard input if neither is set. The KEK lives in keyd's memory only while it
runs.

```sh
# Choose a long random passphrase and store it where only keyd's service
# account can read it (for systemd, prefer a credential: LoadCredential=).
umask 077
head -c 32 /dev/urandom | base64 > /run/credentials/keyd/kek-pass

tailvault keyd init --kek-backend software \
  --passphrase-file /run/credentials/keyd/kek-pass \
  --data /var/lib/tailvault-keyd

tailvault keyd --kek-backend software \
  --passphrase-file /run/credentials/keyd/kek-pass \
  --listen 100.64.0.5:8443 --data /var/lib/tailvault-keyd
```

`--kek-backend software` is the explicit opt-in. (`age` is an accepted alias.
With the default `--kek-backend auto`, keyd falls back to software sealing when
`/dev/tpmrm0` is missing; it still works but is treated as the downgrade it is.)

**Startup warning.** Whenever keyd uses software sealing outside evaluation
mode it logs, on every start, a `WARN` line beginning
`keyd KEK is software-sealed (age passphrase file), not TPM-sealed`. The
vault's status then reports `keyd_seal: "software"` (see
[below](#checking-which-mode-you-are-in)). Treat the warning as a reminder, not
as noise to filter.

Practices that make software sealing meaningfully safer:

- **Keep the passphrase off the keyd disk.** Pass it in at boot from somewhere
  else: a secrets manager, a systemd credential in tmpfs, or typed on stdin by
  an operator. If it lives next to `kek.age`, the passphrase protects nothing
  against disk theft.
- Use a long random passphrase (32+ random bytes). scrypt slows guessing but
  does not save a short one.
- Keep keyd's host minimal, locked down, and reachable only over the tailnet.
- Store backups and the recovery kit away from the keyd host.

## Threat-model comparison

Rows show what each attacker obtains in each mode. "Vault database" means the
vault's SQLite file, which holds secrets encrypted under the master key, and
the master key wrapped under the KEK.

| Attacker has | TPM mode | Software-sealed mode | Evaluation mode |
|---|---|---|---|
| **Read access to the vault host's disk** (stolen disk, VM image, snapshot) | Encrypted vault database only. No KEK, no secrets. | Same: no KEK, no secrets. | Same, but see the keyd row: keyd is on this host. |
| **Read access to keyd's disk** (stolen disk, VM image, snapshot, hypervisor access) | Gets `kek.tpm.json`, which only the original TPM can open. **No KEK.** (Exception: someone who can also read a *virtual* TPM's state from the hypervisor.) | Gets `kek.age`. If the passphrase is not on that disk, they must guess it offline, and a strong random passphrase makes that infeasible. **If the passphrase is on the same disk or in the same backup, they get the KEK.** | Gets `kek.age` **and** `eval-passphrase` next to it. **They have the KEK.** |
| **A stolen backup of the vault** (database snapshot) | Encrypted. Useless without keyd; no KEK inside. | Same. | Same, with the caveat that the KEK is on the same host. |
| **A stolen backup of keyd's data directory** | Only the TPM-bound blob. No KEK. | `kek.age`, plus the passphrase if it was in the directory or the same backup. | Everything needed to rebuild the KEK. |
| **Root on the vault host** | Cannot read the KEK. Can make the vault unwrap its master key while the vault is unsealed (it is authorised), so they can read what the running vault can read. | Same. | Same, plus trivially reads the KEK from the same host. |
| **Root on the keyd host while keyd is running** | Cannot extract the KEK from the TPM, but can ask the TPM to unseal it, or read it from keyd's process memory. Assume compromise for as long as access lasts. | Can read the KEK from keyd's process memory, and read the passphrase if it is on disk or in the environment. Assume compromise. | Same. |
| **Root on the keyd host while keyd is stopped (powered off)** | Cannot read the KEK. Can still reach the TPM, so can start keyd and unseal if the vault authorises them. | Gets `kek.age`. Gets the KEK too if the passphrase is on the host. | Gets the KEK. |
| **Offline copy of `kek.*` taken once, long ago** | Worthless on any other machine. | Remains valid forever (until you rotate the KEK). Cracking can run for years offline. | Remains valid forever. |

What the TPM protects that software sealing does not:

1. **Non-exportable key material.** The TPM-wrapped blob can be unsealed only
   inside that specific TPM. A copied blob is useless. A copied `kek.age` plus
   its passphrase works on any computer.
2. **No passphrase to steal.** TPM mode needs no secret to boot unattended.
   Software sealing forces a choice: store the passphrase on the host (weak) or
   supply it by hand or from another system at every boot (secure but less
   convenient).
3. **Offline guessing resistance.** A TPM-bound blob cannot be brute-forced
   off the machine. A passphrase file can, limited only by passphrase strength
   and scrypt cost.
4. **Backups and image theft are safe by construction.** Cloning the keyd VM
   or restoring its backup elsewhere does not clone the KEK. Software sealing
   makes the KEK portable, which is both its convenience and its weakness.

What neither mode protects against: a compromised running keyd host (or
vault host) while the vault is unsealed, an operator who approves a malicious
request, and loss of both the KEK and the recovery kit (the data is then
unrecoverable by design).

## Evaluation mode

Evaluation mode lets you try Tailvault on one machine in a few minutes, with no
TPM, no second host and no tailnet grant for keyd. It trades the security
properties above for convenience. The vault server itself still needs
`tailscaled` on the same machine (Tailscale is how it gets its HTTPS name and
identifies people), so [set that up](../README.md) first.

> **WARNING: evaluation mode is NOT for production.**
> Any process on the machine is trusted as the vault. The KEK's passphrase is
> generated and stored beside the encrypted KEK, so anyone who can read the
> disk can decrypt the vault. Do not put real secrets in an instance started
> this way. To move to production, start a new vault in TPM or software-sealed
> mode and re-import. Do not promote an evaluation instance in place.

It requires explicit opt-in, by flag only. There is no environment variable and
no config default that turns it on.

```sh
# Terminal 1: keyd on loopback, evaluation mode. The first start creates the
# KEK and a random passphrase file under --data.
tailvault keyd --eval --data ./eval-keyd

# Terminal 2: vault server, pointed at it. --insecure-keyd skips the tailnet
# tag check that production uses; it is acceptable here only because keyd is
# loopback-only. Run once with --init to create the master key and recovery
# kit, then again without --init to serve.
tailvault server --keyd-url http://127.0.0.1:8443 --insecure-keyd --init
tailvault server --keyd-url http://127.0.0.1:8443 --insecure-keyd
```

What `--eval` does and enforces:

- **Software seal, always.** It never uses the TPM even if one is present, and
  it refuses to run with `--kek-backend tpm2`.
- **Loopback only.** `--listen` defaults to `127.0.0.1:8443`, and any other
  address is rejected at startup. keyd answers only callers on the loopback
  interface and treats them as the vault. No tailnet identity is checked.
- **Self-provisioning.** If there is no KEK, it creates one. If you give no
  `--passphrase-file`, it generates a random passphrase in
  `<data>/eval-passphrase` (mode `0400`).
- **A loud banner on every start.** keyd logs a multi-line `WARN` block, one
  log record per line, reading `TAILVAULT KEYD: EVALUATION MODE - NOT FOR
  PRODUCTION`, every time it starts, not just the first.
- **Visible everywhere.** keyd's `/v1/health` reports `"mode":"evaluation"`;
  the vault's `/v1/system/status` reports `"keyd_mode":"evaluation"`; the web
  console shows an alert on the Pulse page and in Settings, "keyd status".
  `tailvault keyd init --eval` also prints a reminder.

## Checking which mode you are in

| Where | What to look for |
|---|---|
| keyd startup log | `seal=tpm2` or `seal=software` and `mode=production` or `mode=evaluation` on the `keyd listening` line. A software seal outside evaluation logs the `software-sealed` warning. Evaluation mode logs the banner. |
| keyd `GET /v1/health` | `{"ok":true,"seal":"software","mode":"evaluation"}`. (Requires the caller's tailnet identity, like every keyd endpoint.) |
| Vault `GET /v1/system/status` | `keyd_seal` (`tpm2` or `software`) and `keyd_mode` (`production` or `evaluation`). Both are absent until the vault has contacted keyd once. |
| Web console | Settings, "keyd status": "KEK seal" badge; an "EVALUATION MODE" alert in evaluation mode (also on the Pulse page). |

An older keyd that does not report these fields leaves them absent; treat
absent as unknown, not as TPM.

## Re-sealing, rotating and re-wrapping

Three commands change how or under what the KEK is held. Steps are in
[`deploy/KEYD-INSTALL.md`](../deploy/KEYD-INSTALL.md).

| Command | What it does | KEK changes? |
|---|---|---|
| `tailvault keyd reseal` | Seals the same KEK again under the current PCR policy and authValue. Stop keyd first. It has to unseal first, so it works only while the PCRs still match | no |
| `tailvault keyd rotate` | On the keyd host: makes a new KEK current and keeps the old one as retired (`.prev`), so wraps made under it still open. Then re-wrap the master key: `rewrap-keyd` with the server running, or in the sidecar layout `keyd rotate --rewrap` on the vault host with it stopped, and `keyd rotate --drop-retired` deletes the retired KEK once fresh backups exist | yes |
| `tailvault rewrap-keyd` | After a KEK change, or a restore onto a different node and a recovery-kit unseal: wraps the master key for the current node through keyd, so the next restart unseals by itself (`POST /v1/system/keyd-rewrap`, needs a fresh passkey step-up) | no |

## Switching modes

The KEK is bound to its sealing method, so you cannot convert a keyd in place.
To move from software sealing to a TPM, set up a new keyd with a new KEK and
restore the vault into it from a backup using the recovery kit (see
[`backup-format.md`](backup-format.md)). Do not delete `kek.*` files from a
keyd that still holds the only copy of your KEK: the vault would be
unrecoverable without the recovery kit.

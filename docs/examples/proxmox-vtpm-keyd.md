# Example: keyd in a Proxmox VM with a vTPM

One way to give keyd a hardware-style root of trust without dedicated hardware: a small VM with a
virtual TPM 2.0 on a hypervisor node that is **different from** the one running the vault. The
vTPM state lives with the VM, so this is weaker than a physical TPM against someone who owns the
hypervisor, but stronger than a passphrase file on the same disk. Compare the options in
[docs/deploy.md](../deploy.md#tpm-or-software-sealing); the full keyd procedure is
[deploy/KEYD-INSTALL.md](../../deploy/KEYD-INSTALL.md) and this page only adds the Proxmox part.

Any hypervisor with a TPM 2.0 passthrough or emulation works the same way from the guest's side:
the guest only needs `/dev/tpmrm0`.

## 1. Create the VM (Proxmox VE)

1. Create a small Debian 12/13 VM (1 vCPU, 512 MB to 1 GB RAM, 8 GB disk is plenty) on a node other than
   the one that hosts the vault. Use **OVMF (UEFI)** and the **q35** machine type, and enable
   Secure Boot (PCR 7 only means something with it on).
2. Add a **TPM State** disk, version **v2.0**, on storage that is backed up with the VM
   (see [proxmox-pbs-backup.md](proxmox-pbs-backup.md) for what a VM backup of a vTPM VM contains).
3. Boot and confirm `ls /dev/tpmrm0`.

## 2. Install keyd

Follow [deploy/KEYD-INSTALL.md](../../deploy/KEYD-INSTALL.md) (or the condensed
[deploy/systemd/README.md](../../deploy/systemd/README.md)) with the TPM backend:
`tailvault keyd init` seals the KEK to the vTPM under a PCR policy and an authValue, and the stock
`tailvault-keyd.service` unseals it at every boot without a human.

## 3. What a vTPM does and does not protect

- It stops someone who copies the disk and boots it somewhere else without the vTPM state.
- The vTPM state disk is part of the VM, so a **VM backup carries the vTPM state with the sealed blob**.
  Treat VM backups of this guest as secret material, keep them on storage other than the vault host's, and
  prefer a **new KEK** (`keyd rotate`) over `keyd reseal` when an old copy might have been exposed
  (the residual described in KEYD-INSTALL.md section 5a).
- Anyone who administers the hypervisor can read the vTPM state and snapshot the running guest. If that
  is inside your threat model, use a physical TPM host.
- A firmware or Secure Boot key change moves a bound PCR; plan for the re-seal in KEYD-INSTALL.md section 5b
  and keep the offline recovery kit at hand before updating OVMF.

## 4. Reboot test

`sudo reboot` the VM; `systemctl is-active tailvault-keyd` once Tailscale is up. Reboot the hypervisor node and
confirm both come back with the vault unsealed and no human input.

## No Proxmox at hand: emulation for tests

`deploy/node-b-emulation/` builds a software-TPM stand-in for this VM on any Linux host (swtpm plus a bridge
and a network namespace); it exists for the project's own acceptance runs, see its README.

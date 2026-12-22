// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package sshca is the Tailvault SSH certificate authority (slice S11).
//
// The CA is an Ed25519 key stored as a secret of kind ssh_ca. The secret value
// is the CA private key as an unencrypted OpenSSH PEM block, sealed by the
// Keyring like every other secret. Provider implements contract.LeaseProvider
// for mode ssh_cert: it signs the agent's ephemeral public key with
//
//   - the principals listed in the lease spec (never request-supplied),
//   - a validity of at most MaxTTL (10 minutes),
//   - the critical option source-address = the caller's tailnet IP, and
//   - the critical option force-command, when one is configured.
//
// force-command comes only from Options.ForceCommand (provider-wide).
// LeaseSpec.Role is dynamic-only in the contract, so a non-empty Role is
// rejected for ssh_cert. If ForceCommand is empty the certificate has no
// force-command; operators who want the restriction must set one.
//
// # TrustedUserCAKeys
//
// Publish the CA public key (Provider.CAPublicKey, `tailvault ssh-ca pub`, or
// the system key ssh_ca_pub) to every host, then point sshd at it:
//
//	# /etc/ssh/tailvault_user_ca.pub   <- the single authorized_keys-format line
//	# /etc/ssh/sshd_config
//	TrustedUserCAKeys /etc/ssh/tailvault_user_ca.pub
//	# optional: pin which principals may log in as which account
//	AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
//
// Then `systemctl reload sshd`. The agent logs in with
// `ssh -i id_ed25519 -o CertificateFile=id_ed25519-cert.pub deploy@host`.
//
// # Real-sshd check
//
// TestRealSSHD runs this automatically against /usr/sbin/sshd (non-root, on
// 127.0.0.1) and skips only when sshd or ssh is missing. By hand:
//
//	ssh-keygen -t ed25519 -N '' -f /tmp/k                  # ephemeral agent key
//	tailvault run --lease ssh-prod -- ssh deploy@host true # or --reveal the cert
//	ssh-keygen -L -f /tmp/k-cert.pub                       # shows principals, validity, source-address
//	# within 10m: login succeeds; after expiry: "Permission denied (publickey)";
//	# with a principal not in the cert: denied.
//
// Revocation: SSH certificates cannot be recalled once issued. Revoke is a
// no-op; the short TTL is the control. Use RevokedKeys/KRL on hosts for
// emergencies.
package sshca

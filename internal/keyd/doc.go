// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package keyd implements the Tailvault key daemon (SPEC §3, §12): a tiny
// service that holds the KEK, wraps/unwraps the master key for the vault
// server, and witnesses audit checkpoints. It has no database.
//
// At rest the KEK is either sealed to the TPM2 (TPMStore) or kept in a 0400
// file encrypted with an age passphrase (AgeFileStore). Every request is gated
// by Tailscale WhoIs: the peer must carry tag:tailvault and a
// tailvault.local/cap/keyd grant; unwrap additionally needs {"unwrap":true}
// and is rate limited to 10 calls/min per node.
//
// The Client type is the server-side contract.KeyService implementation.
package keyd

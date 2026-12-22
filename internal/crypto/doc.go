// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package crypto is Tailvault's crypto core (SPEC §3): the in-memory MK
// Keyring (per-version DEK envelopes, AES-256-GCM), HKDF-SHA256 subkey
// derivation, age X25519 recovery wrap/unwrap with the recovery kit, and
// memory hygiene helpers (mlock, zeroing).
package crypto

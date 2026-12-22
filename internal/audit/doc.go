// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package audit implements the append-only, hash-chained audit log (SPEC §9).
//
// Chain: hash = SHA-256(prev_hash ‖ canonical_json(event)). The canonical form
// (see canonical) covers every field except prev_hash and hash, with the
// timestamp as UTC Unix nanoseconds and Meta passed through a JSON round trip
// at Append time so the bytes hashed equal what the store later returns.
//
// Checkpoints: every CheckpointEvery events or CheckpointInterval, whichever
// comes first, the log signs (seq, head hash, created_at) with an Ed25519 key
// derived from MK via HKDF (contract.AuditKeyLabel), stores it and pushes it to
// keyd as an external witness. Verify recomputes the chain and also checks
// every stored checkpoint in range, so truncating or rewriting the tail is
// caught even when the attacker recomputes hashes.
package audit

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package backup is Tailvault's disaster-recovery slice (SPEC §14).
//
// A snapshot is a SQLite VACUUM INTO copy of the vault database, encrypted
// (AES-256-GCM, chunked) under a key derived from the master key (HKDF label
// BackupKeyLabel) and shipped to a Target (directory, S3-compatible, restic; see docs/backup.md).
// The file header carries the two *wrapped* copies of MK (keyd and recovery
// kit), so a snapshot is self-describing: any two of {snapshot, keyd, kit}
// recover the vault — (snapshot+keyd) or (snapshot+kit).
package backup

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build !windows

package crypto

import "golang.org/x/sys/unix"

// lockMem best-effort pins b in RAM (no swap). Failure (RLIMIT_MEMLOCK,
// unsupported OS) is non-fatal; it reports whether the lock took effect.
func lockMem(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	return unix.Mlock(b) == nil
}

func unlockMem(b []byte) {
	if len(b) > 0 {
		_ = unix.Munlock(b)
	}
}

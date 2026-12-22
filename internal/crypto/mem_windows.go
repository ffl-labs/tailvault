// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build windows

package crypto

// lockMem is a no-op on Windows (no mlock); it reports that nothing was locked.
func lockMem([]byte) bool { return false }

func unlockMem([]byte) {}

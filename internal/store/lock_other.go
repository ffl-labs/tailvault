// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build !unix

package store

// flock is a no-op where advisory file locks are unavailable: the "stop the
// server first" rule for key rotation is then documentation only.
func flock(fd uintptr, exclusive bool) (busy bool, err error) { return false, nil }

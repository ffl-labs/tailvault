// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package hardening applies process-level protections for processes that
// hold key material (the vault server and keyd), CRYPTO-7: no core dumps and
// no same-uid ptrace/memory reads of the process.
package hardening

// Apply sets PR_SET_DUMPABLE=0 and RLIMIT_CORE=0 on Linux (see
// hardening_linux.go); on other platforms it does nothing. It returns the
// protections that could not be applied, joined into one error; callers log
// it and carry on, because refusing to start would turn a missing
// capability into an outage.
func Apply() error { return apply() }

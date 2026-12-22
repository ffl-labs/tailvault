// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build linux

package hardening

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

func apply() error {
	var errs []error
	// Not dumpable: no core file, /proc/<pid>/mem and ptrace by a same-uid
	// process are refused.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		errs = append(errs, fmt.Errorf("prctl(PR_SET_DUMPABLE,0): %w", err))
	}
	// Belt and braces: even if something re-enables dumpable, no core file.
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		errs = append(errs, fmt.Errorf("setrlimit(RLIMIT_CORE,0): %w", err))
	}
	return errors.Join(errs...)
}

// State reports the live values, for tests: dumpable flag and RLIMIT_CORE
// soft/hard limits.
func State() (dumpable int, coreCur, coreMax uint64, err error) {
	d, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return 0, 0, 0, err
	}
	var r unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &r); err != nil {
		return 0, 0, 0, err
	}
	return d, r.Cur, r.Max, nil
}

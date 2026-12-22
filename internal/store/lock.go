// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"context"
	"fmt"
	"os"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Process guard (CRYPTO-5). Every open Store holds a SHARED advisory lock on
// <db>.lock for its lifetime; the key-rotation commands take it EXCLUSIVELY
// (OpenExclusive) and are refused with a typed conflict while any server or
// other tailvault process has the database open. A running server would keep
// sealing envelopes under the old master key and signing checkpoints with the
// old audit key, which a rotation would then orphan. The kernel drops the
// lock when the process dies, so a crashed server never blocks rotation.

// LockPath is the advisory lock file of the database at dbPath.
func LockPath(dbPath string) string { return dbPath + ".lock" }

// errInUse is the typed refusal returned when the lock is held elsewhere.
func errInUse(path string) error {
	return contract.NewProblem(contract.CodeConflict,
		fmt.Sprintf("the vault database %s is open in another process (a running server?): stop it before rotating keys or regenerating the recovery kit", path))
}

// acquireLock opens <abs>.lock and locks it. For shared locks any failure to
// create the lock file (read-only directory) is ignored: the guard is best
// effort for ordinary opens and mandatory only for OpenExclusive.
func acquireLock(abs string, exclusive bool) (*os.File, error) {
	f, err := os.OpenFile(LockPath(abs), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		if exclusive {
			return nil, fmt.Errorf("store: create lock file: %w", err)
		}
		return nil, nil
	}
	busy, err := flock(f.Fd(), exclusive)
	if err != nil {
		_ = f.Close()
		if exclusive {
			return nil, fmt.Errorf("store: lock %s: %w", LockPath(abs), err)
		}
		return nil, nil
	}
	if busy {
		_ = f.Close()
		return nil, errInUse(abs)
	}
	return f, nil
}

// OpenExclusive is Open for commands that must be the only user of the
// database (MK rotation, recovery regenerate, keyd rotate --rewrap). It
// fails with a conflict Problem (not retryable) while another process holds
// the database open.
func OpenExclusive(ctx context.Context, path string) (*Store, error) {
	abs, err := checkPath(path)
	if err != nil {
		return nil, err
	}
	lk, err := acquireLock(abs, true)
	if err != nil {
		return nil, err
	}
	return open(ctx, path, lk)
}

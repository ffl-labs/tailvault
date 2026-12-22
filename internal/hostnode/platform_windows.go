// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build windows

package hostnode

import (
	"errors"
	"io/fs"
	"os/exec"
	"time"
)

// The private userspace node is supported on Unix hosts only.

const noFollow = 0

var errUnsupported = errors.New("the managed private node is not supported on this OS; use a host that can run tailscaled with a unix socket")

func ownedByCurrentUser(fs.FileInfo) bool { return true }

type fileLock struct{}

func lockFile(string, time.Duration, func(time.Duration)) (*fileLock, error) {
	return nil, errUnsupported
}
func (l *fileLock) unlock() {}
func detach(*exec.Cmd)      {}
func signalTerm(int) error  { return errUnsupported }
func signalKill(int) error  { return errUnsupported }
func processAlive(int) bool { return false }

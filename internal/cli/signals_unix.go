// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build !windows

package cli

import (
	"os"
	"syscall"
)

// ExecProcess is execve(2); main wires it into Env.Exec for the real binary.
var ExecProcess = syscall.Exec

// forwardedSignals are relayed to the `run` child. USR1/USR2 matter for a
// supervised child: systemd ExecReload=kill -USR1 $MAINPID targets tailvault,
// and must reach the child instead of terminating the wrapper.
var forwardedSignals = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2}

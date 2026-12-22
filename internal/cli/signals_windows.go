// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build windows

package cli

import (
	"os"
	"syscall"
)

// ExecProcess is unavailable on Windows: run spawns the child and waits.
var ExecProcess func(path string, argv, env []string) error

var forwardedSignals = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP}

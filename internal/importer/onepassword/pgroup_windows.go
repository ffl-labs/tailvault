// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build windows

package onepassword

import "os/exec"

// ownProcessGroup is a no-op on Windows: exec's default cancel kills the process.
func ownProcessGroup(*exec.Cmd) {}

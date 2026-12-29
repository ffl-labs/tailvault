// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build windows

package cli_test

import "testing"

func signalSelfUSR1(t *testing.T) {
	t.Helper()
	t.Skip("SIGUSR1 does not exist on windows")
}

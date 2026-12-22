// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build linux

package hardening

import "testing"

func TestApplyDisablesDumpsAndCore(t *testing.T) {
	if err := Apply(); err != nil {
		t.Fatal(err)
	}
	d, cur, max, err := State()
	if err != nil {
		t.Fatal(err)
	}
	if d != 0 || cur != 0 || max != 0 {
		t.Fatalf("dumpable=%d RLIMIT_CORE=%d/%d, want 0/0/0", d, cur, max)
	}
}

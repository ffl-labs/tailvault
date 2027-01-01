// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package unseal

import (
	"strings"
	"testing"
)

// An unsealed vault whose keyd is unreachable is degraded and says why.
func TestStatusDegradedWhenKeydUnhealthyAndUnsealed(t *testing.T) {
	m := New(Config{Log: nolog})
	m.setUnsealed()
	m.setKeyd(false)
	st := m.Status()
	if !st.Degraded || st.KeydHealthy {
		t.Fatalf("unsealed + keyd unhealthy must be degraded: %+v", st)
	}
	if !strings.Contains(strings.Join(st.Warnings, "|"), "keyd is unreachable; the vault keeps serving but will stay sealed if it restarts") {
		t.Fatalf("warnings: %v", st.Warnings)
	}
	m.setKeyd(true)
	if st := m.Status(); st.Degraded {
		t.Fatalf("healthy keyd must not be degraded: %+v", st)
	}
}

// A sealed vault is reported as sealed, not degraded, even with keyd down.
func TestStatusSealedIsNotDegradedByKeyd(t *testing.T) {
	m := New(Config{Log: nolog})
	m.setKeyd(false)
	st := m.Status()
	if !st.Sealed || st.Degraded || len(st.Warnings) != 0 {
		t.Fatalf("sealed vault must not read degraded: %+v", st)
	}
}

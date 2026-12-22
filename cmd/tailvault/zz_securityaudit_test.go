// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Security-audit regression test (docs/security/findings-crypto-storage.md).
// CRYPTO-5 is fixed: `rotate mk` and `keyd rotate` are implemented. It runs
// untagged.
package main

import (
	"bytes"
	"strings"
	"testing"
)

// CRYPTO-5: SPEC §3 promises `rotate mk` (re-wrap all DEKs) and
// `keyd rotate` (re-wrap MK under a new KEK). Both commands are registered
// with no implementation, so there is no way to recover from MK or KEK
// exposure short of rebuilding the vault.
func TestSecurityAudit_CRYPTO5_KeyRotationCommandsUnimplemented(t *testing.T) {
	for _, args := range [][]string{{"rotate", "mk"}, {"keyd", "rotate"}} {
		var out, errb bytes.Buffer
		code := Main(args, &out, &errb)
		if strings.Contains(errb.String(), "not implemented") {
			t.Errorf("CRYPTO-5: `tailvault %s` exit=%d: %s", strings.Join(args, " "), code, strings.TrimSpace(errb.String()))
		}
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer_test

import (
	"testing"

	"github.com/ffl-labs/tailvault/internal/importer"
)

// Out-of-range \U escapes must stay literal (no integer overflow on narrowing).
func TestTFVarsUnicodeEscapeBounds(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"ok":        {`k = "a\u00e9"`, "aé"},
		"max-rune":  {`k = "\U0010FFFF"`, "\U0010FFFF"},
		"too-big":   {`k = "\UFFFFFFFF"`, `\UFFFFFFFF`},
		"over-31":   {`k = "\U80000000"`, `\U80000000`},
		"surrogate": {`k = "\uD800"`, `\uD800`},
	} {
		ps, err := importer.ParseTFVars([]byte(tc.in + "\n"))
		if err != nil || len(ps) != 1 || ps[0].Value != tc.want {
			t.Fatalf("%s: got %+v err=%v want %q", name, ps, err, tc.want)
		}
	}
}

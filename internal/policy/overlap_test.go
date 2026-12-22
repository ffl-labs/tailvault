// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import "testing"

func TestGlobsOverlap(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"ci/**", "ci/**", true},
		{"ci/**", "ci/deploy/*", true},
		{"ci/*", "ci/**", true},
		{"**", "agents/me/x", true},
		{"ci/*", "ci/a/b", false},
		{"ci/**", "agents/**", false},
		{"agents/a/**", "agents/b/**", false},
		{"agents/*/tok", "agents/me/*", true},
		{"agents/*/tok", "agents/me/key", false},
		{"v*/x", "v1/x", true}, // partial wildcards are treated as overlapping
		{"ci/a", "ci/b", false},
		{"ci/**/x", "ci/y/z/x", true},
	} {
		a, err := CompileGlob("/" + tc.a)
		if err != nil {
			t.Fatal(err)
		}
		b, err := CompileGlob("/" + tc.b)
		if err != nil {
			t.Fatal(err)
		}
		if got := globsOverlap(a, b); got != tc.want || globsOverlap(b, a) != tc.want {
			t.Errorf("globsOverlap(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

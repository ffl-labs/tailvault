// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

import (
	"testing"

	"github.com/ffl-labs/tailvault/internal/policy"
)

func TestGlobStarVsDoubleStar(t *testing.T) {
	cases := []struct {
		pat, path string
		want      bool
	}{
		// "*" is exactly one segment.
		{"/a/*", "/a/b", true},
		{"/a/*", "/a", false},
		{"/a/*", "/a/b/c", false},
		{"/a/*/c", "/a/b/c", true},
		{"/a/*/c", "/a/c", false},
		{"/a/*/c", "/a/b/x/c", false},
		{"/*", "/a", true},
		{"/*", "/", false},
		{"/*/*", "/a/b", true},
		{"/*/*", "/a", false},
		// "**" is zero or more segments.
		{"/a/**", "/a", true},
		{"/a/**", "/a/b", true},
		{"/a/**", "/a/b/c/d", true},
		{"/a/**", "/b", false},
		{"/a/**", "/ab", false},
		{"/**", "/", true},
		{"/**", "/a", true},
		{"/**", "/a/b/c", true},
		{"/a/**/c", "/a/c", true},
		{"/a/**/c", "/a/b/c", true},
		{"/a/**/c", "/a/b/b/c", true},
		{"/a/**/c", "/a/b/b/d", false},
		{"/a/**/c/**", "/a/x/c/y/z", true},
		{"/a/**/**", "/a", true},
		{"/**/c", "/c", true},
		{"/**/c", "/x/y/c", true},
		{"/**/c", "/x/y/cc", false},
		{"/a/*/**", "/a/b", true},
		{"/a/*/**", "/a", false},
		{"/a/**/*", "/a", false},
		{"/a/**/*", "/a/b", true},
		// "*" inside a segment never crosses "/".
		{"/a/v*", "/a/v1", true},
		{"/a/v*", "/a/v", true},
		{"/a/v*", "/a/x1", false},
		{"/a/v*", "/a/v1/2", false},
		{"/a/*x", "/a/abx", true},
		{"/a/*x", "/a/abxc", false},
		{"/a/a*b*c", "/a/aXbYc", true},
		{"/a/a*b*c", "/a/abc", true},
		{"/a/a*b*c", "/a/acb", false},
		{"/a/*-*", "/a/x-y", true},
		{"/a/*-*", "/a/xy", false},
		// literals are exact and case-sensitive.
		{"/user", "/user", true},
		{"/user", "/User", false},
		{"/user", "/user/", false},
		{"/user", "/users", false},
		{"/", "/", true},
		{"/", "/a", false},
		{"/v1/models/gpt-4:generate", "/v1/models/gpt-4:generate", true},
		// ambiguous paths never match, even "/**".
		{"/**", "/a//b", false},
		{"/**", "/a/", false},
		{"/**", "//", false},
		{"/**", "", false},
		{"/**", "a", false},
	}
	for _, tc := range cases {
		g, err := policy.CompileGlob(tc.pat)
		if err != nil {
			t.Fatalf("%q: %v", tc.pat, err)
		}
		if got := g.Match(tc.path); got != tc.want {
			t.Errorf("%q ~ %q = %v, want %v", tc.pat, tc.path, got, tc.want)
		}
	}
}

func TestGlobMatchIsLinearOnPathologicalInput(t *testing.T) {
	g, err := policy.CompileGlob("/**/a/**/a/**/a/**/a/**/b")
	if err != nil {
		t.Fatal(err)
	}
	path := ""
	for range 400 {
		path += "/a"
	}
	if g.Match(path) { // no trailing b
		t.Fatal("must not match")
	}
}

func TestGlobCompileErrors(t *testing.T) {
	for _, p := range []string{"", "a", "a/b", "/a//b", "/a/", "/a/***", "/a/**b", "/a/b**", "/a/./b", "/a/../b", "/a/?x", "/a/[x]", "/a/{x}", `/a\b`, "/a b", "/a\x00", "/a\tb"} {
		if _, err := policy.CompileGlob(p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestPathSafe(t *testing.T) {
	safe := []string{"/", "/a", "/a/b", "/a%2Fb", "/a%20b", "/a.b", "/a..b", "/...", "/.hidden", "/%E6%97%A5", "/a%2e", "/日本"}
	unsafe := []string{"", "a", "/a/..", "/a/../b", "/./a", "/a/.", "/%2e%2e", "/%2E%2e/", "/a/%2e", "/%252e%252e", "/%25252e%25252e",
		"/a%2f..%2fb", "/a%5c..%5cb", "/a/..%5c", "/%zz", "/a%00", "/a\x00", "/a\nb", "/%2525252e%2525252e"}
	for _, p := range safe {
		if !policy.PathSafe(p) {
			t.Errorf("%q should be safe", p)
		}
	}
	for _, p := range unsafe {
		if policy.PathSafe(p) {
			t.Errorf("%q should be unsafe", p)
		}
	}
	big := make([]byte, 9000)
	for i := range big {
		big[i] = 'a'
	}
	if policy.PathSafe("/" + string(big)) {
		t.Error("over-long path accepted")
	}
}

func FuzzGlobMatch(f *testing.F) {
	f.Add("/a/**/c", "/a/b/c")
	f.Add("/*/x*", "/q/xy")
	f.Fuzz(func(t *testing.T, pat, path string) {
		g, err := policy.CompileGlob(pat)
		if err != nil {
			return
		}
		g.Match(path) // must not panic or hang
		policy.PathSafe(path)
	})
}

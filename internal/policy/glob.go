// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"fmt"
	"net/url"
	"strings"
)

// maxPathLen bounds the path Decide will look at; longer paths are denied.
const maxPathLen = 8192

// Glob is a compiled path pattern. "*" matches exactly one non-empty path
// segment (or, inside a segment such as "v*", any run of characters other than
// "/"). "**" must be a whole segment and matches zero or more segments. All
// other characters are literal and matching is case-sensitive.
type Glob struct {
	src  string
	segs []globSeg
}

type globSeg struct {
	dstar bool
	lit   string // may contain '*'
}

// String returns the source pattern.
func (g *Glob) String() string { return g.src }

// CompileGlob compiles a path pattern such as "/repos/acme/*/pulls/**".
func CompileGlob(p string) (*Glob, error) {
	if p == "" || p[0] != '/' {
		return nil, fmt.Errorf("path pattern %q must start with \"/\"", p)
	}
	if len(p) > 1024 {
		return nil, fmt.Errorf("path pattern too long (max 1024 bytes)")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || r == ' ' || strings.ContainsRune("?[]\\{}", r) {
			return nil, fmt.Errorf("path pattern %q contains unsupported character %q (only * and ** are wildcards)", p, r)
		}
	}
	g := &Glob{src: p}
	if p == "/" {
		return g, nil
	}
	for _, s := range strings.Split(p[1:], "/") {
		switch {
		case s == "":
			return nil, fmt.Errorf("path pattern %q has an empty segment (\"//\" or trailing \"/\")", p)
		case s == "." || s == "..":
			return nil, fmt.Errorf("path pattern %q contains a %q segment", p, s)
		case s == "**":
			g.segs = append(g.segs, globSeg{dstar: true})
		case strings.Contains(s, "**"):
			return nil, fmt.Errorf("path pattern %q: \"**\" must be a whole segment", p)
		default:
			g.segs = append(g.segs, globSeg{lit: s})
		}
	}
	return g, nil
}

// Match reports whether path matches the pattern. It does not apply the
// traversal guard (see PathSafe); Decide does.
func (g *Glob) Match(path string) bool {
	if path == "/" {
		for _, s := range g.segs {
			if !s.dstar {
				return false
			}
		}
		return true
	}
	if path == "" || path[0] != '/' {
		return false
	}
	parts := strings.Split(path[1:], "/")
	for _, s := range parts {
		if s == "" {
			return false // "//" or trailing slash: ambiguous, never matches
		}
	}
	n, m := len(g.segs), len(parts)
	// dp[i][j]: g.segs[i:] matches parts[j:]
	dp := make([][]bool, n+1)
	for i := range dp {
		dp[i] = make([]bool, m+1)
	}
	dp[n][m] = true
	for i := n - 1; i >= 0; i-- {
		for j := m; j >= 0; j-- {
			if g.segs[i].dstar {
				dp[i][j] = dp[i+1][j] || (j < m && dp[i][j+1])
			} else if j < m {
				dp[i][j] = segMatch(g.segs[i].lit, parts[j]) && dp[i+1][j+1]
			}
		}
	}
	return dp[0][0]
}

// segMatch matches one segment pattern (with '*' wildcards) against s.
func segMatch(pat, s string) bool {
	if !strings.Contains(pat, "*") {
		return pat == s
	}
	if pat == "*" {
		return s != ""
	}
	// Iterative wildcard match with backtracking to the last star.
	p, i := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		switch {
		case p < len(pat) && pat[p] == '*':
			star, mark = p, i
			p++
		case p < len(pat) && pat[p] == s[i]:
			p++
			i++
		case star >= 0:
			p = star + 1
			mark++
			i = mark
		default:
			return false
		}
	}
	for p < len(pat) && pat[p] == '*' {
		p++
	}
	return p == len(pat)
}

// PathSafe reports whether an upstream path is acceptable for matching: it
// starts with "/", is bounded, has no control characters, and (after up to
// three rounds of percent-decoding) contains no "." or ".." segment split on
// "/" or "\". This stops "/repos/acme/%2e%2e/other" style escapes from
// matching an allow rule that the upstream would resolve elsewhere.
func PathSafe(path string) bool {
	if path == "" || path[0] != '/' || len(path) > maxPathLen {
		return false
	}
	cur := path
	for range 4 {
		for _, r := range cur {
			if r < 0x20 || r == 0x7f {
				return false
			}
		}
		for seg := range strings.FieldsFuncSeq(cur, func(r rune) bool { return r == '/' || r == '\\' }) {
			if seg == "." || seg == ".." {
				return false
			}
		}
		next, err := url.PathUnescape(cur)
		if err != nil {
			return false
		}
		if next == cur {
			return true
		}
		cur = next
	}
	return false // still changing after 4 decodes: pathological nesting
}

// CanonicalPath normalises an upstream path per RFC 3986 section 6.2.2 so globs
// are matched against the form an upstream would see: percent-escapes of
// unreserved characters (A-Za-z0-9-._~) are decoded and the hex digits of every
// other escape are upper-cased. ok is false for malformed escapes and for
// encoded path separators (%2F, %5C in any case), which upstreams disagree on.
func CanonicalPath(path string) (string, bool) {
	var b strings.Builder
	b.Grow(len(path))
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c != '%' {
			b.WriteByte(c)
			continue
		}
		if i+2 >= len(path) {
			return "", false
		}
		hi, ok1 := unhex(path[i+1])
		lo, ok2 := unhex(path[i+2])
		if !ok1 || !ok2 {
			return "", false
		}
		v := hi<<4 | lo
		switch {
		case v == '/' || v == '\\':
			return "", false
		case v >= 'A' && v <= 'Z', v >= 'a' && v <= 'z', v >= '0' && v <= '9', v == '-', v == '.', v == '_', v == '~':
			b.WriteByte(v)
		default:
			b.WriteByte('%')
			b.WriteByte("0123456789ABCDEF"[hi])
			b.WriteByte("0123456789ABCDEF"[lo])
		}
		i += 2
	}
	return b.String(), true
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// LoosePath is the over-approximating form of an upstream path used to match
// approve rules: fully percent-decoded (to a fixed point), a backslash read as
// "/", case-folded, with ";params" stripped from every segment (empty
// segments are kept, so "//" stays distinct). Upstreams (GitHub, servlet containers, Spring) resolve many
// different spellings to one resource; approve matching must cover them all,
// while allow matching stays strict.
func LoosePath(path string) string {
	cur := path
	for range 8 {
		next, err := url.PathUnescape(cur)
		if err != nil || next == cur {
			break
		}
		cur = next
	}
	cur = strings.ToLower(strings.ReplaceAll(cur, "\\", "/"))
	var segs []string
	for s := range strings.SplitSeq(strings.TrimPrefix(cur, "/"), "/") {
		if i := strings.IndexByte(s, ';'); i >= 0 {
			if s = s[:i]; s == "" {
				continue // the whole segment was ";params"
			}
		}
		segs = append(segs, s)
	}
	return "/" + strings.Join(segs, "/")
}

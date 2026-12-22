// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ---- .gitignore ----

type ignoreRule struct {
	re      *regexp.Regexp
	neg     bool
	dirOnly bool
}

// ignoreSet holds the rules of one .gitignore; base is its directory
// relative to the scan root ("" for the root).
type ignoreSet struct {
	base  string
	rules []ignoreRule
}

func parseIgnore(base string, data []byte) ignoreSet {
	set := ignoreSet{base: base}
	if len(data) > 1<<20 {
		return set
	}
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimRight(l, "\r")
		// trailing spaces are ignored unless escaped
		for strings.HasSuffix(l, " ") && !strings.HasSuffix(l, "\\ ") {
			l = l[:len(l)-1]
		}
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		var r ignoreRule
		if strings.HasPrefix(l, "!") {
			r.neg, l = true, l[1:]
		} else if strings.HasPrefix(l, "\\") && len(l) > 1 && (l[1] == '!' || l[1] == '#') {
			l = l[1:]
		}
		if strings.HasSuffix(l, "/") {
			r.dirOnly, l = true, strings.TrimRight(l, "/")
		}
		if l == "" {
			continue
		}
		anchored := strings.Contains(l, "/")
		l = strings.TrimPrefix(l, "/")
		re, err := regexp.Compile(globToRegexp(l, anchored))
		if err != nil {
			continue
		}
		r.re = re
		set.rules = append(set.rules, r)
	}
	return set
}

func globToRegexp(g string, anchored bool) string {
	var b strings.Builder
	b.WriteString("^")
	if !anchored {
		b.WriteString("(?:.*/)?")
	}
	for i := 0; i < len(g); i++ {
		c := g[i]
		switch c {
		case '*':
			if i+1 < len(g) && g[i+1] == '*' {
				i++
				switch {
				case i+1 < len(g) && g[i+1] == '/':
					i++
					b.WriteString("(?:.*/)?")
				case i+1 == len(g):
					b.WriteString(".*")
				default:
					b.WriteString("[^/]*")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '[':
			j := strings.IndexByte(g[i:], ']')
			if j > 1 {
				cls := g[i+1 : i+j]
				if strings.HasPrefix(cls, "!") {
					cls = "^" + cls[1:]
				}
				b.WriteString("[" + strings.ReplaceAll(cls, "\\", "\\\\") + "]")
				i += j
			} else {
				b.WriteString(`\[`)
			}
		case '\\':
			if i+1 < len(g) {
				i++
				b.WriteString(regexp.QuoteMeta(string(g[i])))
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return b.String()
}

// ignored reports whether rel (slash-separated, relative to the scan root) is
// ignored by the stack of .gitignore sets (root first; last match wins).
func ignored(sets []ignoreSet, rel string, isDir bool) bool {
	res := false
	for _, s := range sets {
		sub := rel
		if s.base != "" {
			if !strings.HasPrefix(rel, s.base+"/") {
				continue
			}
			sub = rel[len(s.base)+1:]
		}
		for _, r := range s.rules {
			if r.dirOnly && !isDir {
				continue
			}
			if r.re.MatchString(sub) {
				res = !r.neg
			}
		}
	}
	return res
}

// ---- git index (tracked-file check without running git) ----

// gitTracked reports whether abs is tracked by the git repository containing
// it. It reads .git/index directly (running `git` inside an untrusted
// repository can execute that repository's configured helpers). Any doubt
// (unreadable or unsupported index) answers true so callers stay on the safe
// side.
func gitTracked(abs string) (tracked bool, inRepo bool) {
	dir := filepath.Dir(abs)
	for {
		g := filepath.Join(dir, ".git")
		if st, err := os.Lstat(g); err == nil {
			gitDir := g
			if !st.IsDir() { // worktree or submodule: ".git" is a file "gitdir: <path>"
				b, err := os.ReadFile(g)
				if err != nil || !bytes.HasPrefix(b, []byte("gitdir:")) {
					return true, true
				}
				gitDir = strings.TrimSpace(string(b[len("gitdir:"):]))
				if !filepath.IsAbs(gitDir) {
					gitDir = filepath.Join(dir, gitDir)
				}
			}
			rel, err := filepath.Rel(dir, abs)
			if err != nil {
				return true, true
			}
			idx, err := os.ReadFile(filepath.Join(gitDir, "index"))
			if err != nil {
				if os.IsNotExist(err) {
					return false, true // fresh repo: nothing staged
				}
				return true, true
			}
			t, ok := indexHas(idx, filepath.ToSlash(rel))
			if !ok {
				return true, true
			}
			return t, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false, false
		}
		dir = parent
	}
}

// indexHas parses a git index (versions 2, 3, 4) and looks for path.
func indexHas(idx []byte, path string) (found, ok bool) {
	if len(idx) < 12 || string(idx[:4]) != "DIRC" {
		return false, false
	}
	ver := binary.BigEndian.Uint32(idx[4:8])
	n := int(binary.BigEndian.Uint32(idx[8:12]))
	if ver < 2 || ver > 4 {
		return false, false
	}
	p := 12
	prev := ""
	for e := 0; e < n; e++ {
		if p+62 > len(idx) {
			return false, false
		}
		flags := binary.BigEndian.Uint16(idx[p+60 : p+62])
		hdr := 62
		if ver >= 3 && flags&0x4000 != 0 { // extended flags
			hdr += 2
		}
		if p+hdr > len(idx) {
			return false, false
		}
		var name string
		q := p + hdr
		if ver == 4 {
			// varint: bytes to strip from the previous name
			strip, w := uvarint(idx[q:])
			if w <= 0 || int(strip) > len(prev) {
				return false, false
			}
			q += w
			z := bytes.IndexByte(idx[q:], 0)
			if z < 0 {
				return false, false
			}
			name = prev[:len(prev)-int(strip)] + string(idx[q:q+z])
			p = q + z + 1
		} else {
			z := bytes.IndexByte(idx[q:], 0)
			if z < 0 {
				return false, false
			}
			name = string(idx[q : q+z])
			entryLen := hdr + z
			p += (entryLen + 8) &^ 7 // NUL-padded to a multiple of 8
		}
		prev = name
		if name == path {
			return true, true
		}
	}
	return false, true
}

func uvarint(b []byte) (uint64, int) {
	// git's offset encoding differs from LEB128 only for the "+1" carry, but
	// for a prefix-strip count of a path (< 4096) both agree on small values.
	var v uint64
	for i, c := range b {
		if i > 9 {
			return 0, -1
		}
		v = v<<7 | uint64(c&0x7f)
		if c&0x80 == 0 {
			return v, i + 1
		}
		v++ // git offset encoding
	}
	return 0, -1
}

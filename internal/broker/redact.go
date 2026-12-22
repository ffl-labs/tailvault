// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"strings"
)

// Marker replaces every redacted byte sequence.
const Marker = "[REDACTED]"

// minDerived is the shortest derived (encoded) pattern that is redacted. A
// 1-2 byte "secret" would otherwise turn every response into confetti; the
// raw form is always redacted regardless of length.
const minDerived = 4

// Redactor replaces occurrences of a secret in every encoding an upstream is
// likely to echo it in: raw, URL-encoded (query, path and fully percent-
// encoded, both hex cases), hex, JSON-escaped, and standard/URL-safe base64 at
// all three byte alignments (so the secret is caught inside a larger base64
// blob such as "Basic base64(user:secret)").
type Redactor struct {
	pats   [][]byte
	tol    [][]byte // raw secrets, also matched in any percent-encoding (see tolMatch)
	maxLen int
	first  [256]bool
}

// NewRedactor builds a Redactor for secrets. Empty secrets are ignored.
func NewRedactor(secrets ...[]byte) *Redactor {
	r := &Redactor{}
	seen := map[string]bool{}
	add := func(p []byte, derived bool) {
		if len(p) == 0 || (derived && len(p) < minDerived) || seen[string(p)] {
			return
		}
		seen[string(p)] = true
		r.pats = append(r.pats, p)
		if len(p) > r.maxLen {
			r.maxLen = len(p)
		}
		r.first[p[0]] = true
	}
	for _, s := range secrets {
		if len(s) >= minDerived {
			r.tol = append(r.tol, append([]byte(nil), s...))
			r.first[s[0]] = true
			r.first['%'] = true
			if s[0] == ' ' {
				r.first['+'] = true
			}
		}
		for _, v := range variants(s) {
			add(v.b, v.derived)
		}
	}
	return r
}

type variant struct {
	b       []byte
	derived bool
}

func variants(s []byte) []variant {
	if len(s) == 0 {
		return nil
	}
	out := []variant{{append([]byte(nil), s...), false}}
	d := func(str string) { out = append(out, variant{[]byte(str), true}) }
	str := string(s)

	d(url.QueryEscape(str))
	d(url.PathEscape(str))
	d(strings.ToLower(url.QueryEscape(str)))
	d(strings.ToLower(url.PathEscape(str)))
	var up, lo strings.Builder
	for _, c := range s {
		h := hex.EncodeToString([]byte{c})
		up.WriteString("%" + strings.ToUpper(h))
		lo.WriteString("%" + h)
	}
	d(up.String())
	d(lo.String())
	d(hex.EncodeToString(s))
	d(strings.ToUpper(hex.EncodeToString(s)))

	for _, esc := range []bool{false, true} {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(esc)
		if enc.Encode(str) == nil {
			j := strings.TrimSpace(b.String())
			if len(j) >= 2 {
				j = j[1 : len(j)-1]
				d(j)
				d(strings.ReplaceAll(j, "/", `\/`)) // PHP-style escaped slash
			}
		}
	}

	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		for off := 0; off < 3; off++ {
			buf := append(make([]byte, off), s...)
			e := enc.EncodeToString(buf)
			// Characters that are fully determined by the secret alone:
			// skip those touched by the zero pad on the left and the
			// partially filled character on the right.
			start := (off*8 + 5) / 6
			end := (off + len(s)) * 8 / 6
			if off == 0 {
				start = 0
			}
			if start < end && end <= len(e) {
				d(e[start:end])
			}
		}
	}
	return out
}

// Empty reports whether r redacts nothing.
func (r *Redactor) Empty() bool { return len(r.pats) == 0 }

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// tolMatch matches secret against b where every secret byte may appear as
// itself, as %XX (hex in either case) or, for a space, as '+'. This covers
// every URL encoder (Go, Python quote, encodeURIComponent, mixed case).
// It returns the matched length of b, or partial=true when b ended while
// still consistent with the secret.
func tolMatch(b, secret []byte) (n int, partial bool) {
	i := 0
	for _, c := range secret {
		if i >= len(b) {
			return 0, true
		}
		switch {
		case b[i] == c:
			i++
		case c == ' ' && b[i] == '+':
			i++
		case b[i] == '%':
			if i+1 >= len(b) {
				return 0, true
			}
			h := hexVal(b[i+1])
			if h < 0 {
				return 0, false
			}
			if i+2 >= len(b) {
				return 0, h == int(c>>4)
			}
			l := hexVal(b[i+2])
			if l < 0 || h<<4|l != int(c) {
				return 0, false
			}
			i += 3
		default:
			return 0, false
		}
	}
	return i, false
}

// match returns the length of the longest pattern that is a prefix of b, and
// whether b is a proper prefix of some (longer) pattern, i.e. more input could
// still complete a match.
func (r *Redactor) match(b []byte) (n int, partial bool) {
	for _, p := range r.pats {
		if len(b) >= len(p) {
			if len(p) > n && bytes.Equal(b[:len(p)], p) {
				n = len(p)
			}
		} else if bytes.Equal(b, p[:len(b)]) {
			partial = true
		}
	}
	for _, sec := range r.tol {
		m, p := tolMatch(b, sec)
		if m > n {
			n = m
		}
		if p {
			partial = true
		}
	}
	return n, partial
}

// scan redacts buf. Unless final, a trailing run that could still become a
// match is returned as hold rather than emitted.
func (r *Redactor) scan(buf []byte, final bool, out []byte) (res, hold []byte) {
	i := 0
	for i < len(buf) {
		if !r.first[buf[i]] {
			j := i + 1
			for j < len(buf) && !r.first[buf[j]] {
				j++
			}
			out = append(out, buf[i:j]...)
			i = j
			continue
		}
		n, partial := r.match(buf[i:])
		if partial && !final {
			return out, buf[i:]
		}
		if n > 0 {
			out = append(out, Marker...)
			i += n
			continue
		}
		out = append(out, buf[i])
		i++
	}
	return out, nil
}

// Bytes redacts a complete buffer (e.g. a header value).
func (r *Redactor) Bytes(b []byte) []byte {
	if r.Empty() {
		return b
	}
	out, _ := r.scan(b, true, make([]byte, 0, len(b)))
	return out
}

// String redacts a complete string.
func (r *Redactor) String(s string) string {
	if r.Empty() {
		return s
	}
	return string(r.Bytes([]byte(s)))
}

// Writer is a streaming redactor: matches that straddle Write boundaries are
// still caught. Only the shortest tail that could still grow into a match is
// held back, so ordinary SSE events are forwarded without waiting.
type Writer struct {
	r    *Redactor
	w    io.Writer
	hold []byte
	buf  []byte
	n    int64 // bytes written downstream
}

// NewWriter wraps w. Call Close to flush the held tail.
func (r *Redactor) NewWriter(w io.Writer) *Writer { return &Writer{r: r, w: w} }

// Written returns the number of bytes passed downstream so far.
func (w *Writer) Written() int64 { return w.n }

func (w *Writer) Write(p []byte) (int, error) {
	if w.r.Empty() {
		n, err := w.w.Write(p)
		w.n += int64(n)
		return n, err
	}
	w.buf = append(w.buf[:0], w.hold...)
	w.buf = append(w.buf, p...)
	out, hold := w.r.scan(w.buf, false, make([]byte, 0, len(w.buf)))
	w.hold = append(w.hold[:0], hold...)
	if len(out) > 0 {
		n, err := w.w.Write(out)
		w.n += int64(n)
		if err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// Close flushes anything held back (a partial prefix of a secret that never
// completed is not a secret and is emitted as is).
func (w *Writer) Close() error {
	if len(w.hold) == 0 {
		return nil
	}
	out, _ := w.r.scan(w.hold, true, nil)
	w.hold = nil
	n, err := w.w.Write(out)
	w.n += int64(n)
	return err
}

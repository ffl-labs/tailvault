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
	"unicode/utf8"
)

// Marker replaces every redacted byte sequence.
const Marker = "[REDACTED]"

// minDerived is the shortest derived (encoded) pattern that is redacted. A
// 1-2 byte "secret" would otherwise turn every response into confetti; the
// raw form is always redacted regardless of length.
const minDerived = 4

// Redactor replaces occurrences of a secret in the encodings an upstream is
// likely to echo it in. The supported set is:
//
//   - the raw secret, whatever its length;
//   - for secrets of at least minDerived bytes, the secret with every character
//     independently written as itself or in any one of these forms: %XX (and
//     '+' for a space); a JSON escape, either \uXXXX (surrogate pairs beyond the
//     BMP) or \" \\ \/ \b \f \n \r \t; an HTML character reference, either decimal
//     (&#43;) or hex (&#x2B;) with at most maxRefDigits digits, or one of &amp;
//     &lt; &gt; &quot; &apos; &plus; &sol; &equals;. Hex digits match in either
//     case. Bytes of a non-ASCII character may also be escaped one by one, as
//     happens when UTF-8 is read as Latin-1;
//   - lower- and upper-case hex;
//   - standard and URL-safe base64 at all three byte alignments (so the secret
//     is caught inside a larger blob such as "Basic base64(user:secret)"), with
//     each base64 character in any of the forms above and at most one line
//     break (LF or CRLF, itself literal or in any of those forms) between two
//     consecutive characters.
//
// Each character is decoded once. Double or nested encodings (JSON inside a
// JSON string, base64 of an escaped secret, percent-encoded HTML references,
// ...) are not covered in general, nor is any encoding not listed here.
//
// Where a literal and an escaped reading are both possible (the secret itself
// contains a backslash, percent sign or ampersand) both are followed. The
// leftmost match wins, and of those the longest.
//
// A Redactor is immutable and safe for concurrent use.
type Redactor struct {
	pats   []pattern
	starts [256][]int32 // patterns that can start with a given byte
	marks  int          // size of scanner.marks
}

// pattern is a sequence of units, each matched by a trie of its encodings.
type pattern struct {
	units []*trie
	wrap  bool // a line break may precede every unit but the first
	marks int  // offset of this pattern in scanner.marks
}

// NewRedactor builds a Redactor for secrets. Empty secrets are ignored.
func NewRedactor(secrets ...[]byte) *Redactor {
	r := &Redactor{}
	seen := map[string]bool{}
	for _, s := range secrets {
		if len(s) >= minDerived {
			r.add(seen, "text:"+string(s), textUnits(s), false)
		}
		for _, v := range variants(s) {
			if v.derived && len(v.b) < minDerived {
				continue
			}
			units := make([]*trie, len(v.b))
			for i, c := range v.b {
				if v.base64 {
					units[i] = byteTrie(c)
				} else {
					units[i] = literalTrie(c)
				}
			}
			kind := "exact:"
			if v.base64 {
				kind = "base64:"
			}
			r.add(seen, kind+string(v.b), units, v.base64)
		}
	}
	return r
}

func (r *Redactor) add(seen map[string]bool, key string, units []*trie, wrap bool) {
	if len(units) == 0 || seen[key] {
		return
	}
	seen[key] = true
	for _, e := range units[0].nodes[0].edges {
		r.starts[e.b] = append(r.starts[e.b], int32(len(r.pats)))
	}
	r.pats = append(r.pats, pattern{units: units, wrap: wrap, marks: r.marks})
	r.marks += len(units) * numPhases
}

type variant struct {
	b       []byte
	derived bool
	base64  bool
}

// variants lists the encodings of s that are matched as fixed strings, and its
// base64 forms. For secrets of minDerived bytes or more, the URL and JSON forms
// that textUnits already covers are left out.
func variants(s []byte) []variant {
	if len(s) == 0 {
		return nil
	}
	var out []variant
	d := func(str string) { out = append(out, variant{b: []byte(str), derived: true}) }
	str := string(s)

	d(strings.ToLower(url.QueryEscape(str)))
	d(strings.ToLower(url.PathEscape(str)))
	d(hex.EncodeToString(s))
	d(strings.ToUpper(hex.EncodeToString(s)))
	if len(s) < minDerived {
		out = append(out, variant{b: append([]byte(nil), s...)})
		d(url.QueryEscape(str))
		d(url.PathEscape(str))
		var up, lo strings.Builder
		for _, c := range s {
			h := hex.EncodeToString([]byte{c})
			up.WriteString("%" + strings.ToUpper(h))
			lo.WriteString("%" + h)
		}
		d(up.String())
		d(lo.String())
	}

	// encoding/json replaces invalid UTF-8, which textUnits does not model.
	if len(s) < minDerived || !utf8.Valid(s) {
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
				out = append(out, variant{b: []byte(e[start:end]), derived: true, base64: true})
			}
		}
	}
	return out
}

// Empty reports whether r redacts nothing.
func (r *Redactor) Empty() bool { return len(r.pats) == 0 }

// Bytes redacts a complete buffer (e.g. a header value).
func (r *Redactor) Bytes(b []byte) []byte {
	if r.Empty() {
		return b
	}
	s := scanner{r: r, buf: b}
	return s.scan(true, make([]byte, 0, len(b)))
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
	s scanner
	w io.Writer
	n int64 // bytes written downstream
}

// NewWriter wraps w. Call Close to flush the held tail.
func (r *Redactor) NewWriter(w io.Writer) *Writer { return &Writer{s: scanner{r: r}, w: w} }

// Written returns the number of bytes passed downstream so far.
func (w *Writer) Written() int64 { return w.n }

func (w *Writer) Write(p []byte) (int, error) {
	if w.s.r.Empty() {
		n, err := w.w.Write(p)
		w.n += int64(n)
		return n, err
	}
	w.s.buf = append(w.s.buf, p...)
	out := w.s.scan(false, make([]byte, 0, len(w.s.buf)))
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
	if len(w.s.buf) == 0 {
		return nil
	}
	out := w.s.scan(true, nil)
	w.s = scanner{r: w.s.r}
	n, err := w.w.Write(out)
	w.n += int64(n)
	return err
}

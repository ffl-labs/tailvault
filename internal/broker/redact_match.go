// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"fmt"
	"strconv"
	"sync"
	"unicode/utf16"
	"unicode/utf8"
)

// maxRefDigits bounds the digits, leading zeros included, of a numeric HTML
// character reference. It keeps the held tail of a stream bounded.
const maxRefDigits = 8

// A trie holds every accepted encoding of one unit of a pattern. A unit is a
// byte; the encodings of a multi-byte UTF-8 character hang off its first byte
// and consume all of its units at once. nodes[0] is the root.
type trie struct{ nodes []trieNode }

type trieNode struct {
	edges  []trieEdge
	accept uint8 // bit n set: the string ending here consumes n units
}

type trieEdge struct {
	b  byte
	to uint16
}

func (t *trie) next(node uint16, b byte) (uint16, bool) {
	for _, e := range t.nodes[node].edges {
		if e.b == b {
			return e.to, true
		}
	}
	return 0, false
}

// add accepts the concatenation of parts as an encoding of n units. Parts
// alternate between literal text and hex digits, which match in either case.
func (t *trie) add(n int, parts ...string) {
	node := uint16(0)
	for i, part := range parts {
		for _, c := range []byte(part) {
			to, ok := t.next(node, c)
			if !ok {
				to = uint16(len(t.nodes))
				t.nodes = append(t.nodes, trieNode{})
				edges := append(t.nodes[node].edges, trieEdge{c, to})
				if i%2 == 1 && c >= 'a' && c <= 'f' {
					edges = append(edges, trieEdge{c - 'a' + 'A', to})
				}
				t.nodes[node].edges = edges
			}
			node = to
		}
	}
	t.nodes[node].accept |= 1 << n
}

// addCodePoint accepts the numeric escapes of c, which stands for n units.
func (t *trie) addCodePoint(c rune, n int) {
	if c > 0xffff {
		hi, lo := utf16.EncodeRune(c)
		t.add(n, `\u`, fmt.Sprintf("%04x", hi), `\u`, fmt.Sprintf("%04x", lo))
	} else {
		t.add(n, `\u`, fmt.Sprintf("%04x", c))
	}
	dec, hex := strconv.Itoa(int(c)), strconv.FormatInt(int64(c), 16)
	for d := dec; len(d) <= maxRefDigits; d = "0" + d {
		t.add(n, "&#"+d+";")
	}
	for h := hex; len(h) <= maxRefDigits; h = "0" + h {
		t.add(n, "&#x", h, ";")
		t.add(n, "&#X", h, ";")
	}
}

// namedForms are the encodings that do not follow from the character's value.
var namedForms = map[byte][]string{
	'\b': {`\b`},
	'\f': {`\f`},
	'\n': {`\n`},
	'\r': {`\r`},
	'\t': {`\t`},
	' ':  {"+"},
	'\\': {`\\`},
	'"':  {`\"`, "&quot;"},
	'/':  {`\/`, "&sol;"},
	'&':  {"&amp;"},
	'<':  {"&lt;"},
	'>':  {"&gt;"},
	'\'': {"&apos;"},
	'+':  {"&plus;"},
	'=':  {"&equals;"},
}

func newByteTrie(c byte) *trie {
	t := &trie{nodes: make([]trieNode, 1)}
	t.add(1, string([]byte{c}))
	t.add(1, "%", fmt.Sprintf("%02x", c))
	t.addCodePoint(rune(c), 1)
	for _, f := range namedForms[c] {
		t.add(1, f)
	}
	return t
}

// The per-byte tries are the same for every secret, so they are built once.
var (
	byteTries    [256]func() *trie
	literalTries [256]*trie
)

func init() {
	for i := range 256 {
		byteTries[i] = sync.OnceValue(func() *trie { return newByteTrie(byte(i)) })
		literalTries[i] = &trie{nodes: make([]trieNode, 1)}
		literalTries[i].add(1, string([]byte{byte(i)}))
	}
}

// byteTrie matches c in every supported encoding, literalTrie only c itself.
func byteTrie(c byte) *trie    { return byteTries[c]() }
func literalTrie(c byte) *trie { return literalTries[c] }

// textUnits returns the units matching s with every character in any encoding.
func textUnits(s []byte) []*trie {
	units := make([]*trie, len(s))
	for i, c := range s {
		units[i] = byteTrie(c)
	}
	for i := 0; i < len(s); {
		c, n := utf8.DecodeRune(s[i:])
		if n > 1 {
			t := newByteTrie(s[i])
			t.addCodePoint(c, n)
			units[i] = t
		}
		i += n
	}
	return units
}

// What a state is currently reading.
const (
	readUnit = iota // an encoding of the state's unit
	readCR          // the CR of a line break before the unit
	readLF          // the LF of a line break before the unit
)

// How a unit was reached. States that reach the same unit of a pattern in the
// same phase at the same position are interchangeable from there on.
const (
	phaseStart = iota // a line break may follow, if the pattern allows one
	phaseCR           // after the CR of a line break: only LF may follow
	phaseLF           // after a line break: only the unit may follow
	numPhases
)

// state is one way in which the input since start may still become a match.
type state struct {
	start int // offset in scanner.buf
	pat   int32
	unit  int32
	node  uint16 // in the trie being read
	read  uint8
}

// scanner runs all patterns over the input at once, one byte at a time, so a
// match is found no matter how the input is divided into calls and no byte is
// read again unless a match before it is replaced.
//
// The number of states is bounded by the size of the patterns: a trie node is
// reached by a single path, so two states in the same node have entered the
// unit at the same byte, and enter admits only the first (leftmost) one per
// phase.
type scanner struct {
	r            *Redactor
	buf          []byte  // input not yet emitted
	pos          int     // next byte of buf to read
	active, next []state // ordered by start
	marks        []uint64
	step         uint64 // counts bytes read; 64 bits, so it never wraps
	found        bool   // a match buf[from:to] is pending; it may still grow or
	from, to     int    // give way to one that starts earlier
}

// scan reads the rest of s.buf and appends the redacted output to out. Unless
// final, bytes that could still become part of a match stay in s.buf.
func (s *scanner) scan(final bool, out []byte) []byte {
	emitted := 0
	for {
		for s.pos < len(s.buf) && (!s.found || len(s.active) > 0) {
			if len(s.active) == 0 {
				for s.pos < len(s.buf) && len(s.r.starts[s.buf[s.pos]]) == 0 {
					s.pos++
				}
				if s.pos == len(s.buf) {
					break
				}
			}
			s.read(s.buf[s.pos])
		}
		if !s.found || len(s.active) > 0 && !final {
			break
		}
		// Later matches were not tracked: resume right after this one.
		out = append(out, s.buf[emitted:s.from]...)
		out = append(out, Marker...)
		emitted, s.pos = s.to, s.to
		s.found, s.active = false, s.active[:0]
	}
	keep := s.pos
	if !final {
		if len(s.active) > 0 {
			keep = s.active[0].start
		}
		if s.found {
			keep = min(keep, s.from)
		}
	}
	out = append(out, s.buf[emitted:keep]...)
	if final {
		return out
	}
	if keep > 0 {
		s.buf = s.buf[:copy(s.buf, s.buf[keep:])]
		s.pos -= keep
		s.from -= keep
		s.to -= keep
		for i := range s.active {
			s.active[i].start -= keep
		}
	}
	return out
}

// read advances every state over b, the byte at s.pos.
func (s *scanner) read(b byte) {
	if s.marks == nil {
		s.marks = make([]uint64, s.r.marks)
	}
	s.step++
	s.next = s.next[:0]
	for _, st := range s.active {
		if s.found && st.start > s.from {
			break // cannot be leftmost
		}
		s.advance(st, b)
	}
	if !s.found {
		for _, p := range s.r.starts[b] {
			s.advance(state{start: s.pos, pat: p}, b)
		}
	}
	s.active, s.next = s.next, s.active
	s.pos++
}

func (s *scanner) advance(st state, b byte) {
	var t *trie
	switch st.read {
	case readUnit:
		t = s.r.pats[st.pat].units[st.unit]
	case readCR:
		t = byteTrie('\r')
	case readLF:
		t = byteTrie('\n')
	}
	to, ok := t.next(st.node, b)
	if !ok {
		return
	}
	st.node = to
	node := &t.nodes[to]
	if len(node.edges) > 0 {
		s.next = append(s.next, st)
	}
	if node.accept == 0 {
		return
	}
	switch st.read {
	case readUnit:
		for n := int32(1); n <= utf8.UTFMax; n++ {
			if node.accept>>n&1 == 1 {
				s.enter(st, st.unit+n, phaseStart)
			}
		}
	case readCR:
		s.enter(st, st.unit, phaseCR)
	case readLF:
		s.enter(st, st.unit, phaseLF)
	}
}

// enter continues st at the root of unit, after the byte at s.pos.
func (s *scanner) enter(st state, unit int32, phase int) {
	p := &s.r.pats[st.pat]
	if int(unit) == len(p.units) {
		// States come in order of start, so a match found earlier starts at or
		// after this one; if at the same byte, this one is longer.
		s.found, s.from, s.to = true, st.start, s.pos+1
		return
	}
	mark := &s.marks[p.marks+int(unit)*numPhases+phase]
	if *mark == s.step {
		return
	}
	*mark = s.step
	st.unit, st.node = unit, 0
	if phase != phaseCR {
		st.read = readUnit
		s.next = append(s.next, st)
	}
	if p.wrap && phase == phaseStart {
		st.read = readCR
		s.next = append(s.next, st)
	}
	if p.wrap && phase != phaseLF {
		st.read = readLF
		s.next = append(s.next, st)
	}
}

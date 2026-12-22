// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer

import (
	"fmt"
	"strings"
)

// Pair is one KEY=VALUE assignment with the byte span of the value's raw
// text (without surrounding quotes) so --rewrite can replace it in place.
type Pair struct {
	Key        string
	Value      string
	Line       int // 1-based line of the key
	Start, End int // raw value span in the input
}

// ParseError never contains file content, only a position.
type ParseError struct {
	Line int
	Msg  string
}

func (e *ParseError) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Msg) }

const maxInput = 8 << 20

func validKey(k string) bool {
	if k == "" {
		return false
	}
	for i, r := range k {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '_' || (i > 0 && (r >= '0' && r <= '9' || r == '.' || r == '-'))
		if !ok {
			return false
		}
	}
	return true
}

// ParseDotenv parses .env syntax: comments, `export`, single/double/backtick
// quotes (multi-line allowed), escapes in double quotes, trailing ` # comment`
// on unquoted values. Lines without "=" are ignored. An unterminated quote is
// an error (position only).
func ParseDotenv(data []byte) ([]Pair, error) {
	if len(data) > maxInput {
		return nil, &ParseError{1, "input too large"}
	}
	var out []Pair
	line := 1
	i := 0
	n := len(data)
	for i < n {
		// start of a line
		ls := i
		for i < n && (data[i] == ' ' || data[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		if data[i] == '\n' || data[i] == '\r' {
			i = skipEOL(data, i, &line)
			continue
		}
		if data[i] == '#' {
			i = skipLine(data, i, &line)
			continue
		}
		_ = ls
		keyLine := line
		// optional export
		if strings.HasPrefix(string(data[i:min(i+7, n)]), "export ") || strings.HasPrefix(string(data[i:min(i+7, n)]), "export\t") {
			i += 7
			for i < n && (data[i] == ' ' || data[i] == '\t') {
				i++
			}
		}
		ks := i
		for i < n && data[i] != '=' && data[i] != '\n' && data[i] != '\r' {
			i++
		}
		if i >= n || data[i] != '=' {
			// no assignment on this line: ignore it
			i = skipLine(data, ks, &line)
			continue
		}
		key := strings.TrimRight(string(data[ks:i]), " \t")
		i++ // '='
		if !validKey(key) {
			i = skipLine(data, i, &line)
			continue
		}
		for i < n && (data[i] == ' ' || data[i] == '\t') {
			i++
		}
		p := Pair{Key: key, Line: keyLine}
		if i < n && (data[i] == '"' || data[i] == '\'' || data[i] == '`') {
			q := data[i]
			i++
			vs := i
			var sb strings.Builder
			closed := false
			for i < n {
				c := data[i]
				if c == q {
					closed = true
					break
				}
				if q == '"' && c == '\\' && i+1 < n {
					i++
					switch data[i] {
					case 'n':
						sb.WriteByte('\n')
					case 'r':
						sb.WriteByte('\r')
					case 't':
						sb.WriteByte('\t')
					case '"', '\\', '$', '`', '\'':
						sb.WriteByte(data[i])
					default: // unknown escape: keep both characters
						sb.WriteByte('\\')
						sb.WriteByte(data[i])
					}
					if data[i] == '\n' {
						line++
					}
					i++
					continue
				}
				if c == '\n' {
					line++
				}
				sb.WriteByte(c)
				i++
			}
			if !closed {
				return nil, &ParseError{keyLine, "unterminated quoted value"}
			}
			p.Value, p.Start, p.End = sb.String(), vs, i
			if q == '"' && strings.Contains(string(data[vs:i]), "\\\n") {
				// line continuation inside double quotes is not special in
				// dotenv; kept verbatim above.
			}
			i++ // closing quote
			// anything after the closing quote on the line is ignored
			i = skipLine(data, i, &line)
		} else {
			vs := i
			for i < n && data[i] != '\n' && data[i] != '\r' {
				i++
			}
			raw := string(data[vs:i])
			// strip an inline comment: whitespace + '#'
			if k := indexInlineComment(raw); k >= 0 {
				raw = raw[:k]
			}
			raw = strings.TrimRight(raw, " \t")
			p.Value, p.Start, p.End = raw, vs, vs+len(raw)
			i = skipLine(data, i, &line)
		}
		out = append(out, p)
	}
	return out, nil
}

func indexInlineComment(s string) int {
	for k := 1; k < len(s); k++ {
		if s[k] == '#' && (s[k-1] == ' ' || s[k-1] == '\t') {
			return k
		}
	}
	if strings.HasPrefix(s, "#") {
		return 0
	}
	return -1
}

// skipEOL consumes one line terminator (\n, \r\n or \r) at data[i].
func skipEOL(data []byte, i int, line *int) int {
	if data[i] == '\r' {
		i++
		if i < len(data) && data[i] == '\n' {
			i++
		}
		*line++
		return i
	}
	*line++
	return i + 1
}

// skipLine advances past the end of the current line (including terminator).
func skipLine(data []byte, i int, line *int) int {
	for i < len(data) && data[i] != '\n' && data[i] != '\r' {
		i++
	}
	if i < len(data) {
		i = skipEOL(data, i, line)
	}
	return i
}

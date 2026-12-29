// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// ParseTFVars reads Terraform *.tfvars (HCL attributes). Only string values
// (quoted or heredoc) are returned; numbers, bools, lists and maps are
// skipped. The spans cover the raw text between the quotes (or the heredoc
// body) for in-place rewriting.
func ParseTFVars(data []byte) ([]Pair, error) {
	if len(data) > maxInput {
		return nil, &ParseError{1, "input too large"}
	}
	var out []Pair
	i, n, line := 0, len(data), 1
	ws := func() { // whitespace and comments, but not newlines when nl=false
		for i < n {
			c := data[i]
			switch {
			case c == '\n':
				line++
				i++
			case c == ' ' || c == '\t' || c == '\r':
				i++
			case c == '#' || (c == '/' && i+1 < n && data[i+1] == '/'):
				for i < n && data[i] != '\n' {
					i++
				}
			case c == '/' && i+1 < n && data[i+1] == '*':
				i += 2
				for i+1 < n && !(data[i] == '*' && data[i+1] == '/') {
					if data[i] == '\n' {
						line++
					}
					i++
				}
				i += 2
			default:
				return
			}
		}
	}
	skipValue := func(depth int) error {
		// skip an expression: to end of line at depth 0, balancing brackets
		// and honouring strings.
		for i < n {
			c := data[i]
			switch c {
			case '"':
				i++
				for i < n && data[i] != '"' {
					if data[i] == '\\' {
						i++
					}
					if i < n && data[i] == '\n' {
						line++
					}
					i++
				}
				i++
			case '{', '[', '(':
				depth++
				i++
			case '}', ']', ')':
				depth--
				i++
			case '\n':
				if depth <= 0 {
					return nil
				}
				line++
				i++
			case '#':
				for i < n && data[i] != '\n' {
					i++
				}
			default:
				i++
			}
		}
		return nil
	}
	for {
		ws()
		if i >= n {
			break
		}
		ks := i
		for i < n && (data[i] == '_' || data[i] == '-' || data[i] >= 'a' && data[i] <= 'z' || data[i] >= 'A' && data[i] <= 'Z' || data[i] >= '0' && data[i] <= '9') {
			i++
		}
		if i == ks {
			// unexpected character: skip the line
			for i < n && data[i] != '\n' {
				i++
			}
			continue
		}
		key, keyLine := string(data[ks:i]), line
		for i < n && (data[i] == ' ' || data[i] == '\t') {
			i++
		}
		if i >= n || data[i] != '=' {
			_ = skipValue(0)
			continue
		}
		i++
		for i < n && (data[i] == ' ' || data[i] == '\t') {
			i++
		}
		switch {
		case i < n && data[i] == '"':
			i++
			vs := i
			var sb strings.Builder
			closed := false
			for i < n {
				c := data[i]
				if c == '"' {
					closed = true
					break
				}
				if c == '\n' {
					break // HCL strings are single-line
				}
				if c == '\\' && i+1 < n {
					i++
					switch data[i] {
					case 'n':
						sb.WriteByte('\n')
					case 'r':
						sb.WriteByte('\r')
					case 't':
						sb.WriteByte('\t')
					case '"', '\\':
						sb.WriteByte(data[i])
					case 'u', 'U':
						w := 4
						if data[i] == 'U' {
							w = 8
						}
						if i+w < n {
							// bitSize 31 keeps r within int32 so rune(r) cannot overflow.
							if r, err := strconv.ParseUint(string(data[i+1:i+1+w]), 16, 31); err == nil && utf8.ValidRune(rune(r)) {
								sb.WriteRune(rune(r))
								i += w
								break
							}
						}
						sb.WriteString("\\" + string(data[i]))
					default:
						sb.WriteByte('\\')
						sb.WriteByte(data[i])
					}
					i++
					continue
				}
				sb.WriteByte(c)
				i++
			}
			if !closed {
				return nil, &ParseError{keyLine, "unterminated string"}
			}
			val := sb.String()
			// "${...}" interpolation makes it an expression, not a literal.
			if !strings.Contains(val, "${") && !strings.Contains(val, "%{") {
				out = append(out, Pair{Key: key, Value: val, Line: keyLine, Start: vs, End: i})
			}
			i++
			_ = skipValue(0)
		case i+1 < n && data[i] == '<' && data[i+1] == '<':
			i += 2
			indent := false
			if i < n && data[i] == '-' {
				indent = true
				i++
			}
			ds := i
			for i < n && data[i] != '\n' && data[i] != '\r' {
				i++
			}
			tag := strings.TrimSpace(string(data[ds:i]))
			if tag == "" {
				return nil, &ParseError{keyLine, "malformed heredoc"}
			}
			if i < n && data[i] == '\r' {
				i++
			}
			if i < n {
				i++
				line++
			}
			var lines []string
			closed := false
			for i < n {
				le := i
				for le < n && data[le] != '\n' {
					le++
				}
				l := strings.TrimRight(string(data[i:le]), "\r")
				if strings.TrimSpace(l) == tag && (indent || l == tag) {
					closed = true
					val := strings.Join(lines, "\n")
					if indent {
						val = dedent(lines)
					}
					if len(lines) > 0 {
						val += "\n"
					}
					// heredocs are not rewritten in place (no span)
					out = append(out, Pair{Key: key, Value: val, Line: keyLine, Start: -1, End: -1})
					i = le
					break
				}
				lines = append(lines, l)
				i = le + 1
				line++
			}
			if !closed {
				return nil, &ParseError{keyLine, "unterminated heredoc"}
			}
		default:
			_ = skipValue(0)
		}
	}
	return out, nil
}

func dedent(lines []string) string {
	min := -1
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		k := len(l) - len(strings.TrimLeft(l, " \t"))
		if min < 0 || k < min {
			min = k
		}
	}
	if min < 0 {
		min = 0
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		if len(l) >= min {
			out[i] = l[min:]
		} else {
			out[i] = strings.TrimLeft(l, " \t")
		}
	}
	return strings.Join(out, "\n")
}

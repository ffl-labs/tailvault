// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// previewMax bounds the masked preview, in bytes, before the "…" marker.
const previewMax = 512

const mask = "***"

const sensitiveWords = `pass[\s_.-]?w(?:or)?d|passphrase|secret|token|(?:api|access|private)[\s_.-]?key|authorization|credential`

var (
	// sensitiveField matches a JSON or form field name whose value is hidden.
	sensitiveField = regexp.MustCompile(`(?i)` + sensitiveWords)
	// sensitivePair matches "name: value"-like text inside a value, such as a
	// JSON document or a query string carried in a string field.
	sensitivePair = regexp.MustCompile(`(?i)(?:` + sensitiveWords + `)[^\s:=]{0,20}\s{0,4}[:=]`)
	// sensitiveText is where a body of unknown format stops being shown.
	sensitiveText = regexp.MustCompile(`(?i)` + sensitiveWords + `|bearer|basic `)
	// plainFormName is a decoded form name that every parser reads the same way.
	plainFormName = regexp.MustCompile(`^[\pL\pN _.,:$@/~*()!+\[\]-]*$`)
	badEscape     = regexp.MustCompile(`%(?:[^0-9A-Fa-f]|.[^0-9A-Fa-f]|.?$)`)
)

// bodyPreview renders all for the approval card. Masking comes first and
// truncation second, so the cut can never expose part of a hidden value. A
// body that claims a format but does not parse as one is not shown at all: the
// upstream might read it differently from us. Every step is linear in len(all).
func bodyPreview(h http.Header, all []byte) string {
	size := strconv.Itoa(len(all)) + " bytes]"
	if len(all) == 0 {
		return ""
	}
	// NUL also catches UTF-16 and UTF-32, in which no field name would match.
	if !utf8.Valid(all) || bytes.IndexByte(all, 0) >= 0 {
		return "[binary body, " + size
	}
	ct := contentTypes(h)
	isJSON, isForm := strings.Contains(ct, "json"), strings.Contains(ct, "form-urlencoded")
	if isJSON && isForm {
		return "[body with conflicting content types, " + size
	}
	if !isJSON && !isForm {
		// Upstreams guess too, so look at the content.
		s := strings.TrimLeft(string(all[:min(len(all), previewMax)]), " \t\r\n\ufeff")
		name, _, eq := strings.Cut(s, "=")
		isJSON = strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[")
		isForm = !isJSON && eq && !strings.ContainsAny(name, " \t\r\n<")
	}
	out := &previewWriter{}
	switch {
	case isJSON:
		doc := bytes.TrimPrefix(all, []byte("\ufeff"))
		if !validJSONStream(doc) {
			return "[unparseable JSON body, " + size
		}
		maskJSON(out, doc)
	case isForm:
		maskForm(out, string(all))
	default:
		maskText(out, string(all))
	}
	return out.String()
}

// visible returns the part of a name or value worth inspecting. Whatever lies
// further on is past the cut of the preview, so neither it nor anything after
// it can be shown; not looking there keeps huge fields cheap.
func visible(s string) string { return s[:min(len(s), 3*previewMax+64)] }

// contentTypes joins every Content-Type value, under any spelling that is
// forwarded as Content-Type.
func contentTypes(h http.Header) string {
	var all []string
	for k, vv := range h {
		if forwardName(k) == "Content-Type" {
			all = append(all, vv...)
		}
	}
	return strings.ToLower(strings.Join(all, ","))
}

// previewWriter keeps the first previewMax bytes and notes whether more came.
type previewWriter struct {
	b    strings.Builder
	more bool
}

func (w *previewWriter) put(s string) {
	if room := previewMax - w.b.Len(); len(s) > room {
		s, w.more = s[:room], true
	}
	w.b.WriteString(s)
}

func (w *previewWriter) String() string {
	if !w.more {
		return w.b.String()
	}
	return strings.ToValidUTF8(w.b.String(), "") + "…" // a rune may have been cut
}

// validJSONStream accepts one JSON value or a sequence of them (NDJSON).
func validJSONStream(doc []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(doc))
	for {
		var v json.RawMessage
		if err := dec.Decode(&v); err == io.EOF {
			return true
		} else if err != nil {
			return false
		}
	}
}

// maskJSON copies doc, which must satisfy validJSONStream, replacing the whole
// value (string, number, array or object) of every sensitive field.
func maskJSON(out *previewWriter, doc []byte) {
	var stack []byte // '{' or '['
	key := false     // the next string is a field name
	hide := false    // the next value belongs to a sensitive field
	for i := 0; i < len(doc) && !out.more; {
		switch c := doc[i]; c {
		case ' ', '\t', '\r', '\n', ':':
			out.put(string(c))
			i++
			continue
		case ',':
			key = len(stack) > 0 && stack[len(stack)-1] == '{'
			out.put(",")
			i++
			continue
		case '}', ']':
			stack, key = stack[:len(stack)-1], false
			out.put(string(c))
			i++
			continue
		}
		if hide {
			i, hide = skipJSONValue(doc, i), false
			out.put(`"` + mask + `"`)
			continue
		}
		switch c := doc[i]; c {
		case '{', '[':
			stack, key = append(stack, c), c == '{'
			out.put(string(c))
			i++
		case '"':
			end := skipJSONString(doc, i)
			var s string
			err := json.Unmarshal(doc[i:end], &s)
			switch {
			case key:
				key, hide = false, err != nil || sensitiveField.MatchString(visible(s))
				out.put(string(doc[i:end]))
			case err != nil || sensitivePair.MatchString(visible(s)):
				out.put(`"` + mask + `"`)
			default:
				out.put(string(doc[i:end]))
			}
			i = end
		default: // number, true, false, null
			end := skipJSONValue(doc, i)
			out.put(string(doc[i:end]))
			i = end
		}
	}
}

// skipJSONString returns the index after the string that starts at i.
func skipJSONString(doc []byte, i int) int {
	for i++; i < len(doc); i++ {
		switch doc[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return len(doc)
}

// skipJSONValue returns the index after the value that starts at i.
func skipJSONValue(doc []byte, i int) int {
	depth := 0
	for i < len(doc) {
		switch doc[i] {
		case '"':
			i = skipJSONString(doc, i)
		case '{', '[':
			depth++
			i++
			continue
		case '}', ']':
			depth--
			i++
		default:
			if depth > 0 {
				i++
				continue
			}
			for i < len(doc) && !bytes.ContainsRune([]byte(" \t\r\n,:]}[{\""), rune(doc[i])) {
				i++
			}
		}
		if depth == 0 {
			return i
		}
	}
	return i
}

// maskForm masks form-encoded values by their decoded names. Some parsers also
// split on ";", and an unescaped "&" may be meant as part of a value, so both
// readings are covered: a hidden value runs to the next "&", and a piece without
// "=" after it is hidden too.
func maskForm(out *previewWriter, body string) {
	hidden := false
	for first := true; body != "" && !out.more; first = false {
		if !first {
			out.put("&")
		}
		var seg string
		seg, body, _ = strings.Cut(body, "&")
		if body == "" && len(seg) == 0 {
			return
		}
		if hidden && !strings.Contains(seg, "=") {
			out.put(mask)
			continue
		}
		hidden = false
		for more := true; more && !out.more; {
			var part string
			part, seg, more = strings.Cut(seg, ";")
			name, val, eq := strings.Cut(part, "=")
			name = visible(name)
			dec := lenientQueryDecode(name)
			if badEscape.MatchString(name) || !plainFormName.MatchString(dec) {
				out.put(mask) // no telling what the upstream makes of this name
				hidden = true
				break
			}
			out.put(name)
			if sensitiveField.MatchString(dec) {
				out.put("=" + mask)
				hidden = true
				break
			}
			if eq {
				out.put("=")
				if sensitivePair.MatchString(lenientQueryDecode(visible(val))) {
					val = mask
				}
				out.put(val)
			}
			if more {
				out.put(";")
			}
		}
	}
}

// maskText handles a body of unknown format: without a grammar there is no
// telling where a value ends, so nothing after the first sensitive word shows.
func maskText(out *previewWriter, body string) {
	// A little past the cut, so that a word crossing it is still recognised.
	window := body[:min(len(body), previewMax+32)]
	if loc := sensitiveText.FindStringIndex(window); loc != nil {
		out.put(body[:loc[1]])
		out.put(mask)
		return
	}
	out.put(body)
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// unboundHeaders are forwarded but left out of a once-approval: clients change
// them on every attempt, and they identify the client or trace the call rather
// than change what it does. Every other forwarded header is bound.
var unboundHeaders = map[string]bool{
	"User-Agent": true, "Traceparent": true, "Tracestate": true,
	"X-Request-Id": true, "X-Correlation-Id": true,
}

// forwardName is the name an inbound header is judged by and forwarded under.
// CGI/WSGI/PHP/Rack map "_" and "-" to the same variable, so the two are one
// name here (Tailscale_User_Login == Tailscale-User-Login).
func forwardName(raw string) string {
	return http.CanonicalHeaderKey(strings.ReplaceAll(raw, "_", "-"))
}

// agentHeaders returns exactly the agent-supplied headers that go upstream. The
// forwarding and the approval binding both use its result, so what an operator
// approves is what is sent. injectHeader is the header the broker sets itself.
//
// Two spellings of one forwarded header (X-Mode and X_Mode) are refused: which
// of them an upstream would believe is anyone's guess.
func agentHeaders(in http.Header, injectHeader string) (http.Header, error) {
	// anything the Connection header names is hop-by-hop too
	hop := map[string]bool{}
	for _, f := range in.Values("Connection") {
		for name := range strings.SplitSeq(f, ",") {
			hop[forwardName(strings.TrimSpace(name))] = true
		}
	}
	if injectHeader != "" {
		hop[forwardName(injectHeader)] = true
	}
	out := make(http.Header, len(in))
	for _, raw := range slices.Sorted(maps.Keys(in)) {
		name := forwardName(raw)
		if hop[name] || dropRequest[name] || dropRequestPrefix(name) {
			continue
		}
		if _, dup := out[name]; dup {
			return nil, contract.NewProblem(contract.CodeInvalidRequest, "header "+name+" is sent under two spellings (- and _ are the same here)")
		}
		out[name] = slices.Clone(in[raw])
	}
	return out, nil
}

// bindHeaders returns the hex SHA-256 a once-approval is bound to and the masked
// preview for the approval card. h comes from agentHeaders. Names are sorted,
// value order is kept, and every string is length-prefixed, so different headers
// cannot encode the same.
func bindHeaders(h http.Header) (sum, preview string) {
	var enc []byte
	put := func(s string) {
		enc = binary.BigEndian.AppendUint64(enc, uint64(len(s)))
		enc = append(enc, s...)
	}
	pv := headersPreview{}
	for _, name := range slices.Sorted(maps.Keys(h)) {
		if unboundHeaders[name] {
			continue
		}
		put(name)
		enc = binary.BigEndian.AppendUint64(enc, uint64(len(h[name])))
		for _, v := range h[name] {
			put(v)
		}
		pv.add(name, h[name])
	}
	d := sha256.Sum256(enc)
	return hex.EncodeToString(d[:]), pv.String()
}

const (
	headersPreviewMax = 1024 // bytes, before the "… N more" line
	headerNameMax     = 64   // runes shown of one name
	headerValueMax    = 128  // runes shown of one value
)

var (
	sensitiveHeader = regexp.MustCompile(`(?i)pass[_-]?w(?:or)?d|passphrase|secret|token|key|auth|credential|cookie|session|signature`)
	// sensitiveHeaderValue catches credentials under a harmless name: a scheme
	// and its credential, or a URL with user info.
	sensitiveHeaderValue = regexp.MustCompile(`(?i)\b(?:bearer|basic|digest)\s|://[^/\s]*@`)
)

// headersPreview collects "Name: value" lines up to headersPreviewMax bytes.
type headersPreview struct {
	b    strings.Builder
	more int
}

func (p *headersPreview) add(name string, vals []string) {
	if sensitiveHeader.MatchString(name) {
		vals = []string{mask} // not even how many there are
	}
	for _, v := range vals {
		if dec := lenientQueryDecode(v); sensitivePair.MatchString(v) || sensitivePair.MatchString(dec) ||
			sensitiveHeaderValue.MatchString(v) || sensitiveHeaderValue.MatchString(dec) {
			v = mask // decided on the whole value, before it is cut
		}
		line := previewText(name, headerNameMax) + ": " + previewText(v, headerValueMax)
		if p.more > 0 || p.b.Len()+1+len(line) > headersPreviewMax {
			p.more++
			continue
		}
		if p.b.Len() > 0 {
			p.b.WriteByte('\n')
		}
		p.b.WriteString(line)
	}
}

func (p *headersPreview) String() string {
	if p.more > 0 {
		return p.b.String() + "\n… " + strconv.Itoa(p.more) + " more"
	}
	return p.b.String()
}

// previewText blanks control, format and line-separator characters, drops
// invalid UTF-8 and cuts s to limit runes.
func previewText(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	n := 0
	for i := range s {
		if n == limit {
			return s[:i] + "…"
		}
		n++
	}
	return s
}

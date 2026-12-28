// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"compress/gzip"
	"io"
	"net/http"
	"strings"
)

// contentCoding inspects every Content-Encoding token on every header line. ok
// is false when the body is encoded in a way the redactor cannot see through.
// The one coding the broker undoes itself is a lone gzip, which it asked for.
func contentCoding(h http.Header) (gzipped, ok bool) {
	var codings []string
	n := 0
	for _, line := range h.Values("Content-Encoding") {
		for tok := range strings.SplitSeq(line, ",") {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if tok == "" {
				continue
			}
			n++
			if tok != "identity" {
				codings = append(codings, tok)
			}
		}
	}
	if len(codings) == 0 {
		return false, true
	}
	if n == 1 && codings[0] == "gzip" {
		return true, true
	}
	return false, false
}

// gunzipReader decodes lazily, so the response headers are not held back until
// the upstream sends its first body bytes.
type gunzipReader struct {
	src io.Reader
	zr  *gzip.Reader
	err error
}

func (g *gunzipReader) Read(p []byte) (int, error) {
	if g.err != nil {
		return 0, g.err
	}
	if g.zr == nil {
		if g.zr, g.err = gzip.NewReader(g.src); g.err != nil {
			return 0, g.err
		}
	}
	return g.zr.Read(p)
}

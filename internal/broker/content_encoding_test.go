// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// F-13: every Content-Encoding token counts, on every header line. An encoded
// body would carry the injected secret past the redactor.
func TestEveryContentEncodingTokenIsChecked(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lines []string
		want  int
	}{
		{"none", nil, 200},
		{"identity", []string{"identity"}, 200},
		{"identity twice", []string{"identity", " Identity , "}, 200},
		{"second line br", []string{"identity", "br"}, 502},
		{"second line gzip", []string{"identity", "gzip"}, 502},
		{"empty then br", []string{"", "br"}, 502},
		{"comma list", []string{"identity, gzip"}, 502},
		{"comma list br", []string{"br, identity"}, 502},
		// Go's transport would undo the gzip and delete both lines, hiding br.
		{"gzip then br", []string{"gzip", "br"}, 502},
		{"double gzip", []string{"gzip", "gzip"}, 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header()["Content-Encoding"] = tc.lines
				if len(tc.lines) > 0 && tc.lines[0] == "gzip" {
					zw := gzipWriter(w)
					io.WriteString(zw, "opaque")
					zw.Close()
					return
				}
				io.WriteString(w, "opaque")
			})
			resp, body := e.do(t, "GET", "/b/api/x", nil, "")
			if resp.StatusCode != tc.want {
				t.Fatalf("status %d, want %d: %s", resp.StatusCode, tc.want, body)
			}
			if tc.want == 502 && strings.Contains(string(body), "opaque") {
				t.Fatalf("encoded body passed through: %q", body)
			}
			if ce := resp.Header.Values("Content-Encoding"); len(ce) != 0 {
				t.Fatalf("Content-Encoding reached the agent: %q", ce)
			}
		})
	}
}

// Decoding must not hold back a stream or invent a body where there is none.
func TestGzipWithoutBodyAndCorruptGzip(t *testing.T) {
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		if r.URL.Path == "/empty" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		io.WriteString(w, "not gzip at all")
	})
	if resp, body := e.do(t, "GET", "/b/api/empty", nil, ""); resp.StatusCode != 204 || len(body) != 0 {
		t.Fatalf("204: %d %q", resp.StatusCode, body)
	}
	req, _ := http.NewRequest("GET", e.srv.URL+"/b/api/corrupt", nil)
	req.Header.Set("Authorization", "Tailvault tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return // aborted before the headers were flushed: also fine
	}
	defer resp.Body.Close()
	if b, err := io.ReadAll(resp.Body); err == nil || strings.Contains(string(b), "not gzip") {
		t.Fatalf("corrupt gzip must abort the response: %q %v", b, err)
	}
}

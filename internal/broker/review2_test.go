// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"bytes"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// encoders an upstream might echo the secret with.
func extraEncodings(sec string) map[string]string {
	hexs := "0123456789abcdef"
	var py, mixed, uri, lowerAll strings.Builder
	for i := 0; i < len(sec); i++ {
		c := sec[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-' || c == '~'
		if alnum || c == '/' && false {
			py.WriteByte(c)
			mixed.WriteByte(c)
			uri.WriteByte(c)
			lowerAll.WriteByte(c)
			continue
		}
		hi, lo := hexs[c>>4], hexs[c&15]
		// python quote keeps '/'
		if c == '/' {
			py.WriteByte(c)
		} else {
			py.WriteString("%" + strings.ToUpper(string([]byte{hi, lo})))
		}
		if i%2 == 0 {
			mixed.WriteString("%" + strings.ToLower(string([]byte{hi, lo})))
		} else {
			mixed.WriteString("%" + strings.ToUpper(string([]byte{hi, lo})))
		}
		if c == ' ' {
			uri.WriteString("%20")
		} else if strings.IndexByte("-_.!~*'()", c) >= 0 {
			uri.WriteByte(c)
		} else {
			uri.WriteString("%" + strings.ToUpper(string([]byte{hi, lo})))
		}
		lowerAll.WriteString("%" + string([]byte{hi, lo}))
	}
	return map[string]string{"pyquote": py.String(), "mixedcase": mixed.String(), "encodeURIComponent": uri.String(), "lower": lowerAll.String()}
}

func TestRedactorTolerantURLEncodings(t *testing.T) {
	for _, sec := range []string{"wJalr/XUtnFEMI+K7MDENG=bPxRfiCYEXAMPLEKEY", testSecret, " lead space/x+y=z"} {
		r := NewRedactor([]byte(sec))
		encs := extraEncodings(sec)
		encs["urlquote"] = url.QueryEscape(sec)
		for name, enc := range encs {
			in := "xx<" + enc + ">yy " + enc
			whole := r.String(in)
			if strings.Count(whole, Marker) != 2 || strings.Contains(whole, "%2") && strings.Contains(whole, enc) {
				t.Fatalf("%s/%q: whole-buffer redaction failed: %q", name, sec, whole)
			}
			for i := 0; i <= len(in); i++ {
				for j := i; j <= len(in); j += 2 {
					var out bytes.Buffer
					w := r.NewWriter(&out)
					w.Write([]byte(in[:i]))
					w.Write([]byte(in[i:j]))
					w.Write([]byte(in[j:]))
					w.Close()
					if out.String() != whole {
						t.Fatalf("%s split %d/%d: got %q want %q", name, i, j, out.String(), whole)
					}
				}
			}
		}
	}
	// near misses are not redacted
	r := NewRedactor([]byte("abcdef"))
	if got := r.String("ab%63de%zz abcde%6"); got != "ab%63de%zz abcde%6" {
		t.Fatalf("near miss mangled: %q", got)
	}
	if got := r.String("ab%63def"); got != Marker {
		t.Fatalf("partial escape: %q", got)
	}
}

// X-Token-injecting service: the agent's session token and cookies must not
// ride upstream even though Header.Set can't overwrite them.
func TestInboundAuthorizationAndCookieStrippedWhenNotInjected(t *testing.T) {
	var mu sync.Mutex
	var got http.Header
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = r.Header.Clone()
		mu.Unlock()
		w.WriteHeader(204)
	})
	resp, _ := e.do(t, "GET", "/b/limited/x", map[string]string{"Cookie": "s=1", "Range": "bytes=0-3", "If-Range": "x"}, "")
	if resp.StatusCode != 204 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, h := range []string{"Authorization", "Cookie", "Range", "If-Range"} {
		if v := got.Values(h); len(v) != 0 {
			t.Errorf("%s reached upstream: %v", h, v)
		}
	}
	if got.Get("X-Token") != testSecret {
		t.Errorf("X-Token = %q", got.Get("X-Token"))
	}
}

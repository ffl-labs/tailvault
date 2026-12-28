// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

// F-04: the HTTPS listener sends HSTS on every response; the plain HTTP broker
// listener never does. Both servers are built by newHTTPServer, as in Run.
func TestHSTSOnlyOnHTTPSListener(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "ok")
	})

	// Borrow httptest's self-signed certificate and trusting client.
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	defer ts.Close()

	for _, tc := range []struct {
		scheme string
		want   []string
	}{
		{"https", []string{"max-age=31536000"}},
		{"http", nil},
	} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if tc.scheme == "https" {
			srv := newHTTPServer("", h, ts.TLS.Clone())
			defer srv.Close()
			go srv.ServeTLS(ln, "", "")
		} else {
			srv := newHTTPServer("", h, nil)
			defer srv.Close()
			go srv.Serve(ln)
		}
		for _, path := range []string{"/", "/missing"} {
			resp, err := ts.Client().Get(tc.scheme + "://" + ln.Addr().String() + path)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if got := resp.Header.Values("Strict-Transport-Security"); !slices.Equal(got, tc.want) {
				t.Errorf("%s %s: HSTS = %q, want %q", tc.scheme, path, got, tc.want)
			}
		}
	}
}

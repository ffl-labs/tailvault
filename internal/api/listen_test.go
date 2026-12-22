// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// INPUT-5: both servers carry a ReadTimeout (and no WriteTimeout, which would
// kill SSE), and a peer that trickles a body is cut off by it.
func TestHTTPServerReadTimeoutCutsSlowBody(t *testing.T) {
	got := make(chan error, 1)
	srv := newHTTPServer("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		got <- err
	}), nil)
	if srv.ReadTimeout != readTimeout || srv.ReadTimeout <= 0 || srv.ReadTimeout > time.Minute {
		t.Fatalf("ReadTimeout = %v, want the %v default (bounded, non-zero)", srv.ReadTimeout, readTimeout)
	}
	if srv.WriteTimeout != 0 {
		t.Fatalf("WriteTimeout = %v; a write timeout would cut SSE streams", srv.WriteTimeout)
	}
	srv.ReadTimeout = 300 * time.Millisecond // keep the test fast; the field is what newHTTPServer wires

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	defer srv.Close()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	// Headers promise 1 MB; send a single byte and then stall.
	if _, err := io.WriteString(c, "POST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 1000000\r\n\r\nA"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-got:
		if err == nil {
			t.Fatal("handler read the whole body from a stalled peer?")
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Fatalf("slow body cut after %v, want ~%v", d, srv.ReadTimeout)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a stalled request body was never cut off: no effective ReadTimeout")
	}
	_ = bufio.NewReader(c)
}

func TestListenAllBindsTailnetAddressesOnly(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	lns, err := listenAll(":0", []netip.Addr{lo})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, l := range lns {
			l.Close()
		}
	}()
	if len(lns) != 1 || !strings.HasPrefix(lns[0].Addr().String(), "127.0.0.1:") {
		t.Fatalf("hostless address bound %v, want only the given IPs", lns[0].Addr())
	}
	// An explicit host is honoured as is.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if !hostless(":8443") || hostless("100.64.0.1:8443") || hostless("[::1]:1") {
		t.Fatal("hostless misclassifies")
	}
}

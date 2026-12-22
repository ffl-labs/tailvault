// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// slowReader yields one SSE event every step, n times.
type slowReader struct {
	ctx  context.Context // like the upstream response body, reading stops when the request context ends
	n    int
	step time.Duration
}

func (s *slowReader) Read(p []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	if s.n == 0 {
		return 0, io.EOF
	}
	s.n--
	time.Sleep(s.step)
	return copy(p, "data: tick\n\n"), nil
}

// INPUT-5: the servers set a ReadTimeout; a streamed (SSE) response that
// outlives it must not be cut (net/http lifts the deadline after the request is
// consumed and streamRedacted clears it explicitly; this guards both).
func TestStreamOutlivesServerReadTimeout(t *testing.T) {
	const events = 8
	srv := &http.Server{ReadTimeout: 250 * time.Millisecond, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = streamRedacted(w, &slowReader{ctx: r.Context(), n: events, step: 120 * time.Millisecond}, NewRedactor([]byte("s3cr3t")))
	})}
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
	_, _ = c.Write([]byte("GET /s HTTP/1.1\r\nHost: t\r\n\r\n"))
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	got := 0
	sc := bufio.NewScanner(c)
	start := time.Now()
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "data: tick") {
			got++
		}
		if got == events {
			break
		}
	}
	if got != events {
		t.Fatalf("stream cut after %d/%d events (%v): the server ReadTimeout killed a long-lived response", got, events, time.Since(start))
	}
	if time.Since(start) < 2*srv.ReadTimeout {
		t.Fatalf("test did not outlive the ReadTimeout (%v)", time.Since(start))
	}
}

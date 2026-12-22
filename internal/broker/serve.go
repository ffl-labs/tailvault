// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// DefaultPlainListen is the plain-HTTP broker listener (SPEC §11): tailnet
// peers reach /b/… over WireGuard, so no TLS is needed on this port.
const DefaultPlainListen = ":8080"

// Handler returns a mux serving only the broker prefix.
func (b *Broker) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle(Prefix, b)
	return mux
}

// NewServer returns the plain-HTTP broker server for addr (DefaultPlainListen
// when empty). There is no WriteTimeout: responses may be long-lived SSE
// streams; the egress guard bounds the upstream side.
func (b *Broker) NewServer(addr string) *http.Server {
	if addr == "" {
		addr = DefaultPlainListen
	}
	return &http.Server{
		Addr:              addr,
		Handler:           b.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

// ListenAndServe runs the plain-HTTP listener until ctx ends, then shuts down
// gracefully (in-flight streams get 10s).
func (b *Broker) ListenAndServe(ctx context.Context, addr string) error {
	srv := b.NewServer(addr)
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := srv.Shutdown(sctx)
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

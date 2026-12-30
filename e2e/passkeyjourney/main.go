// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Command passkeyjourney is a THROWAWAY Tailvault server for the console's
// Playwright passkey journey (SEC-7). It runs the real API, operator
// authentication (go-webauthn), store (SQLite in a temp dir that is deleted on
// exit), audit log and unseal manager; only the tailnet (WhoIs) and keyd are
// stand-ins. It binds to loopback only and rewrites every request's source to
// one fixed tailnet address owned by operator@example.com (or, for the real CLI's Go user agent, to a
// tagged agent node with the enroll grant), so it must never be
// run against, or pointed at, a real vault. Virtual authenticators are only
// ever used against this process.
//
//	go run ./e2e/passkeyjourney            # listens on 127.0.0.1:8788
//
// Extra test-only routes: GET /__kit returns the recovery kit created at
// start-up; GET /__ready returns 204.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/authn/human"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/store"
)

const (
	operatorLogin = "operator@example.com"
	tailnetPeer   = "100.64.0.10"

	// agentPeer is a tagged agent node holding the {"enroll": true} grant (enrollment path A).
	// The enrollment journey runs the real `tailvault enroll` binary, which is told apart from the
	// browser by its Go HTTP user agent (a throwaway-server convenience: both are on loopback, and
	// the signed authority must stay the vault's own host:port, so no other URL could differ).
	agentPeer = "100.64.0.20"
	cliAgent  = "Go-http-client/"
)

// localAPI answers WhoIs with the operator-owned node, or the tagged agent node for agentPeer.
type localAPI struct{}

func (localAPI) WhoIs(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
	if host, _, err := net.SplitHostPort(addr); err == nil && host == agentPeer {
		return &apitype.WhoIsResponse{
			Node:   &tailcfg.Node{StableID: "nodeAgent", Name: "agent-devbox.example.ts.net.", Tags: []string{"tag:tailvault-agent"}},
			CapMap: tailcfg.PeerCapMap{contract.CapAgent: {tailcfg.RawMessage(`{"enroll":true}`)}},
		}, nil
	}
	return &apitype.WhoIsResponse{
		Node:        &tailcfg.Node{StableID: "nodeJourney", Name: "journey.example.ts.net."},
		UserProfile: &tailcfg.UserProfile{LoginName: operatorLogin},
	}, nil
}
func (localAPI) CertPair(context.Context, string) ([]byte, []byte, error) {
	return nil, nil, errors.New("not available")
}
func (localAPI) StatusWithoutPeers(context.Context) (*ipnstate.Status, error) {
	return nil, errors.New("not available")
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "passkeyjourney:", err)
		os.Exit(1)
	}
}

func run() error {
	addr := os.Getenv("PASSKEYJOURNEY_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8788"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to listen on %q: throwaway vault is loopback-only", addr)
	}
	dir, err := os.MkdirTemp("", "tailvault-journey-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := store.Open(ctx, filepath.Join(dir, "journey.db"))
	if err != nil {
		return err
	}
	defer st.Close()

	origin := "http://localhost:" + port
	w, err := api.Wire(ctx, api.Deps{
		Store: st, LocalAPI: localAPI{}, Keyd: fakes.NewKeyService(),
		RPID: "localhost", Origins: []string{origin}, BaseURL: origin,
	}, api.Options{Operators: []string{operatorLogin}, Version: "journey", Log: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))})
	if err != nil {
		return err
	}
	kit, err := w.Seal.Initialize(ctx)
	if err != nil {
		return err
	}
	kitText := kit.Text()
	setupCode, err := human.IssueSetupCode(ctx, st)
	if err != nil {
		return err
	}

	h := w.API.Handler()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /__ready", func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /__kit", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/plain")
		_, _ = rw.Write([]byte(kitText))
	})
	mux.HandleFunc("GET /__setup_code", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "text/plain")
		_, _ = rw.Write([]byte(setupCode))
	})
	mux.Handle("/", http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, p, _ := net.SplitHostPort(r.RemoteAddr)
		peer := tailnetPeer
		if strings.HasPrefix(r.UserAgent(), cliAgent) {
			peer = agentPeer // the real CLI under test, not the browser
		}
		r.RemoteAddr = net.JoinHostPort(peer, p) // what WhoIs keys on
		h.ServeHTTP(rw, r)
	}))

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(sc)
	}()
	fmt.Printf("throwaway vault listening on http://%s/ui/ (operator %s)\n", addr, operatorLogin)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

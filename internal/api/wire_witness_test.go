// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/store"
)

// witnessRefusingKeyd answers wrap/unwrap/health but rejects the witness
// endpoints, as an old keyd does (404).
type witnessRefusingKeyd struct{ contract.KeyService }

func (witnessRefusingKeyd) RegisterAuditKey(context.Context, []byte) error {
	return errors.New("keyd unreachable: status Not Found")
}
func (witnessRefusingKeyd) Checkpoint(context.Context, contract.Checkpoint) error {
	return errors.New("keyd witness unavailable")
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Wire must route witness failures through the rate limiter: many appends
// against a keyd that refuses the witness log "audit witness failing" once
// per step, never one "audit checkpoint" warning per append.
func TestWireRateLimitsWitnessWarnings(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "tv.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	var buf lockedBuf
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	w, err := api.Wire(ctx, api.Deps{
		Store: st, LocalAPI: fakeLocalAPI{}, Keyd: witnessRefusingKeyd{fakes.NewKeyService()},
		RPID: "tailvault.tailnet.ts.net", Origins: []string{"https://tailvault.tailnet.ts.net:8443"}, BaseURL: "https://tailvault.tailnet.ts.net:8443",
	}, api.Options{Operators: []string{"me@example.com"}, Version: "wire-test", Log: log})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Seal.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	w.Audit.Every = 2
	for i := 0; i < 30; i++ {
		if _, err := w.Audit.Append(ctx, contract.Event{ActorType: contract.ActorSystem, Action: "test.event"}); err != nil {
			t.Fatal(err)
		}
	}
	out := buf.String()
	first := strings.Count(out, "audit witness failing")
	if first < 1 || first > 2 { // one per failing step (register, push)
		t.Fatalf("want 1-2 first-failure lines, got %d:\n%s", first, out)
	}
	if n := strings.Count(out, "audit witness still failing"); n != 0 {
		t.Fatalf("repeat within the interval must be suppressed, got %d:\n%s", n, out)
	}
	if n := strings.Count(out, "audit checkpoint"); n != 0 {
		t.Fatalf("per-append warnings leaked past the limiter (%d):\n%s", n, out)
	}
	if ws := w.Seal.Status().AuditWitness; ws.Healthy {
		t.Fatalf("status must show the witness failing: %+v", ws)
	}
}

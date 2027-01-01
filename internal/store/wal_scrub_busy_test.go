// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

type captureLog struct {
	mu   sync.Mutex
	msgs []string
}

func (c *captureLog) Enabled(context.Context, slog.Level) bool { return true }
func (c *captureLog) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, r.Level.String()+" "+r.Message)
	return nil
}
func (c *captureLog) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *captureLog) WithGroup(string) slog.Handler      { return c }

func (c *captureLog) warned() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, m := range c.msgs {
		if strings.HasPrefix(m, "WARN store: write-ahead log not truncated") {
			return true
		}
	}
	return false
}

func walSize(path string) int64 {
	fi, err := os.Stat(path + "-wal")
	if err != nil {
		return 0
	}
	return fi.Size()
}

// With a reader holding the log, a delete returns within about a second and
// warns; once the reader is gone the next delete empties the log, and the
// writer connection has its normal busy timeout back.
func TestWALScrubBusyIsBounded(t *testing.T) {
	s, path := openTest(t)
	ctx := context.Background()
	for _, id := range []string{"sec_b1", "sec_b2"} {
		if err := s.CreateSecret(ctx, contract.Secret{ID: id, Path: "wal/" + id, Kind: contract.SecretGeneric, CreatedAt: day(0)}, reapVersion(t, id, 1, day(0))); err != nil {
			t.Fatal(err)
		}
	}
	lg := &captureLog{}
	old := slog.Default()
	slog.SetDefault(slog.New(lg))
	t.Cleanup(func() { slog.SetDefault(old) })

	rd, err := s.r.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := rd.QueryRow("SELECT count(*) FROM secrets").Scan(&n); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := s.DeleteSecret(ctx, "sec_b1"); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("delete took %v with a reader open; want about 1s at most", d)
	}
	if !lg.warned() {
		t.Fatalf("no warning logged for a checkpoint that stayed busy: %v", lg.msgs)
	}
	_ = rd.Rollback()

	if err := s.DeleteSecret(ctx, "sec_b2"); err != nil {
		t.Fatal(err)
	}
	if sz := walSize(path); sz != 0 {
		t.Fatalf("-wal is %d bytes after the reader closed; want 0", sz)
	}
	var bt int
	if err := s.w.QueryRow("PRAGMA busy_timeout").Scan(&bt); err != nil {
		t.Fatal(err)
	}
	if bt != busyTimeout {
		t.Fatalf("writer busy_timeout is %d ms; want %d", bt, busyTimeout)
	}
}

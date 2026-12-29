// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/keyd"
	"github.com/ffl-labs/tailvault/internal/store"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

// `tailvault backup --every` is the hourly scheduler of the deploy/compose/compose.sidecar.yaml `backup`
// service: it takes a snapshot immediately, keeps running, and exits 0 on SIGTERM.
func TestBackupEveryScheduler(t *testing.T) {
	ctx := context.Background()
	if code, _, _ := run("backup", "--db", "x", "--target", "dir:/tmp/x", "--every", "10s"); code == 0 {
		t.Fatal("--every below 1m accepted")
	}
	kek := make([]byte, keyd.KEKSize)
	rand.Read(kek)
	id := fakes.NewIdentityResolver()
	id.Set(netip.MustParseAddr("127.0.0.1"), contract.Caller{Kind: contract.CallerServer, NodeID: "n", Tags: []string{contract.TagServer},
		Caps: map[string][]json.RawMessage{contract.CapKeyd: {json.RawMessage(`{"unwrap":true}`)}}})
	srv, err := keyd.New(keyd.Config{KEK: kek, Identity: id, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv)
	defer hs.Close()
	dir := t.TempDir()
	db := filepath.Join(dir, "vault.db")
	st, err := store.Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unseal.New(unseal.Config{KeyService: keyd.NewClient(hs.URL, nil), Store: st, Keyring: crypto.NewKeyring()}).Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	st.Close()
	bk := filepath.Join(dir, "backups")

	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() {
		done <- Main([]string{"backup", "--db", db, "--target", "dir:" + bk, "--keyd", hs.URL, "--insecure-keyd", "--every", "1m"}, &out, &errb)
	}()
	deadline := time.Now().Add(20 * time.Second)
	for {
		m, _ := filepath.Glob(filepath.Join(bk, "*.tvbk"))
		if len(m) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no snapshot within 20s: %s", errb.String())
		}
		select {
		case c := <-done:
			t.Fatalf("scheduler exited early (%d): %s", c, errb.String())
		case <-time.After(100 * time.Millisecond):
		}
	}
	// The snapshot is written after the signal handler is installed; SIGTERM must end the loop with 0.
	if p, err := os.FindProcess(os.Getpid()); err == nil {
		_ = p.Signal(syscall.SIGTERM)
	}
	select {
	case c := <-done:
		if c != 0 {
			t.Fatalf("exit %d: %s", c, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("scheduler did not exit on SIGTERM")
	}
}

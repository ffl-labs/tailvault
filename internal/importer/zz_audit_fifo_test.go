// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build unix

package importer_test

// Security audit regression test (docs/security/findings-access-input.md,
// INPUT-2). Fails (times out) on main @ a828709:
//
//	go test -tags securityaudit -run TestAudit -count=1 ./internal/importer/

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/importer"
)

// INPUT-2: importer.ReadFile does os.Open before checking IsRegular, and
// os.Open on a FIFO blocks until a writer appears. A hostile repository whose
// compose file names a FIFO as env_file (inside the project dir, so the
// containment check passes) hangs `tailvault import file docker-compose.yml`
// forever; ctx is never consulted. (scan.go already opens with O_NONBLOCK.)
func TestAuditImportFileDoesNotBlockOnFIFO(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "secrets.env")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	compose := filepath.Join(dir, "docker-compose.yml")
	if err := os.WriteFile(compose, []byte("services:\n  web:\n    image: x\n    env_file: [secrets.env]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := (&importer.FileSource{Path: compose, Fmt: importer.FormatCompose}).Items(ctx)
		done <- err
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		// Release the blocked open so the goroutine can finish.
		if w, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		t.Error("compose import blocked >5s opening a FIFO env_file (ctx deadline 2s was ignored)")
		<-done
	}
	// The same applies to a FIFO passed directly.
	done2 := make(chan error, 1)
	go func() {
		_, err := (&importer.FileSource{Path: fifo, Fmt: importer.FormatDotenv}).Items(context.Background())
		done2 <- err
	}()
	select {
	case <-done2:
	case <-time.After(3 * time.Second):
		if w, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		t.Error("import file blocked >3s on a FIFO instead of refusing a non-regular file")
		<-done2
	}
}

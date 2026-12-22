// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build unix

package keepass

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func heldFIFO(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "held.fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	r, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	w, err := os.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close(); r.Close() })
	return p
}

func refused(t *testing.T, what string, f func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("%s: want not a regular file, got %v", what, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s blocked for more than 2s on a FIFO", what)
	}
}

func TestSourceItemsRefusesFIFO(t *testing.T) {
	p := heldFIFO(t)
	refused(t, "Source.Items", func() error {
		_, err := Source{File: p, Creds: func() (Creds, error) { return Creds{}, nil }}.Items(context.Background())
		return err
	})
}

func TestReadBoundedKeyfileRefusesFIFO(t *testing.T) {
	p := heldFIFO(t)
	refused(t, "readBounded", func() error { _, err := readBounded(p, 1<<20); return err })
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build unix

package bitwarden

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO that a writer holds open must be refused, not read forever.
func TestReadExportRefusesFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "export.json")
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
	done := make(chan error, 1)
	go func() {
		_, err := ReadExport(p, func() (string, error) { return "", nil })
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("want not a regular file, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadExport blocked for more than 2s on a FIFO")
	}
}

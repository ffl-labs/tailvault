// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build unix

package infisical_test

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// heldFIFO returns a FIFO with an O_NONBLOCK reader and a writer open for the
// life of the test, so a plain read of it blocks instead of seeing EOF.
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
		r.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close(); r.Close() })
	return p
}

func TestClientSecretFileRefusesHeldFIFO(t *testing.T) {
	fifo := heldFIFO(t)
	h := newHarness(t, baseSecrets)
	done := make(chan error, 1)
	go func() { _, _, err := h.run(t, "--client-secret-file", fifo); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("want a \"not a regular file\" error, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("--client-secret-file blocked for more than 2s on a FIFO")
	}
}

func TestClientSecretFileFollowsSymlinkAndNeedsOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "secret")
	if err := os.WriteFile(real, []byte(csecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, baseSecrets)
	if _, _, err := h.run(t, "--client-secret-file", link); err != nil {
		t.Fatalf("symlinked 0600 secret file: %v", err)
	}
	if err := os.Chmod(real, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.run(t, "--client-secret-file", link); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("want a permission refusal, got %v", err)
	}
}

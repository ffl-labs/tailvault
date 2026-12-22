// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build unix

package importer_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/importer"
)

// heldFIFO returns a FIFO that has a reader (O_NONBLOCK) and a writer open for
// the life of the test, so a plain read of it blocks instead of seeing EOF.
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

// within runs f and fails the test if it does not return in 2s (the blocked
// goroutine is released by the cleanup closing the FIFO).
func within(t *testing.T, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("call blocked for more than 2s on a non-regular file")
		return nil
	}
}

// The IsRegular refusal is the only thing that stops a hang on a FIFO that a
// writer holds open (O_NONBLOCK alone only helps when there is no writer):
// the read would block in the poller and never consult ctx.
func TestImportFileRefusesNonRegularFiles(t *testing.T) {
	for name, path := range map[string]string{
		"fifo with a writer": heldFIFO(t),
		"/dev/zero":          "/dev/zero",
		"/dev/null":          "/dev/null",
		"directory":          t.TempDir(),
	} {
		t.Run(name, func(t *testing.T) {
			err := within(t, func() error {
				_, err := (&importer.FileSource{Path: path, Fmt: importer.FormatDotenv}).Items(context.Background())
				return err
			})
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("want a \"not a regular file\" error, got %v", err)
			}
		})
	}
}

func TestOpenRegular(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.WriteFile(real, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	f, err := importer.OpenRegular(link, 0) // an operator-named symlink is followed
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := importer.OpenRegular(link, syscall.O_NOFOLLOW); err == nil {
		t.Error("O_NOFOLLOW must refuse a symlink")
	}
	err = within(t, func() error { _, err := importer.OpenRegular(heldFIFO(t), 0); return err })
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("FIFO: %v", err)
	}
}

// --password-file / --token-file readers.
func TestReadSecretFileRefusesFIFO(t *testing.T) {
	err := within(t, func() error { _, err := importer.ReadSecretFile(heldFIFO(t), "token"); return err })
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("want not a regular file, got %v", err)
	}
	// and still reads a 0600 regular file through a symlink
	dir := t.TempDir()
	real := filepath.Join(dir, "tok")
	if err := os.WriteFile(real, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "tok.link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if got, err := importer.ReadSecretFile(link, "token"); err != nil || got != "s3cret" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func newAge(dir string) *AgeFileStore {
	return &AgeFileStore{Path: filepath.Join(dir, "kek.age"), Passphrase: []byte("pw"), WorkFactor: 10}
}

func TestAgeStoreRotateKeepsRetiredUntilDropped(t *testing.T) {
	dir := t.TempDir()
	s := newAge(dir)
	if err := s.Rotate(); err == nil {
		t.Fatal("rotate without a KEK succeeded")
	}
	if err := s.Provision(); err != nil {
		t.Fatal(err)
	}
	k1, _ := s.Load()
	if r, err := s.LoadRetired(); r != nil || err != nil {
		t.Fatalf("fresh store has retired KEK: %v %v", r, err)
	}
	if err := s.Rotate(); err != nil {
		t.Fatal(err)
	}
	k2, err := s.Load()
	if err != nil || bytes.Equal(k1, k2) {
		t.Fatalf("current KEK did not change: %v", err)
	}
	ret, err := s.LoadRetired()
	if err != nil || !bytes.Equal(ret, k1) {
		t.Fatalf("retired KEK is not the previous one: %v", err)
	}
	err = s.Rotate()
	if err == nil || !strings.Contains(err.Error(), "retired KEK already exists") {
		t.Fatalf("second rotate: %v", err)
	}
	var p *contract.Problem
	if !errors.As(err, &p) || p.Code != contract.CodeConflict || p.Retryable {
		t.Fatalf("refusal is not a non-retryable conflict problem: %#v", err)
	}
	if _, err := os.Stat(s.Path + newSuffix); !os.IsNotExist(err) {
		t.Fatalf("refused rotation left %s behind (%v)", s.Path+newSuffix, err)
	}
	if err := s.DropRetired(); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.LoadRetired(); r != nil {
		t.Fatal("retired KEK survived DropRetired")
	}
	if err := s.DropRetired(); err != nil {
		t.Fatalf("DropRetired is not idempotent: %v", err)
	}
	if err := s.Rotate(); err != nil {
		t.Fatalf("rotate after drop: %v", err)
	}
}

// A crash between linking the retired file and renaming the new one leaves
// current == retired; re-running resumes instead of failing.
func TestAgeStoreRotateResumesAfterCrash(t *testing.T) {
	dir := t.TempDir()
	s := newAge(dir)
	if err := s.Provision(); err != nil {
		t.Fatal(err)
	}
	k1, _ := s.Load()
	if err := os.Link(s.Path, s.Path+retiredSuffix); err != nil { // step 1 of rotateFiles, then "crash"
		t.Fatal(err)
	}
	if err := s.Rotate(); err != nil {
		t.Fatalf("resume: %v", err)
	}
	k2, _ := s.Load()
	ret, _ := s.LoadRetired()
	if bytes.Equal(k1, k2) || !bytes.Equal(ret, k1) {
		t.Fatal("resumed rotation did not end with new current and old retired")
	}
	// A stale .new left by a crash before the link does not block rotation.
	dir2 := t.TempDir()
	s2 := newAge(dir2)
	_ = s2.Provision()
	if err := os.WriteFile(s2.Path+newSuffix, []byte("garbage"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := s2.Rotate(); err != nil {
		t.Fatalf("stale .new: %v", err)
	}
}

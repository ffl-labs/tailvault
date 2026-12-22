// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"filippo.io/age"
)

// KEKSize is the KEK length in bytes (256-bit).
const KEKSize = 32

// KEKStore persists the KEK at rest.
type KEKStore interface {
	// Kind names the backend ("tpm2" or "age-file") for logs and health.
	Kind() string
	// Exists reports whether a KEK has been provisioned.
	Exists() bool
	// Provision generates a fresh KEK and stores it. It fails if one exists.
	Provision() error
	// Load returns the KEK. The caller owns (and should zero) the slice.
	Load() ([]byte, error)
}

// AgeFileStore keeps the KEK in a file that is mode 0400 and encrypted with
// an age scrypt passphrase supplied at keyd boot.
type AgeFileStore struct {
	Path       string
	Passphrase []byte
	// WorkFactor is the scrypt log2(N); 0 uses age's default (18).
	WorkFactor int
}

func (s *AgeFileStore) Kind() string { return "age-file" }

func (s *AgeFileStore) Exists() bool {
	_, err := os.Stat(s.Path)
	return err == nil
}

func (s *AgeFileStore) Provision() error {
	if s.Exists() {
		return fmt.Errorf("keyd: KEK file %s already exists", s.Path)
	}
	if len(s.Passphrase) == 0 {
		return errors.New("keyd: empty passphrase")
	}
	kek := make([]byte, KEKSize)
	if _, err := rand.Read(kek); err != nil {
		return err
	}
	defer zero(kek)
	rcpt, err := age.NewScryptRecipient(string(s.Passphrase))
	if err != nil {
		return err
	}
	if s.WorkFactor > 0 {
		rcpt.SetWorkFactor(s.WorkFactor)
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, rcpt)
	if err != nil {
		return err
	}
	if _, err := w.Write(kek); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return writeNew(s.Path, buf.Bytes(), 0o400)
}

func (s *AgeFileStore) Load() ([]byte, error) {
	fi, err := os.Stat(s.Path)
	if err != nil {
		return nil, fmt.Errorf("keyd: KEK file: %w", err)
	}
	if fi.Mode().Perm() != 0o400 {
		return nil, fmt.Errorf("keyd: KEK file %s must be mode 0400, is %04o", s.Path, fi.Mode().Perm())
	}
	data, err := os.ReadFile(s.Path)
	if err != nil {
		return nil, err
	}
	id, err := age.NewScryptIdentity(string(s.Passphrase))
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(bytes.NewReader(data), id)
	if err != nil {
		return nil, errors.New("keyd: cannot decrypt KEK file (wrong passphrase or corrupt file)")
	}
	kek, err := io.ReadAll(io.LimitReader(r, KEKSize+1))
	if err != nil || len(kek) != KEKSize {
		zero(kek)
		return nil, errors.New("keyd: KEK file has wrong length")
	}
	return kek, nil
}

// writeNew creates path exclusively with perm, via a temp file + link so a
// crash never leaves a partial KEK file under the final name.
func writeNew(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".kek-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Link(tmp.Name(), path) // fails if path exists
}

func zero(b []byte) { clear(b) }

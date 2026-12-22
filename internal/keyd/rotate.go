// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// KEK rotation (CRYPTO-5).
//
// keyd keeps ONE current KEK and at most one retired KEK. A blob wrapped
// under the retired KEK still unwraps (so a vault that has not been re-wrapped
// yet keeps unsealing) but every new wrap uses the current KEK. The operator
// flow is:
//
//  1. keyd host:  tailvault keyd rotate           new KEK current, old one retired
//     restart keyd
//  2. vault host: tailvault keyd rotate --rewrap  MK re-wrapped under the new KEK
//  3. keyd host:  tailvault keyd rotate --drop-retired   (after fresh backups)
//
// Each step is atomic on its own (file rename / one DB write), so a crash
// between steps leaves a working system.

const (
	retiredSuffix = ".prev"
	newSuffix     = ".new"
)

// KEKRotator is implemented by KEK stores that can keep a retired generation.
type KEKRotator interface {
	KEKStore
	// Rotate provisions a new KEK as current and keeps the previous one as
	// the retired generation. It refuses while a different retired KEK exists.
	Rotate() error
	// LoadRetired returns the retired KEK, or nil when none exists.
	LoadRetired() ([]byte, error)
	// DropRetired deletes the retired KEK (idempotent).
	DropRetired() error
}

var (
	_ KEKRotator = (*AgeFileStore)(nil)
	_ KEKRotator = (*TPMStore)(nil)
)

// rotateFiles makes newPath current and keeps the old current file as
// path+".prev". Crash-safe: the old file is hard-linked to .prev first, then
// the new file is renamed over path atomically, so path always names a valid
// KEK file. Re-running after a crash between the two steps resumes.
func rotateFiles(path, newPath string) error {
	prev := path + retiredSuffix
	cur, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("keyd: read current KEK: %w", err)
	}
	if old, err := os.ReadFile(prev); err == nil {
		if !bytes.Equal(old, cur) {
			return errRetiredExists(prev)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.Link(path, prev); err != nil {
			return fmt.Errorf("keyd: retire current KEK: %w", err)
		}
	} else {
		return err
	}
	if err := os.Rename(newPath, path); err != nil {
		return fmt.Errorf("keyd: install new KEK: %w", err)
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func errRetiredExists(prev string) error {
	return contract.NewProblem(contract.CodeConflict, fmt.Sprintf("keyd: a retired KEK already exists (%s): re-wrap the vault (`keyd rotate --rewrap`), then run `keyd rotate --drop-retired` before rotating again", prev))
}

// checkRetiredFree refuses a rotation while a retired KEK that differs from
// the current one exists. It runs BEFORE any new KEK is provisioned so a
// refusal leaves no file behind. An identical retired file is the resume case
// of a crash between linking it and installing the new KEK.
func checkRetiredFree(path string) error {
	old, err := os.ReadFile(path + retiredSuffix)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	cur, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("keyd: read current KEK: %w", err)
	}
	if !bytes.Equal(old, cur) {
		return errRetiredExists(path + retiredSuffix)
	}
	return nil
}

func dropFile(path string) error {
	if err := os.Remove(path + retiredSuffix); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func retiredExists(path string) bool {
	_, err := os.Stat(path + retiredSuffix)
	return err == nil
}

// Rotate implements KEKRotator.
func (s *AgeFileStore) Rotate() error {
	if !s.Exists() {
		return usage(fmt.Sprintf("keyd: no KEK at %s to rotate; run `keyd init` first", s.Path))
	}
	if err := checkRetiredFree(s.Path); err != nil {
		return err
	}
	newPath := s.Path + newSuffix
	_ = os.Remove(newPath) // stale leftover of an interrupted rotation
	ns := &AgeFileStore{Path: newPath, Passphrase: s.Passphrase, WorkFactor: s.WorkFactor}
	if err := ns.Provision(); err != nil {
		_ = os.Remove(newPath)
		return err
	}
	if err := rotateFiles(s.Path, newPath); err != nil {
		_ = os.Remove(newPath)
		return err
	}
	return nil
}

// LoadRetired implements KEKRotator.
func (s *AgeFileStore) LoadRetired() ([]byte, error) {
	if !retiredExists(s.Path) {
		return nil, nil
	}
	return (&AgeFileStore{Path: s.Path + retiredSuffix, Passphrase: s.Passphrase, WorkFactor: s.WorkFactor}).Load()
}

// DropRetired implements KEKRotator.
func (s *AgeFileStore) DropRetired() error { return dropFile(s.Path) }

// Rotate implements KEKRotator.
func (s *TPMStore) Rotate() error {
	if !s.Exists() {
		return usage(fmt.Sprintf("keyd: no TPM KEK at %s to rotate; run `keyd init` first", s.Path))
	}
	if err := checkRetiredFree(s.Path); err != nil {
		return err
	}
	newPath := s.Path + newSuffix
	_ = os.Remove(newPath)
	ns := &TPMStore{Path: newPath, Device: s.Device, PCRs: s.PCRs, AuthFile: s.AuthFile, open: s.open}
	if err := ns.Provision(); err != nil {
		_ = os.Remove(newPath)
		return err
	}
	if err := rotateFiles(s.Path, newPath); err != nil {
		_ = os.Remove(newPath)
		return err
	}
	return nil
}

// LoadRetired implements KEKRotator.
func (s *TPMStore) LoadRetired() ([]byte, error) {
	if !retiredExists(s.Path) {
		return nil, nil
	}
	return (&TPMStore{Path: s.Path + retiredSuffix, Device: s.Device, PCRs: s.PCRs, AuthFile: s.AuthFile, open: s.open}).Load()
}

// DropRetired implements KEKRotator.
func (s *TPMStore) DropRetired() error { return dropFile(s.Path) }

// RotateOptions is the keyd-host half of `tailvault keyd rotate`.
type RotateOptions struct {
	Options
	// DropRetired deletes the retired KEK instead of provisioning a new one.
	DropRetired bool
}

// Register registers the flags the keyd-host half reads.
func (r *RotateOptions) Register(fs *flag.FlagSet) {
	fs.StringVar(&r.DataDir, "data", "/var/lib/tailvault-keyd", "keyd host: state directory holding the KEK")
	fs.StringVar(&r.Backend, "kek-backend", "auto", "keyd host: auto|tpm2|age (auto = tpm2 when "+DefaultTPMDevice+" exists)")
	fs.StringVar(&r.PassphraseFile, "passphrase-file", os.Getenv(EnvPassphraseFile), "keyd host, age backend: file holding the passphrase (default: read stdin)")
	fs.StringVar(&r.TPMDevice, "tpm-device", DefaultTPMDevice, "keyd host: TPM2 resource manager device")
	fs.BoolVar(&r.DropRetired, "drop-retired", false, "keyd host: delete the retired KEK (only after --rewrap and fresh backups)")
}

// RunRotate provisions a new KEK (keeping the old one retired) or, with
// DropRetired, deletes the retired one. The vault-side re-wrap lives in
// cmd/tailvault (rotate.RewrapKeyd).
func RunRotate(_ context.Context, r RotateOptions, stdin io.Reader, stdout io.Writer) error {
	o := r.Options
	st, err := o.OpenStore(stdin)
	if err != nil {
		return usage(err.Error())
	}
	rot, ok := st.(KEKRotator)
	if !ok {
		return usage("KEK backend " + st.Kind() + " does not support rotation")
	}
	if !st.Exists() {
		return usage("no KEK in " + o.DataDir + "; run `tailvault keyd init` first")
	}
	if r.DropRetired {
		if err := rot.DropRetired(); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "keyd: retired KEK deleted. Blobs wrapped under it (older snapshots' keyd copy) can no longer be unwrapped.\n")
		return nil
	}
	if err := rot.Rotate(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, `keyd: new KEK provisioned (%s backend) in %s; the previous KEK is kept as the retired generation.
Next:
  1. restart keyd (it loads the current and the retired KEK)
  2. on the vault host: tailvault keyd rotate --rewrap --db <vault.db> --keyd <url>
  3. take fresh backups, then here: tailvault keyd rotate --drop-retired
`, st.Kind(), o.DataDir)
	return nil
}

func usage(msg string) error { return contract.NewProblem(contract.CodeInvalidRequest, msg) }

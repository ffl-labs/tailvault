// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Seal and mode names reported on GET /v1/health and in the vault's status.
const (
	SealTPM2     = "tpm2"
	SealSoftware = "software"

	ModeProduction = "production"
	ModeEvaluation = "evaluation"
)

// evalPassphraseFile is the generated passphrase file kept in the data
// directory in evaluation mode.
const evalPassphraseFile = "eval-passphrase"

// SealName maps a KEKStore.Kind to the seal name shown to operators.
func SealName(kind string) string {
	switch kind {
	case "tpm2":
		return SealTPM2
	case "age-file":
		return SealSoftware
	}
	return kind
}

// ModeName names the run mode.
func ModeName(eval bool) string {
	if eval {
		return ModeEvaluation
	}
	return ModeProduction
}

// EvalBanner is the multi-line banner logged on every evaluation-mode start.
func EvalBanner() []string {
	return []string{
		"################################################################",
		"##  TAILVAULT KEYD: EVALUATION MODE  -  NOT FOR PRODUCTION      ##",
		"##                                                            ##",
		"##  The key-encryption key is sealed in software, and its     ##",
		"##  passphrase is stored next to it on this disk. Anyone who  ##",
		"##  can read this host's disk can decrypt the vault.          ##",
		"##  Any local process is trusted as the vault. No tailnet     ##",
		"##  identity is checked.                                      ##",
		"##  Do not store real secrets. Use TPM mode for production    ##",
		"##  (docs/keyd.md).                                           ##",
		"################################################################",
	}
}

func logBanner(log *slog.Logger) {
	for _, l := range EvalBanner() {
		log.Warn(l)
	}
}

// announce logs the startup warnings: the evaluation banner in eval mode, a
// software-seal warning otherwise. TPM mode logs nothing extra.
func announce(log *slog.Logger, o Options, kind string) {
	switch {
	case o.Eval:
		logBanner(log)
	case kind == "age-file":
		log.Warn("keyd KEK is software-sealed (age passphrase file), not TPM-sealed: "+
			"anyone with the passphrase and the KEK file can decrypt the vault; "+
			"use a TPM2 for production (see docs/keyd.md)",
			"kek_backend", kind, "kek_file", filepath.Join(o.DataDir, "kek.age"))
	}
}

// evalPassphrase returns the passphrase for evaluation mode, creating a random
// one (mode 0400) in dir on first use so a first try needs no setup.
func evalPassphrase(dir string) ([]byte, error) {
	p := filepath.Join(dir, evalPassphraseFile)
	if b, err := os.ReadFile(p); err == nil {
		if len(b) == 0 {
			return nil, errors.New("keyd: empty " + p)
		}
		return b, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	pw := []byte(hex.EncodeToString(raw))
	if err := writeNew(p, pw, 0o400); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	return os.ReadFile(p)
}

// evalResolver authenticates by loopback address only: evaluation mode runs
// keyd on the vault's host, so any local process is treated as the vault.
// Anything not from loopback is refused.
type evalResolver struct{}

func (evalResolver) Resolve(_ context.Context, remote netip.AddrPort) (contract.Caller, error) {
	if !remote.Addr().Unmap().IsLoopback() {
		return contract.Caller{}, contract.NewProblem(contract.CodeNotGranted, "evaluation mode accepts loopback callers only")
	}
	grant, _ := json.Marshal(contract.CapKeydGrant{Unwrap: true})
	return contract.Caller{
		Kind:     contract.CallerServer,
		NodeID:   "eval-local",
		NodeName: "eval-local",
		Tags:     []string{contract.TagServer},
		Addr:     remote.Addr(),
		Caps:     map[string][]json.RawMessage{contract.CapKeyd: {grant}},
	}, nil
}

// checkEval validates evaluation-mode options.
func (o Options) checkEval() error {
	if !o.Eval {
		return nil
	}
	switch o.Backend {
	case "tpm2":
		return errors.New("--eval uses software sealing; it cannot be combined with --kek-backend tpm2")
	}
	host, _, err := net.SplitHostPort(o.Listen)
	if err != nil {
		return fmt.Errorf("--listen: %w", err)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return errors.New("--eval requires a loopback --listen address such as 127.0.0.1:8443")
	}
	return nil
}

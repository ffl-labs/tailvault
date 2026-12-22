// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// vaultprobe is a live-check helper for the S20 backup/restore e2e
// (e2e/backup/live-check.sh). It operates directly on a vault database file:
//
//	vaultprobe seed  --db FILE --keyd URL   unseal via keyd, add a canary secret, audit events + checkpoint
//	vaultprobe check --db FILE [--keyd URL] [--kit-file F]
//	                                        unseal (keyd first, else kit), read the canary secret back,
//	                                        verify the audit chain; exit 1 on any failure
//
// It never prints key material or the kit. The canary value is a fixed
// non-secret string.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/keyd"
	"github.com/ffl-labs/tailvault/internal/store"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

const (
	canaryPath  = "e2e/s20/canary"
	canaryValue = "s20-live-canary-value"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: vaultprobe seed|check ...")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	db := fs.String("db", "", "vault database")
	keydURL := fs.String("keyd", "", "keyd URL")
	kitFile := fs.String("kit-file", "", "recovery kit file")
	fs.Parse(os.Args[2:])
	if *db == "" {
		fmt.Fprintln(os.Stderr, "--db required")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "seed":
		err = seed(*db, *keydURL)
	case "check":
		err = check(*db, *keydURL, *kitFile)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}

func unsealed(ctx context.Context, st *store.Store, keydURL, kitFile string) (*crypto.Keyring, string, error) {
	ring := crypto.NewKeyring()
	var ks contract.KeyService
	if keydURL != "" {
		ks = keyd.NewClient(keydURL, nil)
	}
	m := unseal.New(unseal.Config{KeyService: ks, Store: st, Keyring: ring, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if ks != nil {
		if err := m.TryKeyd(ctx); err == nil {
			return ring, "keyd", nil
		} else if kitFile == "" {
			return nil, "", fmt.Errorf("keyd unseal: %w", err)
		}
	}
	if kitFile == "" {
		return nil, "", fmt.Errorf("need --keyd or --kit-file")
	}
	kit, err := os.ReadFile(kitFile)
	if err != nil {
		return nil, "", err
	}
	if err := m.UnsealWithRecovery(ctx, string(kit)); err != nil {
		return nil, "", fmt.Errorf("recovery-kit unseal: %w", err)
	}
	return ring, "recovery-kit", nil
}

func seed(dbPath, keydURL string) error {
	ctx := context.Background()
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ring, via, err := unsealed(ctx, st, keydURL, "")
	if err != nil {
		return err
	}
	b := make([]byte, 6)
	rand.Read(b)
	id := "sec_s20_" + hex.EncodeToString(b)
	aad := []byte(id + "|1")
	env, err := ring.Seal(aad, []byte(canaryValue))
	if err != nil {
		return err
	}
	now := time.Now()
	if err := st.CreateSecret(ctx, contract.Secret{ID: id, Path: canaryPath, Kind: contract.SecretKind("generic"), CreatedAt: now},
		contract.SecretVersion{SecretID: id, Version: 1, Envelope: env, AADHash: []byte("h"), CreatedBy: "s20-live", CreatedAt: now}); err != nil {
		return err
	}
	// nil keyd: a forked scratch copy must never push its checkpoints into the live keyd witness
	alog := audit.New(st, ring, nil, nil)
	for i := 0; i < 20; i++ {
		if _, err := alog.Append(ctx, contract.Event{ActorType: contract.ActorAgent, ActorID: "s20-live", Action: "broker.request", Meta: map[string]any{"i": i}}); err != nil {
			return err
		}
	}
	if err := alog.Checkpoint(ctx); err != nil {
		return err
	}
	fmt.Printf("seeded %s (unsealed via %s): 1 secret, 20 audit events + checkpoint\n", canaryPath, via)
	return nil
}

func check(dbPath, keydURL, kitFile string) error {
	ctx := context.Background()
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ring, via, err := unsealed(ctx, st, keydURL, kitFile)
	if err != nil {
		return err
	}
	sec, err := st.GetSecretByPath(ctx, canaryPath)
	if err != nil {
		return fmt.Errorf("canary secret missing: %w", err)
	}
	sv, err := st.GetSecretVersion(ctx, sec.ID, 1)
	if err != nil {
		return err
	}
	pt, err := ring.Open([]byte(sec.ID+"|1"), sv.Envelope)
	if err != nil || string(pt) != canaryValue {
		return fmt.Errorf("canary did not read back: %v", err)
	}
	if err := audit.New(st, ring, nil, nil).Verify(ctx, 0, 0); err != nil {
		return fmt.Errorf("audit verify: %w", err)
	}
	fmt.Printf("check ok: unsealed via %s, canary secret %s read back, audit chain verified\n", via, canaryPath)
	return nil
}

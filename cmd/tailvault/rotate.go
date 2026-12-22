// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/keyd"
	"github.com/ffl-labs/tailvault/internal/rotate"
	"github.com/ffl-labs/tailvault/internal/store"
)

// CRYPTO-5: `rotate mk`, `keyd rotate`.

// rotateMKOutput is the --json output of `tailvault rotate mk`. It carries
// the NEW recovery kit identity (a secret): store it offline and do not log it.
type rotateMKOutput struct {
	Recipient string `json:"recipient"`
	Identity  string `json:"identity"`
	Versions  int    `json:"versions_resealed"`
	OldKeyID  string `json:"old_key_id"`
	NewKeyID  string `json:"new_key_id"`
	AuditSeq  int64  `json:"audit_seq"`
	Witnessed bool   `json:"witnessed"`
}

const rotatedNote = `The master key was rotated. The previous recovery kit, the previous keyd copy and
the previous master key no longer open this database. Next:
  1. store the new kit offline, then restart the vault server (it holds the old key in memory)
  2. take a fresh snapshot now (tailvault backup ...)
  3. snapshots taken BEFORE this rotation still open with the OLD kit and the old keyd copy
     until you delete them; only deleting them (and the old kit) crypto-shreds them
     (see docs/guide/operator.md, "Key rotation and crypto-shredding")`

func runRotateMK(e *env, args []string) error {
	fs := newFlags("rotate mk", e)
	db := fs.String("db", "", "vault database path (stop the server first)")
	keydURL := fs.String("keyd", os.Getenv(contract.EnvKeydURL), "keyd URL (recovers the master key and wraps the new one)")
	kitFile := fs.String("kit-file", "", "current recovery kit file, if keyd cannot recover the key ('-' = stdin)")
	insecure := fs.Bool("insecure-keyd", false, insecureKeydUsage)
	reason := fs.String("reason", "", "free-text reason recorded in the audit event")
	if err := fs.Parse(args); err != nil {
		return usageErr(err.Error())
	}
	if *db == "" {
		return usageErr("rotate mk needs --db")
	}
	if *keydURL == "" {
		return usageErr("rotate mk needs --keyd (or TAILVAULT_KEYD_URL): keyd wraps the new master key")
	}
	cur, err := readKit(*kitFile)
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := store.OpenExclusive(ctx, *db)
	if err != nil {
		return err
	}
	defer st.Close()
	ks, err := keydClient(*keydURL, *insecure)
	if err != nil {
		return err
	}
	res, err := rotate.RotateMK(ctx, rotate.Options{Store: st, Keyd: ks, Kit: cur, Reason: *reason})
	if err != nil {
		return err
	}
	if e.JSON {
		return json.NewEncoder(e.Stdout).Encode(rotateMKOutput{Recipient: res.Kit.Recipient, Identity: res.Kit.Identity,
			Versions: res.Versions, OldKeyID: res.OldKeyID, NewKeyID: res.NewKeyID, AuditSeq: res.AuditSeq, Witnessed: res.Witnessed})
	}
	fmt.Fprint(e.Stdout, res.Kit.Text())
	if q, err := res.Kit.QR(); err == nil {
		fmt.Fprint(e.Stdout, "\n", q)
	}
	fmt.Fprintf(e.Stderr, "re-sealed %d secret versions (key %s -> %s), audit event seq %d, keyd witness: %v\n%s\n",
		res.Versions, res.OldKeyID, res.NewKeyID, res.AuditSeq, res.Witnessed, rotatedNote)
	return nil
}

// runKeydRotate is `tailvault keyd rotate`. On the keyd host it provisions a
// new KEK (or, with --drop-retired, deletes the retired one). With --rewrap
// it runs on the vault host and re-wraps the MK under keyd's current KEK.
func runKeydRotate(e *env, args []string) error {
	fs := newFlags("keyd rotate", e)
	var ro keyd.RotateOptions
	ro.Register(fs)
	rewrap := fs.Bool("rewrap", false, "vault host: re-wrap the master key under keyd's current KEK (run after `keyd rotate` and a keyd restart)")
	db := fs.String("db", "", "vault host, --rewrap: vault database path (stop the server first)")
	keydURL := fs.String("keyd", os.Getenv(contract.EnvKeydURL), "vault host, --rewrap: keyd URL (must already serve the new KEK)")
	kitFile := fs.String("kit-file", "", "vault host, --rewrap: current recovery kit file, if keyd cannot recover the key ('-' = stdin)")
	insecure := fs.Bool("insecure-keyd", false, insecureKeydUsage)
	if err := fs.Parse(args); err != nil {
		return usageErr(err.Error())
	}
	if !*rewrap {
		return keyd.RunRotate(e.Ctx, ro, e.Stdin, e.Stdout)
	}
	if ro.DropRetired {
		return usageErr("--rewrap and --drop-retired run on different hosts; run them separately")
	}
	if *db == "" || *keydURL == "" {
		return usageErr("keyd rotate --rewrap needs --db and --keyd (or TAILVAULT_KEYD_URL)")
	}
	cur, err := readKit(*kitFile)
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := store.OpenExclusive(ctx, *db)
	if err != nil {
		return err
	}
	defer st.Close()
	ks, err := keydClient(*keydURL, *insecure)
	if err != nil {
		return err
	}
	if err := rotate.RewrapKeyd(ctx, st, ks, cur, nil); err != nil {
		return err
	}
	if e.JSON {
		fmt.Fprintln(e.Stdout, `{"rewrapped":true}`)
		return nil
	}
	fmt.Fprintln(e.Stdout, "master key re-wrapped under keyd's current KEK.\nNext: take a fresh snapshot, then on the keyd host run `tailvault keyd rotate --drop-retired`.")
	return nil
}

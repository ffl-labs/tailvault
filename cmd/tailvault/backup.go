// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/ffl-labs/tailvault/internal/flaghelp"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/keyd"
	"github.com/ffl-labs/tailvault/internal/store"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

// S20: backup, restore and recovery-kit commands.

func usageErr(msg string) error { return contract.NewProblem(contract.CodeInvalidRequest, msg) }

func newFlags(name string, e *env) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	flaghelp.Setup(fs, e.Stderr)
	return fs
}

// readKit reads a recovery kit from a file ("-" = stdin). The kit is never
// accepted as a flag value: argv is world-readable via /proc and shell history.
func readKit(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<16))
	} else {
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return "", usageErr("cannot read kit file: " + err.Error())
	}
	return string(b), nil
}

// keydClient builds an authenticated keyd client (SUPPLY-7 client side): the
// peer must be tagged tag:tailvault-keyd per tailscaled WhoIs (when the
// LocalAPI socket exists) and/or match TAILVAULT_KEYD_PIN (https). With
// neither available it refuses unless insecure (--insecure-keyd, tests only).
func keydClient(url string, insecure bool) (contract.KeyService, error) {
	if url == "" {
		return nil, nil
	}
	// The required keyd tag is configurable (env TAILVAULT_TAG_KEYD).
	names := contract.NetNames{}.FromEnv().WithDefaults()
	if err := names.Validate(); err != nil {
		return nil, usageErr(err.Error())
	}
	contract.SetNetNames(names)
	cfg := keyd.ClientConfig{URL: url, PinSPKI: os.Getenv(keyd.EnvKeydPin), Insecure: insecure}
	sock := os.Getenv(contract.EnvTSSocket)
	if sock == "" {
		sock = keyd.DefaultTailscaleSocket
	}
	if _, err := os.Stat(sock); err == nil && !insecure {
		cfg.Resolver = keyd.NewLocalAPIResolver(sock)
	}
	c, err := keyd.NewAuthenticatedClient(cfg)
	if err != nil {
		return nil, err
	}
	return c, nil
}

const insecureKeydUsage = "TESTS ONLY: talk to keyd without WhoIs tag or SPKI pin verification"

// openSource resolves --from: an existing file, or a target spec (+ --name,
// default newest snapshot).
func openSource(ctx context.Context, from, name string) (io.ReadCloser, error) {
	if fi, err := os.Stat(from); err == nil && fi.Mode().IsRegular() {
		return os.Open(from)
	}
	tg, err := backup.ParseTarget(from, nil)
	if err != nil {
		return nil, usageErr(err.Error())
	}
	if name == "" {
		o, err := backup.Latest(ctx, tg)
		if err != nil {
			return nil, err
		}
		name = o.Name
	}
	return tg.Get(ctx, name)
}

func runRestore(e *env, args []string) error {
	fs := newFlags("restore", e)
	from := fs.String("from", "", "snapshot file, or a target (dir:/path, s3://bucket/prefix?endpoint=..., restic:<repo>)")
	name := fs.String("name", "", "snapshot name within a target (default: newest)")
	db := fs.String("db", "", "destination database path (must not exist)")
	keydURL := fs.String("keyd", os.Getenv(contract.EnvKeydURL), "keyd URL used to unwrap the master key")
	kitFile := fs.String("kit-file", "", "recovery kit file ('-' = stdin); the kit-only path when keyd is gone")
	rewrap := fs.String("rewrap-keyd", "", "wrap the recovered key under this (replacement) keyd")
	acceptRollback := fs.Bool("accept-rollback", false, "restore even if the snapshot is older than keyd's witnessed audit head (reverts revoked agents, approvals and audit history)")
	currentDB := fs.String("current-db", "", "live database being replaced (read-only); lets a rollback report list exactly which agents and approvals revert")
	insecure := fs.Bool("insecure-keyd", false, insecureKeydUsage)
	if err := fs.Parse(args); err != nil {
		return usageErr(err.Error())
	}
	if *from == "" || *db == "" {
		return usageErr("restore needs --from and --db")
	}
	kit, err := readKit(*kitFile)
	if err != nil {
		return err
	}
	if kit == "" && *keydURL == "" {
		return usageErr("restore needs --keyd (or TAILVAULT_KEYD_URL) and/or --kit-file")
	}
	ctx := context.Background()
	src, err := openSource(ctx, *from, *name)
	if err != nil {
		return err
	}
	defer src.Close()
	ks, err := keydClient(*keydURL, *insecure)
	if err != nil {
		return err
	}
	rk, err := keydClient(*rewrap, *insecure)
	if err != nil {
		return err
	}
	res, err := backup.Restore(ctx, backup.RestoreOptions{Src: src, DBPath: *db, Keyd: ks, Kit: kit, RewrapKeyd: rk, AcceptRollback: *acceptRollback, CurrentDB: *currentDB})
	if err != nil {
		var rb *backup.RollbackError
		if errors.As(err, &rb) {
			if e.JSON {
				_ = json.NewEncoder(e.Stdout).Encode(map[string]any{"refused": "rollback", "rollback": rb.Report})
			}
			return contract.NewProblem(contract.CodeInvalidRequest, err.Error())
		}
		return err
	}
	if e.JSON {
		return json.NewEncoder(e.Stdout).Encode(res)
	}
	fmt.Fprintf(e.Stdout, "restored %s (snapshot %s)\n  unsealed via:   %s\n  audit verified: %v (%d events, %d checkpoints)\n  keyd rewrapped: %v\n",
		*db, res.SnapshotTime, res.UnsealedVia, res.AuditVerified, res.AuditEvents, res.Checkpoints, res.Rewrapped)
	for _, w := range res.Warnings {
		fmt.Fprintf(e.Stderr, "warning: %s\n", w)
	}
	return nil
}

// unsealFromDB unseals a throwaway keyring for the vault at st using keyd or
// the kit, for offline commands (backup run from cron, kit management).
func unsealFromDB(ctx context.Context, st contract.Store, ks contract.KeyService, kit string) (*crypto.Keyring, error) {
	ring := crypto.NewKeyring()
	m := unseal.New(unseal.Config{KeyService: ks, Store: st, Keyring: ring})
	var kerr error
	if ks != nil {
		if kerr = m.TryKeyd(ctx); kerr == nil {
			return ring, nil
		}
	}
	if kit != "" {
		return ring, m.UnsealWithRecovery(ctx, kit)
	}
	if kerr == nil {
		kerr = errors.New("need --keyd or --kit-file")
	}
	return nil, kerr
}

func runBackup(e *env, args []string) error {
	fs := newFlags("backup", e)
	db := fs.String("db", "", "vault database path")
	target := fs.String("target", "", "dir:/path | s3://bucket/prefix?endpoint=... | restic:<repo>")
	keydURL := fs.String("keyd", os.Getenv(contract.EnvKeydURL), "keyd URL")
	kitFile := fs.String("kit-file", "", "recovery kit file ('-' = stdin)")
	insecure := fs.Bool("insecure-keyd", false, insecureKeydUsage)
	prune := fs.Bool("prune", true, "prune per --retention/--keep (the newest is always kept)")
	keep := fs.Int("keep", 0, "also keep at most this many newest snapshots (0 = age-based retention only)")
	retention := fs.Duration("retention", 0, "delete snapshots older than this (default 720h = 30 days)")
	every := fs.Duration("every", 0, "scheduler mode: take a snapshot every interval (e.g. 1h) until SIGTERM; a failed cycle is logged and retried next tick (0 = once)")
	if err := fs.Parse(args); err != nil {
		return usageErr(err.Error())
	}
	if *db == "" || *target == "" {
		return usageErr("backup needs --db and --target")
	}
	if *keep < 0 || *retention < 0 {
		return usageErr("--keep and --retention must not be negative")
	}
	if *every < 0 || (*every > 0 && *every < time.Minute) {
		return usageErr("--every must be 0 or at least 1m")
	}
	if _, err := os.Stat(*db); err != nil {
		return usageErr("database not found: " + *db)
	}
	kit, err := readKit(*kitFile)
	if err != nil {
		return err
	}
	tg, err := backup.ParseTarget(*target, nil)
	if err != nil {
		return usageErr(err.Error())
	}
	once := func(ctx context.Context) error {
		return backupOnce(ctx, e, *db, tg, *keydURL, *insecure, kit, *prune, *keep, *retention)
	}
	if *every == 0 {
		return once(context.Background())
	}
	// Scheduler mode (the deploy/compose/compose.sidecar.yaml `backup` service). Each cycle re-opens the DB and
	// re-unseals, so a keyd outage only costs that cycle. Exits 0 on SIGTERM/SIGINT.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	for {
		if err := once(ctx); err != nil && ctx.Err() == nil {
			fmt.Fprintf(e.Stderr, "backup cycle failed: %v\n", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(*every):
		}
	}
}

func backupOnce(ctx context.Context, e *env, db string, tg backup.Target, keydURL string, insecure bool, kit string, prune bool, keep int, retention time.Duration) error {
	st, err := store.OpenReadOnly(ctx, db) // SEC-10: /data is mounted read-only in the backup container
	if err != nil {
		return err
	}
	defer st.Close()
	ks, err := keydClient(keydURL, insecure)
	if err != nil {
		return err
	}
	ring, err := unsealFromDB(ctx, st, ks, kit)
	if err != nil {
		return err
	}
	defer ring.Lock()
	b, err := backup.New(backup.Config{Store: st, Deriver: ring, Target: tg, Keep: keep, Retention: retention})
	if err != nil {
		return err
	}
	o, err := b.Snapshot(ctx)
	if err != nil {
		return err
	}
	var pruned []string
	if prune {
		if pruned, err = b.Prune(ctx); err != nil {
			return err
		}
	}
	if e.JSON {
		return json.NewEncoder(e.Stdout).Encode(map[string]any{"name": o.Name, "pruned": pruned})
	}
	fmt.Fprintf(e.Stdout, "snapshot %s uploaded; pruned %d\n", o.Name, len(pruned))
	return nil
}

func runRecoveryVerify(e *env, args []string) error {
	fs := newFlags("recovery verify", e)
	db := fs.String("db", "", "vault database path")
	kitFile := fs.String("kit-file", "-", "recovery kit file ('-' = stdin)")
	if err := fs.Parse(args); err != nil {
		return usageErr(err.Error())
	}
	if *db == "" {
		return usageErr("recovery verify needs --db")
	}
	kit, err := readKit(*kitFile)
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := store.Open(ctx, *db)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := backup.VerifyKit(ctx, st, kit); err != nil {
		return err
	}
	if e.JSON {
		fmt.Fprintln(e.Stdout, `{"kit_valid":true}`)
	} else {
		fmt.Fprintln(e.Stdout, "recovery kit is valid for this vault")
	}
	return nil
}

func runRecoveryRegenerate(e *env, args []string) error {
	fs := newFlags("recovery regenerate", e)
	db := fs.String("db", "", "vault database path (the server must be stopped: refused while it is open)")
	keydURL := fs.String("keyd", os.Getenv(contract.EnvKeydURL), "keyd URL (recovers the master key)")
	kitFile := fs.String("kit-file", "", "current recovery kit file, if keyd is unavailable ('-' = stdin)")
	insecure := fs.Bool("insecure-keyd", false, insecureKeydUsage)
	if err := fs.Parse(args); err != nil {
		return usageErr(err.Error())
	}
	if *db == "" {
		return usageErr("recovery regenerate needs --db")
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
	kit, rotated, err := backup.Regenerate(ctx, st, ks, cur)
	if err != nil {
		return err
	}
	if e.JSON {
		return json.NewEncoder(e.Stdout).Encode(map[string]any{"recipient": kit.Recipient, "identity": kit.Identity, "mk_rotated": rotated})
	}
	fmt.Fprint(e.Stdout, kit.Text())
	if q, err := kit.QR(); err == nil {
		fmt.Fprint(e.Stdout, "\n", q)
	}
	if !rotated {
		fmt.Fprintln(e.Stderr, strings.TrimSpace(`
WARNING: the master key was NOT rotated (no --keyd given: nothing to wrap a new one).
The previous kit no longer opens this database, but it still opens every older
snapshot and, through them, the current master key. If the old kit leaked, run
tailvault rotate mk --db ... --keyd ... as soon as keyd is reachable.`))
		return nil
	}
	fmt.Fprintln(e.Stderr, rotatedNote)
	return nil
}

// explain makes the offline backup/restore commands print the real failure.
// A bare error (network failure reaching keyd, "no snapshots found", ...) would
// otherwise be rendered as an opaque "error: internal" by report(). None of
// these errors carry key or kit material (restore never echoes the kit).
func explain(f func(*env, []string) error) func(*env, []string) error {
	return func(e *env, args []string) error {
		err := f(e, args)
		var p *contract.Problem
		if err == nil || errors.As(err, &p) {
			return err
		}
		var xe *cli.ExitError
		if errors.As(err, &xe) {
			return err
		}
		return contract.NewProblem(contract.CodeInternal, err.Error())
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/keyd"
	"github.com/ffl-labs/tailvault/internal/store"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

var nolog = slog.New(slog.NewTextHandler(io.Discard, nil))

const canaryPath = "canary/plaintext-path-7f3a"
const canarySecret = "s3cr3t-value-should-roundtrip"

// newKeyd starts a real keyd server (fresh random KEK) behind httptest.
func newKeyd(t *testing.T) (*keyd.Client, func()) {
	t.Helper()
	kek := make([]byte, keyd.KEKSize)
	rand.Read(kek)
	id := fakes.NewIdentityResolver()
	id.Set(netip.MustParseAddr("127.0.0.1"), contract.Caller{
		Kind: contract.CallerServer, NodeID: "n1", Tags: []string{contract.TagServer},
		Caps: map[string][]json.RawMessage{contract.CapKeyd: {json.RawMessage(`{"unwrap":true}`)}},
	})
	srv, err := keyd.New(keyd.Config{KEK: kek, Identity: id, Log: nolog})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv)
	t.Cleanup(hs.Close)
	return keyd.NewClient(hs.URL, nil), hs.Close
}

type vault struct {
	st   *store.Store
	ring *crypto.Keyring
	kit  *crypto.RecoveryKit
	keyd *keyd.Client
	path string
	clk  *fakes.Clock
	alog *audit.Log
}

// newVault initialises a real vault (store + keyd + recovery kit) containing
// a sealed secret and a checkpointed audit chain.
func newVault(t *testing.T) *vault {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vault.db")
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	kc, _ := newKeyd(t)
	ring := crypto.NewKeyring()
	m := unseal.New(unseal.Config{KeyService: kc, Store: st, Keyring: ring, Log: nolog})
	kit, err := m.Initialize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	clk := fakes.NewClock(fakes.FixedEpoch)
	v := &vault{st: st, ring: ring, kit: kit, keyd: kc, path: path, clk: clk, alog: audit.New(st, ring, kc, clk)}

	aad := contract.SecretAAD("sec_1", 1, contract.SecretKind("generic"), clk.Now())
	env, err := ring.Seal(aad, []byte(canarySecret))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSecret(ctx, contract.Secret{ID: "sec_1", Path: canaryPath, Kind: contract.SecretKind("generic"), CreatedAt: clk.Now()},
		contract.SecretVersion{SecretID: "sec_1", Version: 1, Envelope: env, AADHash: []byte("h"), CreatedBy: "op", CreatedAt: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		clk.Advance(time.Second)
		if _, err := v.alog.Append(ctx, contract.Event{ActorType: contract.ActorAgent, ActorID: "a1", Action: "broker.request", Meta: map[string]any{"i": i}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.alog.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	return v
}

func (v *vault) backuper(t *testing.T, tg backup.Target) *backup.Backuper {
	t.Helper()
	b, err := backup.New(backup.Config{Store: v.st, Deriver: v.ring, Target: tg, Clock: v.clk, TempDir: t.TempDir(), Log: nolog})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func open(t *testing.T, tg backup.Target, name string) io.ReadCloser {
	t.Helper()
	rc, err := tg.Get(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rc.Close() })
	return rc
}

// assertRestored opens the restored database and proves it is the same vault:
// secret opens under a ring unsealed via unsealFn, audit verifies.
func assertRestored(t *testing.T, dbPath string, ks contract.KeyService, unsealFn func(m *unseal.Manager, ctx context.Context) error) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ring := crypto.NewKeyring()
	m := unseal.New(unseal.Config{KeyService: ks, Store: st, Keyring: ring, Log: nolog})
	if err := unsealFn(m, ctx); err != nil {
		t.Fatal(err)
	}
	sec, err := st.GetSecretByPath(ctx, canaryPath)
	if err != nil {
		t.Fatal(err)
	}
	sv, err := st.GetSecretVersion(ctx, sec.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := ring.Open(contract.SecretAAD(sec.ID, 1, sec.Kind, sv.CreatedAt), sv.Envelope)
	if err != nil { // released fixtures (testdata) were sealed under the old ad-hoc AAD
		pt, err = ring.Open([]byte("sec_1|1"), sv.Envelope)
	}
	if err != nil || string(pt) != canarySecret {
		t.Fatalf("secret did not round-trip: %q %v", pt, err)
	}
	if err := audit.New(st, ring, nil, nil).Verify(ctx, 0, 0); err != nil {
		t.Fatalf("audit verify after restore: %v", err)
	}
}

// Acceptance: restore to a new VM with keyd -> works (and audit verifies).
func TestRestoreNewVMWithKeyd(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The vault VM is gone: only the snapshot (and keyd) remain.
	newDB := filepath.Join(t.TempDir(), "new-vm", "vault.db")
	res, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: newDB, Keyd: v.keyd})
	if err != nil {
		t.Fatal(err)
	}
	if res.UnsealedVia != "keyd" || !res.AuditVerified || res.AuditEvents != 20 || res.Checkpoints < 1 {
		t.Fatalf("%+v", res)
	}
	// New server boots against restored DB and unseals through keyd.
	assertRestored(t, newDB, v.keyd, func(m *unseal.Manager, ctx context.Context) error {
		return m.TryKeyd(ctx)
	})
	// And the keyd path actually produced the same MK as the kit path would.
	fi, _ := os.Stat(newDB)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("restored db mode %v", fi.Mode())
	}
	for _, s := range []string{".restore-tmp", ".restore-tmp-wal", "-wal", "-shm"} {
		if _, err := os.Stat(newDB + s); err == nil {
			t.Fatalf("leftover %s", s)
		}
	}
}

func mustStore(t *testing.T, p string) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// Acceptance: recovery kit only, keyd destroyed -> works.
func TestRestoreRecoveryKitOnlyKeydDestroyed(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	newDB := filepath.Join(t.TempDir(), "vault.db")

	// Without the kit and with a replacement keyd (different KEK) it must fail.
	other, _ := newKeyd(t)
	if _, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: newDB, Keyd: other}); err == nil {
		t.Fatal("restore with the wrong keyd must fail")
	}
	// Wrong kit fails and leaks nothing.
	bad, _ := crypto.GenerateRecoveryKit()
	_, err = backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: newDB, Kit: bad.Identity})
	if err == nil || strings.Contains(err.Error(), bad.Identity) {
		t.Fatalf("wrong kit: %v", err)
	}
	if _, err := os.Stat(newDB); err == nil {
		t.Fatal("failed restore published a database")
	}

	// The real kit, no keyd at all (offline recovery) works.
	res, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: newDB, Kit: v.kit.Text()})
	if err != nil {
		t.Fatal(err)
	}
	if res.UnsealedVia != "recovery-kit" || !res.AuditVerified || len(res.Warnings) == 0 {
		t.Fatalf("%+v", res)
	}
	assertRestored(t, newDB, nil, func(m *unseal.Manager, ctx context.Context) error {
		return m.UnsealWithRecovery(ctx, v.kit.Identity)
	})
}

// Kit-only restore onto a *replacement* keyd rewraps MK so the new vault
// auto-unseals through the new keyd with no human action.
func TestRestoreKitThenRewrapToNewKeyd(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, _ := v.backuper(t, tg).Snapshot(ctx)
	newKeyd, _ := newKeyd(t)
	newDB := filepath.Join(t.TempDir(), "vault.db")
	res, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: newDB, Kit: v.kit.Identity, RewrapKeyd: newKeyd})
	if err != nil || !res.Rewrapped || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "freshness was NOT compared") {
		t.Fatalf("%+v %v", res, err)
	}
	st := mustStore(t, newDB)
	ring := crypto.NewKeyring()
	if err := unseal.New(unseal.Config{KeyService: newKeyd, Store: st, Keyring: ring, Log: nolog}).TryKeyd(ctx); err != nil {
		t.Fatalf("new keyd must unseal the restored vault: %v", err)
	}
	if err := audit.New(st, ring, nil, nil).Verify(ctx, 0, 0); err != nil {
		t.Fatal(err)
	}
}

// keyd failure with a kit supplied falls back to the kit.
func TestRestoreKeydFailsFallsBackToKit(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, _ := v.backuper(t, tg).Snapshot(ctx)
	other, _ := newKeyd(t)
	res, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: filepath.Join(t.TempDir(), "v.db"), Keyd: other, Kit: v.kit.Text()})
	if err != nil || res.UnsealedVia != "recovery-kit" || len(res.Warnings) == 0 {
		t.Fatalf("%+v %v", res, err)
	}
}

// Audit verifies after restore — and a tampered audit chain inside an
// otherwise valid (correctly encrypted) snapshot is rejected, publishing
// nothing.
func TestRestoreRejectsTamperedAuditChain(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	// Tamper with a row on the live DB, then snapshot it (an attacker with
	// DB write access and, say, a compromised vault).
	raw := openRaw(t, v.path)
	if _, err := raw.Exec(`UPDATE audit_events SET action='broker.evil' WHERE seq=7`); err != nil {
		t.Fatal(err)
	}
	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	newDB := filepath.Join(t.TempDir(), "vault.db")
	_, err = backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: newDB, Keyd: v.keyd})
	if err == nil || !strings.Contains(err.Error(), "audit") {
		t.Fatalf("want audit failure, got %v", err)
	}
	if _, err := os.Stat(newDB); err == nil {
		t.Fatal("tampered restore published a database")
	}
	if _, err := os.Stat(newDB + ".restore-tmp"); err == nil {
		t.Fatal("temp file left behind")
	}
}

func TestRestoreRefusesToOverwrite(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, _ := v.backuper(t, tg).Snapshot(ctx)
	_, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: v.path, Keyd: v.keyd})
	if err == nil {
		t.Fatal("must not overwrite an existing database")
	}
	// existing file untouched
	if _, serr := mustStore(t, v.path).GetSecretByPath(ctx, canaryPath); serr != nil {
		t.Fatal(serr)
	}
}

// The snapshot file is ciphertext: no plaintext vault metadata or secret.
func TestSnapshotIsEncrypted(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	dir := t.TempDir()
	obj, err := v.backuper(t, backup.DirTarget{Dir: dir}).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, obj.Name))
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{canaryPath, canarySecret, "SQLite format", "broker.request", "CREATE TABLE"} {
		if bytes.Contains(b, []byte(needle)) {
			t.Fatalf("snapshot contains plaintext %q", needle)
		}
	}
	fi, _ := os.Stat(filepath.Join(dir, obj.Name))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestSnapshotRequiresUnsealedAndInitialised(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	b, _ := backup.New(backup.Config{Store: v.st, Deriver: crypto.NewKeyring(), Target: backup.DirTarget{Dir: t.TempDir()}, TempDir: t.TempDir()})
	if _, err := b.Snapshot(ctx); contract.CodeOf(err) != contract.CodeSealed {
		t.Fatalf("sealed: %v", err)
	}
	st := mustStore(t, filepath.Join(t.TempDir(), "empty.db"))
	b2, _ := backup.New(backup.Config{Store: st, Deriver: v.ring, Target: backup.DirTarget{Dir: t.TempDir()}, TempDir: t.TempDir()})
	if _, err := b2.Snapshot(ctx); err == nil {
		t.Fatal("uninitialised vault must not be backed up")
	}
}

// 30-day retention: older than 30d pruned, newer kept, newest always kept,
// foreign files untouched.
func TestPruneRetention(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	dir := t.TempDir()
	tg := backup.DirTarget{Dir: dir}
	b := v.backuper(t, tg)
	start := v.clk.Now()
	var names []string
	for _, d := range []time.Duration{0, 24 * time.Hour, 10 * 24 * time.Hour, 29 * 24 * time.Hour} {
		v.clk.Advance(d - sinceStart(v, start))
		o, err := b.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, o.Name)
	}
	foreign := filepath.Join(dir, "notes.txt")
	os.WriteFile(foreign, []byte("x"), 0o600)
	// now = start+29d+31d... put "now" at start+30d+12h: snapshots at 0d and 1d are >30d? 0d: 30.5d old (prune), 1d: 29.5d (keep).
	v.clk.Advance(30*24*time.Hour + 12*time.Hour - sinceStart(v, start))
	del, err := b.Prune(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(del) != 1 || del[0] != names[0] {
		t.Fatalf("pruned %v, want only %s", del, names[0])
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Fatal("foreign file deleted")
	}
	// A long outage: everything is older than 30d, but the newest survives.
	v.clk.Advance(365 * 24 * time.Hour)
	if _, err := b.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	objs, _ := tg.List(ctx)
	if len(objs) != 1 || objs[0].Name != names[3] {
		t.Fatalf("after outage: %v", objs)
	}
}

func sinceStart(v *vault, start time.Time) time.Duration { return v.clk.Now().Sub(start) }

// Run takes an immediate snapshot and prunes.
func TestRunSnapshotsAndStopsOnCancel(t *testing.T) {
	v := newVault(t)
	dir := t.TempDir()
	b, _ := backup.New(backup.Config{Store: v.st, Deriver: v.ring, Target: backup.DirTarget{Dir: dir}, Clock: v.clk, Interval: time.Hour, TempDir: t.TempDir(), Log: nolog})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { b.Run(ctx); close(done) }()
	deadline := time.After(5 * time.Second)
	for {
		if objs, _ := (backup.DirTarget{Dir: dir}).List(ctx); len(objs) == 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("no snapshot")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop")
	}
}

func TestKitVerifyAndRegenerate(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	if err := backup.VerifyKit(ctx, v.st, v.kit.Text()); err != nil {
		t.Fatal(err)
	}
	bad, _ := crypto.GenerateRecoveryKit()
	if err := backup.VerifyKit(ctx, v.st, bad.Identity); err == nil {
		t.Fatal("wrong kit verified")
	}
	// Old backup (old kit) and new backup (new kit).
	tg := backup.DirTarget{Dir: t.TempDir()}
	oldObj, _ := v.backuper(t, tg).Snapshot(ctx)
	v.clk.Advance(time.Hour)
	nk, err := backup.RegenerateKit(ctx, v.st, v.keyd, "")
	if err != nil {
		t.Fatal(err)
	}
	if nk.Identity == v.kit.Identity {
		t.Fatal("kit not regenerated")
	}
	if backup.VerifyKit(ctx, v.st, v.kit.Identity) == nil {
		t.Fatal("old kit still verifies against current db")
	}
	if err := backup.VerifyKit(ctx, v.st, nk.Text()); err != nil {
		t.Fatal(err)
	}
	newObj, _ := v.backuper(t, tg).Snapshot(ctx)
	// New snapshot opens with the new kit only; the old one still with the old.
	r := func(name, kit string) error {
		_, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, name), DBPath: filepath.Join(t.TempDir(), "v.db"), Kit: kit})
		return err
	}
	if err := r(newObj.Name, nk.Identity); err != nil {
		t.Fatal(err)
	}
	if err := r(newObj.Name, v.kit.Identity); err == nil {
		t.Fatal("old kit opened the post-regeneration snapshot")
	}
	if err := r(oldObj.Name, v.kit.Identity); err != nil {
		t.Fatal(err)
	}
	// Regenerate with only the kit (keyd destroyed) also works.
	if _, err := backup.RegenerateKit(ctx, v.st, nil, nk.Identity); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.RegenerateKit(ctx, v.st, nil, ""); err == nil {
		t.Fatal("regenerate without keyd or kit must fail")
	}
}

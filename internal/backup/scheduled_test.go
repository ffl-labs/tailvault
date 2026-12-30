// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/keyd"
	"github.com/ffl-labs/tailvault/internal/store"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

func TestScheduleFromEnv(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	dir := "dir:" + t.TempDir()
	for _, tc := range []struct {
		name    string
		env     func(string) string
		off     bool
		wantErr string
		every   time.Duration
		keep    int
	}{
		{name: "off by default", env: env(), off: true},
		{name: "target only uses the defaults", env: env(backup.EnvTarget, dir), every: backup.DefaultInterval},
		{name: "every keep retention", env: env(backup.EnvTarget, dir, backup.EnvEvery, "15m", backup.EnvKeep, "7", backup.EnvRetention, "48h"), every: 15 * time.Minute, keep: 7},
		{name: "every without target", env: env(backup.EnvEvery, "1h"), wantErr: backup.EnvTarget},
		{name: "keep without target", env: env(backup.EnvKeep, "3"), wantErr: backup.EnvTarget},
		{name: "every too short", env: env(backup.EnvTarget, dir, backup.EnvEvery, "10s"), wantErr: backup.EnvEvery},
		{name: "every not a duration", env: env(backup.EnvTarget, dir, backup.EnvEvery, "hourly"), wantErr: backup.EnvEvery},
		{name: "negative keep", env: env(backup.EnvTarget, dir, backup.EnvKeep, "-1"), wantErr: backup.EnvKeep},
		{name: "bad retention", env: env(backup.EnvTarget, dir, backup.EnvRetention, "0s"), wantErr: backup.EnvRetention},
		{name: "bad restic repository", env: env(backup.EnvTarget, "restic:-o"), wantErr: "restic"},
		{name: "s3 without credentials", env: env(backup.EnvTarget, "s3://bkt/tv?endpoint=https://s3.example.ts.net"), wantErr: "AWS_ACCESS_KEY_ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := backup.ScheduleFromEnv(tc.env)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want one naming %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.off != (c == nil) {
				t.Fatalf("cfg = %+v, off = %v", c, tc.off)
			}
			if c != nil && (c.Every != tc.every || c.Keep != tc.keep) {
				t.Fatalf("cfg = %+v", c)
			}
		})
	}
}

// failingTarget fails every Put until fixed.
type failingTarget struct {
	backup.Target
	fail error
}

func (f *failingTarget) Put(ctx context.Context, name string, r io.ReadSeeker) error {
	if f.fail != nil {
		return f.fail
	}
	return f.Target.Put(ctx, name, r)
}

type logCap struct{ buf bytes.Buffer }

func (l *logCap) Write(p []byte) (int, error) { return l.buf.Write(p) }

func TestSchedulerNoKitStatusAndRateLimitedWarnings(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	dirT := backup.DirTarget{Dir: t.TempDir()}
	ft := &failingTarget{Target: dirT, fail: errors.New("upload to https://s3.example.ts.net/bkt failed")}
	lc := &logCap{}
	b, err := backup.New(backup.Config{Store: v.st, Deriver: v.ring, Target: ft, Clock: v.clk, TempDir: t.TempDir(), Log: slog.New(slog.NewTextHandler(lc, nil))})
	if err != nil {
		t.Fatal(err)
	}
	s := backup.NewScheduler(b, time.Hour)
	s.WarnEvery = time.Hour

	if st := s.Status(); !st.Enabled || st.LastSuccess != nil || st.LastError != "" {
		t.Fatalf("fresh status %+v", st)
	}
	for i := 0; i < 5; i++ {
		s.Once(ctx)
	}
	st := s.Status()
	if st.LastError == "" || st.LastErrorAt == nil || st.LastSuccess != nil {
		t.Fatalf("failure not reported: %+v", st)
	}
	if strings.Contains(st.LastError, "s3.example.ts.net") || !strings.HasPrefix(st.LastError, "snapshot failed (") {
		t.Fatalf("status error must name only the step and code: %q", st.LastError)
	}
	if n := strings.Count(lc.buf.String(), "scheduled backup failing"); n != 1 {
		t.Fatalf("%d warnings for 5 failures, want 1 (rate limited):\n%s", n, lc.buf.String())
	}

	// Fixed: succeeds with no recovery kit anywhere, clears the error, logs recovery.
	ft.fail = nil
	s.Once(ctx)
	st = s.Status()
	if st.LastError != "" || st.LastSuccess == nil || st.LastSnapshot == "" {
		t.Fatalf("after recovery: %+v", st)
	}
	if !strings.Contains(lc.buf.String(), "scheduled backup recovered") {
		t.Fatalf("no recovery line:\n%s", lc.buf.String())
	}
	objs, err := dirT.List(ctx)
	if err != nil || len(objs) != 1 || objs[0].Name != st.LastSnapshot {
		t.Fatalf("objects %v %v, status %q", objs, err, st.LastSnapshot)
	}
}

func TestSchedulerSealedIsSkippedNotAnError(t *testing.T) {
	v := newVault(t)
	dirT := backup.DirTarget{Dir: t.TempDir()}
	s := backup.NewScheduler(v.backuper(t, dirT), time.Hour)
	v.ring.Lock()
	s.Once(context.Background())
	if st := s.Status(); st.LastError != "" || st.LastSuccess != nil {
		t.Fatalf("sealed skip must not be a failure: %+v", st)
	}
	if objs, _ := dirT.List(context.Background()); len(objs) != 0 {
		t.Fatal("sealed vault was backed up")
	}
}

// The server starts sealed: the first snapshot must follow the unseal, not wait
// for the next interval.
func TestSchedulerSnapshotsSoonAfterUnseal(t *testing.T) {
	v := newVault(t)
	dirT := backup.DirTarget{Dir: t.TempDir()}
	s := backup.NewScheduler(v.backuper(t, dirT), time.Hour)
	s.SealedRetry = 5 * time.Millisecond
	v.ring.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	time.Sleep(30 * time.Millisecond)
	if st := s.Status(); st.LastSuccess != nil || st.LastError != "" {
		t.Fatalf("while sealed: %+v", st)
	}
	if err := unseal.New(unseal.Config{KeyService: v.keyd, Store: v.st, Keyring: v.ring, Log: nolog}).TryKeyd(ctx); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); s.Status().LastSuccess == nil; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("no snapshot after unseal: %+v", s.Status())
		}
	}
}

// nodeKeyd is a real keyd whose caller node id can be switched, standing in
// for the vault rejoining the tailnet as a different node.
type nodeKeyd struct {
	c  *keyd.Client
	id *fakes.IdentityResolver
}

func newNodeKeyd(t *testing.T) *nodeKeyd {
	t.Helper()
	kek := make([]byte, keyd.KEKSize)
	rand.Read(kek)
	id := fakes.NewIdentityResolver()
	srv, err := keyd.New(keyd.Config{KEK: kek, Identity: id, Log: nolog})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv)
	t.Cleanup(hs.Close)
	n := &nodeKeyd{c: keyd.NewClient(hs.URL, nil), id: id}
	n.as("n1")
	return n
}

func (n *nodeKeyd) as(node string) {
	n.id.Set(netip.MustParseAddr("127.0.0.1"), contract.Caller{
		Kind: contract.CallerServer, NodeID: node, Tags: []string{contract.TagServer},
		Caps: map[string][]json.RawMessage{contract.CapKeyd: {json.RawMessage(`{"unwrap":true}`)}},
	})
}

// End to end: a scheduled in-server snapshot (no kit), restored onto a
// vault that is a different keyd node, unsealed with the kit, re-wrapped; the
// next restart then unseals by itself.
func TestScheduledBackupRestoreOnDifferentNodeRewrapRestart(t *testing.T) {
	ctx := context.Background()
	nk := newNodeKeyd(t)
	st1, err := store.Open(ctx, filepath.Join(t.TempDir(), "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st1.Close() })
	ring1 := crypto.NewKeyring()
	kit, err := unseal.New(unseal.Config{KeyService: nk.c, Store: st1, Keyring: ring1, Log: nolog}).Initialize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want, err := ring1.Derive(backup.BackupKeyLabel, 32)
	if err != nil {
		t.Fatal(err)
	}

	dirT := backup.DirTarget{Dir: t.TempDir()}
	b, err := backup.New(backup.Config{Store: st1, Deriver: ring1, Target: dirT, TempDir: t.TempDir(), Log: nolog})
	if err != nil {
		t.Fatal(err)
	}
	s := backup.NewScheduler(b, time.Hour)
	s.Once(ctx)
	snap, err := backup.Latest(ctx, dirT)
	if err != nil || s.Status().LastSnapshot != snap.Name {
		t.Fatalf("scheduled snapshot: %v %+v", err, s.Status())
	}

	// A new VM: keyd now sees a different node. Restore needs the kit.
	nk.as("n2")
	newDB := filepath.Join(t.TempDir(), "restored.db")
	rc, err := dirT.Get(ctx, snap.Name)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	res, err := backup.Restore(ctx, backup.RestoreOptions{Src: rc, DBPath: newDB, Keyd: nk.c, Kit: kit.Text()})
	if err != nil {
		t.Fatal(err)
	}
	if res.UnsealedVia != "recovery-kit" {
		t.Fatalf("restore via %q, want recovery-kit", res.UnsealedVia)
	}
	st2, err := store.Open(ctx, newDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st2.Close() })

	boot := func() (*unseal.Manager, *crypto.Keyring) {
		r := crypto.NewKeyring()
		return unseal.New(unseal.Config{KeyService: nk.c, Store: st2, Keyring: r, Log: nolog}), r
	}
	m, _ := boot()
	if err := m.TryKeyd(ctx); err == nil || !m.Sealed() {
		t.Fatalf("node n2 must not unseal through the node n1 blob: %v", err)
	}
	if err := m.UnsealWithRecovery(ctx, kit.Text()); err != nil {
		t.Fatal(err)
	}
	if err := m.RewrapKeyd(ctx); err != nil {
		t.Fatalf("rewrap: %v", err)
	}

	// Restart: a fresh process unseals through keyd alone and holds the same key.
	m2, ring2 := boot()
	if err := m2.TryKeyd(ctx); err != nil || m2.Sealed() {
		t.Fatalf("restart after rewrap: %v sealed=%v", err, m2.Sealed())
	}
	got, err := ring2.Derive(backup.BackupKeyLabel, 32)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("restarted vault holds a different key: %v", err)
	}
}

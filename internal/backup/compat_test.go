// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

// Fixtures: testdata/releases/<label>/{snapshot.tvbk,recovery-kit.txt}. Each
// is a snapshot of a synthetic vault (canaryPath / canarySecret above; no real
// hostnames, IPs or secret names) written by that release's binary, plus the
// synthetic recovery kit that unseals it. The kit is a throwaway key that
// protects nothing; secret scanners may flag it, which is expected.
//
// Cut a fixture when tagging a release:
//
//	TAILVAULT_UPDATE_FIXTURE=<label> go test ./internal/backup -run TestWriteReleaseFixture
//
// and commit the result. Never regenerate or edit an existing fixture: it is
// the proof that old snapshots still restore. See docs/backup-format.md.
const fixtureRoot = "testdata/releases"

func TestWriteReleaseFixture(t *testing.T) {
	label := os.Getenv("TAILVAULT_UPDATE_FIXTURE")
	if label == "" {
		t.Skip("set TAILVAULT_UPDATE_FIXTURE=<release label> to cut a new fixture")
	}
	dir := filepath.Join(fixtureRoot, label)
	if _, err := os.Stat(dir); err == nil {
		t.Fatalf("%s exists; fixtures are immutable", dir)
	}
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, err := v.backuper(t, tg).Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	snap := open(t, tg, obj.Name)
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(snap); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "snapshot.tvbk"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "recovery-kit.txt"), []byte(v.kit.Text()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Restores every committed release fixture at HEAD and verifies the contents.
// This is the previous-release restore test run by `go test ./...` in CI.
func TestRestoreReleaseFixtures(t *testing.T) {
	entries, err := os.ReadDir(fixtureRoot)
	if err != nil {
		t.Fatalf("no release fixtures: %v", err)
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		n++
		dir := filepath.Join(fixtureRoot, e.Name())
		t.Run(e.Name(), func(t *testing.T) {
			snap, err := os.ReadFile(filepath.Join(dir, "snapshot.tvbk"))
			if err != nil {
				t.Fatal(err)
			}
			kit, err := os.ReadFile(filepath.Join(dir, "recovery-kit.txt"))
			if err != nil {
				t.Fatal(err)
			}
			hdr, _, err := backup.ReadHeader(bytes.NewReader(snap))
			if err != nil {
				t.Fatalf("header of released snapshot rejected: %v", err)
			}
			if hdr.Version < backup.MinReadVersion || hdr.Version > backup.FormatVersion {
				t.Fatalf("fixture version %d outside supported window", hdr.Version)
			}
			db := filepath.Join(t.TempDir(), "vault.db")
			res, err := backup.Restore(context.Background(), backup.RestoreOptions{Src: bytes.NewReader(snap), DBPath: db, Kit: string(kit)})
			if err != nil {
				t.Fatal(err)
			}
			if !res.AuditVerified || res.AuditEvents < 20 || res.Checkpoints < 1 {
				t.Fatalf("%+v", res)
			}
			assertRestored(t, db, nil, func(m *unseal.Manager, ctx context.Context) error {
				return m.UnsealWithRecovery(ctx, strings.TrimSpace(identityOf(string(kit))))
			})
		})
	}
	if n == 0 {
		t.Fatal("testdata/releases has no fixtures")
	}
}

// identityOf extracts the bare AGE-SECRET-KEY line from a kit's text.
func identityOf(kit string) string {
	for _, l := range strings.Split(kit, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "AGE-SECRET-KEY-") {
			return strings.TrimSpace(l)
		}
	}
	return kit
}

// Round trip at HEAD: snapshot then restore, via recovery kit.
func TestBackupRestoreRoundTripHEAD(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hdr, _, err := backup.ReadHeader(open(t, tg, obj.Name))
	if err != nil || hdr.Version != backup.FormatVersion {
		t.Fatalf("header: %+v %v", hdr, err)
	}
	db := filepath.Join(t.TempDir(), "vault.db")
	if _, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: db, Kit: v.kit.Text()}); err != nil {
		t.Fatal(err)
	}
	assertRestored(t, db, nil, func(m *unseal.Manager, ctx context.Context) error {
		return m.UnsealWithRecovery(ctx, v.kit.Identity)
	})
}

// forge rewrites the plaintext header version of a real snapshot.
func forge(t *testing.T, snap []byte, ver int) []byte {
	t.Helper()
	magicLen := len("TVBK1\n")
	l := int(binary.BigEndian.Uint32(snap[magicLen:]))
	var h map[string]any
	if err := json.Unmarshal(snap[magicLen+4:magicLen+4+l], &h); err != nil {
		t.Fatal(err)
	}
	h["v"] = ver
	hb, _ := json.Marshal(h)
	out := append([]byte(nil), snap[:magicLen]...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(hb)))
	out = append(out, hb...)
	return append(out, snap[magicLen+4+l:]...)
}

// A newer (or unknown) format version is rejected with a typed, clear error
// and nothing is written.
func TestRestoreRejectsUnsupportedFormatVersion(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rc := open(t, tg, obj.Name)
	var buf bytes.Buffer
	buf.ReadFrom(rc)
	for _, ver := range []int{backup.FormatVersion + 1, 99, 0, -1} {
		db := filepath.Join(t.TempDir(), "vault.db")
		_, err := backup.Restore(ctx, backup.RestoreOptions{Src: bytes.NewReader(forge(t, buf.Bytes(), ver)), DBPath: db, Kit: v.kit.Text()})
		var uv *backup.UnsupportedVersionError
		if !errors.As(err, &uv) || uv.Got != ver {
			t.Fatalf("version %d: %v", ver, err)
		}
		if ver > backup.FormatVersion && !strings.Contains(err.Error(), "newer") {
			t.Fatalf("message not clear: %v", err)
		}
		if ver < 1 && (!strings.Contains(err.Error(), "unknown or invalid") || strings.Contains(err.Error(), "older release")) {
			t.Fatalf("message misleading for version %d: %v", ver, err)
		}
		if pr := contract.AsProblem(err); pr.Code != contract.CodeInvalidRequest || pr.Retryable {
			t.Fatalf("version %d: want non-retryable invalid_request, got %+v", ver, pr)
		}
		if _, err := os.Stat(db); err == nil {
			t.Fatal("rejected restore published a database")
		}
	}
}

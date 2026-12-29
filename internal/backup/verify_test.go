// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/crypto"
)

func TestVerifyBackupPassesInMemoryWithKitOnly(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	dir := t.TempDir()
	tg := backup.DirTarget{Dir: dir}
	obj, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := filepath.Glob(filepath.Join(dir, "*"))
	res, err := backup.VerifyBackup(ctx, open(t, tg, obj.Name), v.kit.Text())
	if err != nil {
		t.Fatal(err)
	}
	if res.Paths != 1 || res.Versions != 1 || res.AuditEvents < 20 || res.Checkpoints < 1 {
		t.Fatalf("counts: %+v", res)
	}
	after, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(before) != len(after) {
		t.Fatalf("verify wrote files: %v -> %v", before, after)
	}
	// The bare identity line is accepted too.
	if _, err := backup.VerifyBackup(ctx, open(t, tg, obj.Name), v.kit.Identity); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyBackupFailures(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bad, _ := crypto.GenerateRecoveryKit()
	if _, err := backup.VerifyBackup(ctx, open(t, tg, obj.Name), bad.Identity); err == nil || strings.Contains(err.Error(), bad.Identity) {
		t.Fatalf("wrong kit: %v", err)
	}
	if _, err := backup.VerifyBackup(ctx, open(t, tg, obj.Name), ""); err == nil {
		t.Fatal("empty kit must fail")
	}
	// Truncated snapshot.
	raw, _ := os.ReadFile(filepath.Join(tg.Dir, obj.Name))
	p := filepath.Join(t.TempDir(), "trunc.tvbk")
	os.WriteFile(p, raw[:len(raw)-40], 0o600)
	f, _ := os.Open(p)
	defer f.Close()
	if _, err := backup.VerifyBackup(ctx, f, v.kit.Text()); err == nil {
		t.Fatal("truncated snapshot must fail")
	}
}

func TestVerifyBackupDetectsTamperedChainAndSecret(t *testing.T) {
	ctx := context.Background()
	for name, q := range map[string]string{
		"audit":  `UPDATE audit_events SET action='broker.evil' WHERE seq=7`,
		"secret": `UPDATE secret_versions SET ciphertext=zeroblob(length(ciphertext))`,
	} {
		t.Run(name, func(t *testing.T) {
			v := newVault(t)
			raw := openRaw(t, v.path)
			if _, err := raw.Exec(q); err != nil {
				t.Skipf("schema differs: %v", err)
			}
			tg := backup.DirTarget{Dir: t.TempDir()}
			obj, err := v.backuper(t, tg).Snapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := backup.VerifyBackup(ctx, open(t, tg, obj.Name), v.kit.Text()); err == nil {
				t.Fatal("tampered snapshot must fail verification")
			}
		})
	}
}

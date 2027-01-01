// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup_test

import (
	"bytes"
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/store"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

// trashOne seals a second secret and moves it into the trash.
func (v *vault) trashOne(t *testing.T) contract.Secret {
	t.Helper()
	ctx := context.Background()
	now := v.clk.Now()
	sec := contract.Secret{ID: "sec_trash", Path: "apps/gone/KEY", Kind: contract.SecretAPIKey, Origin: contract.OriginOperator, CreatedBy: "op_1", CreatedAt: now}
	sv := contract.SecretVersion{SecretID: sec.ID, Version: 1, CreatedBy: "op_1", CreatedAt: now, Status: contract.VersionActive, AADVersion: contract.SecretAADVersion2, AADHash: []byte("h")}
	env, err := v.ring.Seal(contract.NewVersionAAD(sec, sv), []byte("trashed-CANARY-value"))
	if err != nil {
		t.Fatal(err)
	}
	sv.Envelope = env
	if err := v.st.CreateSecret(ctx, sec, sv); err != nil {
		t.Fatal(err)
	}
	if err := v.st.TrashSecret(ctx, sec.ID, contract.TrashInfo{At: now}); err != nil {
		t.Fatal(err)
	}
	return sec
}

// A snapshot with trash verifies, counts the trashed secret and its version,
// and a snapshot whose trashed envelope does not open is not a good backup.
func TestVerifyBackupOpensTheTrash(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	v.trashOne(t)

	res, err := backup.VerifyBackup(ctx, bytes.NewReader(v.craftSnapshot(t, nil, "")), v.kit.Text())
	if err != nil {
		t.Fatalf("a snapshot with trash must verify: %v", err)
	}
	if res.Trashed != 1 || res.Paths != 1 || res.Versions != 2 {
		t.Fatalf("counts: %+v", res)
	}

	bad := v.craftSnapshot(t, func(db *sql.DB) {
		if _, err := db.Exec(`UPDATE trash_secret_versions SET ciphertext = x'0badc0de'`); err != nil {
			t.Fatal(err)
		}
	}, "")
	_, err = backup.VerifyBackup(ctx, bytes.NewReader(bad), v.kit.Text())
	if err == nil || !strings.Contains(err.Error(), "trashed") || !strings.Contains(err.Error(), "does not decrypt") {
		t.Fatalf("a snapshot with unreadable trash verified or failed for the wrong reason: %v", err)
	}
}

// Backup and restore on a new VM bring the trash along: the trashed secret can
// be restored afterwards and opens under the unsealed key.
func TestRestoreBringsBackTheTrash(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	sec := v.trashOne(t)
	if err := v.alog.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	newDB := filepath.Join(t.TempDir(), "new-vm", "vault.db")
	if _, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: newDB, Keyd: v.keyd}); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, newDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ring := crypto.NewKeyring()
	if err := unseal.New(unseal.Config{KeyService: v.keyd, Store: st, Keyring: ring, Log: nolog}).TryKeyd(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetSecret(ctx, sec.ID); err == nil {
		t.Fatal("a trashed secret is live after the restore from backup")
	}
	if err := st.RestoreTrashedSecret(ctx, sec.ID); err != nil {
		t.Fatalf("restore of a trashed secret from a backup: %v", err)
	}
	got, _ := st.GetSecret(ctx, sec.ID)
	vs, _ := st.ListSecretVersions(ctx, sec.ID)
	pt, err := ring.Open(contract.VersionAAD(got, vs[0]), vs[0].Envelope)
	if err != nil || string(pt) != "trashed-CANARY-value" {
		t.Fatalf("trashed secret after a backup restore: %q %v", pt, err)
	}
}

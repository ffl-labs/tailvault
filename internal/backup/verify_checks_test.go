// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup_test

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

// craftSnapshot takes a plain VACUUM copy of the vault, lets mutate edit the
// copy with raw SQL, optionally clobbers the b-tree page of corruptIndex, and
// encrypts it with a header carrying the vault's real wrapped-MK copies,
// exactly as Snapshot would. It returns the encrypted snapshot.
func (v *vault) craftSnapshot(t *testing.T, mutate func(db *sql.DB), corruptIndex string) []byte {
	t.Helper()
	ctx := context.Background()
	plain := filepath.Join(t.TempDir(), "plain.db")
	if err := v.st.Backup(ctx, plain); err != nil {
		t.Fatal(err)
	}
	wk, _ := v.st.GetSystem(ctx, backup.SysMKWrappedKeyd)
	wr, _ := v.st.GetSystem(ctx, backup.SysMKWrappedRecovery)
	db := openRaw(t, plain)
	if mutate != nil {
		mutate(db)
	}
	var root, psize int
	if corruptIndex != "" {
		if err := db.QueryRow(`SELECT rootpage FROM sqlite_master WHERE name=?`, corruptIndex).Scan(&root); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(`PRAGMA page_size`).Scan(&psize); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	img, err := os.ReadFile(plain)
	if err != nil {
		t.Fatal(err)
	}
	if corruptIndex != "" {
		off := (root - 1) * psize
		img[off], img[off+1], img[off+2] = 0x00, 0xFF, 0xFF // not a valid b-tree page
	}
	var out bytes.Buffer
	if err := backup.Encrypt(&out, bytes.NewReader(img), v.ring, backup.Header{CreatedAt: v.clk.Now(), MKWrappedKeyd: wk, MKWrappedRecovery: wr}); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestVerifyBackupControlSnapshotPasses(t *testing.T) {
	v := newVault(t)
	snap := v.craftSnapshot(t, nil, "")
	if _, err := backup.VerifyBackup(context.Background(), bytes.NewReader(snap), v.kit.Text()); err != nil {
		t.Fatalf("an unmodified crafted snapshot must verify: %v", err)
	}
}

// Each check named in the card must be able to fail on its own: every case
// leaves the rest of the snapshot valid.
func TestVerifyBackupEachCheckCanFail(t *testing.T) {
	zero := func(key string) func(*sql.DB) {
		return func(db *sql.DB) {
			res, err := db.Exec(`UPDATE system SET value=zeroblob(length(value)) WHERE key=?`, key)
			if err != nil {
				panic(err)
			}
			if n, _ := res.RowsAffected(); n != 1 {
				panic("mutation did not touch exactly one system row: " + key)
			}
		}
	}
	cases := []struct {
		name    string
		mutate  func(*sql.DB)
		corrupt string
		want    string
	}{
		{name: "integrity_check", corrupt: "secret_aliases_expires", want: "integrity_check"},
		{name: "mk copy for recovery differs from header", mutate: zero(backup.SysMKWrappedRecovery), want: backup.SysMKWrappedRecovery},
		{name: "mk copy for keyd differs from header", mutate: zero(backup.SysMKWrappedKeyd), want: backup.SysMKWrappedKeyd},
		{name: "tampered mk proof", mutate: zero(unseal.SysMKCheck)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := newVault(t)
			snap := v.craftSnapshot(t, c.mutate, c.corrupt)
			_, err := backup.VerifyBackup(context.Background(), bytes.NewReader(snap), v.kit.Text())
			if err == nil {
				t.Fatal("snapshot with this defect verified")
			}
			if c.want != "" && !strings.Contains(err.Error(), c.want) {
				t.Fatalf("failed for the wrong reason: %v", err)
			}
		})
	}
}

// A snapshot taken before the newest migration verifies (restore migrates it
// too); a newer one is refused with a clear reason.
func TestVerifyBackupSchemaSkew(t *testing.T) {
	ctx := context.Background()
	t.Run("older schema passes", func(t *testing.T) {
		v := newVault(t)
		snap := v.craftSnapshot(t, func(db *sql.DB) {
			for _, q := range []string{
				`DROP TABLE trash_secret_versions`,
				`DROP TABLE trash_secrets`,
				`DELETE FROM goose_db_version WHERE version_id=(SELECT max(version_id) FROM goose_db_version)`,
			} {
				if _, err := db.Exec(q); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
			}
		}, "")
		if _, err := backup.VerifyBackup(ctx, bytes.NewReader(snap), v.kit.Text()); err != nil {
			t.Fatalf("older-schema snapshot must verify: %v", err)
		}
	})
	t.Run("newer schema fails clearly", func(t *testing.T) {
		v := newVault(t)
		snap := v.craftSnapshot(t, func(db *sql.DB) {
			if _, err := db.Exec(`INSERT INTO goose_db_version(version_id,is_applied,tstamp) VALUES(9999,1,CURRENT_TIMESTAMP)`); err != nil {
				t.Fatal(err)
			}
		}, "")
		_, err := backup.VerifyBackup(ctx, bytes.NewReader(snap), v.kit.Text())
		if err == nil || !strings.Contains(err.Error(), "schema") {
			t.Fatalf("want a schema_too_new failure, got %v", err)
		}
	})
}

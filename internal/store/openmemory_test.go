// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// plainImage returns a serialized copy of a fresh vault database after fn has
// run raw SQL against the copy.
func plainImage(t *testing.T, fn func(db *sql.DB)) []byte {
	t.Helper()
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	snap := filepath.Join(t.TempDir(), "snap.db")
	if err := s.Backup(ctx, snap); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+snap)
	if err != nil {
		t.Fatal(err)
	}
	fn(db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(snap)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestOpenMemoryMigratesOlderSchemaInMemory(t *testing.T) {
	ctx := context.Background()
	latest, _ := LatestSchemaVersion()
	img := plainImage(t, func(db *sql.DB) {
		// Roll the image back one migration (the latest one's Down).
		for _, q := range []string{
			`DROP TABLE trash_secret_versions`,
			`DROP TABLE trash_secrets`,
			`DELETE FROM goose_db_version WHERE version_id=` + strconv.FormatInt(latest, 10),
			`UPDATE system SET value=CAST('` + strconv.FormatInt(latest-1, 10) + `' AS BLOB) WHERE key='schema_version'`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	})
	st, err := OpenMemory(ctx, img)
	if err != nil {
		t.Fatalf("older schema must open: %v", err)
	}
	defer st.Close()
	var n int
	if err := st.r.QueryRowContext(ctx, `SELECT count(*) FROM trash_secrets`).Scan(&n); err != nil {
		t.Fatalf("migration not applied in memory: %v", err)
	}
	if err := st.PutSystem(ctx, "x", []byte("y")); err == nil {
		t.Fatal("handle must stay read-only after the in-memory migration")
	}
}

func TestOpenMemoryRefusesNewerSchema(t *testing.T) {
	latest, _ := LatestSchemaVersion()
	img := plainImage(t, func(db *sql.DB) {
		if _, err := db.Exec(`INSERT INTO goose_db_version(version_id,is_applied,tstamp) VALUES(?,1,CURRENT_TIMESTAMP)`, latest+5); err != nil {
			t.Fatal(err)
		}
	})
	_, err := OpenMemory(context.Background(), img)
	if !errors.Is(err, contract.NewProblem(contract.CodeSchemaTooNew, "")) {
		t.Fatalf("want schema_too_new, got %v", err)
	}
}

func TestOpenMemoryIsReadOnly(t *testing.T) {
	ctx := context.Background()
	st, err := OpenMemory(ctx, plainImage(t, func(*sql.DB) {}))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.PutSystem(ctx, "x", []byte("y")); err == nil {
		t.Fatal("write through an in-memory snapshot handle succeeded")
	}
	// And at the SQL level, not only the Store wrapper.
	if _, err := st.w.ExecContext(ctx, `INSERT INTO system(key,value) VALUES('raw','v')`); err == nil {
		t.Fatal("raw write succeeded: query_only not set")
	}
}

func TestIntegrityCheckFlagsCorruptIndex(t *testing.T) {
	ctx := context.Background()
	var root, psize int
	img := plainImage(t, func(db *sql.DB) {
		if err := db.QueryRow(`SELECT rootpage FROM sqlite_master WHERE name='secret_aliases_expires'`).Scan(&root); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(`PRAGMA page_size`).Scan(&psize); err != nil {
			t.Fatal(err)
		}
	})
	off := (root - 1) * psize
	img[off], img[off+1], img[off+2] = 0x00, 0xFF, 0xFF // not a valid b-tree page
	st, err := OpenMemory(ctx, img)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.IntegrityCheck(ctx); err == nil {
		t.Fatal("corrupt index page passed integrity_check")
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

// trashImpls runs a contract test against SQLite and the fake.
func trashImpls(t *testing.T, fn func(t *testing.T, s contract.Store)) {
	t.Helper()
	impls := map[string]func(t *testing.T) contract.Store{
		"sqlite": func(t *testing.T) contract.Store { s, _ := openTest(t); return s },
		"fake":   func(t *testing.T) contract.Store { return fakes.NewStore() },
	}
	for name, open := range impls {
		t.Run(name, func(t *testing.T) { fn(t, open(t)) })
	}
}

func trashSecret(t *testing.T, s contract.Store, id, path string) {
	t.Helper()
	ctx := context.Background()
	v1 := contract.SecretVersion{SecretID: id, Version: 1, CreatedBy: "op", CreatedAt: t0, Status: contract.VersionActive, AADVersion: 2, AADHash: []byte("hash-1"),
		Envelope: contract.Envelope{Version: 1, KeyID: "k1", WrappedDEK: []byte("dek-1"), Nonce: []byte("nonce-1"), Ciphertext: []byte("ct-" + id + "-1")}, Fingerprint: "fp-1"}
	sec := contract.Secret{ID: id, Path: path, Kind: contract.SecretAPIKey, Origin: contract.OriginOperator, CreatedBy: "op", CreatedAt: t0, Metadata: map[string]any{"note": "synthetic"}}
	if err := s.CreateSecret(ctx, sec, v1); err != nil {
		t.Fatal(err)
	}
	v2 := v1
	v2.Version, v2.AADHash, v2.Fingerprint = 2, []byte("hash-2"), "fp-2"
	v2.Envelope.Ciphertext = []byte("ct-" + id + "-2")
	if err := s.AddSecretVersion(ctx, v2); err != nil {
		t.Fatal(err)
	}
}

// Trash then restore gives back the same secret and every version, byte for
// byte: same id, created_at, rotation state, envelopes and fingerprints.
func TestTrashThenRestoreIsLossless(t *testing.T) {
	trashImpls(t, func(t *testing.T, s contract.Store) {
		ctx := context.Background()
		trashSecret(t, s, "sec_t1", "team/a/KEY")
		wantSec, err := s.GetSecret(ctx, "sec_t1")
		if err != nil {
			t.Fatal(err)
		}
		wantVers, _ := s.ListSecretVersions(ctx, "sec_t1")
		if len(wantVers) != 2 {
			t.Fatalf("setup: %d versions", len(wantVers))
		}
		if err := s.PutSecretAlias(ctx, contract.SecretAlias{OldPath: "old/a", SecretID: "sec_t1", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}

		at := t0.Add(time.Hour)
		if err := s.TrashSecret(ctx, "sec_t1", contract.TrashInfo{At: at, By: "op_1", RemovedEntries: `[{"list":"use.paths","entry":"team/a/KEY"}]`}); err != nil {
			t.Fatal(err)
		}
		// Gone from every live reader.
		if _, err := s.GetSecret(ctx, "sec_t1"); !errors.Is(err, contract.ErrNotFound) {
			t.Fatalf("GetSecret after trash: %v", err)
		}
		if _, err := s.GetSecretByPath(ctx, "team/a/KEY"); !errors.Is(err, contract.ErrNotFound) {
			t.Fatalf("GetSecretByPath after trash: %v", err)
		}
		if live, _ := s.ListSecrets(ctx, ""); len(live) != 0 {
			t.Fatalf("live list: %v", live)
		}
		if vs, _ := s.ListSecretVersions(ctx, "sec_t1"); len(vs) != 0 {
			t.Fatalf("live versions: %v", vs)
		}
		// The grace alias is not kept.
		if _, err := s.GetSecretAlias(ctx, "old/a"); !errors.Is(err, contract.ErrNotFound) {
			t.Fatalf("alias after trash: %v", err)
		}
		tl, err := s.ListTrashedSecrets(ctx)
		if err != nil || len(tl) != 1 {
			t.Fatalf("trash list: %v %v", tl, err)
		}
		if tl[0].ID != "sec_t1" || tl[0].Path != "team/a/KEY" || tl[0].DeletedBy != "op_1" || !tl[0].DeletedAt.Equal(at) || !strings.Contains(tl[0].RemovedEntries, "use.paths") {
			t.Fatalf("trash record: %+v", tl[0])
		}

		if err := s.RestoreTrashedSecret(ctx, "sec_t1"); err != nil {
			t.Fatal(err)
		}
		gotSec, err := s.GetSecret(ctx, "sec_t1")
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(gotSec, wantSec) {
			t.Fatalf("secret changed by trash and restore:\n got %+v\nwant %+v", gotSec, wantSec)
		}
		gotVers, _ := s.ListSecretVersions(ctx, "sec_t1")
		if !reflect.DeepEqual(gotVers, wantVers) {
			t.Fatalf("versions changed by trash and restore:\n got %+v\nwant %+v", gotVers, wantVers)
		}
		if tl, _ := s.ListTrashedSecrets(ctx); len(tl) != 0 {
			t.Fatalf("trash not empty after restore: %v", tl)
		}
		if _, err := s.GetSecretAlias(ctx, "old/a"); !errors.Is(err, contract.ErrNotFound) {
			t.Fatal("aliases are not restored")
		}
	})
}

// A restore never overwrites: a live secret at the path refuses it and nothing changes.
func TestRestoreRefusesALivePath(t *testing.T) {
	trashImpls(t, func(t *testing.T, s contract.Store) {
		ctx := context.Background()
		trashSecret(t, s, "sec_old", "team/a/KEY")
		if err := s.TrashSecret(ctx, "sec_old", contract.TrashInfo{At: t0}); err != nil {
			t.Fatal(err)
		}
		// The path is free for a new secret while the old one waits.
		trashSecret(t, s, "sec_new", "team/a/KEY")
		if err := s.RestoreTrashedSecret(ctx, "sec_old"); !errors.Is(err, contract.ErrConflict) {
			t.Fatalf("restore over a live path: %v", err)
		}
		if got, _ := s.GetSecretByPath(ctx, "team/a/KEY"); got.ID != "sec_new" {
			t.Fatalf("live secret replaced: %+v", got)
		}
		if tl, _ := s.ListTrashedSecrets(ctx); len(tl) != 1 || tl[0].ID != "sec_old" {
			t.Fatalf("trash changed by a refused restore: %+v", tl)
		}
		if vs, _ := s.ListTrashedSecretVersions(ctx, "sec_old"); len(vs) != 2 {
			t.Fatalf("trashed versions changed by a refused restore: %d", len(vs))
		}
		if err := s.RestoreTrashedSecret(ctx, "sec_missing"); !errors.Is(err, contract.ErrNotFound) {
			t.Fatalf("restore of an unknown id: %v", err)
		}
	})
}

// The same path can be trashed more than once; the list is newest first.
func TestSamePathTrashedTwice(t *testing.T) {
	trashImpls(t, func(t *testing.T, s contract.Store) {
		ctx := context.Background()
		trashSecret(t, s, "sec_1", "team/a/KEY")
		if err := s.TrashSecret(ctx, "sec_1", contract.TrashInfo{At: t0}); err != nil {
			t.Fatal(err)
		}
		trashSecret(t, s, "sec_2", "team/a/KEY")
		if err := s.TrashSecret(ctx, "sec_2", contract.TrashInfo{At: t0.Add(time.Hour)}); err != nil {
			t.Fatalf("second trash of the same path: %v", err)
		}
		tl, _ := s.ListTrashedSecrets(ctx)
		if len(tl) != 2 || tl[0].ID != "sec_2" || tl[1].ID != "sec_1" {
			t.Fatalf("trash order: %+v", tl)
		}
		if err := s.TrashSecret(ctx, "sec_nope", contract.TrashInfo{At: t0}); !errors.Is(err, contract.ErrNotFound) {
			t.Fatalf("trash of an unknown id: %v", err)
		}
	})
}

// A failed transaction leaves the secret live and the trash empty.
func TestTrashRollsBackWithItsTransaction(t *testing.T) {
	trashImpls(t, func(t *testing.T, s contract.Store) {
		ctx := context.Background()
		trashSecret(t, s, "sec_r", "team/a/KEY")
		boom := errors.New("boom")
		err := s.Tx(ctx, func(tx contract.Store) error {
			if err := tx.TrashSecret(ctx, "sec_r", contract.TrashInfo{At: t0}); err != nil {
				return err
			}
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatal(err)
		}
		if _, err := s.GetSecret(ctx, "sec_r"); err != nil {
			t.Fatalf("secret lost on rollback: %v", err)
		}
		if tl, _ := s.ListTrashedSecrets(ctx); len(tl) != 0 {
			t.Fatalf("trash kept a row on rollback: %v", tl)
		}
		// And a restore rolls back too.
		if err := s.TrashSecret(ctx, "sec_r", contract.TrashInfo{At: t0}); err != nil {
			t.Fatal(err)
		}
		_ = s.Tx(ctx, func(tx contract.Store) error {
			if err := tx.RestoreTrashedSecret(ctx, "sec_r"); err != nil {
				return err
			}
			return boom
		})
		if _, err := s.GetSecret(ctx, "sec_r"); !errors.Is(err, contract.ErrNotFound) {
			t.Fatalf("restore survived a rollback: %v", err)
		}
		if tl, _ := s.ListTrashedSecrets(ctx); len(tl) != 1 {
			t.Fatalf("trash lost its row on rollback: %v", tl)
		}
	})
}

// Destroy leaves no row and no copy of the sealed value in the database file
// or the write-ahead log; PurgeTrash does the same for expired entries only.
func TestDestroyAndPurgeLeaveNothingBehind(t *testing.T) {
	s, path := openTest(t)
	ctx := context.Background()
	trashSecret(t, s, "sec_d1", "team/a/one")
	trashSecret(t, s, "sec_d2", "team/a/two")
	trashSecret(t, s, "sec_d3", "team/a/three")
	for i, id := range []string{"sec_d1", "sec_d2", "sec_d3"} {
		if err := s.TrashSecret(ctx, id, contract.TrashInfo{At: t0.Add(time.Duration(i) * 24 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	envs := map[string][]byte{}
	for _, id := range []string{"sec_d1", "sec_d2", "sec_d3"} {
		vs, _ := s.ListTrashedSecretVersions(ctx, id)
		envs[id] = vs[0].Envelope.Ciphertext
	}
	gone := func(id string) {
		t.Helper()
		if _, err := s.GetTrashedSecret(ctx, id); !errors.Is(err, contract.ErrNotFound) {
			t.Fatalf("%s still in the trash: %v", id, err)
		}
		if vs, _ := s.ListTrashedSecretVersions(ctx, id); len(vs) != 0 {
			t.Fatalf("%s versions still in the trash", id)
		}
		if fi, err := os.Stat(path + "-wal"); err == nil && fi.Size() != 0 {
			t.Fatalf("-wal is %d bytes after the destroy; want 0", fi.Size())
		}
		for _, p := range []string{path, path + "-wal"} {
			raw, _ := os.ReadFile(p)
			if bytes.Contains(raw, envs[id]) {
				t.Fatalf("destroyed ciphertext of %s still in %s", id, p)
			}
		}
	}
	if err := s.DestroyTrashedSecret(ctx, "sec_d1"); err != nil {
		t.Fatal(err)
	}
	gone("sec_d1")
	if err := s.DestroyTrashedSecret(ctx, "sec_d1"); !errors.Is(err, contract.ErrNotFound) {
		t.Fatalf("second destroy: %v", err)
	}
	// Purge: only entries deleted before the cutoff go.
	n, err := s.PurgeTrash(ctx, t0.Add(36*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("purge: %d %v", n, err)
	}
	gone("sec_d2")
	if _, err := s.GetTrashedSecret(ctx, "sec_d3"); err != nil {
		t.Fatalf("a newer entry was purged: %v", err)
	}
}

// Every column of secrets and secret_versions has a twin in the trash tables,
// so a column added to one and not the other fails here.
func TestTrashTablesMirrorTheLiveTables(t *testing.T) {
	s, _ := openTest(t)
	db := rawDB(t, s.path)
	for _, pair := range []struct {
		live, trash string
		extra       []string
	}{
		{"secrets", "trash_secrets", []string{"deleted_at", "deleted_by", "removed_entries_json"}},
		{"secret_versions", "trash_secret_versions", nil},
	} {
		live := columnsOf(t, db, pair.live)
		trash := columnsOf(t, db, pair.trash)
		want := append(append([]string{}, live...), pair.extra...)
		if strings.Join(sorted(trash), ",") != strings.Join(sorted(want), ",") {
			t.Errorf("%s columns %v do not match %s columns %v plus %v", pair.trash, trash, pair.live, live, pair.extra)
		}
		// Types, defaults and checks must agree too: compare the declared column text.
		for _, c := range live {
			if a, b := colDecl(t, db, pair.live, c), colDecl(t, db, pair.trash, c); a != b {
				t.Errorf("column %s.%s is %q but %s.%s is %q", pair.live, c, a, pair.trash, c, b)
			}
		}
	}
}

func sorted(in []string) []string {
	out := append([]string{}, in...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// colDecl is "type notnull default" of one column.
func colDecl(t *testing.T, db *sql.DB, table, col string) string {
	t.Helper()
	var typ, dflt string
	var notnull int
	if err := db.QueryRow(`SELECT type, "notnull", COALESCE(dflt_value,'') FROM pragma_table_info(?) WHERE name = ?`, table, col).Scan(&typ, &notnull, &dflt); err != nil {
		t.Fatalf("column %s.%s: %v", table, col, err)
	}
	return typ + " " + strconv.Itoa(notnull) + " " + dflt
}

// A schema 0007 database with data migrates, keeps every row, and the trash
// works on it: a secret of the old database is trashed and restored intact.
func TestTrashWorksAfterMigratingFromSchema7(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "tv.db")
	copyFile(t, fixturePath(7), path)
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("open a schema 7 database: %v", err)
	}
	defer s.Close()
	live, err := s.ListSecrets(ctx, "")
	if err != nil || len(live) == 0 {
		t.Fatalf("fixture has no secrets: %v %v", live, err)
	}
	if tl, err := s.ListTrashedSecrets(ctx); err != nil || len(tl) != 0 {
		t.Fatalf("a migrated database starts with an empty trash: %v %v", tl, err)
	}
	for _, want := range live {
		wantVers, _ := s.ListSecretVersions(ctx, want.ID)
		if err := s.TrashSecret(ctx, want.ID, contract.TrashInfo{At: t0}); err != nil {
			t.Fatalf("trash %s: %v", want.ID, err)
		}
		if err := s.RestoreTrashedSecret(ctx, want.ID); err != nil {
			t.Fatalf("restore %s: %v", want.ID, err)
		}
		got, _ := s.GetSecret(ctx, want.ID)
		gotVers, _ := s.ListSecretVersions(ctx, want.ID)
		if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(gotVers, wantVers) {
			t.Fatalf("%s changed by trash and restore on a migrated database", want.ID)
		}
	}
}

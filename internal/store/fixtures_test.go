// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/pressly/goose/v3"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/store/migrations"
)

// Upgrade-from-fixture matrix. testdata/fixtures/schema-vNNNN.db is a
// populated database exactly as a release that shipped schema NNNN leaves it.
// testdata/seed/seed_NNNN.sql is synthetic data applied right after migration
// NNNN when generating. See docs/RELEASING.md ("Schema fixtures").
//
// Regenerate (only for a schema that has no fixture yet; never rewrite an
// existing one, they are frozen records of released databases):
//
//	TAILVAULT_GEN_FIXTURES=1 go test ./internal/store -run TestGenerateFixtures

const fixtureDir = "testdata/fixtures"

func fixturePath(v int64) string { return filepath.Join(fixtureDir, fmt.Sprintf("schema-v%04d.db", v)) }

// buildFixture creates a populated database at path by stepping through the
// embedded migrations one at a time, applying seed_NNNN.sql after each.
func buildFixture(t *testing.T, path string, upTo int64) {
	t.Helper()
	_ = os.Remove(path)
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=journal_mode(DELETE)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	p, err := goose.NewProvider(goose.DialectSQLite3, db, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for v := int64(1); v <= upTo; v++ {
		if _, err := p.UpTo(ctx, v); err != nil {
			t.Fatalf("migrate to %d: %v", v, err)
		}
		seed, err := os.ReadFile(filepath.Join("testdata", "seed", fmt.Sprintf("seed_%04d.sql", v)))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, string(seed)); err != nil {
			t.Fatalf("seed %d: %v", v, err)
		}
	}
}

func TestGenerateFixtures(t *testing.T) {
	if os.Getenv("TAILVAULT_GEN_FIXTURES") == "" {
		t.Skip("set TAILVAULT_GEN_FIXTURES=1 to (re)generate missing fixtures")
	}
	latest, err := LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	for v := int64(1); v <= latest; v++ {
		if _, err := os.Stat(fixturePath(v)); err == nil {
			t.Logf("keeping existing %s", fixturePath(v))
			continue
		}
		buildFixture(t, fixturePath(v), v)
		t.Logf("wrote %s", fixturePath(v))
	}
}

func fixtureVersions(t *testing.T) []int64 {
	t.Helper()
	ents, err := os.ReadDir(fixtureDir)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`^schema-v(\d{4})\.db$`)
	var vs []int64
	for _, e := range ents {
		if m := re.FindStringSubmatch(e.Name()); m != nil {
			v, _ := strconv.ParseInt(m[1], 10, 64)
			vs = append(vs, v)
		}
	}
	sort.Slice(vs, func(i, j int) bool { return vs[i] < vs[j] })
	return vs
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// schemaDump is a normalized description of every table and index (name,
// column info, index definitions), independent of goose bookkeeping.
func schemaDump(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT type, name, tbl_name, coalesce(sql,'') FROM sqlite_master
		WHERE name NOT LIKE 'sqlite_%' AND name NOT LIKE 'goose_%' ORDER BY type, name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	var tables []string
	for rows.Next() {
		var typ, name, tbl, sqltxt string
		if err := rows.Scan(&typ, &name, &tbl, &sqltxt); err != nil {
			t.Fatal(err)
		}
		if typ == "table" {
			tables = append(tables, name)
		}
		out = append(out, typ+" "+name+" on "+tbl+": "+strings.Join(strings.Fields(sqltxt), " "))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, tb := range tables {
		cr, err := db.Query(`SELECT cid,name,type,"notnull",coalesce(dflt_value,'<nil>'),pk FROM pragma_table_info(?)`, tb)
		if err != nil {
			t.Fatal(err)
		}
		for cr.Next() {
			var cid, nn, pk int
			var n, ty, d string
			if err := cr.Scan(&cid, &n, &ty, &nn, &d, &pk); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("col %s.%d %s %s nn=%d dflt=%s pk=%d", tb, cid, n, ty, nn, d, pk))
		}
		cr.Close()
	}
	return out
}

// tableRows returns every row of table, restricted to cols, as strings, sorted.
func tableRows(t *testing.T, db *sql.DB, table string, cols []string) []string {
	t.Helper()
	q := `SELECT ` + strings.Join(cols, ",") + ` FROM ` + table
	if table == "system" {
		q += ` WHERE key <> 'schema_version'`
	}
	rows, err := db.Query(q)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%#v", vals))
	}
	sort.Strings(out)
	return out
}

func columnsOf(t *testing.T, db *sql.DB, table string) []string {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?) ORDER BY cid`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		cols = append(cols, c)
	}
	return cols
}

func rawDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// Every schema version this binary ships a migration for has a fixture, and
// every fixture is for a version that exists (so adding a migration without
// the previous release's fixture, or deleting one, fails CI).
func TestFixtureMatrixIsComplete(t *testing.T) {
	latest, err := LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	have := map[int64]bool{}
	for _, v := range fixtureVersions(t) {
		have[v] = true
		if v > latest {
			t.Errorf("fixture for schema %d but newest migration is %d", v, latest)
		}
	}
	for v := int64(1); v <= latest; v++ {
		if !have[v] {
			t.Errorf("no fixture %s; see docs/RELEASING.md (Schema fixtures)", fixturePath(v))
		}
	}
}

// Migration files are strictly increasing, gap-free and start at 1.
func TestMigrationVersionsAreMonotonic(t *testing.T) {
	ents, err := migrations.FS.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`^(\d{4})_[a-z0-9_]+\.sql$`)
	var vs []int
	for _, e := range ents {
		if e.Name() == "migrations.go" {
			continue
		}
		m := re.FindStringSubmatch(e.Name())
		if m == nil {
			t.Fatalf("migration %q does not match NNNN_name.sql", e.Name())
		}
		v, _ := strconv.Atoi(m[1])
		vs = append(vs, v)
	}
	sort.Ints(vs)
	for i, v := range vs {
		if v != i+1 {
			t.Fatalf("migration versions %v are not 1..N contiguous", vs)
		}
	}
}

func TestUpgradeFromFixtures(t *testing.T) {
	ctx := context.Background()
	latest, err := LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	// Reference: a fresh HEAD database.
	freshPath := filepath.Join(t.TempDir(), "fresh.db")
	fs, err := Open(ctx, freshPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.Close(); err != nil {
		t.Fatal(err)
	}
	wantSchema := schemaDump(t, rawDB(t, freshPath))

	vs := fixtureVersions(t)
	if len(vs) == 0 {
		t.Fatal("no fixtures")
	}
	for _, v := range vs {
		t.Run(fmt.Sprintf("schema-v%04d", v), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "tv.db")
			copyFile(t, fixturePath(v), path)

			// Snapshot the pre-upgrade data.
			before := rawDB(t, fixturePath(v))
			tables := map[string][]string{}
			prior := map[string][]string{}
			for _, tb := range allTables {
				cols := columnsOf(t, before, tb)
				if len(cols) == 0 {
					t.Fatalf("fixture v%d lacks table %s", v, tb)
				}
				tables[tb] = cols
				prior[tb] = tableRows(t, before, tb, cols)
			}
			if len(prior["secrets"]) == 0 || len(prior["agents"]) == 0 {
				t.Fatal("fixture is not populated")
			}

			s, err := Open(ctx, path)
			if err != nil {
				t.Fatalf("upgrade from schema %d: %v", v, err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			// Idempotent: a second open must change nothing.
			s, err = Open(ctx, path)
			if err != nil {
				t.Fatalf("second open: %v", err)
			}
			_ = s.Close()

			after := rawDB(t, path)
			var ver int64
			if err := after.QueryRow(`SELECT max(version_id) FROM goose_db_version`).Scan(&ver); err != nil || ver != latest {
				t.Fatalf("goose version %d (err %v), want %d", ver, err, latest)
			}
			var sv string
			if err := after.QueryRow(`SELECT cast(value AS TEXT) FROM system WHERE key='schema_version'`).Scan(&sv); err != nil || sv != strconv.FormatInt(latest, 10) {
				t.Fatalf("system.schema_version %q (err %v), want %d", sv, err, latest)
			}
			if got := schemaDump(t, after); strings.Join(got, "\n") != strings.Join(wantSchema, "\n") {
				t.Errorf("schema after upgrade differs from fresh HEAD:\n--- upgraded\n%s\n--- fresh\n%s", strings.Join(got, "\n"), strings.Join(wantSchema, "\n"))
			}
			var fk, integ int
			if err := after.QueryRow(`SELECT count(*) FROM pragma_foreign_key_check`).Scan(&fk); err != nil || fk != 0 {
				t.Errorf("foreign_key_check: %d violations (err %v)", fk, err)
			}
			var ic string
			if err := after.QueryRow(`PRAGMA integrity_check`).Scan(&ic); err != nil || ic != "ok" {
				t.Errorf("integrity_check: %q (err %v) %d", ic, err, integ)
			}
			// Sample data preserved: every pre-existing column of every row is unchanged.
			for _, tb := range allTables {
				got := tableRows(t, after, tb, tables[tb])
				if strings.Join(got, "\n") != strings.Join(prior[tb], "\n") {
					t.Errorf("table %s changed by upgrade from v%d:\nbefore %v\nafter  %v", tb, v, prior[tb], got)
				}
			}
		})
	}
}

// The committed fixtures are what the generator produces (guards drift between
// seed files, migrations and the binary .db files).
func TestFixturesMatchGenerator(t *testing.T) {
	for _, v := range fixtureVersions(t) {
		tmp := filepath.Join(t.TempDir(), "gen.db")
		buildFixture(t, tmp, v)
		gen, have := rawDB(t, tmp), rawDB(t, fixturePath(v))
		if a, b := schemaDump(t, gen), schemaDump(t, have); strings.Join(a, "\n") != strings.Join(b, "\n") {
			t.Errorf("v%d: committed fixture schema differs from generator", v)
		}
		for _, tb := range allTables {
			cols := columnsOf(t, have, tb)
			if a, b := tableRows(t, gen, tb, cols), tableRows(t, have, tb, cols); strings.Join(a, "\n") != strings.Join(b, "\n") {
				t.Errorf("v%d: table %s differs from generator", v, tb)
			}
		}
	}
}

// Fixtures hold synthetic data only: a dump of every text/blob value must not
// contain anything that looks like a real hostname, IP, tailnet name or key.
func TestFixturesContainOnlySyntheticData(t *testing.T) {
	hostRe := regexp.MustCompile(`(?i)[a-z0-9-]+(\.[a-z0-9-]+)*\.(com|net|org|io|dev|ts\.net|local|lan|internal)\b`)
	ipRe := regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	for _, v := range fixtureVersions(t) {
		raw, err := os.ReadFile(fixturePath(v))
		if err != nil {
			t.Fatal(err)
		}
		s := string(raw)
		for _, re := range []*regexp.Regexp{hostRe, ipRe} {
			if m := re.FindString(s); m != "" {
				t.Errorf("fixture v%d contains %q", v, m)
			}
		}
		for _, bad := range []string{"-----BEGIN", "tskey-", "ghp_", "sk-"} {
			if strings.Contains(s, bad) {
				t.Errorf("fixture v%d contains %q", v, bad)
			}
		}
		if !strings.Contains(s, "example.invalid") {
			t.Errorf("fixture v%d lacks the synthetic marker domain", v)
		}
	}
}

// A database in rollback-journal (DELETE) mode must be refused byte-for-byte
// untouched: Open must not convert it to WAL before the version check.
func TestOpenRefusesNewerSchemaDeleteMode(t *testing.T) {
	ctx := context.Background()
	latest, err := LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "tv.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(DELETE)")
	if err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO goose_db_version(version_id,is_applied) VALUES(?,1)`, latest+3); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	before, _ := os.ReadFile(path)
	_, err = Open(ctx, path)
	if !errors.Is(err, contract.NewProblem(contract.CodeSchemaTooNew, "")) {
		t.Fatalf("want schema_too_new, got %v", err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Error("DELETE-mode database file changed while being refused")
	}
}

func TestOpenRefusesNewerSchema(t *testing.T) {
	ctx := context.Background()
	latest, err := LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	future := latest + 7
	path := filepath.Join(t.TempDir(), "tv.db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO goose_db_version(version_id,is_applied) VALUES(?,1)`, future); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	before, _ := os.ReadFile(path)

	_, err = Open(ctx, path)
	if err == nil {
		t.Fatal("Open accepted a database from the future")
	}
	if !errors.Is(err, contract.NewProblem(contract.CodeSchemaTooNew, "")) {
		t.Fatalf("error is not CodeSchemaTooNew: %v", err)
	}
	for _, want := range []string{strconv.FormatInt(future, 10), strconv.FormatInt(latest, 10), UpgradeDocs} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	// Refused before any write: the file is byte-identical (WAL may not exist yet).
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Error("database file changed while being refused")
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	for i := 0; i < 2; i++ {
		if err := Migrate(ctx, s.w); err != nil {
			t.Fatalf("re-run %d: %v", i, err)
		}
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package store is the SQLite implementation of contract.Store (SPEC §8):
// modernc.org/sqlite in WAL mode, goose migrations, sqlc queries.
//
// Concurrency model: one writer connection (all writes and Tx callbacks are
// serialised through it) plus a pool of read-only connections. WAL lets the
// readers proceed while a write transaction is open. Inside a Tx callback every
// call, reads included, must go through the Store handed to fn.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pressly/goose/v3"
	"modernc.org/sqlite"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/store/migrations"
	"github.com/ffl-labs/tailvault/internal/store/sqlcgen"
)

var _ contract.Store = (*Store)(nil)

const (
	readerConns = 8
	busyTimeout = 5000 // ms
)

// Store implements contract.Store on SQLite.
type Store struct {
	w, r *sql.DB // writer (1 conn) and reader pool; same *sql.DB handles shared by tx views
	wq   *sqlcgen.Queries
	rq   *sqlcgen.Queries
	path string
	inTx bool
	// owed is set on a transaction view when a delete inside it needs the WAL
	// truncated once the transaction has committed.
	owed *bool
	lock *os.File // advisory process guard, see lock.go
	// readOnly: opened with OpenReadOnly; w and r are the same read-only pool,
	// so Close must not checkpoint or close it twice.
	readOnly bool
}

// Open opens (creating if needed, mode 0600) the database at path, applies all
// pending migrations and returns the Store.
func Open(ctx context.Context, path string) (*Store, error) {
	abs, err := checkPath(path)
	if err != nil {
		return nil, err
	}
	lk, err := acquireLock(abs, false)
	if err != nil {
		return nil, err
	}
	return open(ctx, path, lk)
}

// checkPath rejects non-plain paths before anything touches the disk (so a
// rejected path leaves no lock file) and returns the absolute path with
// symlinks resolved when the file exists, so the process guard keys on the
// real database file whatever name it was opened by.
func checkPath(path string) (string, error) {
	if path == "" || path == ":memory:" || len(path) > 5 && path[:5] == "file:" {
		return "", fmt.Errorf("store: path must be a plain file path, got %q", path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	return abs, nil
}

// open is Open after the process guard was taken; it owns lk (closed on error).
func open(ctx context.Context, path string, lk *os.File) (st *Store, err error) {
	defer func() {
		if err != nil && lk != nil {
			_ = lk.Close()
		}
	}()
	abs, err := checkPath(path)
	if err != nil {
		return nil, err
	}
	// Create the file ourselves so it is 0600 (the -wal/-shm files inherit it).
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("store: create db file: %w", err)
	}
	_ = f.Close()

	if err := checkSchemaNotNewer(ctx, abs); err != nil {
		return nil, err
	}
	w, err := openDB(abs, true)
	if err != nil {
		return nil, err
	}
	if err := Migrate(ctx, w); err != nil {
		_ = w.Close()
		return nil, err
	}
	r, err := openDB(abs, false)
	if err != nil {
		_ = w.Close()
		return nil, err
	}
	return &Store{w: w, r: r, wq: sqlcgen.New(w), rq: sqlcgen.New(r), path: abs, lock: lk}, nil
}

// OpenReadOnly opens an existing database without ever writing to it or to its
// directory: no file creation, no migration, no WAL conversion, no schema_version
// stamp (SEC-10: the backup container mounts /data read-only). The schema must
// be exactly this binary's, because a read-only handle cannot migrate; start the
// server first. Write methods fail with a read-only error (mode=ro; query_only
// is not set because it would also refuse VACUUM INTO). Snapshots work:
// VACUUM INTO only writes the target file.
func OpenReadOnly(ctx context.Context, path string) (*Store, error) {
	if path == "" || path == ":memory:" || len(path) > 5 && path[:5] == "file:" {
		return nil, fmt.Errorf("store: path must be a plain file path, got %q", path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(abs); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if err := checkSchemaNotNewer(ctx, abs); err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("mode", "ro")
	q.Add("_pragma", "busy_timeout("+strconv.Itoa(busyTimeout)+")")
	q.Add("_pragma", "foreign_keys(1)")
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: abs}).EscapedPath()+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(readerConns)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: open %s read-only: %w", abs, err)
	}
	var cur sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT max(version_id) FROM goose_db_version WHERE is_applied`).Scan(&cur); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: read schema version: %w", err)
	}
	if latest, err := LatestSchemaVersion(); err != nil || cur.Int64 != latest {
		_ = db.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("store: database schema is %d but this binary needs %d and a read-only open cannot migrate; start the server first", cur.Int64, latest)
	}
	return &Store{w: db, r: db, wq: sqlcgen.New(db), rq: sqlcgen.New(db), path: abs, readOnly: true}, nil
}

func openDB(path string, writer bool) (*sql.DB, error) {
	q := url.Values{}
	q.Add("_pragma", "busy_timeout("+strconv.Itoa(busyTimeout)+")")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "synchronous(NORMAL)")
	if writer {
		// STORE-3: overwrite deleted content (freed cells and pages) with
		// zeros so a deleted secret's envelope does not linger in the file.
		q.Add("_pragma", "secure_delete(1)")
		q.Add("_pragma", "journal_mode(WAL)")
		q.Set("_txlock", "immediate")
	} else {
		q.Add("_pragma", "query_only(1)")
	}
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath()+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	if writer {
		db.SetMaxOpenConns(1)
	} else {
		db.SetMaxOpenConns(readerConns)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	return db, nil
}

// checkSchemaNotNewer reads the recorded schema version over a read-only
// connection (no WAL conversion, no goose table creation) and refuses a
// database newer than this binary before anything is written.
func checkSchemaNotNewer(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath()+"?mode=ro&_pragma=busy_timeout("+strconv.Itoa(busyTimeout)+")")
	if err != nil {
		return fmt.Errorf("store: open %s: %w", path, err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='goose_db_version'`).Scan(&n); err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	if n == 0 {
		return nil
	}
	var cur sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT max(version_id) FROM goose_db_version WHERE is_applied`).Scan(&cur); err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	latest, err := LatestSchemaVersion()
	if err != nil {
		return err
	}
	if cur.Valid && cur.Int64 > latest {
		return SchemaTooNewError(cur.Int64, latest)
	}
	return nil
}

// UpgradeDocs is where the schema-too-new error points operators.
const UpgradeDocs = "docs/upgrading.md"

// LatestSchemaVersion is the newest schema version this binary knows: the
// highest migration number embedded in the binary.
func LatestSchemaVersion() (int64, error) {
	ents, err := migrations.FS.ReadDir(".")
	if err != nil {
		return 0, fmt.Errorf("store: migrations: %w", err)
	}
	var latest int64
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".sql") {
			continue
		}
		n, _, ok := strings.Cut(name, "_")
		v, err := strconv.ParseInt(n, 10, 64)
		if !ok || err != nil {
			return 0, fmt.Errorf("store: migration %q is not named NNNN_name.sql", name)
		}
		latest = max(latest, v)
	}
	if latest == 0 {
		return 0, errors.New("store: no migrations embedded")
	}
	return latest, nil
}

// SchemaTooNewError is the refusal for a database stamped with a schema
// version this binary does not know (a downgrade). It is a contract.Problem
// with CodeSchemaTooNew, so errors.Is(err, contract.NewProblem(
// contract.CodeSchemaTooNew, "")) matches.
func SchemaTooNewError(dbVersion, binaryVersion int64) error {
	return contract.NewProblem(contract.CodeSchemaTooNew, fmt.Sprintf(
		"database schema version %d is newer than the newest version this binary supports (%d); "+
			"run a Tailvault release that supports schema %d or newer, or restore a backup taken before the upgrade; "+
			"nothing was changed (see %s)", dbVersion, binaryVersion, dbVersion, UpgradeDocs))
}

// Migrate applies all pending goose migrations to db and records the resulting
// version in system(schema_version). Each migration runs in its own
// transaction (goose default) and is recorded in goose_db_version, so a
// re-run is a no-op. A database whose recorded version is newer than the
// newest embedded migration is refused with a CodeSchemaTooNew problem before
// anything is written.
func Migrate(ctx context.Context, db *sql.DB) error {
	p, err := goose.NewProvider(goose.DialectSQLite3, db, migrations.FS)
	if err != nil {
		return fmt.Errorf("store: migrations: %w", err)
	}
	latest, err := LatestSchemaVersion()
	if err != nil {
		return err
	}
	cur, err := p.GetDBVersion(ctx)
	if err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	if cur > latest {
		return SchemaTooNewError(cur, latest)
	}
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("store: migrate up: %w", err)
	}
	v, err := p.GetDBVersion(ctx)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `INSERT INTO system(key,value) VALUES('schema_version',?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, []byte(strconv.FormatInt(v, 10)))
	return err
}

// Close closes both pools. Calling it on a Tx handle is an error.
func (s *Store) Close() error {
	if s.inTx {
		return errors.New("store: Close inside Tx")
	}
	if s.readOnly {
		return s.r.Close()
	}
	// Fold WAL into the main file so a copied db file is complete.
	_, _ = s.w.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	err := errors.Join(s.r.Close(), s.w.Close())
	if s.lock != nil {
		_ = s.lock.Close() // releases the advisory lock
		s.lock = nil
	}
	return err
}

// Tx runs fn in one write transaction (BEGIN IMMEDIATE). A returned error or
// panic rolls back. Nested calls on the handle passed to fn join the outer tx.
// Do not call write methods of the outer Store from inside fn: the single
// writer connection is held by the transaction and the call would deadlock.
func (s *Store) Tx(ctx context.Context, fn func(tx contract.Store) error) (err error) {
	if s.inTx {
		return fn(s)
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
	}()
	var owed bool
	view := &Store{w: s.w, r: s.r, wq: sqlcgen.New(tx), rq: sqlcgen.New(tx), path: s.path, inTx: true, readOnly: s.readOnly, owed: &owed}
	if err := fn(view); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if owed {
		s.scrubWAL() // deletes inside the transaction: one pass, after the commit
	}
	return nil
}

// beforePublish is a test hook between VACUUM and publish.
var beforePublish func()

// Backup writes a consistent snapshot to path using VACUUM INTO. path must not
// exist. The snapshot goes to a 0600 temp file (created O_EXCL) and is
// hard-linked into place without overwriting, so a partial or world-readable
// backup never appears under the final name.
func (s *Store) Backup(ctx context.Context, path string) error {
	if s.inTx {
		return errors.New("store: Backup inside Tx")
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("store: backup target %s already exists", path)
	}
	tmp := path + ".tmp"
	// Pre-create the temp file 0600 (O_EXCL: never reuse or delete a file we
	// did not create) so the snapshot is never world-readable. VACUUM INTO
	// accepts an existing empty file.
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("store: backup temp: %w", err)
	}
	_ = f.Close()
	defer os.Remove(tmp)
	if _, err := s.w.ExecContext(ctx, "VACUUM INTO ?", tmp); err != nil {
		return fmt.Errorf("store: backup: %w", err)
	}
	if beforePublish != nil {
		beforePublish()
	}
	// Publish without overwriting: Link fails with EEXIST if path appeared.
	if err := os.Link(tmp, path); err != nil {
		return fmt.Errorf("store: backup publish: %w", err)
	}
	return nil
}

// ---- helpers ----

// mapErr translates driver errors to the contract's sentinel errors.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return contract.ErrNotFound
	}
	var se *sqlite.Error
	if errors.As(err, &se) {
		switch se.Code() {
		case 2067, 1555: // SQLITE_CONSTRAINT_UNIQUE, SQLITE_CONSTRAINT_PRIMARYKEY
			return contract.ErrConflict
		}
	}
	return err
}

func needID(id string) error {
	if id == "" {
		return contract.NewProblem(contract.CodeInvalidRequest, "empty id")
	}
	return nil
}

// rowsOrNotFound turns "0 rows affected" into ErrNotFound.
func rowsOrNotFound(n int64, err error) error {
	if err != nil {
		return mapErr(err)
	}
	if n == 0 {
		return contract.ErrNotFound
	}
	return nil
}

// Timestamps are stored as int64 unix nanoseconds, which only represents
// years ~1678-2262. Write paths call okTimes first so out-of-range values
// are rejected rather than silently wrapping.
var (
	minTime = time.Unix(0, math.MinInt64)
	maxTime = time.Unix(0, math.MaxInt64)
)

func inRange(t time.Time) bool {
	return t.IsZero() || (!t.Before(minTime) && !t.After(maxTime))
}

// okTimes accepts time.Time and *time.Time values; it returns invalid_request
// if any is outside the representable range.
func okTimes(vals ...any) error {
	for _, v := range vals {
		var t time.Time
		switch x := v.(type) {
		case time.Time:
			t = x
		case *time.Time:
			if x == nil {
				continue
			}
			t = *x
		}
		if !inRange(t) {
			return contract.NewProblem(contract.CodeInvalidRequest, "timestamp out of range (1678-2262)")
		}
	}
	return nil
}

// ts converts t to storage form. Callers must have validated with okTimes;
// an out-of-range value here is a bug, so fail loudly instead of wrapping.
func ts(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	if !inRange(t) {
		panic("store: unvalidated out-of-range timestamp")
	}
	return t.UnixNano()
}

func tsp(t *time.Time) *int64 {
	if t == nil {
		return nil
	}
	v := ts(*t)
	return &v
}

func fromTS(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

func fromTSp(n *int64) *time.Time {
	if n == nil {
		return nil
	}
	t := fromTS(*n)
	return &t
}

func toJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func fromJSON(s string, v any) error {
	if s == "" {
		return nil
	}
	return json.Unmarshal([]byte(s), v)
}

func limitOf(n int) int64 {
	if n <= 0 {
		return -1 // SQLite: no limit
	}
	return int64(n)
}

// OpenMemory opens a database image held entirely in memory (no file is
// created or touched): used by `backup verify` to inspect a decrypted
// snapshot without writing plaintext to disk. An older image is migrated in
// memory; a newer one is refused with schema_too_new. The handle is read-only.
func OpenMemory(ctx context.Context, image []byte) (*Store, error) {
	if len(image) == 0 {
		return nil, errors.New("store: empty database image")
	}
	db, err := sql.Open("sqlite", "file::memory:")
	if err != nil {
		return nil, err
	}
	// One connection for life: an in-memory database exists per connection.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	err = conn.Raw(func(dc any) error {
		d, ok := dc.(interface{ Deserialize([]byte) error })
		if !ok {
			return errors.New("store: sqlite driver cannot deserialize")
		}
		return d.Deserialize(image)
	})
	_ = conn.Close() // back to the pool; the connection stays open
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: load in-memory image: %w", err)
	}
	var cur sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT max(version_id) FROM goose_db_version WHERE is_applied`).Scan(&cur); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: read schema version: %w", err)
	}
	latest, err := LatestSchemaVersion()
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	if cur.Int64 > latest {
		_ = db.Close()
		return nil, SchemaTooNewError(cur.Int64, latest)
	}
	// An older snapshot is brought to this binary's schema in memory, as
	// restore does (store.Open migrates); nothing touches disk.
	if cur.Int64 < latest {
		if err := Migrate(ctx, db); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	// query_only is per connection and the pool holds exactly one.
	if _, err := db.ExecContext(ctx, "PRAGMA query_only(1)"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: set query_only: %w", err)
	}
	return &Store{w: db, r: db, wq: sqlcgen.New(db), rq: sqlcgen.New(db), path: ":memory:", readOnly: true}, nil
}

// IntegrityCheck runs PRAGMA integrity_check and returns an error naming
// anything other than a single "ok".
func (s *Store) IntegrityCheck(ctx context.Context) error {
	rows, err := s.r.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return fmt.Errorf("store: integrity_check: %w", err)
	}
	defer rows.Close()
	var msgs []string
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return err
		}
		msgs = append(msgs, m)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(msgs) != 1 || msgs[0] != "ok" {
		return fmt.Errorf("store: integrity_check failed: %s", strings.Join(msgs, "; "))
	}
	return nil
}

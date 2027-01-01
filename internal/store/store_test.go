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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pressly/goose/v3"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/store/migrations"
)

var allTables = []string{"operators", "passkeys", "profiles", "agents", "sessions", "secrets", "secret_versions", "services",
	"policy_docs", "approvals", "leases", "audit_events", "audit_checkpoints", "system"}

// tablesAdded are tables later migrations created; they do not exist in the
// oldest fixtures, so the upgrade tests do not use them.
var tablesAdded = []string{"secret_aliases", "trash_secrets", "trash_secret_versions"}

func openTest(t *testing.T) (*Store, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tv.db")
	s, err := Open(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, p
}

var t0 = time.Date(2026, 12, 3, 10, 0, 0, 123456789, time.UTC)

func tableExists(t *testing.T, db *sql.DB, name string) bool {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// Acceptance: migrations up/down.
func TestMigrationsUpDown(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p, err := goose.NewProvider(goose.DialectSQLite3, db, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tb := range append(append([]string{}, allTables...), tablesAdded...) {
		if !tableExists(t, db, tb) {
			t.Errorf("after up: table %s missing", tb)
		}
	}
	if v, _ := p.GetDBVersion(ctx); v != 8 {
		t.Errorf("version = %d, want 8", v)
	}
	if _, err := p.DownTo(ctx, 0); err != nil {
		t.Fatalf("down: %v", err)
	}
	for _, tb := range append(append([]string{}, allTables...), tablesAdded...) {
		if tableExists(t, db, tb) {
			t.Errorf("after down: table %s still exists", tb)
		}
	}
	if _, err := p.Up(ctx); err != nil { // up again after down must work
		t.Fatalf("re-up: %v", err)
	}
	if !tableExists(t, db, "secrets") {
		t.Error("secrets missing after re-up")
	}
}

func TestOpenRecordsSchemaVersionAndIsIdempotent(t *testing.T) {
	ctx := context.Background()
	s, p := openTest(t)
	v, err := s.GetSystem(ctx, "schema_version")
	if err != nil || string(v) != "8" {
		t.Fatalf("schema_version = %q, %v", v, err)
	}
	_ = s.PutSystem(ctx, "k", []byte("v"))
	_ = s.Close()
	s2, err := Open(ctx, p) // reopen: no re-migration failure, data kept
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if got, err := s2.GetSystem(ctx, "k"); err != nil || string(got) != "v" {
		t.Fatalf("reopen lost data: %q %v", got, err)
	}
}

func TestFileModeAndWAL(t *testing.T) {
	s, p := openTest(t)
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("db mode = %v, want 0600", st.Mode().Perm())
	}
	var mode string
	if err := s.w.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Errorf("journal_mode = %q %v", mode, err)
	}
	if err := s.r.QueryRow("PRAGMA query_only").Scan(&mode); err != nil || mode != "1" {
		t.Errorf("reader query_only = %q %v", mode, err)
	}
	if _, err := Open(context.Background(), ":memory:"); err == nil {
		t.Error("expected :memory: to be rejected")
	}
}

// populate fills every table at least once.
func populate(t *testing.T, s contract.Store) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.CreateOperator(ctx, contract.Operator{ID: "op_1", TailscaleLogin: "a@example.com", CreatedAt: t0}))
	must(s.CreatePasskey(ctx, contract.Passkey{ID: "pk_1", OperatorID: "op_1", CredentialID: []byte{1, 2}, PublicKey: []byte{3}, CreatedAt: t0}))
	must(s.UpsertProfile(ctx, contract.Profile{ID: "prf_1", Name: "dev", PolicyVersion: 1}))
	must(s.CreateAgent(ctx, contract.Agent{ID: "agt_1", ProfileID: "prf_1", Name: "n", Tags: []string{"tag:x"}, PubKeyEd25519: []byte{9}, Fingerprint: "fp1",
		Status: contract.AgentActive, CreatedAt: t0}))
	must(s.CreateSession(ctx, contract.Session{IDHash: []byte{7}, Kind: contract.CallerAgent, PrincipalID: "agt_1", ExpiresAt: t0.Add(time.Hour), CreatedAt: t0}))
	must(s.CreateSecret(ctx, contract.Secret{ID: "sec_1", Path: "a/b", Kind: contract.SecretAPIKey, CreatedAt: t0},
		contract.SecretVersion{Version: 1, Envelope: contract.Envelope{Version: 1, KeyID: "k1", WrappedDEK: []byte{1}, Nonce: []byte{2}, Ciphertext: []byte{3}}, AADHash: []byte{4}, CreatedAt: t0}))
	must(s.UpsertService(ctx, contract.ServiceRecord{ID: "svc_1", Name: "github", Spec: contract.ServiceSpec{Upstream: "https://api.github.com"}, SecretID: "sec_1", CreatedAt: t0}))
	must(s.InsertPolicyDoc(ctx, contract.PolicyDoc{Version: 1, YAML: []byte("a: b"), SHA256: "abc", AppliedBy: "op_1", AppliedAt: t0}))
	must(s.CreateApproval(ctx, contract.Approval{ID: "apr_1", AgentID: "agt_1", Kind: contract.ApprovalHTTP, Status: contract.ApprovalPending, CreatedAt: t0, ExpiresAt: t0.Add(time.Minute)}))
	must(s.CreateLease(ctx, contract.Lease{ID: "lse_1", AgentID: "agt_1", Kind: "static", Status: contract.LeaseActive, IssuedAt: t0, ExpiresAt: t0.Add(time.Hour)}))
	must(s.AppendAuditEvent(ctx, contract.Event{Seq: 1, TS: t0, ActorType: contract.ActorAgent, Action: "x", Hash: []byte{1}}))
	must(s.AppendAuditEvent(ctx, contract.Event{Seq: 2, TS: t0, ActorType: contract.ActorAgent, Action: "y", PrevHash: []byte{1}, Hash: []byte{2}}))
	must(s.InsertCheckpoint(ctx, contract.Checkpoint{Seq: 2, RootHash: []byte{2}, Signature: []byte{5}, CreatedAt: t0}))
	must(s.PutSystem(ctx, "ssh_ca_pub", []byte("pub")))
}

func counts(t *testing.T, db *sql.DB) map[string]int {
	t.Helper()
	m := map[string]int{}
	for _, tb := range allTables {
		var n int
		if err := db.QueryRow("SELECT count(*) FROM " + tb).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", tb, err)
		}
		m[tb] = n
	}
	return m
}

// Acceptance: backup file opens and matches row counts.
func TestBackupOpensAndMatchesRowCounts(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	populate(t, s)
	bp := filepath.Join(t.TempDir(), "backup.db")
	if err := s.Backup(ctx, bp); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(bp); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("backup stat: %v %v", st, err)
	}
	if _, err := os.Stat(bp + ".tmp"); !os.IsNotExist(err) {
		t.Error("temp file left behind")
	}
	want := counts(t, s.r)
	for tb, n := range want {
		if n == 0 && tb != "system" {
			t.Errorf("populate left %s empty; test would be vacuous", tb)
		}
	}
	// Open the backup as a full Store (also re-runs migrations: no-op) and as raw SQL.
	b, err := Open(ctx, bp)
	if err != nil {
		t.Fatalf("backup does not open: %v", err)
	}
	defer b.Close()
	got := counts(t, b.r)
	for tb, n := range want {
		if got[tb] != n {
			t.Errorf("table %s: backup has %d rows, source %d", tb, got[tb], n)
		}
	}
	sec, err := b.GetSecretByPath(ctx, "a/b")
	if err != nil || sec.CurrentVersion != 1 {
		t.Fatalf("backup secret: %+v %v", sec, err)
	}
	v, err := b.GetSecretVersion(ctx, "sec_1", 1)
	if err != nil || string(v.Envelope.Ciphertext) != "\x03" {
		t.Fatalf("backup version: %+v %v", v, err)
	}
	// Existing target is refused and not clobbered.
	if err := s.Backup(ctx, bp); err == nil {
		t.Error("backup over existing file must fail")
	}
	// Backup inside Tx is refused.
	err = s.Tx(ctx, func(tx contract.Store) error { return tx.Backup(ctx, filepath.Join(t.TempDir(), "x.db")) })
	if err == nil {
		t.Error("Backup inside Tx must fail")
	}
}

// Backup while writes are in flight yields a consistent snapshot: every
// transaction is either fully in it or not at all.
func TestBackupConsistentUnderWrites(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			id := fmt.Sprintf("op_%d", i)
			_ = s.Tx(ctx, func(tx contract.Store) error {
				if err := tx.CreateOperator(ctx, contract.Operator{ID: id, TailscaleLogin: id, CreatedAt: t0}); err != nil {
					return err
				}
				return tx.PutSystem(ctx, "k_"+id, []byte("v")) // pair: operator + system row
			})
		}
	}()
	time.Sleep(30 * time.Millisecond)
	bp := filepath.Join(t.TempDir(), "b.db")
	if err := s.Backup(ctx, bp); err != nil {
		t.Fatal(err)
	}
	close(stop)
	wg.Wait()
	b, err := Open(ctx, bp)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	var ops, sys int
	_ = b.r.QueryRow("SELECT count(*) FROM operators").Scan(&ops)
	_ = b.r.QueryRow("SELECT count(*) FROM system WHERE key LIKE 'k_op_%'").Scan(&sys)
	if ops != sys || ops == 0 {
		t.Errorf("inconsistent snapshot: %d operators vs %d system rows", ops, sys)
	}
}

// Acceptance: concurrent reads during write.
func TestConcurrentReadsDuringWrite(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	if err := s.PutSystem(ctx, "k", []byte("old")); err != nil {
		t.Fatal(err)
	}
	inTx, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	releaseTx := func() { once.Do(func() { close(release) }) }
	defer releaseTx() // never leave the writer held if an assertion fails
	txDone := make(chan error, 1)
	go func() {
		txDone <- s.Tx(ctx, func(tx contract.Store) error {
			if err := tx.PutSystem(ctx, "k", []byte("new")); err != nil {
				return err
			}
			// A read through the tx handle sees its own write.
			if v, _ := tx.GetSystem(ctx, "k"); string(v) != "new" {
				return fmt.Errorf("tx read-your-writes: %q", v)
			}
			close(inTx)
			<-release
			return nil
		})
	}()
	select {
	case <-inTx:
	case err := <-txDone:
		t.Fatalf("tx ended before reaching the hold point: %v", err)
	}
	// While the write tx is open: readers on the root store must not block
	// and must see only committed data.
	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			for j := 0; j < 20; j++ {
				v, err := s.GetSystem(rctx, "k")
				if err != nil || string(v) != "old" {
					bad.Add(1)
					return
				}
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d readers blocked or saw uncommitted data during write tx", bad.Load())
	}
	releaseTx()
	if err := <-txDone; err != nil {
		t.Fatal(err)
	}
	if v, _ := s.GetSystem(ctx, "k"); string(v) != "new" {
		t.Fatalf("after commit = %q", v)
	}
}

// Many readers + continuous writer: no SQLITE_BUSY / locked errors, reads monotonic.
func TestReadersAndWriterStress(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	const n = 300
	var wg sync.WaitGroup
	errc := make(chan error, 64)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var last int64
			for {
				select {
				case <-done:
					return
				default:
				}
				e, err := s.LastAuditEvent(ctx)
				if errors.Is(err, contract.ErrNotFound) {
					continue
				}
				if err != nil {
					errc <- err
					return
				}
				if e.Seq < last {
					errc <- fmt.Errorf("seq went backwards %d -> %d", last, e.Seq)
					return
				}
				last = e.Seq
			}
		}()
	}
	for i := int64(1); i <= n; i++ {
		if err := s.AppendAuditEvent(ctx, contract.Event{Seq: i, TS: t0, ActorType: contract.ActorSystem, Action: "a"}); err != nil {
			t.Fatal(err)
		}
	}
	close(done)
	wg.Wait()
	close(errc)
	for err := range errc {
		t.Error(err)
	}
}

func TestTxRollbackCommitNestedPanic(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	boom := errors.New("boom")
	err := s.Tx(ctx, func(tx contract.Store) error {
		_ = tx.PutSystem(ctx, "a", []byte("1"))
		_ = tx.CreateSecret(ctx, contract.Secret{ID: "s", Path: "p", Kind: contract.SecretGeneric, CreatedAt: t0},
			contract.SecretVersion{Version: 1, CreatedAt: t0})
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if _, err := s.GetSystem(ctx, "a"); !errors.Is(err, contract.ErrNotFound) {
		t.Errorf("rolled-back system row visible: %v", err)
	}
	if _, err := s.GetSecret(ctx, "s"); !errors.Is(err, contract.ErrNotFound) {
		t.Errorf("rolled-back secret visible: %v", err)
	}
	// Inner failure inside nested Tx rolls back the outer too.
	err = s.Tx(ctx, func(tx contract.Store) error {
		_ = tx.PutSystem(ctx, "b", []byte("1"))
		return tx.Tx(ctx, func(in contract.Store) error { _ = in.PutSystem(ctx, "c", []byte("1")); return boom })
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	for _, k := range []string{"b", "c"} {
		if _, err := s.GetSystem(ctx, k); !errors.Is(err, contract.ErrNotFound) {
			t.Errorf("%s survived rollback", k)
		}
	}
	// Commit with nested join.
	if err := s.Tx(ctx, func(tx contract.Store) error {
		return tx.Tx(ctx, func(in contract.Store) error { return in.PutSystem(ctx, "ok", []byte("1")) })
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSystem(ctx, "ok"); err != nil {
		t.Error("commit lost")
	}
	// Panic rolls back and releases the writer.
	func() {
		defer func() { _ = recover() }()
		_ = s.Tx(ctx, func(tx contract.Store) error { _ = tx.PutSystem(ctx, "pan", []byte("1")); panic("x") })
	}()
	if _, err := s.GetSystem(ctx, "pan"); !errors.Is(err, contract.ErrNotFound) {
		t.Error("panicked tx committed")
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.PutSystem(cctx, "after", []byte("1")); err != nil {
		t.Fatalf("writer not released after panic: %v", err)
	}
	// Tx handle can't be closed.
	_ = s.Tx(ctx, func(tx contract.Store) error {
		if tx.Close() == nil {
			t.Error("Close inside Tx must fail")
		}
		return nil
	})
}

func TestRoundTripAllEntities(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	populate(t, s)

	// agent: denormalised profile name, tags, nil optional times
	a, err := s.GetAgent(ctx, "agt_1")
	if err != nil || a.Profile != "dev" || len(a.Tags) != 1 || a.Tags[0] != "tag:x" || a.LastSeenAt != nil || a.ExpiresAt != nil || !a.CreatedAt.Equal(t0) || a.CreatedAt.Location() != time.UTC {
		t.Fatalf("agent = %+v %v", a, err)
	}
	if b, err := s.GetAgentByFingerprint(ctx, "fp1"); err != nil || b.ID != "agt_1" {
		t.Fatal(b, err)
	}
	seen := t0.Add(time.Minute)
	if err := s.TouchAgent(ctx, "agt_1", seen); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateAgentStatus(ctx, "agt_1", contract.AgentRevoked, "op_1"); err != nil {
		t.Fatal(err)
	}
	a, _ = s.GetAgent(ctx, "agt_1")
	if a.LastSeenAt == nil || !a.LastSeenAt.Equal(seen) || a.Status != contract.AgentRevoked || a.EnrolledBy != "op_1" {
		t.Fatalf("agent after update = %+v", a)
	}
	if l, _ := s.ListAgents(ctx, contract.AgentFilter{Status: contract.AgentActive}); len(l) != 0 {
		t.Error("filter by status")
	}
	if l, _ := s.ListAgents(ctx, contract.AgentFilter{ProfileID: "prf_1"}); len(l) != 1 {
		t.Error("filter by profile")
	}

	// passkey
	pk, err := s.GetPasskeyByCredentialID(ctx, []byte{1, 2})
	if err != nil || pk.ID != "pk_1" || pk.LastUsedAt != nil {
		t.Fatal(pk, err)
	}
	if err := s.UpdatePasskeyUse(ctx, "pk_1", 7, seen); err != nil {
		t.Fatal(err)
	}
	pk, _ = s.GetPasskeyByCredentialID(ctx, []byte{1, 2})
	if pk.SignCount != 7 || !pk.LastUsedAt.Equal(seen) {
		t.Fatal(pk)
	}
	if err := s.CreatePasskey(ctx, contract.Passkey{ID: "pk_2", OperatorID: "op_1", CredentialID: []byte{1, 2}, CreatedAt: t0}); !errors.Is(err, contract.ErrConflict) {
		t.Errorf("dup credential id = %v", err)
	}

	// session
	ss, err := s.GetSession(ctx, []byte{7})
	if err != nil || ss.PrincipalID != "agt_1" || ss.StepUpAt != nil || ss.Kind != contract.CallerAgent {
		t.Fatal(ss, err)
	}

	// service spec JSON
	sv, err := s.GetServiceByName(ctx, "github")
	if err != nil || sv.Spec.Upstream != "https://api.github.com" || sv.SecretID != "sec_1" {
		t.Fatal(sv, err)
	}

	// approval JSON (action + scope)
	ap := contract.Approval{ID: "apr_2", AgentID: "agt_1", Kind: contract.ApprovalHTTP, RuleID: "r1", Reason: "why",
		Action: contract.Action{Kind: "http", Service: "github", Method: "GET", Path: "/x"}, Status: contract.ApprovalPending, CreatedAt: t0, ExpiresAt: t0.Add(15 * time.Minute)}
	if err := s.CreateApproval(ctx, ap); err != nil {
		t.Fatal(err)
	}
	dec := t0.Add(time.Minute)
	ap.Status, ap.DecidedBy, ap.DecidedAt = contract.ApprovalApproved, "op_1", &dec
	ap.Scope = contract.Scope{Mode: contract.ScopeWindow, Duration: contract.Duration(15 * time.Minute)}
	if err := s.UpdateApproval(ctx, ap); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetApproval(ctx, "apr_2")
	if err != nil || got.Action != ap.Action || got.Scope != ap.Scope || !got.DecidedAt.Equal(dec) || got.RuleID != "r1" || got.Status != contract.ApprovalApproved {
		t.Fatalf("approval = %+v %v", got, err)
	}
	if l, _ := s.ListApprovals(ctx, contract.ApprovalFilter{Status: contract.ApprovalApproved}); len(l) != 1 || l[0].ID != "apr_2" {
		t.Error("approval filter")
	}
	if l, _ := s.ListApprovals(ctx, contract.ApprovalFilter{Limit: 1}); len(l) != 1 {
		t.Error("approval limit")
	}
	if err := s.UpdateApproval(ctx, contract.Approval{ID: "nope"}); !errors.Is(err, contract.ErrNotFound) {
		t.Errorf("update missing approval = %v", err)
	}

	// leases
	rev := t0.Add(time.Second)
	l, _ := s.GetLease(ctx, "lse_1")
	l.Status, l.RevokedAt = contract.LeaseRevoked, &rev
	if err := s.UpdateLease(ctx, l); err != nil {
		t.Fatal(err)
	}
	l2, _ := s.GetLease(ctx, "lse_1")
	if l2.Status != contract.LeaseRevoked || !l2.RevokedAt.Equal(rev) {
		t.Fatal(l2)
	}
	_ = s.CreateLease(ctx, contract.Lease{ID: "lse_2", AgentID: "agt_1", Kind: "dynamic", Status: contract.LeaseActive, IssuedAt: t0.Add(time.Second), ExpiresAt: t0.Add(time.Minute)})
	if l, _ := s.ListLeases(ctx, contract.LeaseFilter{ExpiringBefore: t0.Add(time.Hour)}); len(l) != 1 || l[0].ID != "lse_2" {
		t.Errorf("reaper filter must return only active expiring: %+v", l)
	}
	if l, _ := s.ListLeases(ctx, contract.LeaseFilter{ExpiringBefore: t0.Add(time.Second)}); len(l) != 0 {
		t.Error("not yet expiring")
	}
	if l, _ := s.ListLeases(ctx, contract.LeaseFilter{Limit: 1}); len(l) != 1 {
		t.Error("lease limit")
	}

	// audit event full fidelity
	e := contract.Event{Seq: 3, TS: t0, ActorType: contract.ActorOperator, ActorID: "op_1", NodeID: "n", Action: "policy.apply", Target: "t", Decision: "allow",
		RuleID: "r", Status: 200, LatencyMS: 12, Bytes: 99, Meta: map[string]any{"k": "v"}, PrevHash: []byte{2}, Hash: []byte{3}}
	if err := s.AppendAuditEvent(ctx, e); err != nil {
		t.Fatal(err)
	}
	ge, err := s.LastAuditEvent(ctx)
	if err != nil || ge.Seq != 3 || ge.Meta["k"] != "v" || ge.Status != 200 || ge.LatencyMS != 12 || ge.Bytes != 99 || string(ge.Hash) != "\x03" || string(ge.PrevHash) != "\x02" ||
		ge.ActorID != "op_1" || ge.Decision != "allow" || !ge.TS.Equal(t0) {
		t.Fatalf("event = %+v %v", ge, err)
	}
	if l, _ := s.ListAuditEvents(ctx, contract.AuditFilter{FromSeq: 2, ToSeq: 3}); len(l) != 2 || l[0].Seq != 2 {
		t.Errorf("range = %+v", l)
	}
	if l, _ := s.ListAuditEvents(ctx, contract.AuditFilter{ActorID: "op_1"}); len(l) != 1 {
		t.Error("actor filter")
	}
	if l, _ := s.ListAuditEvents(ctx, contract.AuditFilter{Action: "x", Limit: 5}); len(l) != 1 {
		t.Error("action filter")
	}
	if l, _ := s.ListAuditEvents(ctx, contract.AuditFilter{Since: t0.Add(time.Hour)}); len(l) != 0 {
		t.Error("since filter")
	}
	if l, _ := s.ListAuditEvents(ctx, contract.AuditFilter{Limit: 2}); len(l) != 2 {
		t.Error("limit")
	}

	// checkpoints
	_ = s.InsertCheckpoint(ctx, contract.Checkpoint{Seq: 3, RootHash: []byte{3}, Signature: []byte{6}, CreatedAt: t0})
	if cp, err := s.LatestCheckpoint(ctx); err != nil || cp.Seq != 3 || string(cp.Signature) != "\x06" {
		t.Fatal(cp, err)
	}
	if l, _ := s.ListCheckpoints(ctx, 3, 0); len(l) != 1 {
		t.Error("list checkpoints from seq")
	}
	if err := s.InsertCheckpoint(ctx, contract.Checkpoint{Seq: 3, RootHash: []byte{1}, Signature: []byte{1}}); !errors.Is(err, contract.ErrConflict) {
		t.Errorf("dup checkpoint = %v", err)
	}

	// operators / profiles / services lists + upsert keeps IDs
	if o, err := s.GetOperatorByLogin(ctx, "a@example.com"); err != nil || o.ID != "op_1" {
		t.Fatal(o, err)
	}
	if err := s.CreateOperator(ctx, contract.Operator{ID: "op_2", TailscaleLogin: "a@example.com", CreatedAt: t0}); !errors.Is(err, contract.ErrConflict) {
		t.Errorf("dup login = %v", err)
	}
	_ = s.UpsertProfile(ctx, contract.Profile{Name: "dev", PolicyVersion: 5}) // empty ID: keeps prf_1
	if p, _ := s.GetProfileByName(ctx, "dev"); p.ID != "prf_1" || p.PolicyVersion != 5 {
		t.Errorf("profile upsert = %+v", p)
	}
	_ = s.UpsertService(ctx, contract.ServiceRecord{Name: "github", Spec: contract.ServiceSpec{Upstream: "https://x"}, CreatedAt: t0.Add(time.Hour)})
	if r, _ := s.GetServiceByName(ctx, "github"); r.ID != "svc_1" || r.Spec.Upstream != "https://x" || !r.CreatedAt.Equal(t0) {
		t.Errorf("service upsert = %+v", r)
	}
	if err := s.DeleteService(ctx, "github"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteService(ctx, "github"); !errors.Is(err, contract.ErrNotFound) {
		t.Errorf("delete twice = %v", err)
	}
}

func TestNotFoundConflictAndEmptyID(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	notFound := map[string]error{}
	_, notFound["system"] = s.GetSystem(ctx, "x")
	_, notFound["operator"] = s.GetOperatorByLogin(ctx, "x")
	_, notFound["passkey"] = s.GetPasskeyByCredentialID(ctx, []byte{1})
	_, notFound["profile"] = s.GetProfileByName(ctx, "x")
	_, notFound["agent"] = s.GetAgent(ctx, "x")
	_, notFound["agentfp"] = s.GetAgentByFingerprint(ctx, "x")
	_, notFound["session"] = s.GetSession(ctx, []byte{1})
	_, notFound["secret"] = s.GetSecret(ctx, "x")
	_, notFound["secretpath"] = s.GetSecretByPath(ctx, "x")
	_, notFound["version"] = s.GetSecretVersion(ctx, "x", 1)
	_, notFound["service"] = s.GetServiceByName(ctx, "x")
	_, notFound["policy"] = s.GetPolicyDoc(ctx, 1)
	_, notFound["policylatest"] = s.LatestPolicyDoc(ctx)
	_, notFound["approval"] = s.GetApproval(ctx, "x")
	_, notFound["lease"] = s.GetLease(ctx, "x")
	_, notFound["audit"] = s.LastAuditEvent(ctx)
	_, notFound["checkpoint"] = s.LatestCheckpoint(ctx)
	notFound["delpasskey"] = s.DeletePasskey(ctx, "x")
	notFound["delsession"] = s.DeleteSession(ctx, []byte{1})
	notFound["delsecret"] = s.DeleteSecret(ctx, "x")
	notFound["touch"] = s.TouchAgent(ctx, "x", t0)
	notFound["status"] = s.UpdateAgentStatus(ctx, "x", contract.AgentActive, "")
	notFound["pkuse"] = s.UpdatePasskeyUse(ctx, "x", 1, t0)
	notFound["updlease"] = s.UpdateLease(ctx, contract.Lease{ID: "x"})
	notFound["addver"] = s.AddSecretVersion(ctx, contract.SecretVersion{SecretID: "x", Version: 2})
	for k, err := range notFound {
		if !errors.Is(err, contract.ErrNotFound) {
			t.Errorf("%s: err = %v, want ErrNotFound", k, err)
		}
	}
	var p *contract.Problem
	for k, err := range map[string]error{
		"operator": s.CreateOperator(ctx, contract.Operator{}), "passkey": s.CreatePasskey(ctx, contract.Passkey{}),
		"agent": s.CreateAgent(ctx, contract.Agent{}), "session": s.CreateSession(ctx, contract.Session{}),
		"secret":   s.CreateSecret(ctx, contract.Secret{}, contract.SecretVersion{Version: 1}),
		"approval": s.CreateApproval(ctx, contract.Approval{}), "lease": s.CreateLease(ctx, contract.Lease{}),
	} {
		if !errors.As(err, &p) || p.Code != contract.CodeInvalidRequest {
			t.Errorf("%s: empty id err = %v", k, err)
		}
	}
	// list of nothing is empty, not an error
	if l, err := s.ListSecrets(ctx, ""); err != nil || len(l) != 0 {
		t.Error(l, err)
	}
	// dup creates
	populate(t, s)
	dups := map[string]error{
		"agent id":    s.CreateAgent(ctx, contract.Agent{ID: "agt_1", Fingerprint: "other", Status: contract.AgentActive, PubKeyEd25519: []byte{1}}),
		"agent fp":    s.CreateAgent(ctx, contract.Agent{ID: "agt_2", Fingerprint: "fp1", Status: contract.AgentActive, PubKeyEd25519: []byte{1}}),
		"approval":    s.CreateApproval(ctx, contract.Approval{ID: "apr_1", Status: "pending"}),
		"lease":       s.CreateLease(ctx, contract.Lease{ID: "lse_1", Status: "active"}),
		"session":     s.CreateSession(ctx, contract.Session{IDHash: []byte{7}}),
		"secret id":   s.CreateSecret(ctx, contract.Secret{ID: "sec_1", Path: "other", Kind: contract.SecretGeneric}, contract.SecretVersion{Version: 1}),
		"secret path": s.CreateSecret(ctx, contract.Secret{ID: "sec_9", Path: "a/b", Kind: contract.SecretGeneric}, contract.SecretVersion{Version: 1}),
	}
	for k, err := range dups {
		if !errors.Is(err, contract.ErrConflict) {
			t.Errorf("dup %s: err = %v, want ErrConflict", k, err)
		}
	}
	// the failed duplicate CreateSecret must not leave a stray version/secret behind
	if _, err := s.GetSecret(ctx, "sec_9"); !errors.Is(err, contract.ErrNotFound) {
		t.Error("failed CreateSecret left a row")
	}
	// bad enum rejected by CHECK
	if err := s.CreateAgent(ctx, contract.Agent{ID: "agt_x", Fingerprint: "fpx", Status: "bogus", PubKeyEd25519: []byte{1}}); err == nil {
		t.Error("bogus agent status accepted")
	}
	if err := s.CreateSecret(ctx, contract.Secret{ID: "sec_x", Path: "px", Kind: "bogus"}, contract.SecretVersion{Version: 1}); err == nil {
		t.Error("bogus secret kind accepted")
	}
	if err := s.CreateSecret(ctx, contract.Secret{ID: "sec_y", Path: "py", Kind: contract.SecretGeneric}, contract.SecretVersion{Version: 2}); err == nil {
		t.Error("CreateSecret with version 2 accepted")
	}
}

func TestSecretVersionsLifecycle(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	mk := func(v int, at time.Time) contract.SecretVersion {
		return contract.SecretVersion{SecretID: "sec_1", Version: v, CreatedAt: at, CreatedBy: "op",
			Envelope: contract.Envelope{Version: 1, KeyID: "k", WrappedDEK: []byte{byte(v)}, Nonce: []byte{1}, Ciphertext: []byte{byte(v), 9}}, AADHash: []byte{byte(v)}}
	}
	// caller-supplied CurrentVersion is ignored
	if err := s.CreateSecret(ctx, contract.Secret{ID: "sec_1", Path: "a/b", Kind: contract.SecretPassword, CurrentVersion: 42, CreatedAt: t0, Metadata: map[string]any{"owner": "me"}}, mk(1, t0)); err != nil {
		t.Fatal(err)
	}
	sec, _ := s.GetSecret(ctx, "sec_1")
	if sec.CurrentVersion != 1 || sec.Metadata["owner"] != "me" || sec.RotatedAt != nil {
		t.Fatalf("secret = %+v", sec)
	}
	// wrong versions: skip, repeat, past
	for _, v := range []int{3, 1, 0} {
		if err := s.AddSecretVersion(ctx, mk(v, t0)); !errors.Is(err, contract.ErrConflict) {
			t.Errorf("AddSecretVersion(%d) = %v, want ErrConflict", v, err)
		}
	}
	v1, _ := s.GetSecretVersion(ctx, "sec_1", 1)
	if string(v1.Envelope.Ciphertext) != "\x01\x09" {
		t.Fatal("v1 was overwritten")
	}
	if err := s.AddSecretVersion(ctx, mk(2, t0.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	sec, _ = s.GetSecret(ctx, "sec_1")
	if sec.CurrentVersion != 2 || sec.RotatedAt == nil || !sec.RotatedAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("after rotate = %+v", sec)
	}
	_ = s.AddSecretVersion(ctx, mk(3, t0.Add(2*time.Hour)))
	vs, _ := s.ListSecretVersions(ctx, "sec_1")
	if len(vs) != 3 || vs[0].Version != 1 || vs[2].Version != 3 {
		t.Fatalf("versions = %+v", vs)
	}
	if vs[1].Envelope.KeyID != "k" || vs[1].Envelope.Version != 1 || string(vs[1].Envelope.WrappedDEK) != "\x02" || string(vs[1].AADHash) != "\x02" || vs[1].CreatedBy != "op" {
		t.Errorf("envelope round trip: %+v", vs[1])
	}
	// prune: cutoff after v1,v2 creation; current (v3) is kept even if older than cutoff
	n, err := s.PruneSecretVersions(ctx, t0.Add(10*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("pruned %d, %v (want 2: v1,v2; never the current one)", n, err)
	}
	if _, err := s.GetSecretVersion(ctx, "sec_1", 3); err != nil {
		t.Fatal("current version pruned")
	}
	// list prefix
	_ = s.CreateSecret(ctx, contract.Secret{ID: "sec_2", Path: "a/c", Kind: contract.SecretGeneric, CreatedAt: t0}, mk(1, t0))
	_ = s.CreateSecret(ctx, contract.Secret{ID: "sec_3", Path: "ab%", Kind: contract.SecretGeneric, CreatedAt: t0}, contract.SecretVersion{Version: 1, CreatedAt: t0})
	_ = s.CreateSecret(ctx, contract.Secret{ID: "sec_4", Path: "zz", Kind: contract.SecretGeneric, CreatedAt: t0}, contract.SecretVersion{Version: 1, CreatedAt: t0})
	for prefix, want := range map[string]int{"": 4, "a/": 2, "a": 3, "ab%": 1, "a%": 0, "a_": 0, "zz": 1} {
		if l, _ := s.ListSecrets(ctx, prefix); len(l) != want {
			t.Errorf("ListSecrets(%q) = %d, want %d (LIKE wildcards must be literal)", prefix, len(l), want)
		}
	}
	// delete cascades to versions
	if err := s.DeleteSecret(ctx, "sec_1"); err != nil {
		t.Fatal(err)
	}
	if vs, _ := s.ListSecretVersions(ctx, "sec_1"); len(vs) != 0 {
		t.Error("versions survived DeleteSecret")
	}
	var n2 int
	_ = s.r.QueryRow("SELECT count(*) FROM secret_versions WHERE secret_id='sec_1'").Scan(&n2)
	if n2 != 0 {
		t.Error("orphan version rows")
	}
}

// Concurrent rotations: exactly one of N writers of the same version wins.
func TestAddSecretVersionRace(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	_ = s.CreateSecret(ctx, contract.Secret{ID: "s", Path: "p", Kind: contract.SecretGeneric, CreatedAt: t0}, contract.SecretVersion{Version: 1, CreatedAt: t0})
	var wg sync.WaitGroup
	var ok, conflict atomic.Int32
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := s.AddSecretVersion(ctx, contract.SecretVersion{SecretID: "s", Version: 2, CreatedAt: t0, Envelope: contract.Envelope{Ciphertext: []byte{byte(i)}}})
			switch {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, contract.ErrConflict):
				conflict.Add(1)
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 || conflict.Load() != 11 {
		t.Fatalf("ok=%d conflict=%d", ok.Load(), conflict.Load())
	}
}

func TestPolicyDocVersioning(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	doc := func(v int) contract.PolicyDoc {
		return contract.PolicyDoc{Version: v, YAML: []byte(fmt.Sprintf("v: %d", v)), SHA256: "h", AppliedBy: "op", AppliedAt: t0}
	}
	for _, v := range []int{2, 0} { // first must be 1
		if err := s.InsertPolicyDoc(ctx, doc(v)); !errors.Is(err, contract.ErrConflict) {
			t.Errorf("first insert v%d = %v", v, err)
		}
	}
	for v := 1; v <= 3; v++ {
		if err := s.InsertPolicyDoc(ctx, doc(v)); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []int{3, 5, 1} {
		if err := s.InsertPolicyDoc(ctx, doc(v)); !errors.Is(err, contract.ErrConflict) {
			t.Errorf("insert v%d = %v, want conflict", v, err)
		}
	}
	if l, _ := s.LatestPolicyDoc(ctx); l.Version != 3 || string(l.YAML) != "v: 3" {
		t.Errorf("latest = %+v", l)
	}
	if l, _ := s.ListPolicyDocs(ctx, 2); len(l) != 2 || l[0].Version != 3 || l[1].Version != 2 {
		t.Errorf("list newest first = %+v", l)
	}
	if l, _ := s.ListPolicyDocs(ctx, 0); len(l) != 3 {
		t.Errorf("list all = %d", len(l))
	}
	if d, err := s.GetPolicyDoc(ctx, 2); err != nil || d.Version != 2 {
		t.Error(d, err)
	}
}

func TestAuditAppendSequencing(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	ev := func(seq int64) contract.Event {
		return contract.Event{Seq: seq, TS: t0, ActorType: contract.ActorSystem, Action: "a"}
	}
	for _, seq := range []int64{2, 0} {
		if err := s.AppendAuditEvent(ctx, ev(seq)); !errors.Is(err, contract.ErrConflict) {
			t.Errorf("first append seq %d = %v", seq, err)
		}
	}
	_ = s.AppendAuditEvent(ctx, ev(1))
	for _, seq := range []int64{1, 3} {
		if err := s.AppendAuditEvent(ctx, ev(seq)); !errors.Is(err, contract.ErrConflict) {
			t.Errorf("append seq %d = %v", seq, err)
		}
	}
	// racing appenders for the same seq: exactly one wins
	var wg sync.WaitGroup
	var ok atomic.Int32
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.AppendAuditEvent(ctx, ev(2)) == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("%d winners", ok.Load())
	}
	// Tx: a rolled-back append frees the seq.
	_ = s.Tx(ctx, func(tx contract.Store) error { _ = tx.AppendAuditEvent(ctx, ev(3)); return errors.New("x") })
	if err := s.AppendAuditEvent(ctx, ev(3)); err != nil {
		t.Fatal(err)
	}
}

func TestSessionDeletes(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	mk := func(h byte, p string, exp time.Time) contract.Session {
		return contract.Session{IDHash: []byte{h}, Kind: contract.CallerOperator, PrincipalID: p, ExpiresAt: exp, CreatedAt: t0, StepUpAt: &t0}
	}
	_ = s.CreateSession(ctx, mk(1, "a", t0.Add(time.Hour)))
	_ = s.CreateSession(ctx, mk(2, "a", t0.Add(-time.Hour)))
	_ = s.CreateSession(ctx, mk(3, "b", t0))
	_ = s.CreateSession(ctx, mk(4, "b", t0.Add(time.Hour)))
	if ss, _ := s.GetSession(ctx, []byte{1}); ss.StepUpAt == nil || !ss.StepUpAt.Equal(t0) {
		t.Error("step_up_at lost")
	}
	if n, _ := s.DeleteExpiredSessions(ctx, t0); n != 2 { // expires_at <= now: #2 and #3
		t.Errorf("expired = %d, want 2", n)
	}
	if n, _ := s.DeleteSessionsForPrincipal(ctx, "a"); n != 1 {
		t.Errorf("principal a = %d", n)
	}
	if n, _ := s.DeleteSessionsForPrincipal(ctx, "a"); n != 0 {
		t.Error("again")
	}
	if err := s.DeleteSession(ctx, []byte{4}); err != nil {
		t.Fatal(err)
	}
}

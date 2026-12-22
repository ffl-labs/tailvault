// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package audit_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/store"
)

type env struct {
	log  *audit.Log
	st   *store.Store
	db   *sql.DB // raw handle to tamper with rows
	keyd *fakes.KeyService
	clk  *fakes.Clock
	kr   *crypto.Keyring
}

func setup(t *testing.T, unlock bool) *env {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	kr := crypto.NewKeyring()
	if unlock {
		mk, _ := crypto.GenerateMK()
		if err := kr.Unlock(mk); err != nil {
			t.Fatal(err)
		}
	}
	e := &env{st: st, db: db, keyd: fakes.NewKeyService(), clk: fakes.NewClock(fakes.FixedEpoch), kr: kr}
	e.log = audit.New(st, kr, e.keyd, e.clk)
	return e
}

func (e *env) fill(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		e.clk.Advance(time.Second)
		_, err := e.log.Append(context.Background(), contract.Event{ActorType: contract.ActorAgent, ActorID: "a1", Action: "broker.request",
			Target: "github GET /x", Decision: "allow", Status: 200, Meta: map[string]any{"i": i, "nested": map[string]any{"z": 1, "a": []any{1, "x"}}}})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func chainErr(t *testing.T, err error, seq int64) {
	t.Helper()
	var ce *contract.ChainError
	if !errors.As(err, &ce) {
		t.Fatalf("want *ChainError at %d, got %v", seq, err)
	}
	if ce.Seq != seq {
		t.Fatalf("ChainError at seq %d, want %d (%s)", ce.Seq, seq, ce.Reason)
	}
}

func TestAppendVerifyOK(t *testing.T) {
	e := setup(t, true)
	e.fill(t, 25)
	ctx := context.Background()
	if err := e.log.Verify(ctx, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := e.log.Verify(ctx, 5, 12); err != nil {
		t.Fatal(err)
	}
	evs, _ := e.log.Read(ctx, 1, 0)
	if len(evs) != 25 || len(evs[0].PrevHash) != 0 {
		t.Fatalf("events=%d", len(evs))
	}
	for i, ev := range evs {
		if ev.Seq != int64(i+1) {
			t.Fatal("seq order")
		}
		if i > 0 && !bytes.Equal(ev.PrevHash, evs[i-1].Hash) {
			t.Fatal("link")
		}
	}
	if err := e.log.Verify(ctx, 1, 26); err == nil {
		t.Fatal("verify past head must fail")
	}
}

func TestEmptyLogVerifies(t *testing.T) {
	e := setup(t, true)
	if err := e.log.Verify(context.Background(), 0, 0); err != nil {
		t.Fatal(err)
	}
}

// Acceptance: modifying any row → verify fails at that seq.
func TestModifyRowFailsAtSeq(t *testing.T) {
	for _, seq := range []int64{1, 7, 20} {
		e := setup(t, true)
		e.fill(t, 20)
		if _, err := e.db.Exec(`UPDATE audit_events SET target='evil' WHERE seq=?`, seq); err != nil {
			t.Fatal(err)
		}
		chainErr(t, e.log.Verify(context.Background(), 0, 0), seq)
	}
}

func TestModifyMetaAndTimestampDetected(t *testing.T) {
	e := setup(t, true)
	e.fill(t, 10)
	if _, err := e.db.Exec(`UPDATE audit_events SET meta_json='{"i":99}' WHERE seq=4`); err != nil {
		t.Fatal(err)
	}
	chainErr(t, e.log.Verify(context.Background(), 0, 0), 4)
	e = setup(t, true)
	e.fill(t, 10)
	if _, err := e.db.Exec(`UPDATE audit_events SET ts=ts+1 WHERE seq=6`); err != nil {
		t.Fatal(err)
	}
	chainErr(t, e.log.Verify(context.Background(), 0, 0), 6)
}

// Acceptance: deleting any row → verify fails at that seq.
func TestDeleteRowFailsAtSeq(t *testing.T) {
	for _, seq := range []int64{1, 9} {
		e := setup(t, true)
		e.fill(t, 15)
		if _, err := e.db.Exec(`DELETE FROM audit_events WHERE seq=?`, seq); err != nil {
			t.Fatal(err)
		}
		chainErr(t, e.log.Verify(context.Background(), 0, 0), seq)
	}
}

func TestModifyWithRecomputedHashCaughtAtNextSeq(t *testing.T) {
	e := setup(t, true)
	e.fill(t, 10)
	ctx := context.Background()
	evs, _ := e.log.Read(ctx, 5, 1)
	ev := evs[0]
	ev.Target = "forged"
	h, _ := audit.HashEvent(ev.PrevHash, ev)
	if _, err := e.db.Exec(`UPDATE audit_events SET target='forged', hash=? WHERE seq=5`, h); err != nil {
		t.Fatal(err)
	}
	chainErr(t, e.log.Verify(ctx, 0, 0), 6)
}

func TestVerifyRangeOnlyChecksRange(t *testing.T) {
	e := setup(t, true)
	e.fill(t, 10)
	e.db.Exec(`UPDATE audit_events SET target='evil' WHERE seq=8`)
	ctx := context.Background()
	if err := e.log.Verify(ctx, 1, 7); err != nil {
		t.Fatal(err)
	}
	chainErr(t, e.log.Verify(ctx, 5, 9), 8)
	chainErr(t, e.log.Verify(ctx, 8, 8), 8)
}

// Truncating the tail (even consistently) is caught by the checkpoint witness.
func TestTruncationAfterCheckpointDetected(t *testing.T) {
	e := setup(t, true)
	e.log.Every = 10
	e.fill(t, 10) // checkpoint at 10
	ctx := context.Background()
	if err := e.log.Verify(ctx, 0, 0); err != nil {
		t.Fatal(err)
	}
	e.db.Exec(`DELETE FROM audit_events WHERE seq>=9`)
	chainErr(t, e.log.Verify(ctx, 0, 0), 9)
}

// Rewriting history with fully recomputed hashes still fails the checkpoint.
func TestFullRewriteCaughtByCheckpoint(t *testing.T) {
	e := setup(t, true)
	e.log.Every = 10
	e.fill(t, 12)
	ctx := context.Background()
	evs, _ := e.log.Read(ctx, 1, 0)
	var prev []byte
	for _, ev := range evs {
		if ev.Seq == 3 {
			ev.Target = "forged"
		}
		ev.PrevHash = prev
		h, _ := audit.HashEvent(prev, ev)
		prev = h
		if _, err := e.db.Exec(`UPDATE audit_events SET target=?, prev_hash=?, hash=? WHERE seq=?`, ev.Target, ev.PrevHash, h, ev.Seq); err != nil {
			t.Fatal(err)
		}
	}
	chainErr(t, e.log.Verify(ctx, 0, 0), 10)
}

// Acceptance: checkpoint signature verifies (with an independently derived key).
func TestCheckpointSignatureVerifies(t *testing.T) {
	e := setup(t, true)
	e.log.Every = 10
	e.fill(t, 10)
	ctx := context.Background()
	cps, _ := e.st.ListCheckpoints(ctx, 0, 0)
	if len(cps) != 1 || cps[0].Seq != 10 {
		t.Fatalf("checkpoints: %+v", cps)
	}
	cp := cps[0]
	head, _ := e.st.LastAuditEvent(ctx)
	if !bytes.Equal(cp.RootHash, head.Hash) {
		t.Fatal("root hash != head hash")
	}
	seed, err := e.kr.Derive(contract.AuditKeyLabel, 32)
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if !ed25519.Verify(pub, audit.CheckpointMessage(cp.Seq, cp.RootHash, cp.CreatedAt), cp.Signature) {
		t.Fatal("signature does not verify")
	}
	// witnessed by keyd with identical content
	if len(e.keyd.Checkpoints) != 1 || e.keyd.Checkpoints[0].Seq != 10 || !bytes.Equal(e.keyd.Checkpoints[0].Signature, cp.Signature) {
		t.Fatalf("keyd got %+v", e.keyd.Checkpoints)
	}
	// negative: altered fields do not verify
	bad := cp
	bad.Seq++
	if audit.VerifyCheckpointSignature(pub, bad) {
		t.Fatal("seq tamper verified")
	}
	bad = cp
	bad.RootHash = append([]byte{0}, cp.RootHash[1:]...)
	if audit.VerifyCheckpointSignature(pub, bad) {
		t.Fatal("root tamper verified")
	}
	bad = cp
	bad.CreatedAt = cp.CreatedAt.Add(time.Nanosecond)
	if audit.VerifyCheckpointSignature(pub, bad) {
		t.Fatal("created_at tamper verified")
	}
	wrong, _, _ := ed25519.GenerateKey(nil)
	if audit.VerifyCheckpointSignature(wrong, cp) {
		t.Fatal("wrong key verified")
	}
}

func TestForgedCheckpointSignatureFailsVerify(t *testing.T) {
	e := setup(t, true)
	e.log.Every = 5
	e.fill(t, 5)
	e.db.Exec(`UPDATE audit_checkpoints SET signature=zeroblob(64)`)
	chainErr(t, e.log.Verify(context.Background(), 0, 0), 5)
}

func TestCheckpointCadenceCount(t *testing.T) {
	e := setup(t, true)
	e.log.Every = 10
	e.fill(t, 9)
	if len(e.keyd.Checkpoints) != 0 {
		t.Fatal("early checkpoint")
	}
	e.fill(t, 11)
	var seqs []int64
	for _, c := range e.keyd.Checkpoints {
		seqs = append(seqs, c.Seq)
	}
	if len(seqs) != 2 || seqs[0] != 10 || seqs[1] != 20 {
		t.Fatalf("seqs=%v", seqs)
	}
}

func TestDefaultsAre1000AndHour(t *testing.T) {
	e := setup(t, true)
	if e.log.Every != 1000 || e.log.Interval != time.Hour {
		t.Fatal("defaults")
	}
	e.fill(t, 999)
	if len(e.keyd.Checkpoints) != 0 {
		t.Fatal("early")
	}
	e.fill(t, 1)
	if len(e.keyd.Checkpoints) != 1 || e.keyd.Checkpoints[0].Seq != 1000 {
		t.Fatalf("%+v", e.keyd.Checkpoints)
	}
}

func TestHourlyCheckpoint(t *testing.T) {
	e := setup(t, true)
	e.fill(t, 3)
	if len(e.keyd.Checkpoints) != 0 {
		t.Fatal("early")
	}
	e.clk.Advance(61 * time.Minute)
	e.fill(t, 1)
	if len(e.keyd.Checkpoints) != 1 || e.keyd.Checkpoints[0].Seq != 4 {
		t.Fatalf("%+v", e.keyd.Checkpoints)
	}
	// Run tick checkpoints an idle log
	e.fill(t, 1)
	e.clk.Advance(2 * time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.log.Run(ctx, 5*time.Millisecond); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		// Wait on keyd's own head, not the local row: the local checkpoint
		// is written before the push.
		if h, err := e.keyd.LatestCheckpoint(context.Background()); err == nil && h.Seq == 5 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if cps := e.snapshotKeyd(); len(cps) != 2 || cps[1].Seq != 5 {
		t.Fatalf("%+v", cps)
	}
	if n := len(e.keyd.Checkpoints); n != 2 || e.keyd.Checkpoints[1].Seq != 5 {
		t.Fatalf("keyd has %d", n)
	}
}

func (e *env) snapshotKeyd() []contract.Checkpoint {
	c, _ := e.st.ListCheckpoints(context.Background(), 0, 0)
	return c
}

func TestKeydDownDoesNotFailAppendAndRetries(t *testing.T) {
	e := setup(t, true)
	e.log.Every = 5
	var errs int
	e.log.OnError = func(error) { errs++ }
	e.keyd.Down = true
	e.fill(t, 5) // checkpoint stored, push fails
	if errs == 0 || len(e.keyd.Checkpoints) != 0 {
		t.Fatal("expected push failure to be reported")
	}
	if cps := e.snapshotKeyd(); len(cps) != 1 {
		t.Fatal("checkpoint must be stored locally")
	}
	e.keyd.Down = false
	e.fill(t, 1) // next append flushes pending
	if len(e.keyd.Checkpoints) != 1 || e.keyd.Checkpoints[0].Seq != 5 {
		t.Fatalf("pending not pushed: %+v", e.keyd.Checkpoints)
	}
}

func TestSealedKeyringStillAppends(t *testing.T) {
	e := setup(t, false)
	e.log.Every = 3
	e.fill(t, 4)
	if len(e.keyd.Checkpoints) != 0 {
		t.Fatal("cannot sign while sealed")
	}
	if err := e.log.Verify(context.Background(), 0, 0); err != nil {
		t.Fatal(err)
	}
	mk, _ := crypto.GenerateMK()
	e.kr.Unlock(mk)
	if err := e.log.Checkpoint(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(e.keyd.Checkpoints) != 1 || e.keyd.Checkpoints[0].Seq != 4 {
		t.Fatalf("%+v", e.keyd.Checkpoints)
	}
}

func TestPersistsAcrossRestartAndMetaRoundTrip(t *testing.T) {
	e := setup(t, true)
	e.fill(t, 5)
	// new Log over the same store continues the chain
	l2 := audit.New(e.st, e.kr, e.keyd, e.clk)
	seq, err := l2.Append(context.Background(), contract.Event{ActorType: contract.ActorSystem, Action: "x",
		Meta: map[string]any{"big": int64(1 << 40), "f": 1.5, "t": true, "n": nil}})
	if err != nil || seq != 6 {
		t.Fatal(seq, err)
	}
	if err := l2.Verify(context.Background(), 0, 0); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentAppends(t *testing.T) {
	e := setup(t, true)
	e.log.Every = 50
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				if _, err := e.log.Append(context.Background(), contract.Event{ActorType: contract.ActorAgent, Action: "a"}); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	if err := e.log.Verify(context.Background(), 0, 0); err != nil {
		t.Fatal(err)
	}
	if h, _ := e.st.LastAuditEvent(context.Background()); h.Seq != 200 {
		t.Fatalf("head=%d", h.Seq)
	}
}

func TestUnencodableMetaRejected(t *testing.T) {
	e := setup(t, true)
	_, err := e.log.Append(context.Background(), contract.Event{Action: "x", Meta: map[string]any{"c": make(chan int)}})
	if err == nil {
		t.Fatal("want error")
	}
	if h, err := e.st.LastAuditEvent(context.Background()); err == nil {
		t.Fatalf("nothing should be stored, head %d", h.Seq)
	}
}

func TestExportJSONL(t *testing.T) {
	e := setup(t, true)
	e.fill(t, 1203)
	var buf bytes.Buffer
	n, err := e.log.ExportJSONL(context.Background(), &buf, 0, 0)
	if err != nil || n != 1203 {
		t.Fatal(n, err)
	}
	sc := bufio.NewScanner(&buf)
	sc.Buffer(nil, 1<<20)
	var i int64
	for sc.Scan() {
		i++
		var ev contract.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Seq != i || len(ev.Hash) != 32 {
			t.Fatalf("line %d: %+v", i, ev)
		}
	}
	if i != 1203 {
		t.Fatal(i)
	}
	buf.Reset()
	n, _ = e.log.ExportJSONL(context.Background(), &buf, 10, 12)
	if n != 3 {
		t.Fatal(n)
	}
}

func TestCanonicalJSONStable(t *testing.T) {
	ev := contract.Event{Seq: 1, TS: time.Unix(5, 7).In(time.FixedZone("x", 3600)), ActorType: "agent", Action: "a", Meta: map[string]any{"b": 1, "a": 2}}
	b, _ := audit.CanonicalJSON(ev)
	want := `{"seq":1,"ts":5000000007,"actor_type":"agent","actor_id":"","node_id":"","action":"a","target":"","decision":"","rule_id":"","status":0,"latency_ms":0,"bytes":0,"meta":{"a":2,"b":1}}`
	if string(b) != want {
		t.Fatalf("%s", b)
	}
	ev.PrevHash, ev.Hash = []byte{1}, []byte{2}
	b2, _ := audit.CanonicalJSON(ev)
	if !bytes.Equal(b, b2) {
		t.Fatal("hash fields must not be part of canonical form")
	}
}

// hookStore runs a hook before the first ListCheckpoints call.
type hookStore struct {
	contract.Store
	once sync.Once
	hook func()
}

func (h *hookStore) ListCheckpoints(ctx context.Context, from int64, limit int) ([]contract.Checkpoint, error) {
	h.once.Do(func() {
		if h.hook != nil {
			h.hook()
		}
	})
	return h.Store.ListCheckpoints(ctx, from, limit)
}

// Regression: appends (creating a checkpoint) racing with Verify must not
// produce a false "truncated" alarm on an untampered log.
func TestVerifyConsistentSnapshotUnderConcurrentAppend(t *testing.T) {
	e := setup(t, true)
	hs := &hookStore{Store: e.st}
	lg := audit.New(hs, e.kr, e.keyd, e.clk)
	lg.Every = 5
	ctx := context.Background()
	app := func(n int) {
		for i := 0; i < n; i++ {
			e.clk.Advance(time.Second)
			if _, err := lg.Append(ctx, contract.Event{ActorType: contract.ActorAgent, ActorID: "a", Action: "x"}); err != nil {
				t.Error(err)
			}
		}
	}
	app(3)
	hs.hook = func() { app(2) } // checkpoint at seq 5 lands mid-Verify
	if err := lg.Verify(ctx, 0, 0); err != nil {
		t.Fatalf("false alarm: %v", err)
	}
	if err := lg.Verify(ctx, 0, 0); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidUTF8NormalisedOnAppendAndTamperDetected(t *testing.T) {
	e := setup(t, true)
	ctx := context.Background()
	e.fill(t, 3)
	if _, err := e.log.Append(ctx, contract.Event{ActorType: contract.ActorAgent, ActorID: "a\xff", Target: "GET /a\xfe", Action: "x"}); err != nil {
		t.Fatal(err)
	}
	e.fill(t, 3)
	evs, _ := e.log.Read(ctx, 4, 1)
	if evs[0].Target != "GET /a\uFFFD" || evs[0].ActorID != "a\uFFFD" {
		t.Fatalf("not normalised: %q %q", evs[0].Target, evs[0].ActorID)
	}
	if err := e.log.Verify(ctx, 0, 0); err != nil {
		t.Fatal(err)
	}
	// attacker writes raw invalid bytes where U+FFFD was hashed
	if _, err := e.db.Exec(`UPDATE audit_events SET target=CAST(x'474554202f61ff' AS TEXT) WHERE seq=4`); err != nil {
		t.Fatal(err)
	}
	chainErr(t, e.log.Verify(ctx, 0, 0), 4)
}

func TestPrevHashOnlyTamperFailsAtSeq(t *testing.T) {
	e := setup(t, true)
	e.fill(t, 10)
	if _, err := e.db.Exec(`UPDATE audit_events SET prev_hash=zeroblob(32) WHERE seq=6`); err != nil {
		t.Fatal(err)
	}
	chainErr(t, e.log.Verify(context.Background(), 0, 0), 6)
}

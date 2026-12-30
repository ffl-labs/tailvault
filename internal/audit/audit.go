// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ffl-labs/tailvault/internal/contract"
)

const (
	// CheckpointEvery is the event count between checkpoints.
	CheckpointEvery = 1000
	// CheckpointInterval is the max time between checkpoints.
	CheckpointInterval = time.Hour

	checkpointDomain = "tailvault/audit/checkpoint/v1"
	exportBatch      = 1000
)

// Log implements contract.AuditLog over a contract.Store.
type Log struct {
	store   contract.Store
	deriver contract.KeyDeriver
	keyd    contract.KeyService
	clock   contract.Clock

	// Every and Interval default to the package constants; tests lower them.
	Every    int64
	Interval time.Duration
	// OnError receives non-fatal checkpoint/push failures (may be nil).
	OnError func(error)
	// OnWitness, when set, receives every keyd-witness outcome (step is
	// WitnessRegister or WitnessPush; err nil = success) instead of OnError,
	// so the caller can rate-limit repeats and log recovery.
	OnWitness func(step string, err error)
	wit       witnessState

	// RollbackRetry is the pause between attempts of CheckRollback when keyd
	// cannot be asked (default 15s; tests lower it).
	RollbackRetry time.Duration
	rbMu          sync.Mutex
	rollback      string // non-empty: the local chain contradicts keyd's witnessed head

	mu      sync.Mutex // serialises Append and checkpoint creation
	lastCP  contract.Checkpoint
	haveCP  bool
	loaded  bool
	baseTS  time.Time // reference time when no checkpoint exists yet
	pushMu  sync.Mutex
	pending []contract.Checkpoint // stored but not yet acknowledged by keyd

	keyRegistered bool // guarded by pushMu
	keyOnce       sync.Mutex
	pub           ed25519.PublicKey
	priv          ed25519.PrivateKey
}

var _ contract.AuditLog = (*Log)(nil)

// New builds a Log. keyd may be nil (checkpoints are then only stored locally).
func New(st contract.Store, d contract.KeyDeriver, keyd contract.KeyService, clk contract.Clock) *Log {
	if clk == nil {
		clk = contract.SystemClock{}
	}
	return &Log{store: st, deriver: d, keyd: keyd, clock: clk, Every: CheckpointEvery, Interval: CheckpointInterval}
}

type canonEvent struct {
	Seq       int64          `json:"seq"`
	TS        int64          `json:"ts"`
	ActorType string         `json:"actor_type"`
	ActorID   string         `json:"actor_id"`
	NodeID    string         `json:"node_id"`
	Action    string         `json:"action"`
	Target    string         `json:"target"`
	Decision  string         `json:"decision"`
	RuleID    string         `json:"rule_id"`
	Status    int64          `json:"status"`
	LatencyMS int64          `json:"latency_ms"`
	Bytes     int64          `json:"bytes"`
	Meta      map[string]any `json:"meta"` // encoding/json sorts map keys
}

// CanonicalJSON is the deterministic encoding hashed into the chain. It
// excludes PrevHash and Hash. Absent/empty Meta encodes as {}.
func CanonicalJSON(e contract.Event) ([]byte, error) {
	for _, f := range []string{string(e.ActorType), e.ActorID, e.NodeID, e.Action, e.Target, e.Decision, e.RuleID} {
		if !utf8.ValidString(f) {
			return nil, errors.New("audit: event field is not valid UTF-8")
		}
	}
	m := e.Meta
	if m == nil {
		m = map[string]any{}
	}
	var ts int64
	if !e.TS.IsZero() {
		ts = e.TS.UnixNano()
	}
	return json.Marshal(canonEvent{Seq: e.Seq, TS: ts, ActorType: string(e.ActorType), ActorID: e.ActorID, NodeID: e.NodeID,
		Action: e.Action, Target: e.Target, Decision: e.Decision, RuleID: e.RuleID, Status: int64(e.Status),
		LatencyMS: e.LatencyMS, Bytes: e.Bytes, Meta: m})
}

// HashEvent computes SHA-256(prev ‖ canonical_json(e)).
func HashEvent(prev []byte, e contract.Event) ([]byte, error) {
	b, err := CanonicalJSON(e)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(prev)
	h.Write(b)
	return h.Sum(nil), nil
}

// normalizeMeta round-trips Meta through JSON so in-memory and stored forms hash identically.
func normalizeMeta(m map[string]any) (map[string]any, error) {
	if len(m) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("audit: meta not encodable: %w", err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Append chains e onto the log and returns its seq. Checkpoint failures never
// fail the append; they are reported through OnError and retried.
func (l *Log) Append(ctx context.Context, e contract.Event) (int64, error) {
	meta, err := normalizeMeta(e.Meta)
	if err != nil {
		return 0, err
	}
	e.Meta = meta
	// Canonical JSON must be injective: store exactly what is hashed.
	fix := func(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }
	e.ActorType = contract.ActorType(fix(string(e.ActorType)))
	e.ActorID, e.NodeID, e.Action = fix(e.ActorID), fix(e.NodeID), fix(e.Action)
	e.Target, e.Decision, e.RuleID = fix(e.Target), fix(e.Decision), fix(e.RuleID)

	l.mu.Lock()
	if e.TS.IsZero() {
		e.TS = l.clock.Now()
	}
	e.TS = time.Unix(0, e.TS.UnixNano()).UTC()
	prev, err := l.store.LastAuditEvent(ctx)
	switch {
	case errors.Is(err, contract.ErrNotFound):
		prev = contract.Event{}
	case err != nil:
		l.mu.Unlock()
		return 0, err
	}
	e.Seq = prev.Seq + 1
	e.PrevHash = prev.Hash
	if e.Hash, err = HashEvent(e.PrevHash, e); err != nil {
		l.mu.Unlock()
		return 0, err
	}
	if err := l.store.AppendAuditEvent(ctx, e); err != nil {
		l.mu.Unlock()
		return 0, err
	}
	l.maybeCheckpointLocked(ctx, e)
	l.mu.Unlock()

	l.flushPending(ctx)
	return e.Seq, nil
}

func (l *Log) report(err error) {
	if err != nil && l.OnError != nil {
		l.OnError(err)
	}
}

func (l *Log) loadLocked(ctx context.Context, head contract.Event) error {
	if l.loaded {
		return nil
	}
	cp, err := l.store.LatestCheckpoint(ctx)
	switch {
	case err == nil:
		l.lastCP, l.haveCP = cp, true
	case errors.Is(err, contract.ErrNotFound):
		first, err := l.store.ListAuditEvents(ctx, contract.AuditFilter{FromSeq: 1, Limit: 1})
		if err != nil {
			return err
		}
		if len(first) > 0 {
			l.baseTS = first[0].TS
		} else {
			l.baseTS = head.TS
		}
	default:
		return err
	}
	l.loaded = true
	return nil
}

func (l *Log) maybeCheckpointLocked(ctx context.Context, head contract.Event) {
	if err := l.loadLocked(ctx, head); err != nil {
		l.report(err)
		return
	}
	baseSeq, baseTS := int64(0), l.baseTS
	if l.haveCP {
		baseSeq, baseTS = l.lastCP.Seq, l.lastCP.CreatedAt
	}
	if head.Seq <= baseSeq {
		return
	}
	if head.Seq-baseSeq < l.Every && l.clock.Now().Sub(baseTS) < l.Interval {
		return
	}
	l.report(l.checkpointLocked(ctx, head))
}

// Checkpoint forces a checkpoint at the current head (no-op on an empty log
// or when the head is already checkpointed).
func (l *Log) Checkpoint(ctx context.Context) error {
	l.mu.Lock()
	head, err := l.store.LastAuditEvent(ctx)
	if errors.Is(err, contract.ErrNotFound) {
		l.mu.Unlock()
		return nil
	}
	if err == nil {
		err = l.loadLocked(ctx, head)
	}
	if err == nil && !(l.haveCP && l.lastCP.Seq >= head.Seq) {
		err = l.checkpointLocked(ctx, head)
	}
	l.mu.Unlock()
	if err != nil {
		return err
	}
	return l.flushPending(ctx)
}

func (l *Log) signer() (ed25519.PrivateKey, error) {
	l.keyOnce.Lock()
	defer l.keyOnce.Unlock()
	if l.priv != nil {
		return l.priv, nil
	}
	seed, err := l.deriver.Derive(contract.AuditKeyLabel, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	defer func() {
		for i := range seed {
			seed[i] = 0
		}
	}()
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("audit: derived seed has wrong length")
	}
	l.priv = ed25519.NewKeyFromSeed(seed)
	l.pub = l.priv.Public().(ed25519.PublicKey)
	return l.priv, nil
}

// PublicKey returns the checkpoint verification key (errors while sealed).
func (l *Log) PublicKey() (ed25519.PublicKey, error) {
	if _, err := l.signer(); err != nil {
		return nil, err
	}
	return l.pub, nil
}

// CheckpointMessage is the byte string signed for a checkpoint:
// domain ‖ be64(seq) ‖ root_hash ‖ be64(created_at unix ns).
func CheckpointMessage(seq int64, root []byte, createdAt time.Time) []byte {
	m := append([]byte(checkpointDomain), 0)
	m = binary.BigEndian.AppendUint64(m, uint64(seq))
	m = append(m, root...)
	return binary.BigEndian.AppendUint64(m, uint64(createdAt.UnixNano()))
}

// VerifyCheckpointSignature checks cp's signature under pub.
func VerifyCheckpointSignature(pub ed25519.PublicKey, cp contract.Checkpoint) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, CheckpointMessage(cp.Seq, cp.RootHash, cp.CreatedAt), cp.Signature)
}

func (l *Log) checkpointLocked(ctx context.Context, head contract.Event) error {
	priv, err := l.signer()
	if err != nil {
		return fmt.Errorf("audit: checkpoint skipped: %w", err)
	}
	now := time.Unix(0, l.clock.Now().UnixNano()).UTC()
	cp := contract.Checkpoint{Seq: head.Seq, RootHash: bytes.Clone(head.Hash), CreatedAt: now}
	cp.Signature = ed25519.Sign(priv, CheckpointMessage(cp.Seq, cp.RootHash, cp.CreatedAt))
	if err := l.store.InsertCheckpoint(ctx, cp); err != nil {
		return err
	}
	l.lastCP, l.haveCP = cp, true
	l.pushMu.Lock()
	l.pending = append(l.pending, cp)
	l.pushMu.Unlock()
	return nil
}

// flushPending pushes unwitnessed checkpoints to keyd, oldest first, stopping
// at the first failure (retried on the next Append/Checkpoint/Run tick).
func (l *Log) flushPending(ctx context.Context) error {
	if l.keyd == nil {
		return nil
	}
	l.pushMu.Lock()
	defer l.pushMu.Unlock()
	l.registerKey(ctx)
	for len(l.pending) > 0 {
		// Never witness a chain that does not contain keyd's witnessed head
		// (CRYPTO-3): a truncated or swapped database would otherwise have
		// its fork signed and pushed, laundering the tamper into the
		// witness. Such checkpoints are dropped, not queued, and reported.
		// A cancelled caller context (shutdown) must not turn the local store
		// query into a spurious failure; bound it instead.
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		w, err := l.CheckWitness(pctx)
		cancel()
		if err != nil {
			err = fmt.Errorf("audit: push checkpoint %d to keyd: %w", l.pending[0].Seq, err)
			l.witness(WitnessPush, err)
			return err
		}
		if !w.OK() {
			err := &contract.ChainError{Seq: w.Head.Seq, Reason: "local chain does not contain keyd's witnessed checkpoint; refusing to witness it (restore the original database, or an operator may accept a rollback with 'tailvault restore --accept-rollback')"}
			l.pending = nil
			l.witness(WitnessPush, fmt.Errorf("audit: checkpoint push refused: %w", err))
			return err
		}
		if err := l.keyd.Checkpoint(ctx, l.pending[0]); err != nil {
			err = fmt.Errorf("audit: push checkpoint %d to keyd: %w", l.pending[0].Seq, err)
			l.witness(WitnessPush, err)
			var p *contract.Problem
			if errors.As(err, &p) && p.Code == contract.CodeInvalidRequest {
				// keyd permanently refused it (regression, fork, bad
				// signature): retrying forever would wedge every later
				// checkpoint behind it. Verify still reports the divergence.
				l.pending = l.pending[1:]
				continue
			}
			return err
		}
		l.witness(WitnessPush, nil)
		l.pending = l.pending[1:]
	}
	return nil
}

// Run drives the hourly checkpoint and push retries until ctx is done.
func (l *Log) Run(ctx context.Context, tick time.Duration) {
	if tick <= 0 {
		tick = time.Minute
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.mu.Lock()
			if head, err := l.store.LastAuditEvent(ctx); err == nil {
				l.maybeCheckpointLocked(ctx, head)
			}
			l.mu.Unlock()
			_ = l.flushPending(ctx)
		}
	}
}

// Read returns up to limit events with seq >= from, ascending.
func (l *Log) Read(ctx context.Context, from int64, limit int) ([]contract.Event, error) {
	return l.store.ListAuditEvents(ctx, contract.AuditFilter{FromSeq: from, Limit: limit})
}

// Verify recomputes the chain for [from,to] (to<=0 → head) and checks every
// stored checkpoint: signature (when the key is available) and root hash. The
// first failure is returned as *contract.ChainError. A checkpoint whose seq is
// beyond the log head means the tail was truncated and is reported at the
// first missing seq.
func (l *Log) Verify(ctx context.Context, from, to int64) error {
	if from < 1 {
		from = 1
	}
	// Snapshot order matters: fetch keyd's witnessed head first, then list
	// local checkpoints, then read the head. Everything seen earlier is at
	// seq <= what is seen later unless the log really was truncated, so
	// concurrent appends cannot cause a false alarm (CRYPTO-3).
	var wit Witness
	if full := to <= 0; full {
		var err error
		if wit, err = l.CheckWitness(ctx); err != nil {
			return err
		}
	}
	cps, err := l.store.ListCheckpoints(ctx, 0, 0)
	if err != nil {
		return err
	}
	head, err := l.store.LastAuditEvent(ctx)
	headSeq := int64(0)
	switch {
	case err == nil:
		headSeq = head.Seq
	case errors.Is(err, contract.ErrNotFound):
	default:
		return err
	}
	full := to <= 0
	if full || to > headSeq {
		if !full && to > headSeq {
			return &contract.ChainError{Seq: headSeq + 1, Reason: "missing event"}
		}
		to = headSeq
	}
	var pub ed25519.PublicKey
	if len(cps) > 0 {
		if pub, err = l.PublicKey(); err != nil {
			pub = nil // sealed: chain is still verifiable, signatures are not
		}
	}
	rot, err := loadRotations(ctx, l.store)
	if err != nil {
		return err
	}
	// a witnessed checkpoint beyond head → truncation
	bad := int64(0) // earliest failing seq from checkpoints
	setBad := func(s int64) {
		if bad == 0 || s < bad {
			bad = s
		}
	}
	hashAt := map[int64][]byte{} // only checkpoint seqs: bounded by #checkpoints
	for _, cp := range cps {
		hashAt[cp.Seq] = nil
		if full && cp.Seq > headSeq {
			setBad(headSeq + 1)
		}
	}

	var prevHash []byte
	if from > 1 {
		p, err := l.store.ListAuditEvents(ctx, contract.AuditFilter{FromSeq: from - 1, ToSeq: from - 1, Limit: 1})
		if err != nil {
			return err
		}
		if len(p) != 1 || p[0].Seq != from-1 {
			return &contract.ChainError{Seq: from - 1, Reason: "missing event"}
		}
		prevHash = p[0].Hash
	}

	next := from
	for next <= to {
		batch, err := l.store.ListAuditEvents(ctx, contract.AuditFilter{FromSeq: next, ToSeq: to, Limit: exportBatch})
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			return &contract.ChainError{Seq: next, Reason: "missing event"}
		}
		for _, e := range batch {
			if bad != 0 && e.Seq >= bad {
				break
			}
			if e.Seq != next {
				return &contract.ChainError{Seq: next, Reason: "missing event"}
			}
			if !bytes.Equal(e.PrevHash, prevHash) {
				return &contract.ChainError{Seq: e.Seq, Reason: "prev_hash mismatch"}
			}
			want, err := HashEvent(prevHash, e)
			if err != nil {
				return &contract.ChainError{Seq: e.Seq, Reason: "event not encodable"}
			}
			if !bytes.Equal(want, e.Hash) {
				return &contract.ChainError{Seq: e.Seq, Reason: "hash mismatch"}
			}
			if _, ok := hashAt[e.Seq]; ok {
				hashAt[e.Seq] = e.Hash
			}
			prevHash = e.Hash
			next++
		}
		if bad != 0 && next >= bad {
			break
		}
	}

	for _, cp := range cps {
		if cp.Seq < from || cp.Seq > to {
			continue
		}
		cpPub := pub
		if op, ok := rot.pubFor(cp.Seq); ok {
			cpPub = op // checkpoint predates an MK rotation: signed by the retired audit key
		}
		if cpPub != nil && !VerifyCheckpointSignature(cpPub, cp) {
			setBad(cp.Seq)
			continue
		}
		if h := hashAt[cp.Seq]; h != nil && !bytes.Equal(h, cp.RootHash) {
			setBad(cp.Seq)
		}
	}
	cpAt := make(map[int64]contract.Checkpoint, len(cps))
	for _, cp := range cps {
		cpAt[cp.Seq] = cp
	}
	tseq, treason := rot.authenticate(cpAt, pub)
	if tseq != 0 && (bad == 0 || tseq < bad) {
		return &contract.ChainError{Seq: tseq, Reason: treason}
	}
	if bad == 0 {
		// keyd's witnessed head must be a prefix of the verified local chain.
		switch {
		case wit.Behind:
			return &contract.ChainError{Seq: headSeq + 1, Reason: "log truncated below witnessed checkpoint"}
		case wit.Diverged:
			return &contract.ChainError{Seq: wit.Head.Seq, Reason: "chain diverges from witnessed checkpoint"}
		}
	}
	if bad != 0 {
		reason := "checkpoint mismatch"
		if bad == headSeq+1 {
			reason = "log truncated below witnessed checkpoint"
		}
		return &contract.ChainError{Seq: bad, Reason: reason}
	}
	return nil
}

// ExportJSONL writes events with seq in [from,to] (to<=0 → head) as one JSON
// object per line. Returns the number written.
func (l *Log) ExportJSONL(ctx context.Context, w io.Writer, from, to int64) (int, error) {
	if from < 1 {
		from = 1
	}
	enc := json.NewEncoder(w) // appends '\n'; escapes HTML by default, which is still valid JSON
	n := 0
	for {
		batch, err := l.store.ListAuditEvents(ctx, contract.AuditFilter{FromSeq: from, ToSeq: to, Limit: exportBatch})
		if err != nil {
			return n, err
		}
		for _, e := range batch {
			if err := enc.Encode(e); err != nil {
				return n, err
			}
			n++
			from = e.Seq + 1
		}
		if len(batch) < exportBatch {
			return n, nil
		}
	}
}

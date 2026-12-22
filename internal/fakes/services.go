// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package fakes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// PolicyEngine is a scriptable policy fake. Decide calls Func when set;
// otherwise it returns Default (zero value: deny, path_not_allowed). Load
// stores the document as the "current" Policy without parsing it; set Policy
// directly to give other slices something to read via Current.
type PolicyEngine struct {
	mu      sync.Mutex
	Func    func(contract.Caller, contract.Action) contract.Decision
	Default contract.Decision
	Policy  contract.Policy
	// Problems is returned by Validate.
	Problems []contract.ValidationError
	Decided  []contract.Action // every action seen, in order
}

func (f *PolicyEngine) Decide(_ context.Context, c contract.Caller, a contract.Action) contract.Decision {
	f.mu.Lock()
	fn, def := f.Func, f.Default
	f.Decided = append(f.Decided, a)
	f.mu.Unlock()
	if fn != nil {
		return fn(c, a)
	}
	if def.Effect == "" {
		return contract.Decision{Effect: contract.EffectDeny, Code: contract.CodePathNotAllowed}
	}
	return def
}

func (f *PolicyEngine) Validate([]byte) []contract.ValidationError {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.Problems)
}

func (f *PolicyEngine) Load(_ context.Context, doc []byte) (contract.Policy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.Problems) > 0 {
		p := contract.NewProblem(contract.CodeInvalidRequest, "policy invalid")
		p.Errors = slices.Clone(f.Problems)
		return contract.Policy{}, p
	}
	sum := sha256.Sum256(doc)
	f.Policy.Version++
	f.Policy.SHA256 = hexOf(sum[:])
	return f.Policy, nil
}

func (f *PolicyEngine) Current() contract.Policy {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Policy
}

// Broker is an http.Handler fake that records requests and replies with
// Status (default 200) and Body.
type Broker struct {
	mu       sync.Mutex
	Status   int
	Body     string
	Requests []*http.Request
}

func (f *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.Requests = append(f.Requests, r)
	status, body := f.Status, f.Body
	f.mu.Unlock()
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// EgressGuard blocks hosts listed in Blocked (exact match) and otherwise
// dials with Dialer (default net.Dialer). CheckURL requires https unless the
// service is internal.
type EgressGuard struct {
	mu      sync.Mutex
	Blocked map[string]bool
	Dialer  interface {
		DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	}
}

func (f *EgressGuard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	f.mu.Lock()
	blocked := f.Blocked[host]
	d := f.Dialer
	f.mu.Unlock()
	if blocked {
		return nil, contract.Problemf(contract.CodeUpstreamBlocked, "destination %s blocked", host)
	}
	if d == nil {
		d = &net.Dialer{Timeout: 5 * time.Second}
	}
	return d.DialContext(ctx, network, addr)
}

func (f *EgressGuard) CheckURL(u *url.URL, svc contract.ServiceSpec) error {
	if u.Scheme != "https" && !svc.Internal {
		return contract.NewProblem(contract.CodeUpstreamBlocked, "https required")
	}
	f.mu.Lock()
	blocked := f.Blocked[u.Hostname()]
	f.mu.Unlock()
	if blocked {
		return contract.Problemf(contract.CodeUpstreamBlocked, "destination %s blocked", u.Hostname())
	}
	return nil
}

// LeaseProvider issues fake leases of Mode (default static). Unavailable
// makes Issue fail with lease_unavailable.
type LeaseProvider struct {
	mu          sync.Mutex
	Mode        contract.LeaseMode
	Clock       contract.Clock
	Unavailable bool
	Issued      []contract.Lease
	Revoked     []string
}

func (f *LeaseProvider) Kind() string {
	if f.Mode == "" {
		return string(contract.LeaseStatic)
	}
	return string(f.Mode)
}

func (f *LeaseProvider) Issue(_ context.Context, c contract.Caller, spec contract.LeaseSpec) (contract.Lease, contract.Material, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Unavailable {
		return contract.Lease{}, contract.Material{}, contract.NewProblem(contract.CodeLeaseUnavailable, "backend unreachable")
	}
	now := clockOr(f.Clock).Now()
	l := contract.Lease{
		ID: NewID("lse"), AgentID: c.AgentID, Name: spec.Name, Kind: contract.LeaseMode(f.Kind()),
		Status: contract.LeaseActive, IssuedAt: now, ExpiresAt: now.Add(spec.TTL.D()),
	}
	f.Issued = append(f.Issued, l)
	return l, contract.Material{Env: map[string]string{"FAKE_LEASE_SECRET": "fake-" + l.ID}}, nil
}

func (f *LeaseProvider) Revoke(_ context.Context, l contract.Lease) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Revoked = append(f.Revoked, l.ID)
	return nil
}

// Approvals is a functional in-memory approval lifecycle.
type Approvals struct {
	mu    sync.Mutex
	Clock contract.Clock
	byID  map[string]*approvalEntry
}

type approvalEntry struct {
	a    contract.Approval
	done chan struct{} // closed when status leaves pending
}

func (f *Approvals) init() {
	if f.byID == nil {
		f.byID = map[string]*approvalEntry{}
	}
}

func (f *Approvals) expire(e *approvalEntry, now time.Time) {
	if (e.a.Status == contract.ApprovalPending || e.a.Status == contract.ApprovalApproved) && !now.Before(e.a.ExpiresAt) {
		wasPending := e.a.Status == contract.ApprovalPending
		e.a.Status = contract.ApprovalExpired
		if wasPending {
			close(e.done)
		}
	}
}

func (f *Approvals) Request(_ context.Context, c contract.Caller, a contract.Action, ruleID, reason string) (contract.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.init()
	now := clockOr(f.Clock).Now()
	kind := contract.ApprovalHTTP
	if a.Kind != contract.ActionHTTP {
		kind = contract.ApprovalLease
	}
	ap := contract.Approval{
		ID: NewID("apr"), AgentID: c.AgentID, NodeID: c.NodeID, Kind: kind, Action: a, RuleID: ruleID, Reason: reason,
		Status: contract.ApprovalPending, CreatedAt: now, ExpiresAt: now.Add(contract.ApprovalTTL),
	}
	f.byID[ap.ID] = &approvalEntry{a: ap, done: make(chan struct{})}
	return ap, nil
}

func (f *Approvals) Await(ctx context.Context, id string) (contract.Approval, error) {
	f.mu.Lock()
	e, ok := f.byID[id]
	if !ok {
		f.mu.Unlock()
		return contract.Approval{}, contract.ErrNotFound
	}
	f.expire(e, clockOr(f.Clock).Now())
	done := e.done
	f.mu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
		return contract.Approval{}, ctx.Err()
	}
	return f.Get(ctx, id)
}

func (f *Approvals) Decide(_ context.Context, id string, op contract.Caller, d contract.Verdict, scope contract.Scope) error {
	if op.Kind != contract.CallerOperator {
		return contract.NewProblem(contract.CodeNotGranted, "operator required")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.byID[id]
	if !ok {
		return contract.ErrNotFound
	}
	now := clockOr(f.Clock).Now()
	// Approvals owns step-up enforcement (see contract.Approvals.Decide).
	if su := time.Unix(op.StepUpAt, 0); op.StepUpAt == 0 || su.After(now) || now.Sub(su) > contract.StepUpTTL {
		return contract.NewProblem(contract.CodeStepUpRequired, "fresh passkey assertion required")
	}
	if d == contract.VerdictApprove && scope.Mode == contract.ScopeWindow && (e.a.RuleID == "" || scope.Duration.D() <= 0) {
		return contract.NewProblem(contract.CodeInvalidRequest, "window scope needs a rule and a positive duration")
	}
	f.expire(e, now)
	if e.a.Status != contract.ApprovalPending {
		return contract.ErrConflict
	}
	e.a.DecidedBy, e.a.DecidedAt, e.a.Scope = op.OperatorID, &now, scope
	if d == contract.VerdictApprove {
		e.a.Status = contract.ApprovalApproved
		if scope.Mode == contract.ScopeWindow {
			e.a.ExpiresAt = now.Add(scope.Duration.D())
		}
	} else {
		e.a.Status = contract.ApprovalDenied
	}
	close(e.done)
	return nil
}

func (f *Approvals) Get(_ context.Context, id string) (contract.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.byID[id]
	if !ok {
		return contract.Approval{}, contract.ErrNotFound
	}
	f.expire(e, clockOr(f.Clock).Now())
	return e.a, nil
}

func (f *Approvals) List(_ context.Context, flt contract.ApprovalFilter) ([]contract.Approval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := clockOr(f.Clock).Now()
	var out []contract.Approval
	for _, e := range f.byID {
		f.expire(e, now)
		if (flt.Status == "" || e.a.Status == flt.Status) && (flt.AgentID == "" || e.a.AgentID == flt.AgentID) {
			out = append(out, e.a)
		}
	}
	slices.SortFunc(out, func(a, b contract.Approval) int { return a.CreatedAt.Compare(b.CreatedAt) })
	if flt.Limit > 0 && len(out) > flt.Limit {
		out = out[:flt.Limit]
	}
	return out, nil
}

func (f *Approvals) Consume(_ context.Context, c contract.Caller, a contract.Action, ruleID string) (contract.Approval, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := clockOr(f.Clock).Now()
	for _, e := range f.byID {
		f.expire(e, now)
		if e.a.Status != contract.ApprovalApproved || e.a.AgentID != c.AgentID || e.a.RuleID != ruleID {
			continue
		}
		switch e.a.Scope.Mode {
		case contract.ScopeOnce:
			if e.a.Action != a {
				continue
			}
			e.a.Status = contract.ApprovalConsumed
		case contract.ScopeWindow:
			// window approvals cover any action of the same kind and service
			// under the same (non-empty) rule
			if ruleID == "" || e.a.Action.Kind != a.Kind || e.a.Action.Service != a.Service {
				continue
			}
		default:
			continue
		}
		return e.a, true, nil
	}
	return contract.Approval{}, false, nil
}

// AuditLog is a functional hash-chained in-memory log. The hash scheme is a
// simplified stand-in (SHA-256 over prev_hash and JSON of the event); S13
// defines the real canonical form.
type AuditLog struct {
	mu     sync.Mutex
	Clock  contract.Clock
	Events []contract.Event
}

func (f *AuditLog) Append(_ context.Context, e contract.Event) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e.Seq = int64(len(f.Events)) + 1
	if e.TS.IsZero() {
		e.TS = clockOr(f.Clock).Now()
	}
	if n := len(f.Events); n > 0 {
		e.PrevHash = f.Events[n-1].Hash
	}
	e.Hash = fakeEventHash(e)
	f.Events = append(f.Events, e)
	return e.Seq, nil
}

func (f *AuditLog) Verify(_ context.Context, from, to int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if to <= 0 || to > int64(len(f.Events)) {
		to = int64(len(f.Events))
	}
	if from < 1 {
		from = 1
	}
	for seq := from; seq <= to; seq++ {
		e := f.Events[seq-1]
		if seq > 1 && string(e.PrevHash) != string(f.Events[seq-2].Hash) {
			return &contract.ChainError{Seq: seq, Reason: "prev_hash mismatch"}
		}
		if string(e.Hash) != string(fakeEventHash(e)) {
			return &contract.ChainError{Seq: seq, Reason: "hash mismatch"}
		}
	}
	return nil
}

func (f *AuditLog) Read(_ context.Context, from int64, limit int) ([]contract.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []contract.Event
	for _, e := range f.Events {
		if e.Seq >= from {
			out = append(out, e)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

func fakeEventHash(e contract.Event) []byte {
	e.Hash = nil
	b, _ := json.Marshal(e)
	h := sha256.New()
	h.Write(e.PrevHash)
	h.Write(b)
	return h.Sum(nil)
}

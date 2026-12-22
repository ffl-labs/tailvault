// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package lease_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/lease"
)

type prov struct {
	mu      sync.Mutex
	kind    contract.LeaseMode
	fail    bool
	revoked []string
	// blockID, when set, makes Revoke of that lease wait on release,
	// signalling entered first.
	blockID string
	entered chan struct{}
	release chan struct{}
}

func (p *prov) Kind() string { return string(p.kind) }
func (p *prov) Issue(context.Context, contract.Caller, contract.LeaseSpec) (contract.Lease, contract.Material, error) {
	return contract.Lease{}, contract.Material{}, nil
}
func (p *prov) Revoke(_ context.Context, l contract.Lease) error {
	if p.blockID != "" && l.ID == p.blockID {
		p.entered <- struct{}{}
		<-p.release
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail {
		return contract.NewProblem(contract.CodeLeaseUnavailable, "down")
	}
	p.revoked = append(p.revoked, l.ID)
	return nil
}

func setup(t *testing.T) (*lease.Manager, *prov, *fakes.Store, *fakes.Clock, *fakes.AuditLog) {
	t.Helper()
	clock := fakes.NewClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	st, au, p := fakes.NewStore(), &fakes.AuditLog{Clock: clock}, &prov{kind: contract.LeaseDynamic}
	// The reaper finishes leases of non-active agents, so a1 must be active.
	if err := st.CreateAgent(context.Background(), contract.Agent{ID: "a1", Fingerprint: "fp-a1", Status: contract.AgentActive}); err != nil {
		t.Fatal(err)
	}
	return lease.NewManager(st, clock, au, p), p, st, clock, au
}

func add(t *testing.T, st *fakes.Store, clock *fakes.Clock, id string, ttl time.Duration) contract.Lease {
	t.Helper()
	l := contract.Lease{ID: id, AgentID: "a1", Name: "n", Kind: contract.LeaseDynamic, Status: contract.LeaseActive, IssuedAt: clock.Now(), ExpiresAt: clock.Now().Add(ttl)}
	if err := st.CreateLease(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestReapExpiresOnlyDueLeases(t *testing.T) {
	m, p, st, clock, au := setup(t)
	add(t, st, clock, "short", time.Minute)
	add(t, st, clock, "long", time.Hour)
	if n, err := m.ReapOnce(context.Background()); err != nil || n != 0 {
		t.Fatalf("%d %v", n, err)
	}
	clock.Advance(2 * time.Minute)
	if n, err := m.ReapOnce(context.Background()); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if len(p.revoked) != 1 || p.revoked[0] != "short" {
		t.Fatalf("revoked %v", p.revoked)
	}
	if l, _ := st.GetLease(context.Background(), "short"); l.Status != contract.LeaseExpired {
		t.Fatalf("status %s", l.Status)
	}
	if l, _ := st.GetLease(context.Background(), "long"); l.Status != contract.LeaseActive {
		t.Fatalf("long status %s", l.Status)
	}
	// Idempotent: nothing more to do, provider not called twice.
	if n, _ := m.ReapOnce(context.Background()); n != 0 || len(p.revoked) != 1 {
		t.Fatalf("re-reap %d %v", n, p.revoked)
	}
	if len(au.Events) != 1 || au.Events[0].Action != "lease.expire" {
		t.Fatalf("events %+v", au.Events)
	}
}

func TestProviderFailureKeepsLeaseActiveAndRetries(t *testing.T) {
	m, p, st, clock, _ := setup(t)
	add(t, st, clock, "x", time.Minute)
	clock.Advance(time.Hour)
	p.fail = true
	if n, _ := m.ReapOnce(context.Background()); n != 0 {
		t.Fatal("reaped despite provider failure")
	}
	if l, _ := st.GetLease(context.Background(), "x"); l.Status != contract.LeaseActive {
		t.Fatalf("status %s", l.Status)
	}
	p.fail = false
	if n, _ := m.ReapOnce(context.Background()); n != 1 {
		t.Fatal("not retried")
	}
}

func TestRevokeNowAndOwnership(t *testing.T) {
	m, p, st, clock, au := setup(t)
	add(t, st, clock, "x", time.Hour)
	ctx := context.Background()
	if err := m.Revoke(ctx, "x", contract.Caller{Kind: contract.CallerAgent, AgentID: "other"}); !errors.Is(err, contract.ErrNotFound) {
		t.Fatalf("cross-agent: %v", err)
	}
	if err := m.Revoke(ctx, "nope", contract.Caller{Kind: contract.CallerOperator}); !errors.Is(err, contract.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	p.fail = true
	if err := m.Revoke(ctx, "x", contract.Caller{Kind: contract.CallerAgent, AgentID: "a1"}); contract.CodeOf(err) != contract.CodeLeaseUnavailable {
		t.Fatalf("provider down: %v", err)
	}
	if l, _ := st.GetLease(ctx, "x"); l.Status != contract.LeaseActive {
		t.Fatal("marked revoked though backend revoke failed")
	}
	p.fail = false
	if err := m.Revoke(ctx, "x", contract.Caller{Kind: contract.CallerOperator, OperatorID: "op"}); err != nil {
		t.Fatal(err)
	}
	l, _ := st.GetLease(ctx, "x")
	if l.Status != contract.LeaseRevoked || l.RevokedAt == nil || len(p.revoked) != 1 {
		t.Fatalf("%+v %v", l, p.revoked)
	}
	if err := m.Revoke(ctx, "x", contract.Caller{Kind: contract.CallerOperator}); err != nil || len(p.revoked) != 1 {
		t.Fatalf("second revoke not a no-op: %v %v", err, p.revoked)
	}
	if len(au.Events) != 1 || au.Events[0].Action != "lease.revoke" || au.Events[0].ActorType != contract.ActorOperator {
		t.Fatalf("events %+v", au.Events)
	}
}

func TestRunLoopReapsAndStops(t *testing.T) {
	m, _, st, clock, _ := setup(t)
	add(t, st, clock, "x", time.Second)
	clock.Advance(time.Minute)
	m.Interval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	deadline := time.After(5 * time.Second)
	for {
		if l, _ := st.GetLease(context.Background(), "x"); l.Status == contract.LeaseExpired {
			break
		}
		select {
		case <-deadline:
			t.Fatal("loop did not reap")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}

func TestUnknownKindStaysActive(t *testing.T) {
	m, _, st, clock, _ := setup(t)
	l := add(t, st, clock, "x", time.Second)
	l.ID, l.Kind = "y", contract.LeaseSSHCert
	_ = st.CreateLease(context.Background(), l)
	clock.Advance(time.Minute)
	n, _ := m.ReapOnce(context.Background())
	if n != 1 { // only the dynamic one
		t.Fatalf("n=%d", n)
	}
	if got, _ := st.GetLease(context.Background(), "y"); got.Status != contract.LeaseActive {
		t.Fatal("lease with no provider was expired")
	}
}

// A hung backend revoke (blackholed DB) must not stop an emergency revoke of
// a different lease.
func TestSlowReapDoesNotBlockOtherRevoke(t *testing.T) {
	m, p, st, clock, _ := setup(t)
	p.blockID, p.entered, p.release = "slow", make(chan struct{}, 1), make(chan struct{})
	add(t, st, clock, "slow", time.Second)
	add(t, st, clock, "fast", time.Hour)
	clock.Advance(time.Minute)
	done := make(chan struct{})
	go func() { _, _ = m.ReapOnce(context.Background()); close(done) }()
	select {
	case <-p.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("reaper never reached the slow lease")
	}
	rev := make(chan error, 1)
	go func() {
		rev <- m.Revoke(context.Background(), "fast", contract.Caller{Kind: contract.CallerOperator, OperatorID: "op"})
	}()
	select {
	case err := <-rev:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		close(p.release)
		t.Fatal("Revoke blocked behind an in-flight reap of another lease")
	}
	close(p.release)
	<-done
	if l, _ := st.GetLease(context.Background(), "fast"); l.Status != contract.LeaseRevoked {
		t.Fatalf("fast status %s", l.Status)
	}
}

func TestReaperFinishesLeasesOfNonActiveAgents(t *testing.T) {
	m, p, st, clock, _ := setup(t)
	ctx := context.Background()
	add(t, st, clock, "l1", time.Hour) // agent a1
	if n, _ := m.ReapOnce(ctx); n != 0 || len(p.revoked) != 0 {
		t.Fatalf("active agent lease reaped: %d %v", n, p.revoked)
	}
	if err := st.UpdateAgentStatus(ctx, "a1", contract.AgentRevoked, "op"); err != nil {
		t.Fatal(err)
	}
	if n, _ := m.ReapOnce(ctx); n != 1 || len(p.revoked) != 1 {
		t.Fatalf("revoked agent lease not reaped: %d %v", n, p.revoked)
	}
	if l, _ := st.GetLease(ctx, "l1"); l.Status != contract.LeaseRevoked {
		t.Fatalf("status %s", l.Status)
	}
}

func TestReaperFinishesLeasesOfExpiredAgentKey(t *testing.T) {
	m, p, st, clock, _ := setup(t)
	ctx := context.Background()
	exp := clock.Now().Add(time.Hour)
	if err := st.CreateAgent(ctx, contract.Agent{ID: "a2", Fingerprint: "fp-a2", Status: contract.AgentActive, ExpiresAt: &exp}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateLease(ctx, contract.Lease{ID: "l1", AgentID: "a2", Name: "n", Kind: contract.LeaseDynamic, Status: contract.LeaseActive, IssuedAt: clock.Now(), ExpiresAt: clock.Now().Add(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if n, _ := m.ReapOnce(ctx); n != 0 {
		t.Fatalf("reaped before key expiry: %d", n)
	}
	clock.Advance(2 * time.Hour)
	if n, _ := m.ReapOnce(ctx); n != 1 || len(p.revoked) != 1 {
		t.Fatalf("expired-key lease not reaped: %d %v", n, p.revoked)
	}
}

func TestRevokeAgentContinuesPastFailureAndReaperRetries(t *testing.T) {
	m, p, st, clock, _ := setup(t)
	ctx := context.Background()
	add(t, st, clock, "l1", time.Hour)
	add(t, st, clock, "l2", time.Hour)
	if err := st.UpdateAgentStatus(ctx, "a1", contract.AgentRevoked, "op"); err != nil {
		t.Fatal(err)
	}
	p.fail = true
	if err := m.RevokeAgent(ctx, "a1", contract.Caller{Kind: contract.CallerOperator, OperatorID: "op"}); err == nil {
		t.Fatal("want error from failing provider")
	}
	p.mu.Lock()
	p.fail = false
	p.mu.Unlock()
	if n, _ := m.ReapOnce(ctx); n != 2 {
		t.Fatalf("reaped %d", n)
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package fakes_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

// The interface-satisfaction assertions live in fakes.go (compile-time); this
// file checks the fakes behave sanely enough for other slices to rely on.

func TestKeyringRoundTripAndAAD(t *testing.T) {
	k := fakes.NewKeyring()
	e, err := k.Seal([]byte("aad"), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := k.Open([]byte("aad"), e)
	if err != nil || string(pt) != "secret" {
		t.Fatalf("open: %q %v", pt, err)
	}
	if _, err := k.Open([]byte("other"), e); err == nil {
		t.Fatal("AAD mismatch must fail")
	}
	k.Lock()
	if _, err := k.Seal(nil, []byte("x")); contract.CodeOf(err) != contract.CodeSealed {
		t.Fatalf("sealed seal: %v", err)
	}
}

func TestStoreConventionsAndTxRollback(t *testing.T) {
	ctx := context.Background()
	s := fakes.NewStore()
	if _, err := s.GetAgent(ctx, "nope"); !errors.Is(err, contract.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	a := contract.Agent{ID: "agt_1", Fingerprint: "fp1", Status: contract.AgentPending}
	if err := s.CreateAgent(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAgent(ctx, a); !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("want ErrConflict, got %v", err)
	}
	boom := errors.New("boom")
	err := s.Tx(ctx, func(tx contract.Store) error {
		if err := tx.UpdateAgentStatus(ctx, "agt_1", contract.AgentActive, "op"); err != nil {
			return err
		}
		// nested Tx joins the outer one
		if err := tx.Tx(ctx, func(in contract.Store) error {
			return in.CreateAgent(ctx, contract.Agent{ID: "agt_2", Fingerprint: "fp2"})
		}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("tx error: %v", err)
	}
	got, _ := s.GetAgent(ctx, "agt_1")
	if got.Status != contract.AgentPending {
		t.Fatal("tx did not roll back status")
	}
	if _, err := s.GetAgent(ctx, "agt_2"); !errors.Is(err, contract.ErrNotFound) {
		t.Fatal("tx did not roll back create")
	}
	// store still usable (mutex not poisoned) after rollback
	if err := s.CreateAgent(ctx, contract.Agent{ID: "agt_3", Fingerprint: "fp3"}); err != nil {
		t.Fatal(err)
	}
}

func TestStoreSecretVersions(t *testing.T) {
	ctx := context.Background()
	s := fakes.NewStore()
	now := time.Now()
	sec := contract.Secret{ID: "sec_1", Path: "github/pat", Kind: contract.SecretAPIKey, CurrentVersion: 1, CreatedAt: now}
	if err := s.CreateSecret(ctx, sec, contract.SecretVersion{Version: 1, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddSecretVersion(ctx, contract.SecretVersion{SecretID: "sec_1", Version: 3}); !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("skipped version must conflict: %v", err)
	}
	if err := s.AddSecretVersion(ctx, contract.SecretVersion{SecretID: "sec_1", Version: 2, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetSecretByPath(ctx, "github/pat")
	if got.CurrentVersion != 2 {
		t.Fatalf("current_version = %d", got.CurrentVersion)
	}
	if n, _ := s.PruneSecretVersions(ctx, now.Add(time.Hour)); n != 1 {
		t.Fatalf("pruned %d, want 1 (non-current only)", n)
	}
}

func TestAuditLogChainDetectsTamper(t *testing.T) {
	ctx := context.Background()
	l := &fakes.AuditLog{}
	for range 5 {
		if _, err := l.Append(ctx, contract.Event{Action: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Verify(ctx, 1, 0); err != nil {
		t.Fatal(err)
	}
	l.Events[2].Action = "tampered"
	var ce *contract.ChainError
	if err := l.Verify(ctx, 1, 0); !errors.As(err, &ce) || ce.Seq != 3 {
		t.Fatalf("want ChainError at 3, got %v", err)
	}
}

func TestApprovalsLifecycle(t *testing.T) {
	ctx := context.Background()
	clk := fakes.NewClock(fakes.FixedEpoch)
	ap := &fakes.Approvals{Clock: clk}
	agent := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1"}
	op := contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1", StepUpAt: clk.Now().Unix()}
	act := contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "DELETE", Path: "/repos/acme/x"}
	const rule = "builder/github/approve/0"

	req, err := ap.Request(ctx, agent, act, rule, "cleanup")
	if err != nil {
		t.Fatal(err)
	}
	if req.RuleID != rule {
		t.Fatalf("rule id not recorded: %+v", req)
	}
	done := make(chan contract.Approval, 1)
	go func() { a, _ := ap.Await(ctx, req.ID); done <- a }()
	if err := ap.Decide(ctx, req.ID, agent, contract.VerdictApprove, contract.Scope{Mode: contract.ScopeOnce}); contract.CodeOf(err) != contract.CodeNotGranted {
		t.Fatalf("non-operator decide: %v", err)
	}
	if err := ap.Decide(ctx, req.ID, op, contract.VerdictApprove, contract.Scope{Mode: contract.ScopeOnce}); err != nil {
		t.Fatal(err)
	}
	if a := <-done; a.Status != contract.ApprovalApproved {
		t.Fatalf("await got %s", a.Status)
	}
	if _, ok, _ := ap.Consume(ctx, agent, act, rule); !ok {
		t.Fatal("first consume should succeed")
	}
	if _, ok, _ := ap.Consume(ctx, agent, act, rule); ok {
		t.Fatal("once approval must be single use")
	}

	// pending approvals expire after ApprovalTTL
	req2, _ := ap.Request(ctx, agent, act, rule, "again")
	clk.Advance(contract.ApprovalTTL + time.Second)
	if a, _ := ap.Await(ctx, req2.ID); a.Status != contract.ApprovalExpired {
		t.Fatalf("want expired, got %s", a.Status)
	}
}

func TestIdentityAndAuthenticator(t *testing.T) {
	r := fakes.NewIdentityResolver()
	addr := netip.MustParseAddr("100.64.0.7")
	if _, err := r.Resolve(context.Background(), netip.AddrPortFrom(addr, 1)); contract.CodeOf(err) != contract.CodeNotGranted {
		t.Fatalf("unknown node: %v", err)
	}
	r.Set(addr, contract.Caller{Kind: contract.CallerAgent, NodeID: "n1"})
	c, err := r.Resolve(context.Background(), netip.AddrPortFrom(addr, 1))
	if err != nil || c.NodeID != "n1" || c.Addr != addr {
		t.Fatalf("resolve: %+v %v", c, err)
	}
}

func TestPolicyEngineDefaultDeny(t *testing.T) {
	p := &fakes.PolicyEngine{}
	d := p.Decide(context.Background(), contract.Caller{}, contract.Action{Kind: contract.ActionHTTP})
	if d.IsAllow() || d.Code != contract.CodePathNotAllowed {
		t.Fatalf("default must be deny: %+v", d)
	}
}

func TestAccessRequestsStoreFake(t *testing.T) {
	ctx := context.Background()
	s := fakes.NewStore()
	now := time.Now().UTC()
	r := contract.AccessRequestRecord{ID: "acr_1", Status: contract.EnrollPending, AgentID: "agt_1", CreatedAt: now, ExpiresAt: now.Add(time.Minute), UpdatedAt: now}
	if err := s.CreateAccessRequest(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAccessRequest(ctx, r); !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("duplicate: %v", err)
	}
	r2 := r
	r2.ID, r2.CreatedAt = "acr_2", now.Add(time.Second)
	_ = s.CreateAccessRequest(ctx, r2)
	if got, _ := s.ListAccessRequests(ctx, contract.AccessRequestFilter{}); len(got) != 2 || got[0].ID != "acr_2" {
		t.Fatalf("newest first: %+v", got)
	}
	d := r
	d.Status = contract.EnrollApproved
	if err := s.UpdateAccessRequest(ctx, d, contract.EnrollRejected); !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("cas: %v", err)
	}
	if err := s.UpdateAccessRequest(ctx, d, contract.EnrollPending); err != nil {
		t.Fatal(err)
	}
	// a rolled-back transaction leaves no request behind
	_ = s.Tx(ctx, func(tx contract.Store) error {
		r3 := r
		r3.ID = "acr_3"
		_ = tx.CreateAccessRequest(ctx, r3)
		return errors.New("boom")
	})
	if _, err := s.GetAccessRequest(ctx, "acr_3"); !errors.Is(err, contract.ErrNotFound) {
		t.Fatalf("rollback: %v", err)
	}
	if n, _ := s.DeleteAccessRequestsBefore(ctx, now.Add(time.Hour)); n != 1 { // the approved one; the pending ones stay
		t.Fatalf("deleted %d", n)
	}
}

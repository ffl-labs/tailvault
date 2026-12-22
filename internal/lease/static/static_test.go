// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package static_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/lease/static"
)

type env struct {
	store *fakes.Store
	ring  *fakes.Keyring
	p     *static.Provider
	ap    *fakes.Approvals
	audit *fakes.AuditLog
	clock *fakes.Clock
	agent contract.Caller
	spec  contract.LeaseSpec
}

func newEnv(t *testing.T, value string) *env {
	t.Helper()
	clock := fakes.NewClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	store, ring := fakes.NewStore(), fakes.NewKeyring()
	now := clock.Now()
	env0, err := ring.Seal(contract.SecretAAD("s1", 1, contract.SecretPassword, now), []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSecret(context.Background(),
		contract.Secret{ID: "s1", Path: "legacy/pw", Kind: contract.SecretPassword, CurrentVersion: 1, CreatedAt: now},
		contract.SecretVersion{SecretID: "s1", Version: 1, Envelope: env0, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	e := &env{store: store, ring: ring, ap: &fakes.Approvals{Clock: clock}, audit: &fakes.AuditLog{Clock: clock}, clock: clock}
	e.p = static.New(store, ring, clock, e.ap, e.audit)
	e.agent = contract.Caller{Kind: contract.CallerAgent, AgentID: "agt1", NodeID: "n1", Profile: "dev"}
	e.spec = contract.LeaseSpec{Name: "legacy", Mode: contract.LeaseStatic, Secret: "legacy/pw", TTL: contract.Duration(10 * time.Minute), Reason: "  rotate the legacy cron job  "}
	return e
}

func (e *env) approve(t *testing.T, id string) {
	t.Helper()
	op := contract.Caller{Kind: contract.CallerOperator, OperatorID: "op", StepUpAt: e.clock.Now().Unix()}
	if err := e.ap.Decide(context.Background(), id, op, contract.VerdictApprove, contract.Scope{Mode: contract.ScopeOnce}); err != nil {
		t.Fatal(err)
	}
}

func TestReleasedOnlyWithApproval(t *testing.T) {
	e := newEnv(t, "hunter2")
	ctx := context.Background()
	_, m, err := e.p.Issue(ctx, e.agent, e.spec)
	pr := contract.AsProblem(err)
	if pr == nil || pr.Code != contract.CodePendingApproval || pr.ApprovalID == "" {
		t.Fatalf("want pending_approval with id, got %v", err)
	}
	if len(m.Env) != 0 || len(m.Files) != 0 {
		t.Fatal("material released without approval")
	}
	if len(e.audit.Events) != 0 {
		t.Fatal("audit written for an unreleased lease")
	}
	// Still pending: no release.
	if _, _, err := e.p.Issue(ctx, e.agent, e.spec); contract.CodeOf(err) != contract.CodePendingApproval {
		t.Fatalf("second issue before decision: %v", err)
	}
	e.approve(t, pr.ApprovalID)
	l, m, err := e.p.Issue(ctx, e.agent, e.spec)
	if err != nil {
		t.Fatal(err)
	}
	if m.Env[static.ValueEnv] != "hunter2" {
		t.Fatalf("env = %v", m.Env)
	}
	if l.Kind != contract.LeaseStatic || l.AgentID != "agt1" || l.Status != contract.LeaseActive ||
		!l.ExpiresAt.Equal(e.clock.Now().Add(10*time.Minute)) {
		t.Fatalf("lease = %+v", l)
	}
	// Approval was once-scope: it is consumed, a repeat needs a new approval.
	if _, _, err := e.p.Issue(ctx, e.agent, e.spec); contract.CodeOf(err) != contract.CodePendingApproval {
		t.Fatalf("approval reused: %v", err)
	}
}

func TestReasonAndTTLLoggedNotValue(t *testing.T) {
	e := newEnv(t, "s3cr3t-value")
	ctx := context.Background()
	_, _, err := e.p.Issue(ctx, e.agent, e.spec)
	e.approve(t, contract.AsProblem(err).ApprovalID)
	l, m, err := e.p.Issue(ctx, e.agent, e.spec)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Zero()
	if len(e.audit.Events) != 1 {
		t.Fatalf("events = %d", len(e.audit.Events))
	}
	ev := e.audit.Events[0]
	if ev.Action != "lease.issue" || ev.ActorID != "agt1" || ev.Meta["reason"] != "rotate the legacy cron job" ||
		ev.Meta["ttl_s"] != int64(600) || ev.Meta["lease_id"] != l.ID || ev.Meta["approval_id"] == "" {
		t.Fatalf("event = %+v", ev)
	}
	if strings.Contains(strings.ToLower(strings.TrimSpace(ev.Target+ev.Action)), "s3cr3t") {
		t.Fatal("value in audit")
	}
	for _, v := range ev.Meta {
		if s, ok := v.(string); ok && strings.Contains(s, "s3cr3t") {
			t.Fatal("value in audit meta")
		}
	}
}

func TestJSONObjectSecretBecomesEnv(t *testing.T) {
	e := newEnv(t, `{"API_USER":"u","API_PASS":"p"}`)
	_, _, err := e.p.Issue(context.Background(), e.agent, e.spec)
	e.approve(t, contract.AsProblem(err).ApprovalID)
	_, m, err := e.p.Issue(context.Background(), e.agent, e.spec)
	if err != nil || m.Env["API_USER"] != "u" || m.Env["API_PASS"] != "p" {
		t.Fatalf("%v %v", m.Env, err)
	}
}

func TestIssueValidation(t *testing.T) {
	cases := map[string]func(*contract.LeaseSpec, *contract.Caller){
		"no reason":        func(s *contract.LeaseSpec, _ *contract.Caller) { s.Reason = "   " },
		"long reason":      func(s *contract.LeaseSpec, _ *contract.Caller) { s.Reason = strings.Repeat("x", static.MaxReasonLen+1) },
		"zero ttl":         func(s *contract.LeaseSpec, _ *contract.Caller) { s.TTL = 0 },
		"ttl over max":     func(s *contract.LeaseSpec, _ *contract.Caller) { s.MaxTTL = contract.Duration(time.Minute) },
		"ttl over default": func(s *contract.LeaseSpec, _ *contract.Caller) { s.TTL = contract.Duration(25 * time.Hour) },
		"no secret":        func(s *contract.LeaseSpec, _ *contract.Caller) { s.Secret = "" },
		"wrong mode":       func(s *contract.LeaseSpec, _ *contract.Caller) { s.Mode = contract.LeaseDynamic },
		"operator caller":  func(_ *contract.LeaseSpec, c *contract.Caller) { c.Kind = contract.CallerOperator },
		"agent without id": func(_ *contract.LeaseSpec, c *contract.Caller) { c.AgentID = "" },
	}
	for name, mut := range cases {
		e := newEnv(t, "v")
		mut(&e.spec, &e.agent)
		_, m, err := e.p.Issue(context.Background(), e.agent, e.spec)
		if contract.CodeOf(err) != contract.CodeInvalidRequest || len(m.Env) != 0 {
			t.Errorf("%s: err=%v env=%v", name, err, m.Env)
		}
		if l, _ := e.ap.List(context.Background(), contract.ApprovalFilter{}); len(l) != 0 {
			t.Errorf("%s: approval requested for invalid spec", name)
		}
	}
}

func TestFailsClosedWithoutApprovalsOrAudit(t *testing.T) {
	e := newEnv(t, "v")
	p := static.New(fakes.NewStore(), fakes.NewKeyring(), e.clock, nil, e.audit)
	if _, _, err := p.Issue(context.Background(), e.agent, e.spec); contract.CodeOf(err) != contract.CodeLeaseUnavailable {
		t.Fatalf("nil approvals: %v", err)
	}
	p = static.New(fakes.NewStore(), fakes.NewKeyring(), e.clock, e.ap, nil)
	if _, _, err := p.Issue(context.Background(), e.agent, e.spec); contract.CodeOf(err) != contract.CodeLeaseUnavailable {
		t.Fatalf("nil audit: %v", err)
	}
}

func TestSealedKeyringNoRelease(t *testing.T) {
	e := newEnv(t, "v")
	store := fakes.NewStore()
	ring := fakes.NewSealedKeyring()
	p := static.New(store, ring, e.clock, e.ap, e.audit)
	// Seed a secret row directly; the sealed ring cannot open it.
	_ = store.CreateSecret(context.Background(), contract.Secret{ID: "s1", Path: "legacy/pw", Kind: contract.SecretPassword, CurrentVersion: 1, CreatedAt: e.clock.Now()},
		contract.SecretVersion{SecretID: "s1", Version: 1, CreatedAt: e.clock.Now()})
	_, _, err := p.Issue(context.Background(), e.agent, e.spec)
	e.approve(t, contract.AsProblem(err).ApprovalID)
	_, m, err := p.Issue(context.Background(), e.agent, e.spec)
	if err == nil || len(m.Env) != 0 {
		t.Fatalf("released from sealed vault: %v %v", err, m.Env)
	}
}

type failingAudit struct {
	contract.AuditLog
	calls int
}

func (f *failingAudit) Append(context.Context, contract.Event) (int64, error) {
	f.calls++
	return 0, errors.New("audit down")
}

// No log, no value: when the audit append fails the secret must not be released.
func TestAuditFailureReleasesNothing(t *testing.T) {
	e := newEnv(t, "hunter2")
	ctx := context.Background()
	_, _, err := e.p.Issue(ctx, e.agent, e.spec)
	e.approve(t, contract.AsProblem(err).ApprovalID)
	fa := &failingAudit{}
	p := static.New(e.store, e.ring, e.clock, e.ap, fa)
	l, m, err := p.Issue(ctx, e.agent, e.spec)
	if contract.CodeOf(err) != contract.CodeLeaseUnavailable {
		t.Fatalf("err = %v, want lease_unavailable", err)
	}
	if fa.calls != 1 {
		t.Fatalf("audit calls = %d", fa.calls)
	}
	if len(m.Env) != 0 || len(m.Files) != 0 || l.ID != "" {
		t.Fatalf("material/lease released despite audit failure: %+v %+v", m, l)
	}
}

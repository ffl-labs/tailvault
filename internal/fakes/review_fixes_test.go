// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package fakes_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

func TestApprovalsWindowIsScopedToRuleAndService(t *testing.T) {
	ctx := context.Background()
	clk := fakes.NewClock(fakes.FixedEpoch)
	ap := &fakes.Approvals{Clock: clk}
	agent := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1"}
	op := contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1", StepUpAt: clk.Now().Unix()}
	del := contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "DELETE", Path: "/repos/acme/x"}
	refund := contract.Action{Kind: contract.ActionHTTP, Service: "stripe", Method: "POST", Path: "/v1/refunds"}
	const rule = "builder/github/approve/0"

	req, _ := ap.Request(ctx, agent, del, rule, "cleanup")
	win := contract.Scope{Mode: contract.ScopeWindow, Duration: contract.Duration(10 * time.Minute)}
	if err := ap.Decide(ctx, req.ID, op, contract.VerdictApprove, win); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := ap.Consume(ctx, agent, refund, ""); ok {
		t.Fatal("empty rule id must not consume a window approval")
	}
	if _, ok, _ := ap.Consume(ctx, agent, refund, rule); ok {
		t.Fatal("window approval for github must not unlock stripe")
	}
	if _, ok, _ := ap.Consume(ctx, contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_2"}, del, rule); ok {
		t.Fatal("window approval must not apply to another agent")
	}
	if _, ok, _ := ap.Consume(ctx, agent, del, "other/rule"); ok {
		t.Fatal("window approval must not apply to another rule")
	}
	for range 3 { // a window is reusable until it expires
		if _, ok, _ := ap.Consume(ctx, agent, del, rule); !ok {
			t.Fatal("window consume should succeed")
		}
	}
	clk.Advance(11 * time.Minute)
	if _, ok, _ := ap.Consume(ctx, agent, del, rule); ok {
		t.Fatal("window must expire")
	}
}

func TestApprovalsDecideEnforcesStepUpAndWindowRule(t *testing.T) {
	ctx := context.Background()
	clk := fakes.NewClock(fakes.FixedEpoch)
	ap := &fakes.Approvals{Clock: clk}
	agent := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1"}
	act := contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "DELETE", Path: "/x"}
	once := contract.Scope{Mode: contract.ScopeOnce}
	req, _ := ap.Request(ctx, agent, act, "r/0", "why")

	noStepUp := contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1"}
	if err := ap.Decide(ctx, req.ID, noStepUp, contract.VerdictApprove, once); contract.CodeOf(err) != contract.CodeStepUpRequired {
		t.Fatalf("missing step-up: %v", err)
	}
	stale := contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1", StepUpAt: clk.Now().Add(-contract.StepUpTTL - time.Second).Unix()}
	if err := ap.Decide(ctx, req.ID, stale, contract.VerdictApprove, once); contract.CodeOf(err) != contract.CodeStepUpRequired {
		t.Fatalf("stale step-up: %v", err)
	}
	future := contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1", StepUpAt: clk.Now().Add(time.Hour).Unix()}
	if err := ap.Decide(ctx, req.ID, future, contract.VerdictApprove, once); contract.CodeOf(err) != contract.CodeStepUpRequired {
		t.Fatalf("future step-up: %v", err)
	}
	if a, _ := ap.Get(ctx, req.ID); a.Status != contract.ApprovalPending {
		t.Fatalf("rejected decide must leave approval pending, got %s", a.Status)
	}
	fresh := contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1", StepUpAt: clk.Now().Add(-time.Minute).Unix()}
	win := contract.Scope{Mode: contract.ScopeWindow, Duration: contract.Duration(time.Minute)}

	// A request with no rule cannot be window-approved.
	norule, _ := ap.Request(ctx, agent, act, "", "ad hoc")
	if err := ap.Decide(ctx, norule.ID, fresh, contract.VerdictApprove, win); contract.CodeOf(err) != contract.CodeInvalidRequest {
		t.Fatalf("window without rule: %v", err)
	}
	if err := ap.Decide(ctx, req.ID, fresh, contract.VerdictApprove, once); err != nil {
		t.Fatalf("fresh step-up: %v", err)
	}
}

func TestStoreSecretVersionsNeverOverwritten(t *testing.T) {
	ctx := context.Background()
	s := fakes.NewStore()
	v1 := contract.SecretVersion{Version: 1, Envelope: contract.Envelope{Ciphertext: []byte("one")}}
	// CurrentVersion deliberately wrong: the store owns the counter.
	if err := s.CreateSecret(ctx, contract.Secret{ID: "s1", Path: "a/b", CurrentVersion: 0}, v1); err != nil {
		t.Fatal(err)
	}
	if sec, _ := s.GetSecret(ctx, "s1"); sec.CurrentVersion != 1 {
		t.Fatalf("CurrentVersion = %d, want 1", sec.CurrentVersion)
	}
	dup := contract.SecretVersion{SecretID: "s1", Version: 1, Envelope: contract.Envelope{Ciphertext: []byte("evil")}}
	if err := s.AddSecretVersion(ctx, dup); !errors.Is(err, contract.ErrConflict) {
		t.Fatalf("re-adding v1: %v", err)
	}
	got, _ := s.GetSecretVersion(ctx, "s1", 1)
	if string(got.Envelope.Ciphertext) != "one" {
		t.Fatalf("v1 was overwritten: %q", got.Envelope.Ciphertext)
	}
	v2 := contract.SecretVersion{SecretID: "s1", Version: 2, Envelope: contract.Envelope{Ciphertext: []byte("two")}}
	if err := s.AddSecretVersion(ctx, v2); err != nil {
		t.Fatal(err)
	}
}

func TestStoreDoesNotAliasCallerOrReturnedMemory(t *testing.T) {
	ctx := context.Background()
	s := fakes.NewStore()
	tags := []string{"tag:agent"}
	if err := s.CreateAgent(ctx, contract.Agent{ID: "a1", Fingerprint: "fp", Tags: tags}); err != nil {
		t.Fatal(err)
	}
	tags[0] = "tag:admin" // mutate the input after the call
	a, _ := s.GetAgent(ctx, "a1")
	if a.Tags[0] != "tag:agent" {
		t.Fatalf("store kept caller's slice: %v", a.Tags)
	}
	a.Tags[0] = "tag:admin" // mutate the output
	if b, _ := s.GetAgent(ctx, "a1"); b.Tags[0] != "tag:agent" {
		t.Fatalf("store handed out internal slice: %v", b.Tags)
	}

	sec := contract.Secret{ID: "s1", Path: "p", Metadata: map[string]any{"k": []any{"v"}}}
	ver := contract.SecretVersion{Version: 1, Envelope: contract.Envelope{Ciphertext: []byte("ct")}}
	if err := s.CreateSecret(ctx, sec, ver); err != nil {
		t.Fatal(err)
	}
	ver.Envelope.Ciphertext[0] = 'X'
	sec.Metadata["k"].([]any)[0] = "evil"
	gs, _ := s.GetSecret(ctx, "s1")
	gv, _ := s.GetSecretVersion(ctx, "s1", 1)
	if string(gv.Envelope.Ciphertext) != "ct" || gs.Metadata["k"].([]any)[0] != "v" {
		t.Fatalf("aliasing: %q %v", gv.Envelope.Ciphertext, gs.Metadata)
	}
	gv.Envelope.Ciphertext[0] = 'Y'
	if g2, _ := s.GetSecretVersion(ctx, "s1", 1); string(g2.Envelope.Ciphertext) != "ct" {
		t.Fatal("returned envelope aliases stored one")
	}

	// audit event Meta
	ev := contract.Event{Seq: 1, Meta: map[string]any{"a": "b"}}
	if err := s.AppendAuditEvent(ctx, ev); err != nil {
		t.Fatal(err)
	}
	ev.Meta["a"] = "mutated"
	if got, _ := s.LastAuditEvent(ctx); got.Meta["a"] != "b" {
		t.Fatal("event meta aliased")
	}
}

func TestStoreTxRollbackUndoesNestedMutations(t *testing.T) {
	ctx := context.Background()
	s := fakes.NewStore()
	_ = s.CreateAgent(ctx, contract.Agent{ID: "a1", Fingerprint: "fp", Tags: []string{"tag:agent"}})
	_ = s.Tx(ctx, func(tx contract.Store) error {
		if err := tx.UpdateAgentStatus(ctx, "a1", contract.AgentRevoked, "op"); err != nil {
			return err
		}
		return contract.ErrConflict
	})
	if a, _ := s.GetAgent(ctx, "a1"); a.Status == contract.AgentRevoked {
		t.Fatal("rollback did not restore status")
	}
}

func TestPendingApprovalHasOneWireShape(t *testing.T) {
	p := contract.NewProblem(contract.CodePendingApproval, "")
	p.ApprovalID, p.PollAfterS = "apr_1", 3
	rec := httptest.NewRecorder()
	contract.WriteProblem(rec, p)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status %d", rec.Code)
	}
	want := `{"status":"pending_approval","approval_id":"apr_1","poll_after_s":3}` + "\n"
	if rec.Body.String() != want {
		t.Fatalf("body %q, want %q", rec.Body.String(), want)
	}
	if rec.Header().Get("Retry-After") != "3" {
		t.Fatalf("Retry-After %q", rec.Header().Get("Retry-After"))
	}
}

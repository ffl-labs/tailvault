// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// newTwinSplitEnv puts b and r on profile twin, both enrollment-origin.
func newTwinSplitEnv(t *testing.T) *accessEnv {
	t.Helper()
	e := newSameAsEnv(t)
	for _, id := range []string{e.b.id, e.r.id} {
		if _, err := e.rawDB().Exec(`UPDATE agents SET origin = 'enrollment' WHERE id = ?`, id); err != nil {
			t.Fatal(err)
		}
	}
	e.moveAgent(e.b.id, "twin")
	e.moveAgent(e.r.id, "twin")
	e.idr.Set(netip.MustParseAddr(nodeOther), contract.Caller{NodeID: "nB", NodeName: "builder-2", Tags: []string{contract.DefaultTagEnroll}, Caps: enrollGrantCaps()})
	e.idr.Set(netip.MustParseAddr(nodeReveal), contract.Caller{NodeID: "nR", NodeName: "revealer-1", Tags: []string{contract.DefaultTagEnroll}, Caps: enrollGrantCaps()})
	return e
}

// A pending agent write keeps writer_profile = the old name, so deciding it after the
// move would hand the value to the agents left behind and a 404 to its writer. The
// split is refused while the agent has one, and nothing changes.
func TestSplitProfileRefusedWhilePendingWrite(t *testing.T) {
	e := newTwinSplitEnv(t)
	rec := e.b.do("POST", "/v1/agent/secrets", map[string]any{"path": "agents/twin/pend", "kind": "api_key", "value": "PEND-CANARY", "reason": "x"})
	if rec.Code != 202 {
		t.Fatalf("pending create: %d %s", rec.Code, rec.Body)
	}
	appr := decode[struct {
		ApprovalID string `json:"approval_id"`
	}](t, rec).ApprovalID

	in := splitIntent(e.b.id, "solo")
	before := e.state()
	wantCode(t, e.previewRec(in), contract.CodeConflict)
	wantCode(t, e.applyRec("op-fresh", in, "0000000000000000000000000000000000000000000000000000000000000000"), contract.CodeConflict)
	e.mustNotChange(before, "a split with a pending write")
	if e.agentProfile(e.b.id) != "twin" || e.profileRows("solo") != 0 || len(e.auditEvents("agent.profile.change")) != 0 {
		t.Fatal("a refused split changed state")
	}

	// once the write is decided it is committed history: the split stays refused, now
	// because the version is released only to the profile that wrote it
	if rec := e.do("POST", "/v1/approvals/"+appr+"/decide", jsonBody(contract.ApprovalDecision{Verdict: contract.VerdictApprove, Scope: contract.Scope{Mode: contract.ScopeOnce}}), asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	wantCode(t, e.previewRec(in), contract.CodeConflict)
}

// A window approval is keyed by "<profile>/…" (Approval.RuleID), so one granted
// before the split does not carry over: the moved agent asks again.
func TestSplitProfileWindowApprovalDoesNotCarryOver(t *testing.T) {
	e := newTwinSplitEnv(t)
	req := contract.SecretEnvRequest{Reason: "window", Items: []contract.SecretEnvItem{{Path: "shared/prod/dns/TOKEN", Env: "K"}}}
	rec := e.b.do("POST", "/v1/agent/secret-env", req)
	if rec.Code != 202 {
		t.Fatalf("ask-tier use: %d %s", rec.Code, rec.Body)
	}
	appr := decode[struct {
		ApprovalID string `json:"approval_id"`
	}](t, rec).ApprovalID
	if appr == "" {
		t.Fatalf("no approval id: %s", rec.Body)
	}
	if rec := e.do("POST", "/v1/approvals/"+appr+"/decide", jsonBody(contract.ApprovalDecision{Verdict: contract.VerdictApprove, Scope: contract.Scope{Mode: contract.ScopeWindow, Duration: contract.Duration(time.Hour)}}), asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if rec := e.b.do("POST", "/v1/agent/secret-env", req); rec.Code != 200 {
		t.Fatalf("inside the window: %d %s", rec.Code, rec.Body)
	}

	in := splitIntent(e.b.id, "solo")
	plan := e.plan(in)
	if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("split: %d %s", rec.Code, rec.Body)
	}
	if rec := e.b.do("POST", "/v1/agent/secret-env", req); rec.Code != 202 {
		t.Fatalf("after the split the window approval must not match (fail closed): %d %s", rec.Code, rec.Body)
	}
}

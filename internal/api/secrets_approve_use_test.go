// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// withUseRule rewrites the builder's use rule (MIG-4 tests).
func (e *senv) withUseRule(t *testing.T, rule string) int {
	t.Helper()
	p := strings.Replace(secretsPolicy(spo{}), `use: { paths: ["agents/builder/**"] }`, `use: { `+rule+` }`, 1)
	return e.putPolicy(strings.NewReader(p)).Code
}

// MIG-4: approve_operator_paths releases an operator secret only after an
// operator approves that exact use; the pending answer carries no value.
func TestUseApproveOperatorPaths(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	if code := e.withUseRule(t, `paths: ["agents/builder/**"], approve_operator_paths: ["smtp/pass"]`); code != 200 {
		t.Fatalf("apply: %d", code)
	}
	if code := e.withUseRule(t, `paths: ["agents/builder/**"], approve_operator_paths: ["smtp/**"]`); code < 400 {
		t.Fatalf("approve_operator_paths with ** accepted: %d", code)
	}
	if code := e.withUseRule(t, `paths: ["agents/builder/**"], approve_operator_paths: ["smtp/pass"]`); code != 200 {
		t.Fatalf("apply: %d", code)
	}
	use := func(reason string) (int, string) {
		rec := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "smtp/pass", Env: "OPK"}}, Reason: reason})
		return rec.Code, rec.Body.String()
	}

	// No reason: refused, nothing requested.
	if code, body := use(""); code != 400 || strings.Contains(body, secretSMTP) {
		t.Fatalf("no reason: %d %s", code, body)
	}
	// First call: 202 pending_approval, no value.
	code, body := use("ad-hoc smtp check")
	if code != 202 || strings.Contains(body, secretSMTP) {
		t.Fatalf("pending: %d %s", code, body)
	}
	var pend contract.PendingApproval
	if err := json.Unmarshal([]byte(body), &pend); err != nil || pend.Status != "pending_approval" || pend.ApprovalID == "" {
		t.Fatalf("pending body: %s", body)
	}
	// Same request again: same approval (no inbox spam), still no value.
	if code, body := use("ad-hoc smtp check"); code != 202 || !strings.Contains(body, pend.ApprovalID) {
		t.Fatalf("second pending: %d %s", code, body)
	}
	// The inbox card names the path and never the value.
	ap := decode[contract.Approval](t, e.do("GET", "/v1/approvals/"+pend.ApprovalID, nil, asOp("op-fresh")))
	if ap.Action.SecretOp != "use" || ap.Action.SecretPath != "smtp/pass" || strings.Contains(ap.Action.BodyPreview, secretSMTP) {
		t.Fatalf("approval action: %+v", ap.Action)
	}
	// list shows it as usable-with-approval, still no value.
	var list []contract.AgentSecret
	_ = json.Unmarshal(e.a.do("GET", "/v1/agent/secrets", nil).Body.Bytes(), &list)
	found := false
	for _, s := range list {
		if s.Path == "smtp/pass" {
			found = s.CanUse && s.UseNeedsApproval
		}
	}
	if !found {
		t.Errorf("smtp/pass not listed as can_use + use_needs_approval: %+v", list)
	}
	// Still pending: still refused.
	if code, body := use("ad-hoc smtp check"); code != 202 || strings.Contains(body, secretSMTP) {
		t.Fatalf("pending again: %d %s", code, body)
	}
	if e.decide(pend.ApprovalID, "approve") != 204 {
		t.Fatal("operator approve failed")
	}
	// Approved: released once.
	code, body = use("ad-hoc smtp check")
	var sr contract.SecretEnvResponse
	if code != 200 || json.Unmarshal([]byte(body), &sr) != nil || sr.Material.Env["OPK"] != secretSMTP {
		t.Fatalf("approved use: %d", code)
	}
	// Spent: the next use asks again.
	if code, body := use("ad-hoc smtp check"); code != 202 || strings.Contains(body, secretSMTP) {
		t.Fatalf("approval was reusable: %d %s", code, body)
	}

	// A denied approval never releases.
	code, body = use("another look")
	_ = body
	var p2 contract.PendingApproval
	_ = json.Unmarshal([]byte(body), &p2)
	if code != 202 || e.decide(p2.ApprovalID, "deny") != 204 {
		t.Fatalf("deny setup: %d %s", code, body)
	}
	if code, body := use("another look"); code == 200 || strings.Contains(body, secretSMTP) {
		t.Fatalf("denied approval released the value: %d %s", code, body)
	}

	// Audit: pending and allow events, the allow names the approval, no value anywhere.
	evs, _ := e.audit.Read(context.Background(), 0, 1000)
	var pending, allowed int
	for _, ev := range evs {
		b, _ := json.Marshal(ev)
		if strings.Contains(string(b), secretSMTP) {
			t.Errorf("audit event contains the value: %s", b)
		}
		if ev.Action == "secret.use" && ev.Decision == "needs_approval" {
			pending++
		}
		if ev.Action == "secret.use" && ev.Decision == "allow" {
			allowed++
			if ev.Meta["approval_id"] != pend.ApprovalID {
				t.Errorf("allow event does not name the approval: %s", b)
			}
		}
	}
	if pending == 0 || allowed != 1 {
		t.Errorf("audit: %d pending, %d allow events", pending, allowed)
	}
	if strings.Contains(e.log.String(), secretSMTP) {
		t.Error("server log contains the value")
	}
}

// An approval is bound to the exact paths: an approval for one secret never
// releases another, and a path in both lists still needs approval.
func TestUseApproveWinsAndIsBound(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	for _, p := range []string{"smtp/other", "smtp/pass2"} {
		if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": p, "kind": "api_key", "value": "other-value-xyz"}), asOp("op-fresh")); rec.Code != 201 {
			t.Fatal(rec.Body)
		}
	}
	if code := e.withUseRule(t, `paths: ["agents/builder/**"], operator_paths: ["smtp/other", "smtp/pass"], approve_operator_paths: ["smtp/pass", "smtp/pass2"]`); code != 200 {
		t.Fatalf("apply: %d", code)
	}
	use := func(path string) (int, string) {
		rec := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: path, Env: "X"}}, Reason: "t"})
		return rec.Code, rec.Body.String()
	}
	// smtp/other is plain operator_paths: released at once.
	if code, _ := use("smtp/other"); code != 200 {
		t.Fatalf("operator_paths release: %d", code)
	}
	// smtp/pass is in both lists: approval wins.
	code, body := use("smtp/pass")
	if code != 202 || strings.Contains(body, secretSMTP) {
		t.Fatalf("both lists: %d %s", code, body)
	}
	var pend contract.PendingApproval
	_ = json.Unmarshal([]byte(body), &pend)
	if e.decide(pend.ApprovalID, "approve") != 204 {
		t.Fatal("approve")
	}
	// A different set (adds smtp/pass2) is not covered by the approval.
	rec := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "smtp/pass", Env: "A"}, {Path: "smtp/pass2", Env: "B"}}, Reason: "t"})
	if rec.Code != 202 || strings.Contains(rec.Body.String(), pend.ApprovalID) || strings.Contains(rec.Body.String(), secretSMTP) {
		t.Fatalf("approval covered a wider set: %d %s", rec.Code, rec.Body)
	}
	// The exact approved set (plus an unrestricted secret) is released.
	rec = e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "smtp/pass", Env: "A"}, {Path: "smtp/other", Env: "B"}}, Reason: "t"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), secretSMTP) {
		t.Fatalf("approved set: %d", rec.Code)
	}
}

// An approval is bound to the secret version: if the operator rotates the
// secret after approving, the approval no longer covers the new value.
func TestUseApprovalBoundToVersion(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	if code := e.withUseRule(t, `paths: ["agents/builder/**"], approve_operator_paths: ["smtp/pass"]`); code != 200 {
		t.Fatalf("apply: %d", code)
	}
	use := func() (int, string) {
		rec := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "smtp/pass", Env: "OPK"}}, Reason: "ver bind"})
		return rec.Code, rec.Body.String()
	}
	code, body := use()
	var pend contract.PendingApproval
	if code != 202 || json.Unmarshal([]byte(body), &pend) != nil || pend.ApprovalID == "" {
		t.Fatalf("pending: %d %s", code, body)
	}
	if e.decide(pend.ApprovalID, "approve") != 204 {
		t.Fatal("approve")
	}
	// The operator rotates before the agent uses the approval.
	sec := mustSecret(t, e, "smtp/pass")
	const rotated = "rotated-after-approval-v2"
	if rec := e.do("POST", "/v1/secrets/"+sec.ID+"/versions", jsonBody(map[string]any{"value": rotated}), asOp("op-fresh")); rec.Code != 200 {
		t.Fatalf("rotate: %d %s", rec.Code, rec.Body)
	}
	code, body = use()
	if code != 202 || strings.Contains(body, rotated) || strings.Contains(body, secretSMTP) {
		t.Fatalf("approval survived a rotation: %d %s", code, body)
	}
	var p2 contract.PendingApproval
	if json.Unmarshal([]byte(body), &p2) != nil || p2.ApprovalID == "" || p2.ApprovalID == pend.ApprovalID {
		t.Fatalf("want a new approval id, got %s", body)
	}
	if e.decide(p2.ApprovalID, "approve") != 204 {
		t.Fatal("approve 2")
	}
	if code, body := use(); code != 200 || !strings.Contains(body, rotated) {
		t.Fatalf("after re-approval: %d", code)
	}
}

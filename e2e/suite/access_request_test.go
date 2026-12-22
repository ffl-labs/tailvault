// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package suite

// Agent-requested access, end to end (card C11; design docs/design/policy-ux.md §8). The real
// `tailvault access request` and `tailvault run --secret` run on an agent host against the real
// server; the test plays the operator through the routes the console uses (list, plan, approve
// with a step-up, reject). The browser half (the inbox card with a real passkey ceremony) is
// ui/e2e-journey/access-request-journey.spec.ts.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
)

const (
	reqSecretPath   = "shared/prod/example/TOKEN"
	reqSecretOther  = "shared/prod/example/OTHER"
	reqSecretCanary = "tvcanary_access_request_TOKEN_77aa31c0de"
)

func (ee *enrollEnv) accessRequests(status string) []api.AccessRequestAdminView {
	ee.t.Helper()
	rec := ee.opAs("op-fresh", "GET", "/v1/access/requests?status="+status, nil)
	if rec.Code != 200 {
		ee.t.Fatalf("list access requests: %d %s", rec.Code, rec.Body)
	}
	return decodeJSON[[]api.AccessRequestAdminView](ee.t, rec)
}

// pendingRequests waits until n requests are pending (the agent's --wait runs concurrently).
func (ee *enrollEnv) pendingRequests(n int) []api.AccessRequestAdminView {
	ee.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if v := ee.accessRequests("pending"); len(v) == n {
			return v
		}
		if time.Now().After(deadline) {
			ee.t.Fatalf("timed out waiting for %d pending access request(s)", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (ee *enrollEnv) requestPlan(id, tier string) api.AccessRequestPlan {
	ee.t.Helper()
	rec := ee.opAs("op-fresh", "GET", "/v1/access/requests/"+id+"/plan?tier="+tier, nil)
	if rec.Code != 200 {
		ee.t.Fatalf("plan: %d %s", rec.Code, rec.Body)
	}
	return decodeJSON[api.AccessRequestPlan](ee.t, rec)
}

type accessRun struct {
	out, err string
	code     int
}

// accessAsync runs `tailvault access request ... --wait` on h and returns its result channel.
func (h *enHost) accessAsync(args ...string) <-chan accessRun {
	ch := make(chan accessRun, 1)
	go func() {
		o, e, c := h.run(cli.RunAccessRequest, args...)
		ch <- accessRun{o, e, c}
	}()
	return ch
}

func awaitAccess(t *testing.T, ch <-chan accessRun) accessRun {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(45 * time.Second):
		t.Fatal("access request --wait did not finish")
		return accessRun{}
	}
}

// accessEnv: a vault with the hermes profile (it may use api/key and nothing under shared/),
// an approved legacy agent on it, and an operator secret the agent has no access to.
func newAccessRequestEnv(t *testing.T) (*enrollEnv, *enHost) {
	t.Helper()
	ee := newEnrollEnv(t)
	if rec := ee.op("POST", "/v1/secrets", mustJSON(map[string]any{"path": reqSecretPath, "kind": "api_key", "value": reqSecretCanary})); rec.Code != 201 {
		t.Fatalf("seed %s: %d %s", reqSecretPath, rec.Code, rec.Body)
	}
	if rec := ee.op("POST", "/v1/secrets", mustJSON(map[string]any{"path": reqSecretOther, "kind": "api_key", "value": reqSecretCanary})); rec.Code != 201 {
		t.Fatalf("seed %s: %d %s", reqSecretOther, rec.Code, rec.Body)
	}
	h := ee.newEnrollHost(enNodeLegacy)
	if _, errs, code := h.run(cli.RunEnroll, "--profile", "hermes", "--url", ee.url, "--name", "e2e-requester"); code != 0 {
		t.Fatalf("legacy enroll: exit %d %s", code, errs)
	}
	ee.approveAgents()
	return ee, h
}

func (h *enHost) runSecret(path, marker string) (string, string, int) {
	h.t.Helper()
	return h.run(cli.RunRun, "--secret", path, "--reason", "e2e use of the requested secret", "--", "sh", "-c", "touch "+marker)
}

// Agent files a request, the operator approves it as "ask", the agent uses the secret and gets pending_approval.
func TestAccessRequestE2EApproveAsAsk(t *testing.T) {
	ee, h := newAccessRequestEnv(t)
	marker := filepath.Join(t.TempDir(), "ran")

	// 1. Refused: the agent has no access to the path. This is where it must request instead of stopping.
	_, errs, code := h.runSecret(reqSecretPath, marker)
	if code != 17 {
		t.Fatalf("before the request: exit %d, want 17 path_not_allowed\n%s", code, errs)
	}
	policyBefore, _ := ee.policy()

	// 2. The agent files the request and waits. The reason is hostile text on purpose.
	reason := `need <img src=x onerror=alert(1)> **bold** to refresh the demo token`
	res := h.accessAsync(reqSecretPath, "--reason", reason, "--wait")

	// 3. The operator sees exactly one request: the agent's words verbatim, the exact path, the ask plan.
	v := ee.pendingRequests(1)[0]
	if v.Reason != reason || v.Agent.Profile != "hermes" || v.Agent.Name != "e2e-requester" || len(v.Paths) != 1 || v.Paths[0].Path != reqSecretPath {
		t.Fatalf("operator view: %+v", v)
	}
	if v.Plan == nil || v.Plan.Tier != "ask" || !v.Plan.Approvable || len(v.Plan.GrantPaths) != 1 || v.Plan.GrantPaths[0] != reqSecretPath {
		t.Fatalf("default plan is not an approvable ask plan: %+v", v.Plan)
	}
	if after, _ := ee.policy(); after != policyBefore {
		t.Fatal("filing a request changed the policy")
	}
	if _, errs, code := h.runSecret(reqSecretPath, marker); code != 17 {
		t.Fatalf("a pending request granted access: exit %d %s", code, errs)
	}

	// 4. One passkey approves it as ask. A stale session (no fresh step-up) cannot.
	plan := ee.requestPlan(v.ID, "ask")
	body := mustJSON(api.AccessRequestApproval{Tier: "ask", PlanDigest: plan.PlanDigest, PolicyVersion: plan.PolicyVersion, PolicySHA256: plan.PolicySHA256})
	if rec := ee.opAs("op-stale", "POST", "/v1/access/requests/"+v.ID+"/approve", body); rec.Code != 401 || !strings.Contains(rec.Body.String(), string(contract.CodeStepUpRequired)) {
		t.Fatalf("approve without a fresh step-up: %d %s", rec.Code, rec.Body)
	}
	rec := ee.opAs("op-fresh", "POST", "/v1/access/requests/"+v.ID+"/approve", body)
	if rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if got := decodeJSON[api.AccessRequestAdminView](t, rec); got.Status != "approved" || got.Tier != "ask" || len(got.Granted) != 1 {
		t.Fatalf("approved view: %+v", got)
	}

	// 5. --wait returns 0 and says approved.
	r := awaitAccess(t, res)
	if r.code != 0 || !strings.Contains(r.out, "approved") || !strings.Contains(r.out, v.ID) {
		t.Fatalf("access request --wait: exit %d\n%s\n%s", r.code, r.out, r.err)
	}

	// 6. The agent uses the secret and the tier is "ask": pending_approval (19), the child does not run.
	out, errs, code := h.runSecret(reqSecretPath, marker)
	if code != 19 {
		t.Fatalf("after approval as ask: exit %d, want 19 pending_approval\n%s\n%s", code, out, errs)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the child ran although the use awaits an approval")
	}
	if n := len(decodeJSON[[]contract.Approval](t, ee.opAs("op-fresh", "GET", "/v1/approvals?status=pending", nil))); n != 1 {
		t.Fatalf("%d pending approvals, want the one use", n)
	}
	// Only that path moved: the other secret is still refused.
	if _, _, code := h.runSecret(reqSecretOther, marker); code != 17 {
		t.Fatalf("an unrequested path became usable: exit %d", code)
	}
	after, _ := ee.policy()
	if !strings.Contains(after, reqSecretPath) || strings.Contains(after, reqSecretOther) || strings.Contains(after, "shared/prod/example/*") {
		t.Fatalf("policy after approval is not the literal grant:\n%s", after)
	}

	ee.wantAudit("access.request.create:pending", "access.request.approve:allow", "policy.apply:allow")
	ee.noSecretsAnywhere([]*enHost{h}, reqSecretCanary)
}

// Deny: the agent is told no, policy is untouched, and the path stays refused.
func TestAccessRequestE2EDeny(t *testing.T) {
	ee, h := newAccessRequestEnv(t)
	marker := filepath.Join(t.TempDir(), "ran")
	policyBefore, _ := ee.policy()

	res := h.accessAsync(reqSecretOther, "--reason", "please let me read the other token", "--wait")
	v := ee.pendingRequests(1)[0]
	rec := ee.opAs("op-fresh", "POST", "/v1/access/requests/"+v.ID+"/reject", mustJSON(map[string]string{"reason": "not for this agent"}))
	if rec.Code != 200 {
		t.Fatalf("reject: %d %s", rec.Code, rec.Body)
	}
	r := awaitAccess(t, res)
	if r.code != contract.CodeApprovalDenied.ExitCode() || !strings.Contains(r.err, "rejected") {
		t.Fatalf("access request --wait after a deny: exit %d\n%s\n%s", r.code, r.out, r.err)
	}
	if strings.Contains(r.out+r.err, "not for this agent") {
		t.Error("the operator's private note reached the agent")
	}
	if after, _ := ee.policy(); after != policyBefore {
		t.Fatal("a rejected request changed the policy")
	}
	if _, _, code := h.runSecret(reqSecretOther, marker); code != 17 {
		t.Fatalf("a rejected request granted access: exit %d", code)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the child ran")
	}
	// Approving a decided request is a conflict, never an apply.
	body := mustJSON(api.AccessRequestApproval{Tier: "ask", PlanDigest: strings.Repeat("0", 64), PolicyVersion: 1, PolicySHA256: "x"})
	if rec := ee.opAs("op-fresh", "POST", "/v1/access/requests/"+v.ID+"/approve", body); rec.Code != 409 {
		t.Fatalf("approving a rejected request: %d %s", rec.Code, rec.Body)
	}
	if after, _ := ee.policy(); after != policyBefore {
		t.Fatal("approving a rejected request changed the policy")
	}
	ee.wantAudit("access.request.create:pending", "access.request.reject:deny")
	ee.noSecretsAnywhere([]*enHost{h}, reqSecretCanary)
}

// Without --wait the command returns at once with the id and the sentence for the operator, and the same
// request filed twice is one request.
func TestAccessRequestE2EPrintsIdAndSentence(t *testing.T) {
	ee, h := newAccessRequestEnv(t)
	h.json = true
	out, errs, code := h.run(cli.RunAccessRequest, reqSecretPath, "--reason", "refresh the demo token")
	if code != 0 {
		t.Fatalf("exit %d %s", code, errs)
	}
	var res cli.AccessRequestResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || !regexp.MustCompile(`^acr_\w+$`).MatchString(res.ID) || res.Status != "pending" {
		t.Fatalf("result %q: %v", out, err)
	}
	if !strings.Contains(res.TellOperator, res.ID) || !strings.Contains(res.TellOperator, "Approvals") || !strings.Contains(res.TellOperator, reqSecretPath) {
		t.Errorf("sentence: %q", res.TellOperator)
	}
	out2, _, code := h.run(cli.RunAccessRequest, reqSecretPath, "--reason", "refresh the demo token")
	var again cli.AccessRequestResult
	if code != 0 || json.Unmarshal([]byte(out2), &again) != nil || again.ID != res.ID {
		t.Fatalf("identical re-request: exit %d %q (want the same id %s)", code, out2, res.ID)
	}
	if n := len(ee.accessRequests("pending")); n != 1 {
		t.Fatalf("%d pending requests, want 1", n)
	}
	// A glob never leaves the host; a malformed path is invalid_request (25).
	if _, _, code := h.run(cli.RunAccessRequest, "shared/prod/*", "--reason", "refresh the demo token"); code != cli.ExitUsage {
		t.Errorf("glob: exit %d, want %d", code, cli.ExitUsage)
	}
	if _, _, code := h.run(cli.RunAccessRequest, "Bad Path/x", "--reason", "refresh the demo token"); code != contract.CodeInvalidRequest.ExitCode() {
		t.Errorf("malformed path: exit %d, want 25", code)
	}
}

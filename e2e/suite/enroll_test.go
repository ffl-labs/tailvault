// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package suite

// One-step agent enrollment, end to end (design:
// docs/design/agent-enrollment-one-request.md). The real `tailvault enroll <url>` runs on a
// clean host against the real server; the test plays the operator through the same HTTP
// routes the console uses (list, plan preview, approve with a step-up, reject). The browser half,
// a real WebAuthn passkey ceremony on the approval card, is ui/e2e-journey/enrollment-journey.spec.ts.
//
// The test names map to the acceptance list in docs/design/agent-enrollment-one-request.md §13.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// The agent-facing messages, spelled out here on purpose (ADR §8): a wording change in
// internal/contract must be a deliberate edit of this test too.
const (
	msgNotGranted   = "This node has no Tailvault grant. Tell the operator in one sentence that this node was refused, then stop. Do not edit the tailnet policy or try other nodes."
	msgNotAgentNode = "This node is not a tagged agent node. Run `tailvault enroll <vault-url>` on the host that will run the agent; it creates its own agent node. Do not tag this machine, edit the tailnet policy, or ask for an auth key."
	msgProfile      = "No such profile or template. Retry with `--template builder-namespace-only`, `--template hermes-like`, `--template ci`, or `--same-as <profile name the operator gave you>`. Do not write policy YAML."
	msgJoinNA       = "This vault is not set up to create agent nodes for untagged hosts. Tell the operator that and stop. Do not mint auth keys or run `tailscale up` yourself."
)

func msgRejected(id string) string {
	return "The operator rejected request " + id + ". Report that to the operator and stop. Do not file another request or work around it."
}

func msgExpired(id, url string) string {
	return "Request " + id + " expired before it was approved. Run `tailvault enroll " + url + "` again to file a new request. Do not ask the operator for anything else."
}

// nothingElseEverTold: whatever an agent is told must never push it into editing YAML, the ACL
// or minting keys. Messages may name these only as things NOT to do.
var forbiddenAdvice = regexp.MustCompile(`(?i)advertise-tags|tailscale\s+(up|set|login)\b|tskey-|--auth-?key|edit the (yaml|acl)|create an auth`)

func (ee *enrollEnv) noSecretsAnywhere(hosts []*enHost, extraNeedles ...string) {
	ee.t.Helper()
	needles := append([]string{e2eJoinKey, secretAPI, secretSMTP, secretDB}, extraNeedles...)
	hay := map[string]string{"server logs": ee.logs.String(), "audit chain": ee.auditJSON()}
	for i, h := range hosts {
		hay["CLI output of host "+string(rune('A'+i))] = h.printed()
		var spawn strings.Builder
		for _, s := range h.d.Spawns {
			spawn.WriteString(strings.Join(s.Args, " ") + " " + strings.Join(s.Env, " ") + "\n")
		}
		hay["daemon argv/env of host "+string(rune('A'+i))] = spawn.String()
		// Files: the join key never touches disk; the private key only its own 0600 file.
		hay["state dir of host "+string(rune('A'+i))] = treeText(h.state)
		if k := h.agentKey(); k != "" {
			for name, text := range map[string]string{"stdout/stderr": h.printed(), "server logs": ee.logs.String(), "audit": ee.auditJSON(), "state dir": treeText(h.state)} {
				if strings.Contains(text, k) {
					ee.t.Errorf("host %c's agent private key appears in %s", 'A'+i, name)
				}
			}
			for _, f := range []string{"agent.json", "config.json"} {
				if b, err := os.ReadFile(filepath.Join(h.cfgDir, f)); err == nil && strings.Contains(string(b), k) {
					ee.t.Errorf("host %c's agent private key is in %s", 'A'+i, f)
				}
			}
		}
	}
	for where, text := range hay {
		for _, n := range needles {
			for _, v := range variants(n) {
				if strings.Contains(text, v) {
					ee.t.Errorf("secret %q... (as %q) appears in %s", n[:8], v[:min(len(v), 12)], where)
				}
			}
		}
	}
}

func transcript(t *testing.T, out string, res ...string) {
	t.Helper()
	for _, re := range res {
		if !regexp.MustCompile(re).MatchString(out) {
			t.Errorf("stdout lacks %s\n%s", re, out)
		}
	}
}

// 1. Happy path from a clean host (path B: an untagged, operator-owned machine; the CLI creates
// its own private, shielded agent node). One pending request, one passkey-gated approval,
// then the agent can use an allowed secret and is denied a disallowed one.
func TestEnrollE2EHappyPathCleanHost(t *testing.T) {
	ee := newEnrollEnv(t)
	h := ee.newEnrollHost(enNodeLaptop)
	before, _ := ee.policy()

	res := h.enrollAsync("--same-as", "hermes", "--name", "e2e-devbox", "--reason", "Build and review PRs for acme")

	// The operator sees exactly one pending request and everything the card needs.
	views := ee.pending(1)
	v := views[0]
	if v.Status != contract.EnrollPending || v.Path != "private_node" || v.Requester.Login != enOperatorMail || v.Requester.NodeName != "owner-laptop" ||
		v.Declared.Name != "e2e-devbox" || v.Declared.Reason != "Build and review PRs for acme" || v.Access.Kind != contract.AccessSameAs || v.Access.Name != "hermes" || v.Fingerprint == "" {
		t.Fatalf("console view: %+v", v)
	}
	if v.Plan == nil || v.Plan.Action != contract.ActionAttachProfile || v.Plan.Profile != "hermes" || len(v.Plan.Summary) == 0 {
		t.Fatalf("plan: %+v", v.Plan)
	}
	// The one operator action is a passkey-gated approval: without a fresh assertion nothing happens.
	plan := ee.preview(v.ID, "")
	if plan.PlanDigest != v.Plan.PlanDigest {
		t.Fatal("list and preview disagree on the plan digest")
	}
	p := wantCode(t, ee.approve("op-stale", v.ID, plan), contract.CodeStepUpRequired)
	if p.Detail == "" {
		t.Fatal("step_up_required without a message")
	}
	if got := ee.pending(1); got[0].ID != v.ID || got[0].Status != contract.EnrollPending {
		t.Fatalf("a refused approval changed the request: %+v", got)
	}
	if rec := ee.approve("op-fresh", v.ID, plan); rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}

	r := h.await(res)
	if r.code != 0 {
		t.Fatalf("enroll exited %d\nstdout:\n%s\nstderr:\n%s", r.code, r.out, r.err)
	}
	transcript(t, r.out,
		`(?m)^✓ key ready at .*agent\.key \(0600\)$`,
		`(?m)^  fingerprint  `+regexp.QuoteMeta(v.Fingerprint)+`$`,
		`(?m)^✓ request `+v.ID+` filed, expires \d\d:\d\d:\d\d$`,
		`(?m)^  Ask the operator to approve request `+v.ID+` in the Tailvault console; do not ask them to edit YAML\.$`,
		`(?m)^… waiting for approval`,
		`(?m)^✓ approved$`,
		`(?m)^✓ starting private tailscaled \(.*/ts, shields up, no local listeners\); system tailscaled untouched$`,
		`(?m)^✓ joined tailnet as tailvault-e2e-devbox \(tag:tailvault-agent\)$`,
		`(?m)^✓ bound agent agt_\w+ to profile hermes$`,
		`(?m)^enrolled\. try: tailvault whoami$`)

	// What the host did: one request, one claim, one daemon, key over LocalAPI only, shields first.
	if ee.broker.Claims() != 1 || h.d.SpawnCount() != 1 || len(h.d.StartKeys) != 1 || h.d.StartKeys[0] != e2eJoinKey {
		t.Fatalf("claims=%d spawns=%d keys=%v", ee.broker.Claims(), h.d.SpawnCount(), h.d.StartKeys)
	}
	if sh, st := h.d.CallIndex("EditPrefs:shields=true"), h.d.CallIndex("Start"); sh < 0 || sh > st {
		t.Errorf("shields must be raised before Start (shields at %d, start at %d)", sh, st)
	}
	for _, s := range h.d.Spawns {
		if a := strings.Join(s.Args, " "); strings.Contains(a, "socks") || strings.Contains(a, "proxy") || strings.Contains(a, "authkey") {
			t.Errorf("daemon argv: %s", a)
		}
		for _, kv := range s.Env {
			if !strings.HasPrefix(kv, "HOME=") && !strings.HasPrefix(kv, "PATH=") {
				t.Errorf("daemon env carries %q", kv)
			}
		}
	}
	if st := h.agentState(); st.Transport != "private" || st.Phase != "enrolled" || st.RequestID != v.ID {
		t.Errorf("agent.json: %+v", st)
	}
	if ents, _ := os.ReadDir(filepath.Join(h.state, "enroll")); len(ents) != 0 {
		t.Errorf("join identity left on disk after the claim: %v", ents)
	}

	// The approval attached the existing profile: policy untouched. The new agent is an
	// enrollment-origin agent bound to the private node, approved by the operator.
	if after, _ := ee.policy(); after != before {
		t.Error("attaching an existing profile changed the policy document")
	}
	var found bool
	for _, a := range decodeJSON[[]contract.Agent](t, ee.opAs("op-fresh", "GET", "/v1/agents", nil)) {
		if a.Fingerprint == v.Fingerprint {
			found = true
			if a.Origin != contract.AgentOriginEnrollment || a.Status != contract.AgentActive || a.EnrolledBy != "op_1" || a.NodeID != "n-fresh" || a.Profile != "hermes" {
				t.Errorf("agent row: %+v", a)
			}
		}
	}
	if !found {
		t.Fatal("no agent row for the approved request")
	}

	// The agent, over its private node, reads an allowed secret and is denied a disallowed one.
	h.json = true
	out, errs, code := h.run(cli.RunWhoami)
	var who contract.WhoAmI
	if code != 0 || json.Unmarshal([]byte(out), &who) != nil || who.Profile != "hermes" || who.Node == "" {
		t.Fatalf("whoami: exit %d\n%s\n%s", code, out, errs)
	}
	h.json = false
	dst := filepath.Join(t.TempDir(), "read-by-child")
	if _, errs, code := h.run(cli.RunRun, "--secret", "api/key=API_KEY", "--reason", "e2e allowed read", "--", "sh", "-c", `printf %s "$API_KEY" > `+dst); code != 0 {
		t.Fatalf("allowed secret was refused: exit %d %s", code, errs)
	}
	if b, _ := os.ReadFile(dst); string(b) != secretAPI {
		t.Errorf("the child did not receive the allowed secret")
	}
	marker := filepath.Join(t.TempDir(), "ran")
	out, errs, code = h.run(cli.RunRun, "--secret", "smtp/pass=SMTP_PASS", "--reason", "e2e disallowed read", "--", "sh", "-c", "touch "+marker)
	if code == 0 {
		t.Fatalf("a secret outside the profile was released: %s %s", out, errs)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the child ran although the secret was refused")
	}
	if out, errs, code := h.run(cli.RunCurl, "echo", "/hello"); code != 0 || !strings.Contains(out, `"ok":true`) {
		t.Errorf("brokered call: exit %d %s %s", code, out, errs)
	}

	// Audit: every transition has an event, in order; nothing secret is in any channel.
	ee.wantAudit("enrollment.request:pending", "enrollment.approve:allow", "agent.approve:allow", "agent.bind:allow")
	ee.noSecretsAnywhere([]*enHost{h})
}

// 2. Rejected request.
func TestEnrollE2ERejected(t *testing.T) {
	ee := newEnrollEnv(t)
	h := ee.newEnrollHost(enNodeTagged)
	res := h.enrollAsync("--template", "builder-namespace-only", "--name", "e2e-rejected", "--reason", "try it")
	v := ee.pending(1)[0]
	plan := ee.preview(v.ID, "")

	if rec := ee.reject(v.ID, "not this host"); rec.Code != 200 {
		t.Fatalf("reject: %d %s", rec.Code, rec.Body)
	}
	r := h.await(res)
	if r.code != contract.CodeApprovalDenied.ExitCode() || r.code != 20 {
		t.Fatalf("exit %d, want 20\n%s\n%s", r.code, r.out, r.err)
	}
	if !strings.Contains(r.err, msgRejected(v.ID)) {
		t.Errorf("stderr lacks the fixed rejection message:\n%s", r.err)
	}
	if forbiddenAdvice.MatchString(r.out + r.err) {
		t.Errorf("the agent was pointed at forbidden steps:\n%s%s", r.out, r.err)
	}
	// Nothing was created, and a rejected request cannot be approved afterwards.
	if n := len(decodeJSON[[]contract.Agent](t, ee.opAs("op-fresh", "GET", "/v1/agents", nil))); n != 0 {
		t.Errorf("%d agent rows after a rejection", n)
	}
	wantCode(t, ee.approve("op-fresh", v.ID, plan), contract.CodeConflict)
	if rj := ee.listAll("rejected"); len(rj) != 1 || rj[0].ID != v.ID {
		t.Errorf("rejected list: %+v", rj)
	}
	if h.d.SpawnCount() != 0 {
		t.Error("a private tailscaled was started for a rejected request")
	}
	if ents, _ := os.ReadDir(filepath.Join(h.state, "enroll")); len(ents) != 0 {
		t.Errorf("join identity not cleaned after rejection: %v", ents)
	}
	if st := h.agentState(); st.Phase == "enrolled" {
		t.Errorf("host believes it is enrolled: %+v", st)
	}
	ee.wantAudit("enrollment.request:pending", "enrollment.reject:deny")
	ee.noSecretsAnywhere([]*enHost{h})
}

// 3. Expired request.
func TestEnrollE2EExpired(t *testing.T) {
	ee := newEnrollEnv(t)
	h := ee.newEnrollHost(enNodeTagged)
	out, errs, code := h.run(cli.RunEnroll, ee.url, "--same-as", "hermes", "--name", "e2e-expired", "--no-wait", "--reason", "ttl test")
	if code != 0 {
		t.Fatalf("file request: exit %d %s %s", code, out, errs)
	}
	v := ee.pending(1)[0]
	plan := ee.preview(v.ID, "")
	if d := v.ExpiresAt.Sub(ee.clk.Now()); d < contract.EnrollTTL-30*time.Second || d > contract.EnrollTTL {
		t.Fatalf("request TTL %v, want %v", d, contract.EnrollTTL)
	}

	ee.clk.Advance(contract.EnrollTTL + time.Minute)

	// The operator's open card can no longer be approved.
	p := wantCode(t, ee.approve("op-fresh", v.ID, plan), contract.CodeConflict)
	if !strings.Contains(p.Detail, "expired") && !strings.Contains(p.Detail, "not pending") {
		t.Errorf("approve-after-expiry message: %q", p.Detail)
	}
	// The agent learns it from the fixed message and the exit code, and is told to run enroll again.
	_, errs, code = h.run(cli.RunEnroll, "--resume", v.ID)
	if code != contract.CodeNotEnrolled.ExitCode() || code != 11 {
		t.Fatalf("resume after expiry: exit %d\n%s", code, errs)
	}
	if !strings.Contains(errs, msgExpired(v.ID, ee.url)) {
		t.Errorf("stderr lacks the fixed expiry message:\n%s", errs)
	}
	if forbiddenAdvice.MatchString(errs) {
		t.Errorf("expiry message points at forbidden steps: %s", errs)
	}
	if ex := ee.listAll("expired"); len(ex) != 1 || ex[0].ID != v.ID {
		t.Errorf("expired list: %+v", ex)
	}
	if n := len(decodeJSON[[]contract.Agent](t, ee.opAs("op-fresh", "GET", "/v1/agents", nil))); n != 0 {
		t.Errorf("%d agent rows after expiry", n)
	}
	// Running enroll again files a NEW request (the old one stays expired).
	out, errs, code = h.run(cli.RunEnroll, ee.url, "--same-as", "hermes", "--name", "e2e-expired", "--no-wait", "--reason", "second try")
	if code != 0 {
		t.Fatalf("re-enroll: exit %d %s %s", code, out, errs)
	}
	if nv := ee.pending(1)[0]; nv.ID == v.ID {
		t.Error("the expired request id was reused")
	}
	ee.wantAudit("enrollment.request:pending", "enrollment.expire:expire", "enrollment.approve:deny", "enrollment.request:pending")
	ee.noSecretsAnywhere([]*enHost{h})
}

// 4. "same as <profile>": the new agent's access is exactly the source profile's.
func TestEnrollE2ESameAsEqualsSourceProfile(t *testing.T) {
	ee := newEnrollEnv(t)

	// Reference: an agent that has the source profile the old way (tag + profiles grant + approval).
	ref := ee.newHost(enNodeLegacy)
	ref.json = true
	if _, errs, code := ref.run(cli.RunEnroll, "--profile", "hermes", "--name", "reference"); code != 0 {
		t.Fatalf("legacy enroll: %s", errs)
	}
	ee.approveAgents()
	refOut, errs, code := ref.run(cli.RunWhoami)
	if code != 0 {
		t.Fatalf("reference whoami: %s", errs)
	}
	reference := capability(t, refOut)
	var refWho contract.WhoAmI
	_ = json.Unmarshal([]byte(refOut), &refWho)
	if refWho.Profile != "hermes" || len(refWho.Services) == 0 || refWho.Secrets == nil || len(refWho.Secrets.UseOperator) == 0 {
		t.Fatalf("reference access is not what the test expects: %s", refOut)
	}
	policyBefore, _ := ee.policy()

	// Attach (the default): same profile, same access, nothing copied or edited.
	a := ee.newEnrollHost(enNodeTagged)
	a.json = true
	res := a.enrollAsync("--same-as", "hermes", "--name", "same-attach", "--reason", "same as hermes")
	v := ee.pending(1)[0]
	plan := ee.preview(v.ID, "")
	if plan.Action != contract.ActionAttachProfile || plan.Profile != "hermes" || len(plan.Diff) != 0 {
		t.Fatalf("attach plan: %+v", plan)
	}
	if rec := ee.approve("op-fresh", v.ID, plan); rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if r := a.await(res); r.code != 0 {
		t.Fatalf("enroll: exit %d\n%s\n%s", r.code, r.out, r.err)
	}
	if after, _ := ee.policy(); after != policyBefore {
		t.Error("attach changed the policy document")
	}
	aOut, errs, code := a.run(cli.RunWhoami)
	if code != 0 {
		t.Fatalf("whoami: %s", errs)
	}
	if got := capability(t, aOut); got != reference {
		t.Errorf("attached agent's access differs from the source profile\n got: %+v\nwant: %+v", got, reference)
	}
	// Behaviour matches too, not just the description.
	a.json = false
	if _, errs, code := a.run(cli.RunRun, "--secret", "api/key=K", "--reason", "same-as check", "--", "true"); code != 0 {
		t.Errorf("attached agent cannot use the secret the source profile can: %s", errs)
	}
	if _, _, code := a.run(cli.RunRun, "--secret", "smtp/pass=K", "--reason", "same-as check", "--", "true"); code == 0 {
		t.Error("attached agent can use a secret the source profile cannot")
	}

	// Copy: a new profile that is a verbatim copy of the source (plus the forced enrollment lines).
	b := ee.newEnrollHost(enNodeTagged2)
	b.json = true
	res = b.enrollAsync("--same-as", "hermes", "--name", "same-copy", "--reason", "same as hermes, isolated")
	v2 := ee.pending(1)[0]
	cplan := ee.preview(v2.ID, "?mode=copy")
	if cplan.Action != contract.ActionCreateProfile || cplan.Profile != "hermes--same-copy" {
		t.Fatalf("copy plan: %+v", cplan)
	}
	if rec := ee.approve("op-fresh", v2.ID, cplan); rec.Code != 200 {
		t.Fatalf("approve copy: %d %s", rec.Code, rec.Body)
	}
	if r := b.await(res); r.code != 0 {
		t.Fatalf("enroll copy: exit %d\n%s\n%s", r.code, r.out, r.err)
	}
	bOut, errs, code := b.run(cli.RunWhoami)
	if code != 0 {
		t.Fatalf("whoami copy: %s", errs)
	}
	got := capability(t, bOut)
	got.Profile = reference.Profile // only the profile's name differs
	if got != reference {
		t.Errorf("copied profile's access differs from the source\n got: %+v\nwant: %+v", got, reference)
	}
	doc, _ := ee.policy()
	if !strings.Contains(doc, "hermes--same-copy") || strings.Count(doc, "  hermes:") != 1 {
		t.Errorf("policy after copy:\n%s", doc)
	}
	ee.wantAudit("enrollment.request:pending", "enrollment.approve:allow", "agent.approve:allow", "enrollment.request:pending", "enrollment.approve:allow", "policy.apply:allow", "agent.approve:allow")
	ee.noSecretsAnywhere([]*enHost{a, b})
}

// capability reduces whoami to what access is: profile, services with their exact patterns, leases
// and secret rules. It drops identity (agent id, node, tags, session expiry).
func capability(t *testing.T, whoami string) (c struct {
	Profile, Services, Leases, Secrets string
}) {
	t.Helper()
	var w contract.WhoAmI
	if err := json.Unmarshal([]byte(whoami), &w); err != nil {
		t.Fatalf("whoami json: %v\n%s", err, whoami)
	}
	enc := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	c.Profile, c.Services, c.Leases, c.Secrets = w.Profile, enc(w.Services), enc(w.Leases), enc(w.Secrets)
	return c
}

// 5. Requests from nodes that may not file one, and the fixed agent-facing errors.
func TestEnrollE2EUnauthorisedAndNonAgentNodes(t *testing.T) {
	ee := newEnrollEnv(t)
	check := func(name, addr, wantMsg string, wantCode contract.ErrorCode, args ...string) *enHost {
		t.Helper()
		h := ee.newEnrollHost(addr)
		_, errs, code := h.run(cli.RunEnroll, append([]string{ee.url}, args...)...)
		if code != wantCode.ExitCode() {
			t.Errorf("%s: exit %d, want %d (%s)\n%s", name, code, wantCode.ExitCode(), wantCode, errs)
		}
		if !strings.Contains(errs, wantMsg) {
			t.Errorf("%s: stderr lacks the fixed message:\nwant: %s\n got: %s", name, wantMsg, errs)
		}
		if forbiddenAdvice.MatchString(errs) {
			t.Errorf("%s: message points at forbidden steps: %s", name, errs)
		}
		return h
	}
	// An untagged device of someone who is not an operator, and a tagged node without the enroll grant.
	h1 := check("stranger's device", enNodeMallory, msgNotGranted, contract.CodeNotGranted, "--same-as", "hermes")
	h2 := check("tagged without grant", enNodeNoGrant, msgNotGranted, contract.CodeNotGranted, "--same-as", "hermes")
	// A node that may file requests but names nothing that exists.
	h3 := check("unknown profile", enNodeTagged, msgProfile, contract.CodeProfileUnknown, "--same-as", "does-not-exist")
	if n := len(ee.listAll("pending")); n != 0 {
		t.Fatalf("%d requests were created by refused callers", n)
	}
	if n := len(decodeJSON[[]contract.Agent](t, ee.opAs("op-fresh", "GET", "/v1/agents", nil))); n != 0 {
		t.Errorf("%d agent rows from refused callers", n)
	}
	for _, h := range []*enHost{h1, h2, h3} {
		if h.d.SpawnCount() != 0 {
			t.Error("a refused host started a private tailscaled")
		}
	}

	// The operator's own laptop is not an agent node: an agent endpoint answers not_agent_node
	// with the fixed message and exactly one next step; the legacy enroll command says the same.
	lap := ee.newEnrollHost(enNodeLaptop)
	ee.cur.Store(enNodeLaptop)
	rec := ee.serve(enNodeLaptop, httptestRequest("GET", "/v1/whoami"))
	p := wantCode(t, rec, contract.CodeNotAgentNode)
	if rec.Code != http.StatusForbidden || p.Detail != msgNotAgentNode || p.NextAction == nil || p.NextAction.Kind != "enroll" || p.NextAction.Message != msgNotAgentNode {
		t.Errorf("not_agent_node: %d detail %q next_action %+v", rec.Code, p.Detail, p.NextAction)
	}
	if forbiddenAdvice.MatchString(p.Detail + p.NextAction.Message + p.NextAction.Command) {
		t.Errorf("not_agent_node points at forbidden steps: %+v", p)
	}
	_, errs, code := lap.run(cli.RunEnroll, "--profile", "hermes", "--url", ee.url)
	if code != contract.CodeNotAgentNode.ExitCode() || code != 31 || !strings.Contains(errs, "tailvault enroll") {
		t.Errorf("legacy enroll from the laptop: exit %d %s", code, errs)
	}

	// Vault without a join credential: an untagged host is told so, in the fixed words, and stops.
	ee2 := newEnrollEnv(t, withoutJoinBroker())
	h4 := ee2.newEnrollHost(enNodeLaptop)
	_, errs, code = h4.run(cli.RunEnroll, ee2.url, "--same-as", "hermes")
	if code != contract.CodeJoinUnavailable.ExitCode() || code != 33 || !strings.Contains(errs, msgJoinNA) {
		t.Errorf("join_unavailable: exit %d\n%s", code, errs)
	}
	if h4.d.SpawnCount() != 0 {
		t.Error("a tailscaled was started although the vault cannot mint a join key")
	}

	// Audit: each refusal is recorded (coalesced per node and code), with the code and no secrets.
	_, evs := ee.events()
	codes := map[string]bool{}
	for _, ev := range evs {
		if ev.Action == "enrollment.request" && ev.Decision == "deny" {
			if c, _ := ev.Meta["code"].(string); c != "" {
				codes[c] = true
			}
		}
	}
	if !codes["not_granted"] {
		t.Errorf("no enrollment.request deny with code not_granted in the audit chain: %v", codes)
	}
	ee.noSecretsAnywhere([]*enHost{h1, h2, h3, lap})
}

// 6. An operator edits the policy while an approval card is open: the approval is refused with
// 409 (never applied over the edit), then succeeds on the fresh plan and keeps both changes.
func TestEnrollE2EConcurrentPolicyEditIsNeverReverted(t *testing.T) {
	ee := newEnrollEnv(t)
	h := ee.newEnrollHost(enNodeTagged)
	res := h.enrollAsync("--template", "builder-namespace-only", "--name", "e2e-race", "--reason", "policy race")
	v := ee.pending(1)[0]
	stale := ee.preview(v.ID, "")
	if stale.Action != contract.ActionCreateProfile || stale.Profile != "builder-namespace-only-e2e-race" {
		t.Fatalf("plan: %+v", stale)
	}

	// Another operator adds a profile while the first still has the card open.
	body := `{"name":"ops-added","tailnet":{"tags":["tag:agent-test"]},"enrollment":"approve","services":{"echo":{"allow":[{"methods":["GET"],"paths":["/**"]}]}}}`
	if rec := ee.opCond("POST", "/v1/policy/profiles", []byte(body)); rec.Code != 200 && rec.Code != 201 {
		t.Fatalf("concurrent edit: %d %s", rec.Code, rec.Body)
	}
	edited, _ := ee.policy()

	rec := ee.approve("op-fresh", v.ID, stale)
	if rec.Code != http.StatusConflict {
		t.Fatalf("approving a stale plan: %d %s (want 409)", rec.Code, rec.Body)
	}
	wantCode(t, rec, contract.CodeConflict)
	if now, _ := ee.policy(); now != edited || strings.Contains(now, stale.Profile) {
		t.Fatal("the refused approval changed the policy")
	}
	if got := ee.pending(1); got[0].ID != v.ID {
		t.Fatalf("request is no longer pending: %+v", got)
	}
	select {
	case r := <-res:
		t.Fatalf("the agent finished although nothing was approved: %+v", r)
	default:
	}

	// The card refreshes; the fresh plan applies ON TOP of the edit.
	fresh := ee.preview(v.ID, "")
	if fresh.PolicyVersion <= stale.PolicyVersion || fresh.PlanDigest == stale.PlanDigest {
		t.Fatalf("fresh plan did not move: stale v%d fresh v%d", stale.PolicyVersion, fresh.PolicyVersion)
	}
	if rec := ee.approve("op-fresh", v.ID, fresh); rec.Code != 200 {
		t.Fatalf("approve fresh plan: %d %s", rec.Code, rec.Body)
	}
	final, _ := ee.policy()
	if !strings.Contains(final, "ops-added:") || !strings.Contains(final, "builder-namespace-only-e2e-race:") || !strings.Contains(final, "hermes:") || !strings.Contains(final, "builder:") {
		t.Fatalf("policy lost a change:\n%s", final)
	}
	if r := h.await(res); r.code != 0 {
		t.Fatalf("enroll: exit %d\n%s\n%s", r.code, r.out, r.err)
	}
	h.json = true
	out, errs, code := h.run(cli.RunWhoami)
	if code != 0 || capability(t, out).Profile != "builder-namespace-only-e2e-race" {
		t.Errorf("whoami: %d %s %s", code, out, errs)
	}
	// Audit: the refused approval and the later one are both on the chain, in this order.
	ee.wantAudit("enrollment.request:pending", "enrollment.approve:deny", "enrollment.approve:allow", "agent.approve:allow")
	_, evs := ee.events()
	var denied bool
	for _, ev := range evs {
		if ev.Action == "enrollment.approve" && ev.Decision == "deny" && ev.Meta["code"] == "conflict" {
			denied = true
		}
	}
	if !denied {
		t.Error("the refused approval was not audited with code conflict")
	}
	ee.noSecretsAnywhere([]*enHost{h})
}

func httptestRequest(method, target string) *http.Request {
	r, _ := http.NewRequest(method, target, nil)
	r.RequestURI = target
	return r
}

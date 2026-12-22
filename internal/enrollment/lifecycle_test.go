// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package enrollment_test

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
)

// T2/M3: poll and join belong to the requester node and key. Every failure is the same not_found.
func TestPollIsRequesterOnlyAndUniform(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	k, e := f.file("nA", "claude-devbox", sameAs("hermes"))
	path := "/v1/enrollments/" + e.ID

	got, err := f.poll(taggedNode("nA"), k, e.ID)
	if err != nil || got.Status != contract.EnrollPending || got.PollAfterS == 0 || got.Fingerprint != e.Fingerprint {
		t.Fatalf("requester poll: %+v %v", got, err)
	}
	f.clock.Advance(3 * time.Second) // past the per-request poll limit

	now := f.clock.Now().Unix()
	bad := map[string]func() (contract.Enrollment, error){
		"another key": func() (contract.Enrollment, error) { return f.poll(taggedNode("nA"), newKey(), e.ID) },
		"another node": func() (contract.Enrollment, error) {
			return f.poll(taggedNode("nB"), k, e.ID)
		},
		"unknown id": func() (contract.Enrollment, error) { return f.poll(taggedNode("nA"), k, "enr_NOPE") },
		"proof for another id": func() (contract.Enrollment, error) {
			return f.svc.Get(ctx, taggedNode("nA"), authority, e.ID, "GET", path, proof(k, "enr_OTHER", "GET", path, now))
		},
		"proof for another method": func() (contract.Enrollment, error) {
			return f.svc.Get(ctx, taggedNode("nA"), authority, e.ID, "GET", path, proof(k, e.ID, "POST", path, now))
		},
		"proof for another vault": func() (contract.Enrollment, error) {
			return f.svc.Get(ctx, taggedNode("nA"), "other.example.ts.net:8443", e.ID, "GET", path, proof(k, e.ID, "GET", path, now))
		},
		"replay outside the skew window": func() (contract.Enrollment, error) {
			return f.svc.Get(ctx, taggedNode("nA"), authority, e.ID, "GET", path, proof(k, e.ID, "GET", path, now-300))
		},
		"missing header": func() (contract.Enrollment, error) {
			return f.svc.Get(ctx, taggedNode("nA"), authority, e.ID, "GET", path, "")
		},
		"garbage header": func() (contract.Enrollment, error) {
			return f.svc.Get(ctx, taggedNode("nA"), authority, e.ID, "GET", path, "v1 ts=x,sig=!!!")
		},
		"wrong scheme": func() (contract.Enrollment, error) {
			return f.svc.Get(ctx, taggedNode("nA"), authority, e.ID, "GET", path, "Bearer abc")
		},
	}
	var first *contract.Problem
	for name, call := range bad {
		_, err := call()
		p := wantCode(t, err, contract.CodeNotFound)
		if first == nil {
			first = p
		} else if p.Detail != first.Detail {
			t.Fatalf("%s: a different message leaks the reason: %q vs %q", name, p.Detail, first.Detail)
		}
		f.clock.Advance(3 * time.Second)
	}
	// Callers outside the matrix do not even get that far.
	_, err = f.poll(contract.Caller{NodeID: "nX", Login: "x@example.com"}, k, e.ID)
	wantCode(t, err, contract.CodeNotGranted)
}

func TestPollRateLimit(t *testing.T) {
	f := newFixture(t)
	k, e := f.file("nA", "claude-devbox", sameAs("hermes"))
	if _, err := f.poll(taggedNode("nA"), k, e.ID); err != nil {
		t.Fatal(err)
	}
	_, err := f.poll(taggedNode("nA"), k, e.ID)
	p := wantCode(t, err, contract.CodeRateLimited)
	if p.RetryAfterS == 0 {
		t.Fatal("no retry_after_s")
	}
}

// Expiry: lazy on read, in the reaper, and inside the approval itself.
func TestExpiry(t *testing.T) {
	ctx := context.Background()
	t.Run("poll sees expired and the transition is audited once", func(t *testing.T) {
		f := newFixture(t)
		k, e := f.file("nA", "claude-devbox", sameAs("hermes"))
		f.clock.Advance(contract.EnrollTTL + time.Second)
		got, err := f.poll(taggedNode("nA"), k, e.ID)
		if err != nil || got.Status != contract.EnrollExpired {
			t.Fatalf("%+v %v", got, err)
		}
		f.clock.Advance(3 * time.Second)
		if _, err := f.poll(taggedNode("nA"), k, e.ID); err != nil {
			t.Fatal(err)
		}
		if n := f.audit.count("enrollment.expire", "expire"); n != 1 {
			t.Fatalf("expire audited %d times", n)
		}
	})
	t.Run("an expired request cannot be approved, even with a valid plan", func(t *testing.T) {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", tmpl("builder-namespace-only", nil))
		ap := approvalFor(f.plan(e.ID))
		f.clock.Advance(contract.EnrollTTL + time.Second)
		_, err := f.svc.Approve(ctx, f.op(), e.ID, ap)
		wantCode(t, err, contract.CodeConflict)
		rec, _ := f.store.GetEnrollment(ctx, e.ID)
		if rec.Status != contract.EnrollExpired || len(f.agents()) != 0 || f.policyVersion() != 1 {
			t.Fatalf("%s agents=%d v%d", rec.Status, len(f.agents()), f.policyVersion())
		}
		_, err = f.svc.Preview(ctx, f.op(), e.ID, contract.EnrollmentPreviewOptions{})
		wantCode(t, err, contract.CodeConflict)
	})
	t.Run("the reaper expires and later deletes rows, keeping the audit", func(t *testing.T) {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", sameAs("hermes"))
		f.clock.Advance(contract.EnrollTTL + time.Second)
		f.svc.Sweep(ctx)
		if rec, _ := f.store.GetEnrollment(ctx, e.ID); rec.Status != contract.EnrollExpired {
			t.Fatalf("status %s", rec.Status)
		}
		f.clock.Advance(contract.EnrollRetention + time.Hour)
		f.svc.Sweep(ctx)
		if _, err := f.store.GetEnrollment(ctx, e.ID); err == nil {
			t.Fatal("dead row kept past the retention period")
		}
		if f.audit.count("enrollment.expire", "") != 1 || f.audit.count("enrollment.request", "pending") != 1 {
			t.Fatalf("audit events must outlive the row: %v", f.audit.actions())
		}
	})
	t.Run("approved rows are never reaped", func(t *testing.T) {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", sameAs("hermes"))
		if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(f.plan(e.ID))); err != nil {
			t.Fatal(err)
		}
		f.clock.Advance(contract.EnrollRetention * 2)
		f.svc.Sweep(ctx)
		if rec, err := f.store.GetEnrollment(ctx, e.ID); err != nil || rec.Status != contract.EnrollApproved {
			t.Fatalf("%v %v", rec.Status, err)
		}
	})
	t.Run("TTL is configurable within bounds", func(t *testing.T) {
		f := newFixture(t, func(c *enrollment.Config) { c.TTL = 90 * time.Second })
		_, e := f.file("nA", "claude-devbox", sameAs("hermes"))
		if !e.ExpiresAt.Equal(f.clock.Now().Add(90 * time.Second)) {
			t.Fatalf("expires %v", e.ExpiresAt)
		}
		f2 := newFixture(t, func(c *enrollment.Config) { c.TTL = 1000 * time.Hour })
		_, e2 := f2.file("nA", "claude-devbox", sameAs("hermes"))
		if !e2.ExpiresAt.Equal(f2.clock.Now().Add(contract.EnrollTTLMax)) {
			t.Fatalf("TTL not clamped: %v", e2.ExpiresAt)
		}
	})
}

func TestReject(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	k, e := f.file("nA", "claude-devbox", sameAs("hermes"))

	if _, err := f.svc.Reject(ctx, taggedNode("nA"), e.ID, ""); code(err) != contract.CodeNotGranted {
		t.Fatalf("an agent cannot reject: %v", err)
	}
	if _, err := f.svc.Reject(ctx, f.op(), e.ID, "bad\nreason"); code(err) != contract.CodeInvalidRequest {
		t.Fatalf("control characters in the reason: %v", err)
	}
	// Rejecting narrows only: a stale step-up is enough.
	got, err := f.svc.Reject(ctx, f.opStale(), e.ID, "not this host")
	if err != nil || got.Status != contract.EnrollRejected || got.Reason != "not this host" {
		t.Fatalf("%+v %v", got, err)
	}
	if f.audit.count("enrollment.reject", "deny") != 1 || len(f.agents()) != 0 || f.policyVersion() != 1 {
		t.Fatalf("audit %v agents=%d", f.audit.actions(), len(f.agents()))
	}
	// The agent learns it (and the reason) from its poll.
	f.clock.Advance(3 * time.Second)
	pv, err := f.poll(taggedNode("nA"), k, e.ID)
	if err != nil || pv.Status != contract.EnrollRejected || pv.Reason != "not this host" {
		t.Fatalf("%+v %v", pv, err)
	}
	// Decided requests cannot be decided again.
	_, err = f.svc.Reject(ctx, f.op(), e.ID, "")
	wantCode(t, err, contract.CodeConflict)
	_, err = f.svc.Approve(ctx, f.op(), e.ID, contract.EnrollmentApproval{})
	wantCode(t, err, contract.CodeConflict)
	_, err = f.svc.Reject(ctx, f.op(), "enr_UNKNOWN", "")
	wantCode(t, err, contract.CodeNotFound)
}

func TestListShowsPlansAndWarnings(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	_, e1 := f.file("nA", "claude-devbox", tmpl("builder-namespace-only", nil))
	// A look-alike filed by another node with the same declared name and host.
	k2 := newKey()
	r2 := f.request(k2, "claude-devbox-2", sameAs("hermes"))
	other := taggedNode("nB")
	other.NodeName = "somewhere-else"
	e2, _, err := f.svc.Create(ctx, other, authority, r2)
	if err != nil {
		t.Fatal(err)
	}
	views, err := f.svc.List(ctx, f.op(), contract.EnrollPending)
	if err != nil || len(views) != 2 {
		t.Fatalf("%d views, %v", len(views), err)
	}
	byID := map[string]contract.EnrollmentAdminView{}
	for _, v := range views {
		byID[v.ID] = v
		if v.Plan == nil || v.Plan.PlanDigest == "" || v.Path != "tagged" || v.Requester.NodeID == "" {
			t.Fatalf("view: %+v", v)
		}
	}
	v1, v2 := byID[e1.ID], byID[e2.ID]
	if !contains(v2.Warnings, enrollment.WarnLookAlike) || !contains(v1.Warnings, enrollment.WarnLookAlike) {
		t.Fatalf("look-alike chip missing: %v / %v", v1.Warnings, v2.Warnings)
	}
	if !contains(v2.Warnings, enrollment.WarnHostMismatch) || contains(v1.Warnings, enrollment.WarnHostMismatch) {
		t.Fatalf("declared host vs WhoIs node name: %v / %v", v1.Warnings, v2.Warnings)
	}
	if v1.Declared.Reason != "Build and review PRs" || v1.Access.Name != "builder-namespace-only" {
		t.Fatalf("declared fields: %+v", v1)
	}
	// The operator side requires an operator.
	if _, err := f.svc.List(ctx, taggedNode("nA"), ""); code(err) != contract.CodeNotGranted {
		t.Fatalf("%v", err)
	}
	// A request the policy can no longer satisfy is listed with the reason instead of failing the list.
	f.host.apply(t, strings.Replace(seedPolicy, "  hermes:", "  hermes-gone:", 1))
	views, err = f.svc.List(ctx, f.op(), contract.EnrollPending)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range views {
		if v.ID == e2.ID && (v.Plan != nil || !strings.HasPrefix(v.PlanError, string(contract.CodeProfileUnknown))) {
			t.Fatalf("view after the profile vanished: %+v", v)
		}
	}
}

func TestJoinClaim(t *testing.T) {
	ctx := context.Background()
	j := &fakeJoin{avail: true}
	f := newFixture(t, func(c *enrollment.Config) { c.Join = j })
	k := newKey()
	dev := f.operatorDevice("nL")
	e, _, err := f.svc.Create(ctx, dev, authority, f.request(k, "claude-devbox", tmpl("builder-namespace-only", nil)))
	if err != nil {
		t.Fatal(err)
	}
	claim := func(c contract.Caller, kp keypair) (contract.EnrollmentJoin, error) {
		path := "/v1/enrollments/" + e.ID + "/join"
		return f.svc.ClaimJoin(ctx, c, authority, e.ID, "POST", path, proof(kp, e.ID, "POST", path, f.clock.Now().Unix()))
	}
	// Not before approval.
	_, err = claim(dev, k)
	wantCode(t, err, contract.CodeEnrollmentPending)
	if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(f.plan(e.ID))); err != nil {
		t.Fatal(err)
	}
	// Not for anyone but the requester node and key.
	_, err = claim(f.operatorDevice("nOther"), k)
	wantCode(t, err, contract.CodeNotFound)
	_, err = claim(dev, newKey())
	wantCode(t, err, contract.CodeNotFound)
	if j.calls != 0 {
		t.Fatal("a key was minted for the wrong caller")
	}
	got, err := claim(dev, k)
	if err != nil || got.SealedKey != "sealed-for-"+e.ID {
		t.Fatalf("%+v %v", got, err)
	}
	_, err = claim(dev, k)
	wantCode(t, err, contract.CodeConflict)
	if j.calls != 1 {
		t.Fatalf("mint calls: %d", j.calls)
	}
}

func TestJoinUnavailableWithoutBroker(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	k, e := f.file("nA", "claude-devbox", sameAs("hermes"))
	path := "/v1/enrollments/" + e.ID + "/join"
	_, err := f.svc.ClaimJoin(ctx, taggedNode("nA"), authority, e.ID, "POST", path, proof(k, e.ID, "POST", path, f.clock.Now().Unix()))
	// Path A needs no join key at all.
	wantCode(t, err, contract.CodeConflict)
}

// D5 (§8): every agent-readable message is fixed, has one next step and never sends the operator off to edit YAML or ACLs.
func TestAgentMessages(t *testing.T) {
	exp := time.Date(2026, 6, 1, 12, 15, 0, 0, time.UTC)
	vars := contract.EnrollVars{ID: "enr_7K2M", VaultURL: "https://vault.example.ts.net:8443", Expires: exp}
	cases := []struct {
		code contract.ErrorCode
		sit  contract.EnrollSituation
		kind string
		must []string
	}{
		{contract.CodeNotAgentNode, contract.EnrollSitAny, "enroll", []string{"tailvault enroll https://vault.example.ts.net:8443", "Do not tag this machine"}},
		{contract.CodeNotGranted, contract.EnrollSitAny, "stop", []string{"then stop", "Do not edit the tailnet policy"}},
		{contract.CodeNotGranted, contract.EnrollSitRevoked, "enroll", []string{"was revoked", "tailvault enroll --leave --yes", "tailvault enroll https://vault.example.ts.net:8443"}},
		{contract.CodeProfileUnknown, contract.EnrollSitAny, "retry", []string{"--template hermes-like", "Do not write policy YAML"}},
		{contract.CodeEnrollmentPending, contract.EnrollSitPending, "poll_approval", []string{"enr_7K2M", "do not ask them to edit YAML", "tailvault enroll --resume enr_7K2M", "2026-06-01T12:15:00Z"}},
		{contract.CodeApprovalDenied, contract.EnrollSitRejected, "stop", []string{"enr_7K2M", "Do not file another request"}},
		{contract.CodeNotEnrolled, contract.EnrollSitExpired, "enroll", []string{"enr_7K2M", "tailvault enroll https://vault.example.ts.net:8443", "Do not ask the operator for anything else"}},
		{contract.CodeJoinUnavailable, contract.EnrollSitAny, "stop", []string{"Tell the operator", "Do not mint auth keys"}},
	}
	// Instructions to ask a human to do the old four-step work. "Do not ..." sentences are the point of the text.
	forbidden := regexp.MustCompile(`(?i)(ask|have|tell|request|get) (the )?operator to (edit|add|create|mint|write|tag|grant|change|update)`)
	for _, tc := range cases {
		p := contract.EnrollProblem(tc.code, tc.sit, vars)
		if p.Code != tc.code || p.Status != tc.code.HTTPStatus() {
			t.Fatalf("%s: %+v", tc.code, p)
		}
		if p.NextAction == nil || p.NextAction.Kind != tc.kind || p.NextAction.Message != p.Detail {
			t.Fatalf("%s: next_action %+v detail %q", tc.code, p.NextAction, p.Detail)
		}
		for _, m := range tc.must {
			if !strings.Contains(p.Detail, m) {
				t.Errorf("%s: %q does not contain %q", tc.code, p.Detail, m)
			}
		}
		if strings.ContainsAny(p.Detail, "<>") && !strings.Contains(p.Detail, "<profile name the operator gave you>") {
			t.Errorf("%s: placeholder left in %q", tc.code, p.Detail)
		}
		if forbidden.MatchString(p.Detail) {
			t.Errorf("%s tells the agent to send the operator off to do config work: %q", tc.code, p.Detail)
		}
		// Single next step: one command at most, and the fixed text is never agent-controlled.
		if strings.Count(p.NextAction.Command, "tailvault") > 1 {
			t.Errorf("%s: more than one command: %q", tc.code, p.NextAction.Command)
		}
	}
	// Situations without a message fall back to the plain problem rather than inventing text.
	if p := contract.EnrollProblem(contract.CodeApprovalDenied, contract.EnrollSitAny, vars); p.Detail != "" || p.NextAction != nil {
		t.Fatalf("unexpected text: %+v", p)
	}
	unset := contract.EnrollProblem(contract.CodeEnrollmentPending, contract.EnrollSitPending, contract.EnrollVars{}).Detail
	if !strings.Contains(unset, "<id>") {
		t.Fatalf("an unset variable must stay visible, not vanish: %s", unset)
	}
}

// Nothing secret reaches the audit chain or the notification text.
func TestNoSecretsInAuditOrNotifications(t *testing.T) {
	ctx := context.Background()
	j := &fakeJoin{avail: true}
	f := newFixture(t, func(c *enrollment.Config) { c.Join = j })
	k := newKey()
	r := f.request(k, "claude-devbox", tmpl("builder-namespace-only", nil))
	r.Join = &contract.EnrollJoin{Recipient: "age1CANARYRECIPIENTCANARYRECIPIENT"}
	r.Signature = signRequest(k, r)
	e, _, err := f.svc.Create(ctx, f.operatorDevice("nL"), authority, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(f.plan(e.ID))); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(f.audit.all())
	blob := string(raw) + strings.Join(f.notified, "\n")
	for name, canary := range map[string]string{
		"join recipient": "CANARYRECIPIENT",
		"signature":      b64(r.Signature),
		"private key":    b64(k.priv),
		"public key":     b64(k.pub), // the fingerprint identifies the key; the key itself need not be logged
	} {
		if strings.Contains(blob, canary) {
			t.Errorf("%s reached the audit chain or a notification", name)
		}
	}
}

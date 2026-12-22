// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package enrollment_test

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
)

// T1: who may file a request (ADR §3.1). Nothing is stored for a refused caller.
func TestCreateCallerMatrix(t *testing.T) {
	notOperator := contract.Caller{NodeID: "nX", NodeName: "friend-laptop", Login: "someone@example.com"}
	tests := []struct {
		name string
		call func(f *fixture) contract.Caller
		want contract.ErrorCode // "" = accepted
	}{
		{"tagged node with the enroll grant", func(*fixture) contract.Caller { return taggedNode("nA") }, ""},
		{"tagged node without any grant", func(*fixture) contract.Caller { return contract.Caller{NodeID: "nA", Tags: []string{tag}} }, contract.CodeNotGranted},
		{"tagged node with a profiles grant only", func(*fixture) contract.Caller {
			return contract.Caller{NodeID: "nA", Tags: []string{tag}, Caps: profilesGrant("hermes")}
		}, contract.CodeNotGranted},
		{"enroll grant on another tag", func(*fixture) contract.Caller {
			return contract.Caller{NodeID: "nA", Tags: []string{"tag:other"}, Caps: enrollGrant()}
		}, contract.CodeNotGranted},
		{"untagged node of an unknown login", func(*fixture) contract.Caller { return notOperator }, contract.CodeNotGranted},
		{"untagged node without a login", func(*fixture) contract.Caller { return contract.Caller{NodeID: "nX"} }, contract.CodeNotGranted},
		// An operator's own device is path B, which needs the join credential this vault has not configured.
		{"operator device, no join credential", func(f *fixture) contract.Caller { return f.operatorDevice("nL") }, contract.CodeJoinUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			k := newKey()
			e, created, err := f.svc.Create(context.Background(), tc.call(f), authority, f.request(k, "claude-devbox", tmpl("builder-namespace-only", nil)))
			recs, _ := f.store.ListEnrollments(context.Background(), contract.EnrollmentFilter{})
			if tc.want == "" {
				if err != nil || !created || e.Status != contract.EnrollPending || e.Fingerprint != contract.KeyFingerprint(k.pub) {
					t.Fatalf("got %+v created=%v err=%v", e, created, err)
				}
				if len(recs) != 1 || len(f.agents()) != 0 || f.policyVersion() != 1 {
					t.Fatalf("a request is not authority: %d requests, %d agents, policy v%d", len(recs), len(f.agents()), f.policyVersion())
				}
				return
			}
			wantCode(t, err, tc.want)
			if len(recs) != 0 {
				t.Fatalf("refused caller left %d request rows", len(recs))
			}
			if f.audit.count("enrollment.request", "deny") != 1 {
				t.Fatalf("refusal not audited: %v", f.audit.actions())
			}
		})
	}
}

func TestOperatorDeviceFilesPathBWhenJoinIsConfigured(t *testing.T) {
	j := &fakeJoin{avail: true}
	f2 := newFixture(t, func(c *enrollment.Config) { c.Join = j })
	k := newKey()
	e, _, err := f2.svc.Create(context.Background(), f2.operatorDevice("nL"), authority, f2.request(k, "claude-devbox", tmpl("builder-namespace-only", nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !e.JoinRequired || !e.JoinAvailable {
		t.Fatalf("path B view: %+v", e)
	}
	rec, _ := f2.store.GetEnrollment(context.Background(), e.ID)
	if rec.JoinRecip != "age1throwawayrecipient" {
		t.Fatalf("recipient kept only on path B: %q", rec.JoinRecip)
	}
	// Approval creates a node-less agent that must bind inside the window.
	p := f2.plan(e.ID)
	if _, err := f2.svc.Approve(context.Background(), f2.op(), e.ID, approvalFor(p)); err != nil {
		t.Fatal(err)
	}
	ag := f2.agents()[0]
	if ag.NodeID != "" || ag.BindUntil == nil || !ag.BindUntil.Equal(f2.clock.Now().Add(contract.EnrollBindWindow)) || ag.Origin != contract.AgentOriginEnrollment {
		t.Fatalf("path B agent: %+v", ag)
	}
	// Never bound: the reaper revokes it and audits.
	f2.clock.Advance(contract.EnrollBindWindow + time.Minute)
	f2.svc.Sweep(context.Background())
	if got, _ := f2.store.GetAgent(context.Background(), ag.ID); got.Status != contract.AgentRevoked {
		t.Fatalf("unbound agent not revoked: %+v", got)
	}
	if f2.audit.count("agent.bind_expire", "deny") != 1 {
		t.Fatalf("bind expiry not audited: %v", f2.audit.actions())
	}
}

func TestCreateValidation(t *testing.T) {
	f := newFixture(t)
	c := taggedNode("nA")
	k := newKey()
	good := f.request(k, "claude-devbox", tmpl("builder-namespace-only", nil))
	resign := func(r contract.EnrollmentRequest) contract.EnrollmentRequest {
		r.Signature = ed25519.Sign(k.priv, contract.EnrollRequestSigningString(authority, r))
		return r
	}
	cases := map[string]func(r *contract.EnrollmentRequest){
		"uppercase name":    func(r *contract.EnrollmentRequest) { r.Name = "Claude" },
		"empty name":        func(r *contract.EnrollmentRequest) { r.Name = "" },
		"name too long":     func(r *contract.EnrollmentRequest) { r.Name = strings.Repeat("a", 65) },
		"host with newline": func(r *contract.EnrollmentRequest) { r.Host = "dev\nbox" },
		"host with bidi":    func(r *contract.EnrollmentRequest) { r.Host = "dev\u202ebox" },
		"reason too long":   func(r *contract.EnrollmentRequest) { r.Reason = strings.Repeat("x", 281) },
		"short key":         func(r *contract.EnrollmentRequest) { r.PublicKey = r.PublicKey[:16] },
		"unknown kind":      func(r *contract.EnrollmentRequest) { r.Access.Kind = "yaml" },
		"profile with params": func(r *contract.EnrollmentRequest) {
			r.Access = contract.EnrollmentAccess{Kind: "profile", Name: "hermes", Params: &contract.EnrollmentParams{}}
		},
		"empty access name":  func(r *contract.EnrollmentRequest) { r.Access.Name = "" },
		"bad join recipient": func(r *contract.EnrollmentRequest) { r.Join = &contract.EnrollJoin{Recipient: "ssh-ed25519 AAAA"} },
		"oversized param lists": func(r *contract.EnrollmentRequest) {
			r.Access.Params = &contract.EnrollmentParams{Services: make([]string, 40)}
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			r := good
			mut(&r)
			_, _, err := f.svc.Create(context.Background(), c, authority, resign(r))
			wantCode(t, err, contract.CodeInvalidRequest)
		})
	}
	if recs, _ := f.store.ListEnrollments(context.Background(), contract.EnrollmentFilter{}); len(recs) != 0 {
		t.Fatalf("invalid requests stored: %d", len(recs))
	}
}

func TestCreateSignatureChecks(t *testing.T) {
	f := newFixture(t)
	c := taggedNode("nA")
	k := newKey()
	good := f.request(k, "claude-devbox", tmpl("builder-namespace-only", nil))

	tampered := good
	tampered.Reason = "something else" // a signed field changed after signing
	_, _, err := f.svc.Create(context.Background(), c, authority, tampered)
	wantCode(t, err, contract.CodeBadSignature)

	// Signed for another vault: cannot be replayed here.
	other := good
	other.Signature = ed25519.Sign(k.priv, contract.EnrollRequestSigningString("other-vault.example.ts.net:8443", other))
	_, _, err = f.svc.Create(context.Background(), c, authority, other)
	wantCode(t, err, contract.CodeBadSignature)

	// Signed by a different key than the one in the body.
	imposter := good
	imposter.Signature = ed25519.Sign(newKey().priv, contract.EnrollRequestSigningString(authority, imposter))
	_, _, err = f.svc.Create(context.Background(), c, authority, imposter)
	wantCode(t, err, contract.CodeBadSignature)

	// Outside the skew window.
	stale := good
	stale.TS -= 120
	stale.Signature = ed25519.Sign(k.priv, contract.EnrollRequestSigningString(authority, stale))
	_, _, err = f.svc.Create(context.Background(), c, authority, stale)
	wantCode(t, err, contract.CodeBadSignature)

	if recs, _ := f.store.ListEnrollments(context.Background(), contract.EnrollmentFilter{}); len(recs) != 0 {
		t.Fatalf("bad signatures stored %d rows", len(recs))
	}
	if _, created, err := f.svc.Create(context.Background(), c, authority, good); err != nil || !created {
		t.Fatalf("the genuine request must still work: %v", err)
	}
}

// Duplicate and conflicting requests (ADR §3.2, §3.1).
func TestCreateDuplicatesAndConflicts(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	k, first := f.file("nA", "claude-devbox", sameAs("hermes"))

	t.Run("identical re-POST returns the same request", func(t *testing.T) {
		again, created, err := f.svc.Create(ctx, taggedNode("nA"), authority, f.request(k, "claude-devbox", sameAs("hermes")))
		if err != nil || created || again.ID != first.ID {
			t.Fatalf("again=%+v created=%v err=%v", again, created, err)
		}
	})
	t.Run("a captured body replayed is accepted once", func(t *testing.T) {
		r := f.request(k, "claude-devbox", sameAs("hermes"))
		if _, _, err := f.svc.Create(ctx, taggedNode("nA"), authority, r); err != nil {
			t.Fatal(err)
		}
		// Reject, then replay the same bytes: conflict, never a fresh request (m3).
		if _, err := f.svc.Reject(ctx, f.op(), first.ID, ""); err != nil {
			t.Fatal(err)
		}
		_, _, err := f.svc.Create(ctx, taggedNode("nA"), authority, r)
		wantCode(t, err, contract.CodeConflict)
	})
	t.Run("same key, different body", func(t *testing.T) {
		f := newFixture(t)
		k, _ := f.file("nA", "claude-devbox", sameAs("hermes"))
		_, _, err := f.svc.Create(ctx, taggedNode("nA"), authority, f.request(k, "claude-devbox", sameAs("quiet")))
		wantCode(t, err, contract.CodeConflict)
	})
	t.Run("same key from another node", func(t *testing.T) {
		f := newFixture(t)
		k, _ := f.file("nA", "claude-devbox", sameAs("hermes"))
		_, _, err := f.svc.Create(ctx, taggedNode("nB"), authority, f.request(k, "claude-devbox", sameAs("hermes")))
		wantCode(t, err, contract.CodeConflict)
	})
	t.Run("agent name already used by a pending request", func(t *testing.T) {
		f := newFixture(t)
		f.file("nA", "claude-devbox", sameAs("hermes"))
		_, _, err := f.svc.Create(ctx, taggedNode("nB"), authority, f.request(newKey(), "claude-devbox", sameAs("hermes")))
		wantCode(t, err, contract.CodeConflict)
	})
	t.Run("a rejected request does not block a new one from the same key", func(t *testing.T) {
		f := newFixture(t)
		k, e := f.file("nA", "claude-devbox", sameAs("hermes"))
		if _, err := f.svc.Reject(ctx, f.op(), e.ID, "not now"); err != nil {
			t.Fatal(err)
		}
		f.clock.Advance(time.Second)
		if _, created, err := f.svc.Create(ctx, taggedNode("nA"), authority, f.request(k, "claude-devbox", sameAs("hermes"))); err != nil || !created {
			t.Fatalf("created=%v err=%v", created, err)
		}
	})
}

// M2: one node, one enrollment agent. A bound or revoked node cannot knock again.
func TestOneNodeOneEnrollmentAgent(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	_, e := f.file("nA", "claude-devbox", sameAs("hermes"))
	if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(f.plan(e.ID))); err != nil {
		t.Fatal(err)
	}
	// The bound node asks for a wider agent.
	_, _, err := f.svc.Create(ctx, taggedNode("nA"), authority, f.request(newKey(), "second", sameAs("hermes")))
	wantCode(t, err, contract.CodeNotGranted)
	// A revoked agent burns its node.
	if err := f.store.UpdateAgentStatus(ctx, f.agents()[0].ID, contract.AgentRevoked, "op_1"); err != nil {
		t.Fatal(err)
	}
	_, _, err = f.svc.Create(ctx, taggedNode("nA"), authority, f.request(newKey(), "third", sameAs("hermes")))
	wantCode(t, err, contract.CodeNotGranted)
}

func TestKnownKeyRefused(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	k, e := f.file("nA", "claude-devbox", sameAs("hermes"))
	if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(f.plan(e.ID))); err != nil {
		t.Fatal(err)
	}
	_, _, err := f.svc.Create(ctx, taggedNode("nB"), authority, f.request(k, "again", sameAs("hermes")))
	wantCode(t, err, contract.CodeConflict)
	if err := f.store.UpdateAgentStatus(ctx, f.agents()[0].ID, contract.AgentRevoked, "op_1"); err != nil {
		t.Fatal(err)
	}
	_, _, err = f.svc.Create(ctx, taggedNode("nB"), authority, f.request(k, "again", sameAs("hermes")))
	p := wantCode(t, err, contract.CodeNotGranted)
	want := contract.EnrollProblem(contract.CodeNotGranted, contract.EnrollSitRevoked, contract.EnrollVars{VaultURL: "https://" + authority})
	if p.Detail != want.Detail || !strings.Contains(p.Detail, "tailvault enroll --leave --yes") || !strings.Contains(p.Detail, "https://"+authority) ||
		p.NextAction == nil || p.NextAction.Kind != "enroll" {
		t.Fatalf("revoked key: %+v", p)
	}
	if recs, _ := f.store.ListEnrollments(ctx, contract.EnrollmentFilter{Status: contract.EnrollPending}); len(recs) != 0 {
		t.Fatal("a revoked key must not file a new request")
	}
	// A different key gets no hint and still enrolls.
	if _, _, err = f.svc.Create(ctx, taggedNode("nB"), authority, f.request(newKey(), "fresh", sameAs("hermes"))); err != nil {
		t.Fatalf("a new key must still enroll: %v", err)
	}
}

// The revoked-key message needs a verified signature: a forged request carrying a revoked key's public key gets bad_signature, not the hint.
func TestRevokedKeyMessageNeedsSignature(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	k, e := f.file("nA", "claude-devbox", sameAs("hermes"))
	if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(f.plan(e.ID))); err != nil {
		t.Fatal(err)
	}
	if err := f.store.UpdateAgentStatus(ctx, f.agents()[0].ID, contract.AgentRevoked, "op_1"); err != nil {
		t.Fatal(err)
	}
	req := f.request(k, "again", sameAs("hermes"))
	req.Signature = append([]byte(nil), req.Signature...)
	req.Signature[0] ^= 0xff
	_, _, err := f.svc.Create(ctx, taggedNode("nB"), authority, req)
	p := wantCode(t, err, contract.CodeBadSignature)
	if strings.Contains(p.Detail, "revoked") {
		t.Fatalf("leaked: %q", p.Detail)
	}
}

func TestCreateCaps(t *testing.T) {
	ctx := context.Background()
	t.Run("one pending request per tagged node", func(t *testing.T) {
		f := newFixture(t)
		f.file("nA", "one", sameAs("hermes"))
		_, _, err := f.svc.Create(ctx, taggedNode("nA"), authority, f.request(newKey(), "two", sameAs("hermes")))
		p := wantCode(t, err, contract.CodeRateLimited)
		if p.RetryAfterS == 0 {
			t.Fatal("rate_limited without retry_after_s")
		}
	})
	t.Run("global pending cap", func(t *testing.T) {
		f := newFixture(t)
		for i := range contract.EnrollMaxPendingGlobal {
			f.file("n"+strings.Repeat("x", i+1), "agent-"+strings.Repeat("a", i+1), sameAs("hermes"))
		}
		_, _, err := f.svc.Create(ctx, taggedNode("nOverflow"), authority, f.request(newKey(), "overflow", sameAs("hermes")))
		wantCode(t, err, contract.CodeRateLimited)
	})
	t.Run("hourly cap counts every outcome", func(t *testing.T) {
		f := newFixture(t)
		for i := range contract.EnrollMaxPerNodeHour {
			_, e := f.file("nA", "agent-"+strings.Repeat("b", i+1), sameAs("hermes"))
			if _, err := f.svc.Reject(ctx, f.op(), e.ID, ""); err != nil {
				t.Fatal(err)
			}
			f.clock.Advance(time.Second)
		}
		_, _, err := f.svc.Create(ctx, taggedNode("nA"), authority, f.request(newKey(), "late", sameAs("hermes")))
		wantCode(t, err, contract.CodeRateLimited)
		f.clock.Advance(time.Hour)
		if _, _, err := f.svc.Create(ctx, taggedNode("nA"), authority, f.request(newKey(), "late", sameAs("hermes"))); err != nil {
			t.Fatalf("after the window: %v", err)
		}
	})
	t.Run("denials are coalesced in the audit chain", func(t *testing.T) {
		f := newFixture(t)
		for range 20 {
			_, _, _ = f.svc.Create(ctx, contract.Caller{NodeID: "nX", Login: "x@example.com"}, authority, f.request(newKey(), "flood", sameAs("hermes")))
		}
		if n := f.audit.count("enrollment.request", "deny"); n != 1 {
			t.Fatalf("20 refusals produced %d audit events", n)
		}
	})
}

func TestNotificationOnNewRequest(t *testing.T) {
	f := newFixture(t)
	_, e := f.file("nA", "claude-devbox", sameAs("hermes"))
	if len(f.notified) != 1 || !strings.HasPrefix(f.notified[0], "enrollment.requested|") || !strings.Contains(f.notified[0], e.ID) {
		t.Fatalf("notifications: %v", f.notified)
	}
}

func TestCreateFailsClosedWhenAuditIsDown(t *testing.T) {
	f := newFixture(t)
	f.audit.fail = true
	_, _, err := f.svc.Create(context.Background(), taggedNode("nA"), authority, f.request(newKey(), "claude-devbox", sameAs("hermes")))
	wantCode(t, err, contract.CodeInternal)
	if recs, _ := f.store.ListEnrollments(context.Background(), contract.EnrollmentFilter{}); len(recs) != 0 {
		t.Fatal("request stored although it could not be audited")
	}
}

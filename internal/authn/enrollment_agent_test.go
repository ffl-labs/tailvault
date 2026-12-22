// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package authn_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/authn"
	"github.com/ffl-labs/tailvault/internal/contract"
)

const enrollTag = "tag:tailvault-agent"

func enrollGrantCaps() map[string][]json.RawMessage {
	b, _ := json.Marshal(contract.CapAgentGrant{Enroll: true})
	return map[string][]json.RawMessage{contract.CapAgent: {b}}
}

func bothGrantCaps(profile string) map[string][]json.RawMessage {
	b, _ := json.Marshal(contract.CapAgentGrant{Profiles: []string{profile}, Enroll: true})
	return map[string][]json.RawMessage{contract.CapAgent: {b}}
}

func newEnrollEnv(t *testing.T, real bool) *env {
	e := newEnv(t, real)
	aa, err := authn.NewAgentAuth(authn.AgentConfig{Store: e.st, Identity: e.id, Policy: e.pol, Clock: e.clock,
		EnrollTag: enrollTag, VaultURL: "https://vault.example.ts.net:8443"})
	if err != nil {
		t.Fatal(err)
	}
	e.aa = aa
	return e
}

// sessionFor signs a session challenge with k from addr.
func (e *env) sessionFor(k ed25519.PrivateKey, pub ed25519.PublicKey, addr string) (contract.SessionResponse, error) {
	fp := contract.KeyFingerprint(pub)
	ts := e.clock.Now().Unix()
	nonce := strings.Repeat("n", 22) + time.Now().Format("150405.000000000")
	return e.aa.CreateSession(context.Background(), netip.MustParseAddrPort(addr+":5000"),
		contract.SessionRequest{KeyFP: fp, TS: ts, Nonce: nonce, Signature: ed25519.Sign(k, contract.SessionSigningString(fp, ts, nonce))})
}

// T21: agent authentication is keyed on the agent ROW's origin, never on the caller's grants alone.
// legacy rows need the cap/agent profiles grant; enrollment rows need the enrollment tag, the enroll
// grant and the row's node. Neither grant satisfies the other rule.
func TestAgentAuthOriginMatrix(t *testing.T) {
	type nodeKind struct {
		name string
		tags []string
		caps map[string][]json.RawMessage
	}
	nodes := []nodeKind{
		{"profiles grant only", []string{enrollTag}, grant("builder")},
		{"enroll grant only", []string{enrollTag}, enrollGrantCaps()},
		{"both grants", []string{enrollTag}, bothGrantCaps("builder")},
		{"enroll grant on another tag", []string{"tag:other"}, enrollGrantCaps()},
		{"no grant", []string{enrollTag}, nil},
	}
	// want[origin][node index]
	want := map[contract.AgentOrigin][]bool{
		contract.AgentOriginLegacy:     {true, false, true, false, false},
		contract.AgentOriginEnrollment: {false, true, true, false, false},
	}
	for origin, wants := range want {
		for i, nk := range nodes {
			for _, sameNode := range []bool{true, false} {
				name := string(origin) + "/" + nk.name
				if !sameNode {
					name += "/other node"
				}
				t.Run(name, func(t *testing.T) {
					e := newEnrollEnv(t, false)
					pub, priv, _ := ed25519.GenerateKey(rand.Reader)
					ag := contract.Agent{ID: "agt_1", Profile: "builder", Name: "x", NodeID: "nA", NodeName: "node-a", PubKeyEd25519: pub,
						Fingerprint: contract.KeyFingerprint(pub), Status: contract.AgentActive, Origin: origin, CreatedAt: e.clock.Now()}
					if err := e.st.CreateAgent(context.Background(), ag); err != nil {
						t.Fatal(err)
					}
					nodeID := "nA"
					if !sameNode {
						nodeID = "nZ"
					}
					e.id.Set(netip.MustParseAddr("100.64.0.50"), contract.Caller{NodeID: nodeID, NodeName: "node-a", Tags: nk.tags, Caps: nk.caps})
					_, err := e.sessionFor(priv, pub, "100.64.0.50")
					ok := wants[i] && sameNode
					if ok && err != nil {
						t.Fatalf("want success, got %v", err)
					}
					if !ok {
						if err == nil {
							t.Fatal("want refusal, got a session")
						}
						if c := contract.CodeOf(err); c != contract.CodeNotGranted {
							t.Fatalf("code %s (%v)", c, err)
						}
					}
				})
			}
		}
	}
}

// Every request re-checks the row's rule, so revoking the grant on the tailnet side kills a live session.
func TestEnrollmentAgentRequestsReCheckTheRule(t *testing.T) {
	e := newEnrollEnv(t, false)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ag := contract.Agent{ID: "agt_1", Profile: "builder", Name: "x", NodeID: "nA", PubKeyEd25519: pub, Fingerprint: contract.KeyFingerprint(pub),
		Status: contract.AgentActive, Origin: contract.AgentOriginEnrollment, CreatedAt: e.clock.Now()}
	if err := e.st.CreateAgent(context.Background(), ag); err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("100.64.0.50")
	e.id.Set(addr, contract.Caller{NodeID: "nA", Tags: []string{enrollTag}, Caps: enrollGrantCaps()})
	sess, err := e.sessionFor(priv, pub, addr.String())
	if err != nil {
		t.Fatal(err)
	}
	signed := func() *http.Request {
		r := httptest.NewRequest("GET", "/v1/whoami", nil)
		r.RemoteAddr = addr.String() + ":5000"
		r.Header.Set("Authorization", "Tailvault "+sess.Token)
		nonce := strings.Repeat("r", 22) + time.Now().Format("150405.000000000")
		ts := e.clock.Now().Unix()
		sig := ed25519.Sign(priv, contract.RequestSigningString("GET", "/v1/whoami", nil, sess.Token, ts, nonce))
		r.Header.Set(contract.HeaderSignature, contract.SignatureHeader{TS: ts, Nonce: nonce, Sig: sig}.Format())
		return r
	}
	if c, err := e.aa.Authenticate(signed()); err != nil || c.AgentID != "agt_1" || c.Profile != "builder" {
		t.Fatalf("%+v %v", c, err)
	}
	// The tailnet admin removes the enroll grant: the very next request fails.
	e.id.Set(addr, contract.Caller{NodeID: "nA", Tags: []string{enrollTag}, Caps: grant("builder")})
	if _, err := e.aa.Authenticate(signed()); contract.CodeOf(err) != contract.CodeNotGranted {
		t.Fatalf("a profiles grant must not satisfy the enrollment rule: %v", err)
	}
}

// A node-less (not yet bound) enrollment agent authenticates nothing.
func TestUnboundEnrollmentAgentAuthenticatesNothing(t *testing.T) {
	e := newEnrollEnv(t, false)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	bu := e.clock.Now().Add(time.Hour)
	if err := e.st.CreateAgent(context.Background(), contract.Agent{ID: "agt_1", Profile: "builder", Name: "x", PubKeyEd25519: pub,
		Fingerprint: contract.KeyFingerprint(pub), Status: contract.AgentActive, Origin: contract.AgentOriginEnrollment, BindUntil: &bu, CreatedAt: e.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	e.id.Set(netip.MustParseAddr("100.64.0.50"), contract.Caller{NodeID: "nNew", Tags: []string{enrollTag}, Caps: enrollGrantCaps()})
	_, err := e.sessionFor(priv, pub, "100.64.0.50")
	if contract.CodeOf(err) != contract.CodeNotGranted {
		t.Fatalf("%v", err)
	}
}

// m1: the state of a request is only shown to a caller that proves it is the requester.
func TestUnknownKeyShowsRequestStateOnlyToTheRequester(t *testing.T) {
	for _, real := range []bool{false, true} {
		e := newEnrollEnv(t, real)
		ctx := context.Background()
		addr := "100.64.0.60"
		e.id.Set(netip.MustParseAddr(addr), contract.Caller{NodeID: "nReq", Tags: []string{enrollTag}, Caps: enrollGrantCaps()})
		e.id.Set(netip.MustParseAddr("100.64.0.61"), contract.Caller{NodeID: "nOther", Tags: []string{enrollTag}, Caps: enrollGrantCaps()})
		now := e.clock.Now()
		mk := func(id string, st contract.EnrollmentStatus, expires time.Time) (ed25519.PublicKey, ed25519.PrivateKey) {
			pub, priv, _ := ed25519.GenerateKey(rand.Reader)
			if err := e.st.CreateEnrollment(ctx, contract.EnrollmentRecord{ID: id, Status: st, Requester: contract.EnrollmentRequester{NodeID: "nReq"},
				Name: id, PublicKey: pub, Fingerprint: contract.KeyFingerprint(pub), SigHash: id, CreatedAt: now, ExpiresAt: expires, UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
			return pub, priv
		}
		type tc struct {
			id   string
			st   contract.EnrollmentStatus
			exp  time.Time
			code contract.ErrorCode
			kind string
		}
		for _, c := range []tc{
			{"enr_pending", contract.EnrollPending, now.Add(time.Minute), contract.CodeEnrollmentPending, "poll_approval"},
			{"enr_rejected", contract.EnrollRejected, now.Add(time.Minute), contract.CodeApprovalDenied, "stop"},
			{"enr_expired", contract.EnrollExpired, now.Add(-time.Minute), contract.CodeNotEnrolled, "enroll"},
			{"enr_lazy", contract.EnrollPending, now.Add(-time.Second), contract.CodeNotEnrolled, "enroll"}, // pending past its TTL
		} {
			pub, priv := mk(c.id, c.st, c.exp)
			_, err := e.sessionFor(priv, pub, addr)
			p := contract.AsProblem(err)
			if p == nil || p.Code != c.code || p.NextAction == nil || p.NextAction.Kind != c.kind || !strings.Contains(p.Detail, c.id) {
				t.Fatalf("%s: %v / %+v", c.id, err, p)
			}
			if !strings.Contains(p.Detail, "https://vault.example.ts.net:8443") && c.code == contract.CodeNotEnrolled {
				t.Fatalf("%s: vault url not interpolated: %q", c.id, p.Detail)
			}
			// Another node with the right key: plain not_enrolled (no oracle).
			_, err = e.sessionFor(priv, pub, "100.64.0.61")
			if p := contract.AsProblem(err); p == nil || p.Code != contract.CodeNotEnrolled || strings.Contains(p.Detail, c.id) {
				t.Fatalf("%s from another node: %v", c.id, err)
			}
			// The right node but a signature by someone else: plain not_enrolled.
			_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
			_, err = e.sessionFor(otherPriv, pub, addr)
			if p := contract.AsProblem(err); p == nil || p.Code != contract.CodeNotEnrolled || strings.Contains(p.Detail, c.id) {
				t.Fatalf("%s with a bad signature: %v", c.id, err)
			}
		}
		// A fingerprint nobody filed.
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		_, err := e.sessionFor(priv, pub, addr)
		if p := contract.AsProblem(err); p == nil || p.Code != contract.CodeNotEnrolled || strings.Contains(p.Detail, "enr_") {
			t.Fatalf("%v", err)
		}
	}
}

// not_agent_node for an enrollment row seen from a user-owned device uses the fixed message.
func TestEnrollmentRowFromUserDevice(t *testing.T) {
	e := newEnrollEnv(t, false)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_ = e.st.CreateAgent(context.Background(), contract.Agent{ID: "agt_1", Profile: "builder", Name: "x", NodeID: "nA", PubKeyEd25519: pub,
		Fingerprint: contract.KeyFingerprint(pub), Status: contract.AgentActive, Origin: contract.AgentOriginEnrollment, CreatedAt: e.clock.Now()})
	e.id.Set(netip.MustParseAddr("100.64.0.70"), contract.Caller{NodeID: "nA", NodeName: "laptop", Login: "me@example.com"})
	_, err := e.sessionFor(priv, pub, "100.64.0.70")
	if p := contract.AsProblem(err); p == nil || p.Code != contract.CodeNotAgentNode || p.Detail != contract.NotAgentNodeDetail {
		t.Fatalf("%v", err)
	}
}

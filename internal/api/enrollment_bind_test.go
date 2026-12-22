// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func mustAgents(t *testing.T, e *env) []contract.Agent {
	t.Helper()
	ags, err := e.st.ListAgents(t.Context(), contract.AgentFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return ags
}

// M8 over HTTP, path B end to end: the operator's untagged device files the request, the operator
// approves with a passkey, the device claims its join key (fake Tailscale), and the first signed
// session from the NEW tagged node binds the agent. Its brokered call works; a later session from
// any other node is refused.
func TestPathBBindOverHTTP(t *testing.T) {
	te := newTSEnv(t)
	if rec := te.configure("op-fresh"); rec.Code != 200 {
		t.Fatalf("configure: %d %s", rec.Code, rec.Body)
	}
	id, a, _ := te.pathB("claude-owner-host")
	te.approve(id)

	session := func(addr string) *httpResult {
		ts, n := time.Now().Unix(), nonce()
		rec := te.call("POST", "/v1/auth/session", jsonBody(contract.SessionRequest{KeyFP: a.fp(), TS: ts, Nonce: n,
			Signature: ed25519.Sign(a.priv, contract.SessionSigningString(a.fp(), ts, n))}), from(addr))
		return &httpResult{rec.Code, rec.Body.String()}
	}
	agentID := func() string {
		for _, x := range mustAgents(t, te.env) {
			if x.Fingerprint == a.fp() {
				return x.ID
			}
		}
		t.Fatal("no agent row for the request")
		return ""
	}
	boundNode := func() string {
		for _, x := range mustAgents(t, te.env) {
			if x.Fingerprint == a.fp() {
				return x.NodeID
			}
		}
		return "?"
	}

	// Approved but the join key is not claimed yet: the new node cannot bind.
	if r := session(nodeEnroll); r.code == 200 || !strings.Contains(r.body, string(contract.CodeNotGranted)) {
		t.Fatalf("bind before the claim: %d %s", r.code, r.body)
	}
	if boundNode() != "" {
		t.Fatal("a refused bind wrote node_id")
	}

	// Claim from the requester device.
	if rec := te.claim(a, id); rec.Code != 200 {
		t.Fatalf("claim: %d %s", rec.Code, rec.Body)
	}

	// The requester's own node cannot bind its agent either.
	if r := session(nodeUserDev); r.code == 200 {
		t.Fatalf("the requester node bound its own agent: %s", r.body)
	}
	if boundNode() != "" {
		t.Fatal("a refused bind wrote node_id")
	}

	// The new tagged node (nodeEnroll) binds on its first session and works.
	ag := &agent{e: te.env, addr: nodeEnroll, pub: a.pub, priv: a.priv, id: agentID()}
	ag.session()
	if boundNode() != "nN1" {
		t.Fatalf("agent bound to %q", boundNode())
	}
	rec := ag.do("GET", "/v1/whoami", nil)
	who := decode[contract.WhoAmI](t, rec)
	if rec.Code != 200 || who.Profile != "builder" || who.Agent != ag.id {
		t.Fatalf("whoami: %d %s", rec.Code, rec.Body)
	}
	if rec := ag.do("GET", "/b/github/repos/acme/x", nil); rec.Code != 200 {
		t.Fatalf("brokered call: %d %s", rec.Code, rec.Body)
	}

	// A later session from another node with the same key is refused, and the binding is unchanged.
	if r := session(nodeEnroll2); r.code == 200 || !strings.Contains(r.body, string(contract.CodeNotGranted)) {
		t.Fatalf("session from another node: %d %s", r.code, r.body)
	}
	if boundNode() != "nN1" {
		t.Fatalf("binding changed to %q", boundNode())
	}

	// Audit: one deny per refused bind, one allow.
	var allow, deny int
	for _, ev := range te.auditEvents("agent.bind") {
		switch ev.Decision {
		case "allow":
			allow++
		case "deny":
			deny++
			if ev.Meta["code"] == nil || ev.Meta["code"] == "" {
				t.Fatalf("deny without a code: %+v", ev)
			}
		}
	}
	if allow != 1 || deny != 2 {
		t.Fatalf("agent.bind audit: allow=%d deny=%d, want 1 and 2", allow, deny)
	}
}

type httpResult struct {
	code int
	body string
}

// SEC-12 (INPUT-4): the tailnet-only source gate runs before routing, so it covers every
// enrollment route, including the ones whose caller is identified by node (create, poll, join) and
// the join-credential admin routes. From a public address nothing reaches a handler.
func TestEnrollmentRoutesRefuseNonTailnetSources(t *testing.T) {
	te := newTSEnv(t)
	for _, tc := range []struct{ method, path string }{
		{"POST", "/v1/enrollments"},
		{"GET", "/v1/enrollments"},
		{"GET", "/v1/enrollments/enr_x"},
		{"POST", "/v1/enrollments/enr_x/join"},
		{"GET", "/v1/enrollments/enr_x/plan"},
		{"POST", "/v1/enrollments/enr_x/approve"},
		{"POST", "/v1/enrollments/enr_x/reject"},
		{"GET", "/v1/enrollment-join-credential"},
		{"PUT", "/v1/enrollment-join-credential"},
		{"DELETE", "/v1/enrollment-join-credential"},
		{"POST", "/v1/auth/session"},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			rec := te.do(tc.method, tc.path, strings.NewReader("{}"), from("203.0.113.7"), asOp("op-fresh"))
			p := wantCode(t, rec, contract.CodeNotGranted)
			if !strings.Contains(p.Detail, "not a tailnet address") {
				t.Fatalf("refused by something other than the source gate: %q", p.Detail)
			}
		})
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"context"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// An operator who is active every hour must survive past 12h (the idle
// window) and be cut off at 24h, with the browser dropping the cookie only at
// its Expires (e.auth models that).
func TestActiveSessionSurvivesPast12hAndDiesAt24h(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()
	_, ck := e.login(k1, uid, aliceAddr)
	for h := 1; h <= 23; h++ {
		e.clk.Advance(time.Hour)
		if _, err := e.auth(aliceAddr, ck); err != nil {
			t.Fatalf("active session rejected at hour %d: %v", h, err)
		}
	}
	e.clk.Advance(61 * time.Minute) // 24h01m
	if _, err := e.auth(aliceAddr, ck); contract.CodeOf(err) != contract.CodeSessionExpired {
		t.Fatalf("24h01m: %v", err)
	}
}

func TestSessionBoundToIssuingNode(t *testing.T) {
	e := newEnv(t)
	k1, _, uid := e.setup()
	_, ck := e.login(k1, uid, aliceAddr)
	// alice2Addr is another operator node of the same login: the only thing
	// stopping a replayed cookie is the node binding.
	if _, err := e.auth(alice2Addr, ck); contract.CodeOf(err) != contract.CodeSessionExpired {
		t.Fatalf("cookie replayed from alice's second node: %v", err)
	}
	if _, err := e.auth(aliceAddr, ck); err != nil {
		t.Fatalf("own node: %v", err)
	}
}

func TestCeremonyBoundToStartingNode(t *testing.T) {
	e := newEnv(t)
	// register: begin on nodeA, finish on nodeA2 (same login)
	k := newSoftKey(t, testRP, testOrigin)
	b := e.begin("/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "k"}, nil)
	w := e.do("/v1/auth/passkey/register/finish", alice2Addr, map[string]any{"challenge_id": b.ChallengeID, "credential": k.create(b.Options)}, nil)
	e.wantCode(w, 400, contract.CodeInvalidRequest)
	if ops, _ := e.st.ListOperators(context.Background()); len(ops) != 0 {
		t.Fatalf("operator created by cross-node register finish: %v", ops)
	}
	// login
	k1, _, uid := e.setup()
	lb := e.begin("/v1/auth/passkey/login/begin", aliceAddr, struct{}{}, nil)
	w = e.do("/v1/auth/passkey/login/finish", alice2Addr, map[string]any{"challenge_id": lb.ChallengeID, "credential": k1.get(lb.Options, uid)}, nil)
	e.wantCode(w, 400, contract.CodeInvalidRequest)
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("cookie issued")
	}
}

func TestStepUpBoundToSession(t *testing.T) {
	e := newEnv(t)
	k1, k2, uid := e.setup()
	_, ck1 := e.login(k1, uid, aliceAddr)
	_, ck2 := e.login(k2, uid, aliceAddr) // same operator, same node, other session
	e.clk.Advance(10 * time.Minute)
	b := e.begin("/v1/auth/passkey/stepup/begin", aliceAddr, struct{}{}, ck1)
	w := e.do("/v1/auth/passkey/stepup/finish", aliceAddr, map[string]any{"challenge_id": b.ChallengeID, "credential": k1.get(b.Options, uid)}, ck2)
	e.wantCode(w, 400, contract.CodeInvalidRequest)
	c2, err := e.auth(aliceAddr, ck2)
	if err != nil {
		t.Fatal(err)
	}
	if contract.CodeOf(e.svc.RequireStepUp(c2)) != contract.CodeStepUpRequired {
		t.Fatal("session 2 step-up was refreshed by session 1's ceremony")
	}
}

func TestUserVerificationRequired(t *testing.T) {
	// register: an attestation without the UV flag is rejected.
	e := newEnv(t)
	noUV := newSoftKey(t, testRP, testOrigin)
	noUV.noUV = true
	w, _ := e.register(noUV, aliceAddr, nil)
	e.wantCode(w, 400, contract.CodeInvalidRequest)
	if ops, _ := e.st.ListOperators(context.Background()); len(ops) != 0 {
		t.Fatalf("operator created from a no-UV attestation: %v", ops)
	}

	// login and step-up: register properly, then assert without UV.
	k1, k2, uid := e.setup()
	k1.noUV = true
	b := e.begin("/v1/auth/passkey/login/begin", aliceAddr, struct{}{}, nil)
	w = e.do("/v1/auth/passkey/login/finish", aliceAddr, map[string]any{"challenge_id": b.ChallengeID, "credential": k1.get(b.Options, uid)}, nil)
	e.wantCode(w, 403, contract.CodeNotGranted)
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("cookie issued for no-UV assertion")
	}

	_, ck := e.login(k2, uid, aliceAddr)
	e.clk.Advance(10 * time.Minute)
	sb := e.begin("/v1/auth/passkey/stepup/begin", aliceAddr, struct{}{}, ck)
	w = e.do("/v1/auth/passkey/stepup/finish", aliceAddr, map[string]any{"challenge_id": sb.ChallengeID, "credential": k1.get(sb.Options, uid)}, ck)
	e.wantCode(w, 403, contract.CodeNotGranted)
	c, _ := e.auth(aliceAddr, ck)
	if contract.CodeOf(e.svc.RequireStepUp(c)) != contract.CodeStepUpRequired {
		t.Fatal("no-UV assertion refreshed step-up")
	}
}

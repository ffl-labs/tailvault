// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func (e *senv) auditCount(action string) int {
	n := 0
	evs, _ := e.audit.Read(context.Background(), 0, 10000)
	for _, ev := range evs {
		if ev.Action == action {
			n++
		}
	}
	return n
}

func (e *senv) pendingApprovals(t *testing.T) []contract.Approval {
	t.Helper()
	aps, err := e.cfg.Approvals.List(context.Background(), contract.ApprovalFilter{Status: contract.ApprovalPending})
	if err != nil {
		t.Fatal(err)
	}
	return aps
}

// Review finding 1: the kind allow-list applies to rotation too. An agent
// with a rotate glob must not be able to rotate an operator's db_admin or
// ssh_ca secret unless policy `kinds` lists that kind.
func TestRotateEnforcesKindAllowList(t *testing.T) {
	e := newSecretsEnv(t, spo{rotateMode: "auto"})
	for _, k := range []string{"db_admin", "ssh_ca"} {
		rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "apps/" + k, "kind": k, "value": "operator-" + k}), asOp("op-fresh"))
		if rec.Code != 201 {
			t.Fatalf("operator %s secret: %d %s", k, rec.Code, rec.Body)
		}
		sec := decode[contract.Secret](t, rec)
		code, _, body := e.rotate("apps/"+k, map[string]any{"value": "agent-takeover"})
		if code != 403 {
			t.Fatalf("rotate %s by default: %d %s, want 403", k, code, body)
		}
		if p := problemFrom(t, body); p.Code != contract.CodeNotGranted {
			t.Errorf("rotate %s: code %q, want not_granted", k, p.Code)
		}
		if got := e.reveal(sec.ID); got != "operator-"+k {
			t.Errorf("refused rotation changed %s to %q", k, got)
		}
	}
	// A kind that is listed may be rotated.
	e.applyPolicy(spo{rotateMode: "auto", kinds: "[api_key, db_admin]"})
	if code, _, body := e.rotate("apps/db_admin", map[string]any{"value": "agent-v2"}); code != 200 {
		t.Errorf("rotate db_admin when kinds lists it: %d %s", code, body)
	}
	if code, _, _ := e.rotate("apps/ssh_ca", map[string]any{"value": "agent-v2"}); code != 403 {
		t.Errorf("rotate ssh_ca when only db_admin is listed: %d", code)
	}
}

// Review finding 2a: a write that loses after its approval was requested
// withdraws that approval, so the inbox holds one card per stored version.
func TestConcurrentApproveCreatesLeaveNoOrphanApproval(t *testing.T) {
	e := newSecretsEnv(t, spo{createMode: "approve"})
	const n = 8
	var wg sync.WaitGroup
	codes := make([]int, n)
	resps := make([]contract.SecretWriteResponse, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i], resps[i], _ = e.create("agents/builder/orphan", map[string]any{"kind": "generic", "value": "v" + strings.Repeat("x", i)})
		}()
	}
	wg.Wait()
	winner := ""
	for i, c := range codes {
		switch c {
		case 202:
			if winner != "" {
				t.Fatalf("two winners: %v", codes)
			}
			winner = resps[i].ApprovalID
		case 409:
		default:
			t.Fatalf("unexpected status %d", c)
		}
	}
	if winner == "" {
		t.Fatalf("no winner: %v", codes)
	}
	aps := e.pendingApprovals(t)
	if len(aps) != 1 || aps[0].ID != winner {
		t.Fatalf("%d pending approvals after the race, want exactly the winner's (%s): %+v", len(aps), winner, aps)
	}
}

// Review finding 2b/2c: an approval can only activate the very version it was
// issued for (same path AND same version number, matched by approval id and
// fingerprint), and a verdict that settles nothing is not audited as an
// activation.
func TestApprovalBoundToItsVersion(t *testing.T) {
	e := newSecretsEnv(t, spo{createMode: "approve"})
	code, real, body := e.create("agents/builder/bound", map[string]any{"kind": "generic", "value": "real"})
	if code != 202 {
		t.Fatalf("create: %d %s", code, body)
	}
	// A second approval for the same path and version number, but a different
	// fingerprint and no link from the stored version.
	caller := contract.Caller{Kind: contract.CallerAgent, AgentID: e.a.id, Profile: "builder"}
	forged, err := e.cfg.Approvals.Request(context.Background(), caller, contract.Action{
		Kind: contract.ActionSecret, SecretOp: "create", SecretPath: "agents/builder/bound", SecretVersion: 1,
		Fingerprint: "fp:forged", BodyPreview: "value masked",
	}, "builder/secrets/create", "forged")
	if err != nil {
		t.Fatal(err)
	}
	if forged.ID == real.ApprovalID {
		t.Fatal("forged approval was de-duplicated into the real one")
	}
	if e.decide(forged.ID, "approve") != 204 {
		t.Fatal("approve forged")
	}
	if s := mustSecret(t, e, "agents/builder/bound"); s.CurrentVersion != 0 {
		t.Fatalf("an approval for another fingerprint activated the version (current_version %d)", s.CurrentVersion)
	}
	if n := e.auditCount("secret.activate"); n != 0 {
		t.Errorf("%d secret.activate events for an approval that activated nothing", n)
	}
	// Denying a mismatched approval is not a rejection either.
	forged2, _ := e.cfg.Approvals.Request(context.Background(), caller, contract.Action{
		Kind: contract.ActionSecret, SecretOp: "create", SecretPath: "agents/builder/bound", SecretVersion: 1,
		Fingerprint: "fp:forged2", BodyPreview: "value masked",
	}, "builder/secrets/create", "forged2")
	if e.decide(forged2.ID, "deny") != 204 {
		t.Fatal("deny forged")
	}
	if s := mustSecret(t, e, "agents/builder/bound"); s.CurrentVersion != 0 {
		t.Fatal("denying a mismatched approval changed the secret")
	}
	if vs, _ := e.st.ListSecretVersions(context.Background(), mustSecret(t, e, "agents/builder/bound").ID); len(vs) != 1 || vs[0].Status != contract.VersionPending {
		t.Fatalf("the pending version was settled by a mismatched approval: %+v", vs)
	}
	if n := e.auditCount("secret.reject"); n != 0 {
		t.Errorf("%d secret.reject events for a verdict that rejected nothing", n)
	}
	// The real approval still works, and is audited exactly once.
	if e.decide(real.ApprovalID, "approve") != 204 {
		t.Fatal("approve real")
	}
	if s := mustSecret(t, e, "agents/builder/bound"); s.CurrentVersion != 1 {
		t.Fatalf("real approval: current_version %d", s.CurrentVersion)
	}
	if n := e.auditCount("secret.activate"); n != 1 {
		t.Errorf("%d secret.activate events, want 1", n)
	}
}

// Review finding 3: run --secret never releases a value an operator wrote,
// even if the secret itself was created by an agent.
func TestRunSecretRefusesOperatorRotatedVersion(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	if code, _, body := e.create("agents/builder/mixed", map[string]any{"kind": "api_key", "value": "agent-value"}); code != 201 {
		t.Fatalf("create: %d %s", code, body)
	}
	sec := mustSecret(t, e, "agents/builder/mixed")
	env := contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "agents/builder/mixed", Env: "K"}}}
	if rec := e.a.do("POST", "/v1/agent/secret-env", env); rec.Code != 200 {
		t.Fatalf("agent-written current version must be released: %d %s", rec.Code, rec.Body)
	}
	rec := e.do("POST", "/v1/secrets/"+sec.ID+"/versions", jsonBody(map[string]any{"value": "OPERATOR-PRIVATE-VALUE"}), asOp("op-fresh"))
	if rec.Code != 200 {
		t.Fatalf("operator rotate: %d %s", rec.Code, rec.Body)
	}
	rec = e.a.do("POST", "/v1/agent/secret-env", env)
	if rec.Code != 404 || strings.Contains(rec.Body.String(), "OPERATOR-PRIVATE-VALUE") {
		t.Fatalf("operator-written current version released: %d %s", rec.Code, rec.Body)
	}
}

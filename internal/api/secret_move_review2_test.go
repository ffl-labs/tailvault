// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
)

// An approval-mode agent rotate whose approval was requested on the old path
// must not leave a pending version that no verdict can settle: the rotate Tx
// sees the move and answers 409, and the secret stays rotatable.
func TestApprovalRotateRacingAMoveDoesNotWedgeTheSecret(t *testing.T) {
	e, hook := raceEnv(t, spo{}) // rotate needs approval
	moves := []moveSpec{mvSpec("github/pat", "apps/github/PAT")}
	pre := e.preview(moves, nil)
	if !pre.OK {
		t.Fatalf("preview: %+v", pre.Problems)
	}
	var moveCode int
	arm(hook, func() { moveCode = e.applyMove(moves, nil, pre).Code })
	code, _, body := e.rotate("github/pat", map[string]any{"value": "pending-CANARY"})
	if hook.Load() != nil {
		t.Fatal("the race hook never fired: the test proves nothing")
	}
	if moveCode != 200 {
		t.Fatalf("move: %d", moveCode)
	}
	if code != 409 {
		t.Fatalf("raced approval-mode rotate: %d %s, want 409", code, body)
	}
	sec := e.mustSecret("apps/github/PAT")
	vs, err := e.st.ListSecretVersions(context.Background(), sec.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		if v.Status == "pending_activation" {
			t.Fatalf("version %d is left pending and unsettleable", v.Version)
		}
	}
	// Retrying on the new path works and can be approved.
	code, resp, body := e.rotate("apps/github/PAT", map[string]any{"value": "retry-CANARY"})
	if code != 202 {
		t.Fatalf("retry on the new path: %d %s", code, body)
	}
	if dc := e.decide(resp.ApprovalID, "approve"); dc != 204 {
		t.Fatalf("approve: %d", dc)
	}
	if got := e.mustSecret("apps/github/PAT"); got.CurrentVersion != 2 {
		t.Fatalf("approved retry did not activate: current=%d", got.CurrentVersion)
	}
}

// An auto-activate agent create must not take the path of a live grace alias:
// stragglers on the old path would be served the planted value.
func TestAutoAgentCreateCannotTakeALiveAliasPath(t *testing.T) {
	e := newSecretsEnv(t, spo{createMode: "auto"})
	if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "agents/builder/legacy", "kind": "api_key", "value": "legacy-value"}), asOp("op-fresh")); rec.Code != 201 {
		t.Fatalf("seed: %d %s", rec.Code, rec.Body)
	}
	moves := []moveSpec{mvSpec("agents/builder/legacy", "agents/builder/renamed")}
	pre := e.preview(moves, nil)
	if !pre.OK {
		t.Fatalf("preview: %+v", pre.Problems)
	}
	if rec := e.applyMove(moves, nil, pre); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	code, _, body := e.create("agents/builder/legacy", map[string]any{"kind": "api_key", "value": "squat-CANARY"})
	if code != 409 || !strings.Contains(body, "alias") {
		t.Fatalf("auto agent create at a live alias path: %d %s", code, body)
	}
	if _, ok := e.secretByPath("agents/builder/legacy"); ok {
		t.Fatal("a secret was created at the alias path")
	}
	if _, b := e.useSecret("agents/builder/legacy"); strings.Contains(b, "squat-CANARY") {
		t.Fatal("the old path served the planted value")
	}
}

// A secret created in the target folder between preview and apply must not
// become reachable through the rewritten folder grant: the in-Tx re-plan
// differs from the preview, so the apply is a 409 and nothing changes.
func TestMoveRefusedWhenANewcomerAppearsInTheTargetFolder(t *testing.T) {
	hook := &atomic.Pointer[func()]{}
	e := newSecretsEnv(t, spo{}, func(c *api.Config) { c.Store = raceStore{c.Store, hook} })
	for _, p := range []string{"team/old/A", "team/old/B"} {
		if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": p, "kind": "password", "value": "v-" + p}), asOp("op-fresh")); rec.Code != 201 {
			t.Fatalf("seed %s: %d %s", p, rec.Code, rec.Body)
		}
	}
	if code := e.withOperatorPaths(t, `["team/old/*"]`); code != 200 {
		t.Fatalf("policy: %d", code)
	}
	moves := []moveSpec{mvSpec("team/old/A", "team/new/A"), mvSpec("team/old/B", "team/new/B")}
	pre := e.preview(moves, nil)
	if !pre.OK {
		t.Fatalf("preview: %+v", pre.Problems)
	}
	arm(hook, func() {
		if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "team/new/NEWCOMER", "kind": "password", "value": "newcomer-CANARY"}), asOp("op-fresh")); rec.Code != 201 {
			t.Errorf("newcomer create: %d", rec.Code)
		}
	})
	rec := e.applyMove(moves, nil, pre)
	if hook.Load() != nil {
		t.Fatal("the race hook never fired: the test proves nothing")
	}
	if rec.Code != 409 {
		t.Fatalf("apply: %d %s, want 409", rec.Code, rec.Body)
	}
	if _, ok := e.secretByPath("team/old/A"); !ok {
		t.Fatal("a refused move changed a path")
	}
	if code, body := e.useSecret("team/new/NEWCOMER"); code == 200 || strings.Contains(body, "newcomer-CANARY") {
		t.Fatalf("builder reached the newcomer: %d", code)
	}
}

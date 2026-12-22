// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// Review round 1 of the secret move: races with writers, transaction-time
// re-planning, and the effects Apply must carry (protected list, stored
// services, aliases), plus the fail-closed alias audit.

// raceStore runs a hook once, just before the first write path the API takes
// (Tx, or a bare version insert). It stands in for "another request committed
// between the handler's reads and its write".
type raceStore struct {
	contract.Store
	hook *atomic.Pointer[func()]
}

func (r raceStore) fire() {
	if f := r.hook.Swap(nil); f != nil {
		(*f)()
	}
}

func (r raceStore) Tx(ctx context.Context, fn func(tx contract.Store) error) error {
	r.fire()
	return r.Store.Tx(ctx, fn)
}

func (r raceStore) AddSecretVersion(ctx context.Context, v contract.SecretVersion) error {
	r.fire()
	return r.Store.AddSecretVersion(ctx, v)
}

func (r raceStore) AddPendingSecretVersion(ctx context.Context, v contract.SecretVersion) error {
	r.fire()
	return r.Store.AddPendingSecretVersion(ctx, v)
}

func raceEnv(t *testing.T, o spo) (*senv, *atomic.Pointer[func()]) {
	t.Helper()
	hook := &atomic.Pointer[func()]{}
	e := newSecretsEnv(t, o, func(c *api.Config) { c.Store = raceStore{c.Store, hook} })
	p := strings.Replace(secretsPolicy(o), `use: { paths: ["agents/builder/**"] }`, `use: { paths: ["agents/builder/**"], operator_paths: ["smtp/pass"] }`, 1)
	if rec := e.putPolicy(strings.NewReader(p)); rec.Code != 200 {
		t.Fatalf("apply operator_paths: %d %s", rec.Code, rec.Body)
	}
	return e, hook
}

func arm(h *atomic.Pointer[func()], f func()) { h.Store(&f) }

// opensCurrent proves the current version of the secret at path opens under the
// AAD of the path it has now, and holds want.
func (e *senv) opensCurrent(path, want string) {
	e.t.Helper()
	sec := e.mustSecret(path)
	v, err := e.st.GetSecretVersion(context.Background(), sec.ID, sec.CurrentVersion)
	if err != nil {
		e.t.Fatal(err)
	}
	pt, err := e.ring.Open(contract.VersionAAD(sec, v), v.Envelope)
	if err != nil {
		e.t.Fatalf("current version %d of %s does not open under its own path: %v", v.Version, path, err)
	}
	if string(pt) != want {
		e.t.Fatalf("current version of %s holds the wrong value", path)
	}
}

// An operator rotate that races a move must seal against the path the secret has
// when the version is inserted, not the one it read earlier.
func TestOperatorRotateRacingAMoveSealsUnderTheNewPath(t *testing.T) {
	e, hook := raceEnv(t, spo{})
	id := e.mustSecret("smtp/pass").ID
	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	pre := e.preview(moves, nil)
	var moveCode int
	arm(hook, func() { moveCode = e.applyMove(moves, nil, pre).Code })
	rec := e.do("POST", "/v1/secrets/"+id+"/versions", jsonBody(map[string]any{"value": secretSMTPRotated}), asOp("op-fresh"))
	if hook.Load() != nil {
		t.Fatal("the race hook never fired: the test proves nothing")
	}
	if moveCode != 200 || rec.Code != 200 {
		t.Fatalf("move %d, rotate %d %s", moveCode, rec.Code, rec.Body)
	}
	e.opensCurrent("mail/smtp/PASS", secretSMTPRotated)
	if code, body := e.useSecret("mail/smtp/PASS"); code != 200 || !strings.Contains(body, secretSMTPRotated) {
		t.Fatalf("use after the raced rotate: %d %s", code, body)
	}
}

// Same for an agent rotate (rotate.paths), which seals in secretwrite.
func TestAgentRotateRacingAMoveSealsUnderTheNewPath(t *testing.T) {
	e, hook := raceEnv(t, spo{rotateMode: "auto"})
	moves := []moveSpec{mvSpec("github/pat", "apps/github/PAT")}
	pre := e.preview(moves, nil)
	if !pre.OK {
		t.Fatalf("preview: %+v", pre.Problems)
	}
	var moveCode int
	arm(hook, func() { moveCode = e.applyMove(moves, nil, pre).Code })
	code, _, body := e.rotate("github/pat", map[string]any{"value": "agent-rotated-CANARY"})
	if hook.Load() != nil {
		t.Fatal("the race hook never fired: the test proves nothing")
	}
	if moveCode != 200 || code != 200 {
		t.Fatalf("move %d, rotate %d %s", moveCode, code, body)
	}
	e.opensCurrent("apps/github/PAT", "agent-rotated-CANARY")
}

// The apply plans again inside its transaction: a secret that appears at a
// target path after the preview is a 409, and nothing changes.
func TestMoveReplansInsideTheTransaction(t *testing.T) {
	e, hook := raceEnv(t, spo{})
	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	pre := e.preview(moves, nil)
	arm(hook, func() {
		rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "mail/smtp/PASS", "kind": "password", "value": "squatter"}), asOp("op-fresh"))
		if rec.Code != 201 {
			t.Errorf("create the squatter: %d %s", rec.Code, rec.Body)
		}
	})
	before := e.mustSecret("smtp/pass")
	rec := e.applyMove(moves, nil, pre)
	if hook.Load() != nil {
		t.Fatal("the race hook never fired: the test proves nothing")
	}
	wantCode(t, rec, contract.CodeConflict)
	if got := e.mustSecret("smtp/pass"); got.ID != before.ID {
		t.Fatalf("the secret moved or changed despite the 409: %+v", got)
	}
	if got := e.engine.Current().Profiles["builder"].Secrets.Use.OperatorPaths; len(got) != 1 || got[0] != "smtp/pass" {
		t.Fatalf("the policy changed despite the 409: %v", got)
	}
}

// A version that is pending activation appears after the plan: refused in the
// transaction (the move would otherwise re-seal around a version it must not touch).
func TestMoveRefusedWhenAVersionTurnsPendingAfterThePlan(t *testing.T) {
	e, hook := raceEnv(t, spo{}) // rotate needs approval
	moves := []moveSpec{mvSpec("github/pat", "apps/github/PAT")}
	pre := e.preview(moves, nil)
	arm(hook, func() {
		if code, _, body := e.rotate("github/pat", map[string]any{"value": "pending-CANARY"}); code != 202 {
			t.Errorf("pending rotate: %d %s", code, body)
		}
	})
	rec := e.applyMove(moves, nil, pre)
	if hook.Load() != nil {
		t.Fatal("the race hook never fired: the test proves nothing")
	}
	wantCode(t, rec, contract.CodeConflict)
	if _, err := e.st.GetSecretByPath(context.Background(), "github/pat"); err != nil {
		t.Fatalf("the secret moved although a version was pending: %v", err)
	}
	if strings.Contains(rec.Body.String(), "pending-CANARY") {
		t.Fatal("value in the response")
	}
}

// M4: the use of an old path is audited BEFORE the value is released; when the
// audit cannot be written the value is not released.
func TestAliasUseFailsClosedWhenTheAuditIsDown(t *testing.T) {
	var fa *failActionAudit
	e := moveEnv(t, func(c *api.Config) {
		fa = &failActionAudit{failAudit: failAudit{inner: c.Audit}, action: "secret.alias_use"}
		c.Audit = fa
	})
	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	pre := e.preview(moves, nil)
	if rec := e.applyMove(moves, nil, pre); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	fa.fail.Store(true)
	code, body := e.useSecret("smtp/pass")
	if code == 200 || strings.Contains(body, secretSMTP) {
		t.Fatalf("an unaudited alias use released the value: %d %s", code, body)
	}
	fa.fail.Store(false)
	if code, body := e.useSecret("smtp/pass"); code != 200 || !strings.Contains(body, secretSMTP) {
		t.Fatalf("alias use once the audit is back: %d", code)
	}
}

// M7: an agent create (approval mode) must not take a live grace alias's path.
func TestAgentCreateCannotTakeALiveAliasPath(t *testing.T) {
	e := newSecretsEnv(t, spo{createMode: "approve"})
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
	code, _, body := e.create("agents/builder/legacy", map[string]any{"kind": "api_key", "value": "squat"})
	if code != 409 || !strings.Contains(body, "alias") {
		t.Fatalf("agent create at a live alias path: %d %s", code, body)
	}
	if _, ok := e.secretByPath("agents/builder/legacy"); ok {
		t.Fatal("a secret was created at the alias path")
	}
}

// M16: moving a secret back onto its own live alias path deletes that alias.
func TestMovingBackDeletesTheAliasOfThePathItReturnsTo(t *testing.T) {
	e := moveEnv(t)
	there := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	if rec := e.applyMove(there, nil, e.preview(there, nil)); rec.Code != 200 {
		t.Fatalf("move there: %d %s", rec.Code, rec.Body)
	}
	back := []moveSpec{mvSpec("mail/smtp/PASS", "smtp/pass")}
	pre := e.preview(back, nil)
	if !pre.OK {
		t.Fatalf("preview back: %+v", pre.Problems)
	}
	if rec := e.applyMove(back, nil, pre); rec.Code != 200 {
		t.Fatalf("move back: %d %s", rec.Code, rec.Body)
	}
	for _, a := range decode[[]api.SecretAliasRow](t, e.do("GET", "/v1/secrets/aliases", nil, asOp("op-stale"))) {
		if a.OldPath == "smtp/pass" {
			t.Fatalf("the alias of the path the secret returned to survived: %+v", a)
		}
	}
	if code, body := e.useSecret("smtp/pass"); code != 200 || !strings.Contains(body, secretSMTP) {
		t.Fatalf("use at the returned path: %d", code)
	}
	if n := len(e.auditEvents("secret.alias_use")); n != 0 {
		t.Fatalf("a real path was audited as an alias use (%d)", n)
	}
}

// M14: the protected-paths list follows the move, in the same transaction.
func TestMoveRewritesTheProtectedPathsList(t *testing.T) {
	ctx := context.Background()
	e := moveEnv(t)
	if _, err := policy.SaveProtectedPaths(ctx, e.st, []string{"smtp/pass"}); err != nil {
		t.Fatal(err)
	}
	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	pre := e.preview(moves, nil)
	if rec := e.applyMove(moves, nil, pre); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	got, err := policy.LoadProtectedPaths(ctx, e.st)
	if err != nil || len(got) != 1 || got[0] != "mail/smtp/PASS" {
		t.Fatalf("protected paths = %v, %v", got, err)
	}
}

// M8d: an edit of the protected list between preview and apply is a stale plan.
func TestMoveRefusedWhenTheProtectedListChangedAfterThePreview(t *testing.T) {
	ctx := context.Background()
	e := moveEnv(t)
	if _, err := policy.SaveProtectedPaths(ctx, e.st, []string{"smtp/pass"}); err != nil {
		t.Fatal(err)
	}
	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	pre := e.preview(moves, nil)
	if _, err := policy.SaveProtectedPaths(ctx, e.st, []string{"smtp/pass", "github/pat"}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, e.applyMove(moves, nil, pre), contract.CodeConflict)
	if _, err := e.st.GetSecretByPath(ctx, "smtp/pass"); err != nil {
		t.Fatalf("the secret moved on a stale plan: %v", err)
	}
}

// M13: a stored service record follows the move at apply time. (The broker
// resolves a name from the policy first and from a stored record only when the
// policy does not define it, and a profile can only be granted a policy-defined
// service, so the record is asserted at the store: it is what a later policy
// without that service would serve.)
func TestStoredServiceFollowsTheMove(t *testing.T) {
	ctx := context.Background()
	e := moveEnv(t)
	svc := map[string]any{"upstream": "https://example.org", "inject": map[string]any{"header": "X-Stored", "format": "{{secret}}"}, "secret": "smtp/pass"}
	if rec := e.do("PUT", "/v1/services/stored", jsonBody(svc), asOp("op-fresh")); rec.Code != 200 {
		t.Fatalf("store the service: %d %s", rec.Code, rec.Body)
	}
	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	pre := e.preview(moves, nil)
	if rec := e.applyMove(moves, nil, pre); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	rec, err := e.st.GetServiceByName(ctx, "stored")
	if err != nil || rec.Spec.Secret != "mail/smtp/PASS" {
		t.Fatalf("stored service secret = %q, %v", rec.Spec.Secret, err)
	}
	if sec := e.mustSecret("mail/smtp/PASS"); rec.SecretID != "" && rec.SecretID != sec.ID {
		t.Fatalf("stored service secret id %q, want %q", rec.SecretID, sec.ID)
	}
}

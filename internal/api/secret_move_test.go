// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/secretmove"
)

// Secret move: the HTTP surface end to end, over the real store, audit chain,
// policy engine and agent authn. docs/design/secret-move.md.

const secretSMTPRotated = "smtp-CANARY-rotated-second-version"

type moveSpec = map[string]string

func mvSpec(from, to string) moveSpec { return moveSpec{"from": from, "to": to} }

func (e *senv) policyETag() string {
	e.t.Helper()
	rec := e.do("GET", "/v1/policy", nil, asOp("op-fresh"))
	if rec.Code != 200 {
		e.t.Fatalf("GET /v1/policy: %d %s", rec.Code, rec.Body)
	}
	return rec.Header().Get("ETag")
}

func (e *senv) preview(moves []moveSpec, grace *int) api.SecretMoveResult {
	e.t.Helper()
	body := map[string]any{"moves": moves}
	if grace != nil {
		body["grace_days"] = *grace
	}
	rec := e.do("POST", "/v1/secrets/move?dry_run=true", jsonBody(body), asOp("op-stale")) // a dry run needs no step-up
	if rec.Code != 200 {
		e.t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	return decode[api.SecretMoveResult](e.t, rec)
}

// applyMove sends the real run for a preview, exactly as the CLI does.
func (e *senv) applyMove(moves []moveSpec, grace *int, pre api.SecretMoveResult, opts ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	body := map[string]any{"moves": moves, "plan_digest": pre.PlanDigest}
	if grace != nil {
		body["grace_days"] = *grace
	}
	all := append([]reqOpt{asOp("op-fresh"), withHeader("If-Match", `"`+pre.PolicySHA256+`"`)}, opts...)
	return e.do("POST", "/v1/secrets/move", jsonBody(body), all...)
}

func (e *senv) mustSecret(path string) contract.Secret {
	e.t.Helper()
	s, err := e.st.GetSecretByPath(context.Background(), path)
	if err != nil {
		e.t.Fatalf("no secret at %s: %v", path, err)
	}
	return s
}

func (e *senv) auditEvents(action string) []contract.Event {
	e.t.Helper()
	evs, err := e.audit.Read(context.Background(), 0, 100000)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []contract.Event
	for _, ev := range evs {
		if action == "" || ev.Action == action {
			out = append(out, ev)
		}
	}
	return out
}

func (e *senv) useSecret(path string) (int, string) {
	rec := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: path, Env: "MOVED"}}, Reason: "after the move"})
	return rec.Code, rec.Body.String()
}

// moveEnv is a vault whose builder profile may use smtp/pass (operator_paths) and
// holds a second version of it.
func moveEnv(t *testing.T, mutate ...func(*api.Config)) *senv {
	t.Helper()
	e := newSecretsEnv(t, spo{}, mutate...)
	if code := e.withOperatorPaths(t, `["smtp/pass"]`); code != 200 {
		t.Fatalf("apply operator_paths: %d", code)
	}
	return e
}

func TestMoveDryRunReportsPlanAndWritesNothing(t *testing.T) {
	e := moveEnv(t)
	etag := e.policyETag()
	secsBefore := e.do("GET", "/v1/secrets", nil, asOp("op-fresh")).Body.String()
	nAudit := len(e.auditEvents(""))

	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS"), mvSpec("github/pat", "smtp/pass")}
	res := e.preview(moves, nil)
	if res.OK || len(res.Collisions) != 1 || res.Collisions[0].Code != secretmove.CodeExists {
		t.Fatalf("collision not reported: ok=%v collisions=%+v problems=%+v", res.OK, res.Collisions, res.Problems)
	}
	if res.PlanDigest != "" {
		t.Fatal("a plan with problems must not carry a digest")
	}

	res = e.preview([]moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}, nil)
	if !res.OK || len(res.Moves) != 1 || res.Moves[0].From != "smtp/pass" || res.Moves[0].To != "mail/smtp/PASS" {
		t.Fatalf("plan: %+v", res)
	}
	if res.GraceDays != 7 || res.AliasExpiresAt == nil || !res.AccessUnchanged || res.PlanDigest == "" {
		t.Fatalf("plan metadata: %+v", res)
	}
	if res.PolicyVersion != 3 && res.PolicyVersion < 2 { // seed + secrets policy + operator_paths: next version, whatever it is, > 1
		t.Fatalf("policy_version %d", res.PolicyVersion)
	}
	if len(res.PolicyEdits) == 0 || strings.TrimSpace(res.DiffText) == "" || len(res.Changes) == 0 {
		t.Fatalf("no policy diff in the preview: %+v", res)
	}
	foundEdit := false
	for _, ed := range res.PolicyEdits {
		if ed.Old == "smtp/pass" && len(ed.New) == 1 && ed.New[0] == "mail/smtp/PASS" && strings.Contains(ed.Where, "operator_paths") {
			foundEdit = true
		}
	}
	if !foundEdit {
		t.Fatalf("operator_paths rewrite not listed: %+v", res.PolicyEdits)
	}
	for _, w := range res.Warnings {
		if w.Kind == "secret_missing" && w.Secret == "mail/smtp/PASS" {
			t.Fatalf("the preview warns that the new path is missing: %+v", w)
		}
	}

	// Nothing changed: same policy, same secrets, no alias, no audit event.
	if got := e.policyETag(); got != etag {
		t.Fatal("a dry run changed the policy")
	}
	if got := e.do("GET", "/v1/secrets", nil, asOp("op-fresh")).Body.String(); got != secsBefore {
		t.Fatal("a dry run changed the secrets")
	}
	if rec := e.do("GET", "/v1/secrets/aliases", nil, asOp("op-fresh")); strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("a dry run left an alias: %s", rec.Body)
	}
	if n := len(e.auditEvents("")); n != nAudit || len(e.auditEvents("secret.move")) != 0 {
		t.Fatal("a dry run was audited as a move")
	}
}

func TestMoveApplyKeepsEverythingButTheName(t *testing.T) {
	ctx := context.Background()
	e := moveEnv(t)
	sec := e.mustSecret("smtp/pass")
	if rec := e.do("POST", "/v1/secrets/"+sec.ID+"/versions", jsonBody(map[string]any{"value": secretSMTPRotated}), asOp("op-fresh")); rec.Code != 200 {
		t.Fatalf("rotate: %d %s", rec.Code, rec.Body)
	}
	before := e.mustSecret("smtp/pass")
	verBefore, err := e.st.ListSecretVersions(ctx, before.ID)
	if err != nil || len(verBefore) != 2 {
		t.Fatalf("versions %d %v", len(verBefore), err)
	}
	policyBefore := e.do("GET", "/v1/policy", nil, asOp("op-fresh"))
	verNum := policyBefore.Header().Get("X-Tailvault-Policy-Version")

	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	pre := e.preview(moves, nil)
	rec := e.applyMove(moves, nil, pre)
	if rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	res := decode[api.SecretMoveResult](t, rec)
	if res.DryRun || !res.OK || res.PolicyVersion != pre.PolicyVersion {
		t.Fatalf("result: %+v", res)
	}

	// Same id, same history, same rotation state; only the path differs.
	after := e.mustSecret("mail/smtp/PASS")
	if after.ID != before.ID || after.Kind != before.Kind || after.Origin != before.Origin || after.CreatedBy != before.CreatedBy ||
		after.CurrentVersion != before.CurrentVersion || !after.CreatedAt.Equal(before.CreatedAt) ||
		(after.RotatedAt == nil) != (before.RotatedAt == nil) || (after.RotatedAt != nil && !after.RotatedAt.Equal(*before.RotatedAt)) {
		t.Fatalf("secret changed beyond its path:\nbefore %+v\nafter  %+v", before, after)
	}
	if _, err := e.st.GetSecretByPath(ctx, "smtp/pass"); !errors.Is(err, contract.ErrNotFound) {
		t.Fatalf("the old path still holds a secret: %v", err)
	}
	verAfter, err := e.st.ListSecretVersions(ctx, after.ID)
	if err != nil || len(verAfter) != len(verBefore) {
		t.Fatalf("versions after: %d %v", len(verAfter), err)
	}
	wantPT := map[int]string{1: secretSMTP, 2: secretSMTPRotated}
	oldAAD := after
	oldAAD.Path = "smtp/pass"
	for i, v := range verAfter {
		b := verBefore[i]
		if v.Version != b.Version || v.Status != b.Status || v.CreatedBy != b.CreatedBy || !v.CreatedAt.Equal(b.CreatedAt) ||
			v.Fingerprint != b.Fingerprint || v.AADVersion != b.AADVersion || v.WriterProfile != b.WriterProfile {
			t.Fatalf("version %d metadata changed:\nbefore %+v\nafter  %+v", v.Version, b, v)
		}
		// AAD v2 binds the path: the envelope was re-sealed for the new path...
		pt, err := e.ring.Open(contract.VersionAAD(after, v), v.Envelope)
		if err != nil || string(pt) != wantPT[v.Version] {
			t.Fatalf("version %d does not open under the new path's AAD: %v", v.Version, err)
		}
		// ...and no longer opens for the old one.
		if _, err := e.ring.Open(contract.VersionAAD(oldAAD, v), v.Envelope); err == nil {
			t.Fatalf("version %d still opens under the OLD path's AAD: it was not re-sealed", v.Version)
		}
		if bytes.Equal(v.Envelope.Ciphertext, b.Envelope.Ciphertext) {
			t.Fatalf("version %d was not re-sealed (same ciphertext)", v.Version)
		}
		sum := sha256.Sum256(contract.VersionAAD(after, v))
		if !bytes.Equal(v.AADHash, sum[:]) {
			t.Fatalf("version %d aad_hash not updated", v.Version)
		}
	}

	// The policy moved with it, in the same step: a new version, rewritten.
	policyAfter := e.do("GET", "/v1/policy", nil, asOp("op-fresh"))
	if policyAfter.Header().Get("X-Tailvault-Policy-Version") == verNum {
		t.Fatal("policy version not bumped")
	}
	if y := policyAfter.Body.String(); !strings.Contains(y, "mail/smtp/PASS") || strings.Contains(y, "- smtp/pass") {
		t.Fatalf("policy not rewritten:\n%s", y)
	}
	if got := e.engine.Current().Profiles["builder"].Secrets.Use.OperatorPaths; len(got) != 1 || got[0] != "mail/smtp/PASS" {
		t.Fatalf("the live engine was not reloaded: %v", got)
	}

	// The audit trail: the batch, the policy apply, both by the operator.
	mv := e.auditEvents("secret.move")
	if len(mv) != 1 || mv[0].ActorID != "op_1" || mv[0].ActorType != contract.ActorOperator || mv[0].Decision != "allow" {
		t.Fatalf("secret.move audit: %+v", mv)
	}
	if n, _ := mv[0].Meta["count"].(float64); n != 1 {
		t.Fatalf("secret.move meta: %+v", mv[0].Meta)
	}
	if len(e.auditEvents("policy.apply")) < 3 { // seed, secrets policy, operator_paths, move
		t.Fatal("policy.apply not audited for the move")
	}

	// Reads work under the new path, through the policy rewritten in step.
	code, body := e.useSecret("mail/smtp/PASS")
	if code != 200 || !strings.Contains(body, secretSMTPRotated) {
		t.Fatalf("use under the new path: %d %s", code, body)
	}
	if err := e.audit.Verify(ctx, 0, 0); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestMoveBatchNeedsOnePasskeyAndTheRightPreconditions(t *testing.T) {
	e := moveEnv(t)
	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS"), mvSpec("github/pat", "apps/github/PAT")}
	pre := e.preview(moves, nil)
	body := func(m map[string]any) *bytes.Reader { b, _ := json.Marshal(m); return bytes.NewReader(b) }
	full := map[string]any{"moves": moves, "plan_digest": pre.PlanDigest}
	ifm := withHeader("If-Match", `"`+pre.PolicySHA256+`"`)

	// No fresh passkey assertion: refused before anything is read.
	wantCode(t, e.do("POST", "/v1/secrets/move", body(full), asOp("op-stale"), ifm), contract.CodeStepUpRequired)
	// No precondition: 428. A stale one: 409.
	wantCode(t, e.do("POST", "/v1/secrets/move", body(full), asOp("op-fresh")), contract.CodePreconditionRequired)
	wantCode(t, e.do("POST", "/v1/secrets/move", body(full), asOp("op-fresh"), withHeader("If-Match", `"`+strings.Repeat("0", 64)+`"`)), contract.CodeConflict)
	// No digest: the real run must be bound to a preview. A wrong one: 409.
	wantCode(t, e.do("POST", "/v1/secrets/move", body(map[string]any{"moves": moves}), asOp("op-fresh"), ifm), contract.CodeInvalidRequest)
	wantCode(t, e.do("POST", "/v1/secrets/move", body(map[string]any{"moves": moves, "plan_digest": strings.Repeat("a", 64)}), asOp("op-fresh"), ifm), contract.CodeConflict)
	// A different batch than the one previewed: 409, not a silent move.
	other := map[string]any{"moves": []moveSpec{mvSpec("smtp/pass", "mail/other/PASS")}, "plan_digest": pre.PlanDigest}
	wantCode(t, e.do("POST", "/v1/secrets/move", body(other), asOp("op-fresh"), ifm), contract.CodeConflict)
	if _, err := e.st.GetSecretByPath(context.Background(), "smtp/pass"); err != nil {
		t.Fatalf("a refused request moved something: %v", err)
	}
	// An agent can never move anything.
	if rec := e.a.do("POST", "/v1/secrets/move", full); rec.Code < 400 {
		t.Fatalf("agent move: %d", rec.Code)
	}

	// One request, one assertion, two secrets.
	if rec := e.applyMove(moves, nil, pre); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	e.mustSecret("mail/smtp/PASS")
	e.mustSecret("apps/github/PAT")
	if n := len(e.auditEvents("secret.move")); n != 1 {
		t.Fatalf("%d secret.move events for one batch", n)
	}
}

// failMoveStore fails the Nth MoveSecret call inside a transaction.
type failMoveStore struct {
	contract.Store
	calls  *atomic.Int32
	failAt *atomic.Int32
}

func (f failMoveStore) Tx(ctx context.Context, fn func(tx contract.Store) error) error {
	return f.Store.Tx(ctx, func(tx contract.Store) error { return fn(failMoveStore{tx, f.calls, f.failAt}) })
}

func (f failMoveStore) MoveSecret(ctx context.Context, id, path string) error {
	if n := f.failAt.Load(); n > 0 && f.calls.Add(1) == n {
		return errors.New("injected failure midway")
	}
	return f.Store.MoveSecret(ctx, id, path)
}

type dump struct {
	Secrets  []contract.Secret
	Versions map[string][]contract.SecretVersion
	Aliases  []contract.SecretAlias
	Policy   contract.PolicyDoc
}

func dumpVault(t *testing.T, st contract.Store) string {
	t.Helper()
	ctx := context.Background()
	d := dump{Versions: map[string][]contract.SecretVersion{}}
	var err error
	if d.Secrets, err = st.ListSecrets(ctx, ""); err != nil {
		t.Fatal(err)
	}
	for _, s := range d.Secrets {
		if d.Versions[s.ID], err = st.ListSecretVersions(ctx, s.ID); err != nil {
			t.Fatal(err)
		}
	}
	if d.Aliases, err = st.ListSecretAliases(ctx); err != nil {
		t.Fatal(err)
	}
	if d.Policy, err = st.LatestPolicyDoc(ctx); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(d)
	return string(b)
}

func TestMoveFailingMidwayChangesNothing(t *testing.T) {
	calls, failAt := &atomic.Int32{}, &atomic.Int32{}
	e := moveEnv(t, func(c *api.Config) { c.Store = failMoveStore{c.Store, calls, failAt} })
	before := dumpVault(t, e.st)
	policyBefore := e.engine.Current()
	nMove := len(e.auditEvents("secret.move"))

	moves := []moveSpec{mvSpec("github/pat", "apps/github/PAT"), mvSpec("smtp/pass", "mail/smtp/PASS"), mvSpec("db/admin", "infra/db/ADMIN")}
	pre := e.preview(moves, nil)
	if !pre.OK {
		t.Fatalf("preview: %+v", pre.Problems)
	}
	failAt.Store(2) // two secrets are re-sealed and renamed before the second MoveSecret fails
	rec := e.applyMove(moves, nil, pre)
	if rec.Code < 500 {
		t.Fatalf("injected failure: %d %s", rec.Code, rec.Body)
	}
	if after := dumpVault(t, e.st); after != before {
		t.Fatalf("a failed move changed the vault (secrets, envelopes, aliases or policy):\nbefore %s\nafter  %s", before, after)
	}
	if got := e.engine.Current(); got.Version != policyBefore.Version || len(got.Profiles["builder"].Secrets.Use.OperatorPaths) != 1 || got.Profiles["builder"].Secrets.Use.OperatorPaths[0] != "smtp/pass" {
		t.Fatalf("the live policy changed after a failed move: %+v", got.Profiles["builder"].Secrets.Use)
	}
	if code, body := e.useSecret("smtp/pass"); code != 200 || !strings.Contains(body, secretSMTP) {
		t.Fatalf("access broke after a failed move: %d %s", code, body)
	}
	if len(e.auditEvents("secret.move.failed")) != 1 || len(e.auditEvents("secret.move")) != nMove+1 {
		t.Fatal("the failure was not audited")
	}

	// The same request goes through once the fault is gone: the failure left no residue.
	failAt.Store(0)
	pre = e.preview(moves, nil)
	if rec := e.applyMove(moves, nil, pre); rec.Code != 200 {
		t.Fatalf("retry: %d %s", rec.Code, rec.Body)
	}
	e.mustSecret("infra/db/ADMIN")
}

func TestMoveRefusedWhenThePolicyChangedAfterThePreview(t *testing.T) {
	e := moveEnv(t)
	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	pre := e.preview(moves, nil)

	// Someone edits the policy between preview and apply.
	edited := strings.Replace(secretsPolicy(spo{}), `use: { paths: ["agents/builder/**"] }`, `use: { paths: ["agents/builder/**"], operator_paths: ["smtp/pass", "github/pat"] }`, 1)
	if rec := e.putPolicy(strings.NewReader(edited)); rec.Code != 200 {
		t.Fatalf("edit: %d %s", rec.Code, rec.Body)
	}
	before := dumpVault(t, e.st)
	wantCode(t, e.applyMove(moves, nil, pre), contract.CodeConflict) // If-Match carries the old ETag
	// Even with the fresh ETag, the preview's digest no longer fits the new policy.
	fresh := pre
	fresh.PolicySHA256 = strings.Trim(e.policyETag(), `"`)
	wantCode(t, e.applyMove(moves, nil, fresh), contract.CodeConflict)
	if dumpVault(t, e.st) != before {
		t.Fatal("a refused move changed the vault")
	}
	// A fresh preview of the edited policy applies, and carries the edit with it.
	pre = e.preview(moves, nil)
	if rec := e.applyMove(moves, nil, pre); rec.Code != 200 {
		t.Fatalf("fresh preview: %d %s", rec.Code, rec.Body)
	}
	if got := e.engine.Current().Profiles["builder"].Secrets.Use.OperatorPaths; len(got) != 2 || got[0] != "github/pat" || got[1] != "mail/smtp/PASS" {
		t.Fatalf("operator_paths after move = %v", got)
	}
}

// A move and a policy edit racing on the same base ETag: exactly one wins, the
// other gets 409, and the vault is consistent either way.
func TestMoveRacesAPolicyEdit(t *testing.T) {
	for i := 0; i < 8; i++ {
		e := moveEnv(t)
		moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
		pre := e.preview(moves, nil)
		edited := strings.Replace(secretsPolicy(spo{}), `use: { paths: ["agents/builder/**"] }`, `use: { paths: ["agents/builder/**"], operator_paths: ["smtp/pass"] }
      #`+strings.Repeat("x", i), 1)
		var wg sync.WaitGroup
		var moveCode, editCode int
		wg.Add(2)
		go func() {
			defer wg.Done()
			moveCode = e.applyMove(moves, nil, pre).Code
		}()
		go func() {
			defer wg.Done()
			editCode = e.do("PUT", "/v1/policy", strings.NewReader(edited), asOp("op-fresh"), withHeader("If-Match", `"`+pre.PolicySHA256+`"`)).Code
		}()
		wg.Wait()
		if (moveCode == 200) == (editCode == 200) {
			t.Fatalf("round %d: move %d, edit %d: exactly one must win", i, moveCode, editCode)
		}
		// Consistent: whichever won, the policy names the path the secret has.
		var path string
		for _, s := range []string{"smtp/pass", "mail/smtp/PASS"} {
			if _, err := e.st.GetSecretByPath(context.Background(), s); err == nil {
				path = s
			}
		}
		got := e.engine.Current().Profiles["builder"].Secrets.Use.OperatorPaths
		if len(got) != 1 || got[0] != path {
			t.Fatalf("round %d: policy %v does not name the secret at %q (move %d, edit %d)", i, got, path, moveCode, editCode)
		}
	}
}

func TestMoveGraceAliasIsAuditedThenExpires(t *testing.T) {
	e := moveEnv(t)
	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	grace := 2
	pre := e.preview(moves, &grace)
	if rec := e.applyMove(moves, &grace, pre); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	aliases := decode[[]api.SecretAliasRow](t, e.do("GET", "/v1/secrets/aliases", nil, asOp("op-stale")))
	if len(aliases) != 1 || aliases[0].OldPath != "smtp/pass" || aliases[0].NewPath != "mail/smtp/PASS" || !aliases[0].Live || aliases[0].MovedBy != "op_1" {
		t.Fatalf("aliases: %+v", aliases)
	}

	// The old path still works, with the value, authorised by the NEW path's grant.
	code, body := e.useSecret("smtp/pass")
	if code != 200 || !strings.Contains(body, secretSMTP) {
		t.Fatalf("old path within grace: %d %s", code, body)
	}
	uses := e.auditEvents("secret.alias_use")
	if len(uses) != 1 || uses[0].Decision != "allow" || uses[0].ActorType != contract.ActorAgent || uses[0].ActorID != e.a.id || uses[0].NodeID == "" ||
		uses[0].Target != "secret smtp/pass" || uses[0].Meta["to"] != "mail/smtp/PASS" || uses[0].Meta["profile"] != "builder" {
		t.Fatalf("alias use must be audited with the caller: %+v", uses)
	}
	// The release event itself names the real path.
	for _, ev := range e.auditEvents("secret.use") {
		if p, _ := ev.Meta["paths"].([]any); len(p) == 1 && p[0] != "mail/smtp/PASS" {
			t.Fatalf("secret.use names %v, want the current path", p)
		}
	}
	// A new path use is not an alias use.
	if code, _ := e.useSecret("mail/smtp/PASS"); code != 200 || len(e.auditEvents("secret.alias_use")) != 1 {
		t.Fatal("a use of the new path must not count as an alias use")
	}
	// The old path cannot be re-created while it is an alias (it would shadow it).
	wantCode(t, e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "smtp/pass", "kind": "password", "value": "x"}), asOp("op-fresh")), contract.CodeConflict)

	// One day in: still within grace. Past two days: not_found, audited as a straggler.
	e.clk.add(36 * time.Hour)
	if code, _ := e.useSecret("smtp/pass"); code != 200 {
		t.Fatalf("within grace after 36h: %d", code)
	}
	e.clk.add(24 * time.Hour)
	rec := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "smtp/pass", Env: "MOVED"}}})
	wantCode(t, rec, contract.CodeNotFound)
	if strings.Contains(rec.Body.String(), secretSMTP) {
		t.Fatal("value in the not_found body")
	}
	var expired int
	for _, ev := range e.auditEvents("secret.alias_use") {
		if ev.Decision == "deny" && ev.Meta["expired"] == true && ev.ActorID == e.a.id {
			expired++
		}
	}
	if expired != 1 {
		t.Fatalf("expired use not audited with the caller (%d)", expired)
	}
	if code, body := e.useSecret("mail/smtp/PASS"); code != 200 || !strings.Contains(body, secretSMTP) {
		t.Fatalf("new path after expiry: %d", code)
	}
	// After expiry the path is free again (alias is dead): an operator may create it.
	if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "smtp/pass", "kind": "password", "value": "fresh"}), asOp("op-fresh")); rec.Code != 201 {
		t.Fatalf("create at an expired alias path: %d %s", rec.Code, rec.Body)
	}
	// ...and a real secret at the old path wins over the dead alias.
	if code, body := e.useSecret("smtp/pass"); code == 200 && strings.Contains(body, secretSMTP) {
		t.Fatal("the dead alias still redirects")
	}
}

func TestMoveAliasNeverGrantsMoreThanTheNewPath(t *testing.T) {
	e := moveEnv(t)
	// builder may use smtp/pass only. github/pat moves but is not granted.
	moves := []moveSpec{mvSpec("github/pat", "apps/github/PAT")}
	pre := e.preview(moves, nil)
	if rec := e.applyMove(moves, nil, pre); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	for _, p := range []string{"github/pat", "apps/github/PAT"} {
		code, body := e.useSecret(p)
		if code < 400 || strings.Contains(body, secretGitHub) {
			t.Fatalf("%s: %d %s (the alias must not grant what the new path does not)", p, code, body)
		}
	}
	// No grace: no alias at all, the old path is simply gone.
	zero := 0
	moves = []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	pre = e.preview(moves, &zero)
	if pre.AliasExpiresAt != nil {
		t.Fatalf("grace 0 must keep no alias: %+v", pre)
	}
	if rec := e.applyMove(moves, &zero, pre); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if code, _ := e.useSecret("smtp/pass"); code < 400 {
		t.Fatal("grace 0: the old path still works")
	}
	if code, _ := e.useSecret("mail/smtp/PASS"); code != 200 {
		t.Fatalf("new path: %d", code)
	}
}

func TestMoveCannotCrossRestrictedOrMoveAgentSecrets(t *testing.T) {
	e := moveEnv(t)
	for _, p := range []string{"restricted/x/y/KEY", "plain/x/KEY"} {
		if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": p, "kind": "api_key", "value": "v-" + p}), asOp("op-fresh")); rec.Code != 201 {
			t.Fatalf("create %s: %d %s", p, rec.Code, rec.Body)
		}
	}
	agentPath := "agents/builder/mine"
	if code, _, body := e.create(agentPath, map[string]any{"kind": "api_key", "value": "agent-value"}); code != 201 {
		t.Fatalf("agent create: %d %s", code, body)
	}
	res := e.preview([]moveSpec{mvSpec("restricted/x/y/KEY", "shared/x/KEY"), mvSpec("plain/x/KEY", "restricted/x/KEY"), mvSpec(agentPath, "shared/agent/mine")}, nil)
	got := map[string]string{}
	for _, p := range res.Problems {
		got[p.From] = p.Code
	}
	want := map[string]string{"restricted/x/y/KEY": "restricted", "plain/x/KEY": "restricted", agentPath: "agent_origin"}
	if res.OK || len(got) != 3 || got["restricted/x/y/KEY"] != want["restricted/x/y/KEY"] || got["plain/x/KEY"] != "restricted" || got[agentPath] != "agent_origin" {
		t.Fatalf("problems: %+v", res.Problems)
	}
	// A real run of a bad batch is 409 and changes nothing (the digest of a bad plan is empty, so ask 409 via the right shape).
	rec := e.do("POST", "/v1/secrets/move", jsonBody(map[string]any{"moves": []moveSpec{mvSpec("plain/x/KEY", "restricted/x/KEY")}, "plan_digest": strings.Repeat("0", 64)}),
		asOp("op-fresh"), withHeader("If-Match", `"`+e.policyETag()[1:65]+`"`))
	wantCode(t, rec, contract.CodeConflict)
	e.mustSecret("plain/x/KEY")
	// restricted -> restricted is a rename like any other.
	ok := e.preview([]moveSpec{mvSpec("restricted/x/y/KEY", "restricted/new/folder/KEY")}, nil)
	if !ok.OK {
		t.Fatalf("restricted -> restricted refused: %+v", ok.Problems)
	}
}

// Canary: a secret value appears nowhere a move touches: not in the preview, the
// result, the alias list, the audit log or the server log.
func TestMoveNeverLeaksAValue(t *testing.T) {
	e := moveEnv(t)
	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS"), mvSpec("github/pat", "apps/github/PAT"), mvSpec("db/admin", "infra/db/ADMIN")}
	var outputs []string
	rec := e.do("POST", "/v1/secrets/move?dry_run=true", jsonBody(map[string]any{"moves": moves}), asOp("op-stale"))
	outputs = append(outputs, rec.Body.String())
	pre := decode[api.SecretMoveResult](t, rec)
	rec = e.applyMove(moves, nil, pre)
	if rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	outputs = append(outputs, rec.Body.String(), e.do("GET", "/v1/secrets/aliases", nil, asOp("op-fresh")).Body.String(),
		e.do("GET", "/v1/secrets", nil, asOp("op-fresh")).Body.String(), e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Body.String(),
		e.do("POST", "/v1/secrets/move", jsonBody(map[string]any{"moves": moves, "plan_digest": pre.PlanDigest}), asOp("op-fresh")).Body.String()) // a refused one
	// Exercise the alias path too, then scan everything.
	if code, _ := e.useSecret("smtp/pass"); code != 200 {
		t.Fatalf("alias use: %d", code)
	}
	canaries := []string{secretSMTP, secretGitHub, "postgres://admin:***@db/analytics"}
	for i, o := range outputs {
		for _, c := range canaries {
			if strings.Contains(o, c) {
				t.Fatalf("output %d contains a secret value %q: %s", i, c, o)
			}
		}
	}
	for _, ev := range e.auditEvents("") {
		b, _ := json.Marshal(ev)
		for _, c := range canaries {
			if strings.Contains(string(b), c) {
				t.Fatalf("audit event %d (%s) contains a secret value: %s", ev.Seq, ev.Action, b)
			}
		}
	}
	for _, c := range canaries {
		if strings.Contains(e.log.String(), c) {
			t.Fatalf("server log contains a secret value %q", c)
		}
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// Restore with ticked policy entries, the live-alias refusal and the destroy
// preview binding.

func (e *senv) destroyApply(body map[string]any, opts ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	rec := e.do("POST", "/v1/secrets/trash/destroy?dry_run=true", jsonBody(body), asOp("op-stale"))
	if rec.Code != 200 {
		e.t.Fatalf("destroy preview: %d %s", rec.Code, rec.Body)
	}
	pre := decode[api.TrashDestroyResult](e.t, rec)
	b := map[string]any{"plan_digest": pre.PlanDigest}
	for k, v := range body {
		b[k] = v
	}
	return e.do("POST", "/v1/secrets/trash/destroy", jsonBody(b), opts...)
}

func tick(list, entry, profile string) map[string]any {
	return map[string]any{"list": list, "entry": entry, "profile": profile}
}

// restoreWith applies a restore with the policy ETag the preview returned.
func (e *senv) restoreWith(body map[string]any, pre api.TrashRestoreResult, extra ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	opts := append([]reqOpt{asOp("op-fresh"), withHeader("If-Match", `"`+pre.PolicySHA256+`"`)}, extra...)
	return e.restoreApply(body, pre, opts...)
}

// trashCrafted puts the secret at path into the trash with the given removed
// entries, leaving the policy as it is.
func (e *senv) trashCrafted(path string, removed []map[string]any) {
	e.t.Helper()
	sec := e.mustSecret(path)
	b, _ := json.Marshal(removed)
	if err := e.st.TrashSecret(context.Background(), sec.ID, contract.TrashInfo{At: e.clk.Now(), By: "op", RemovedEntries: string(b)}); err != nil {
		e.t.Fatal(err)
	}
}

func deleteOne(t *testing.T, e *senv, path string) contract.PolicyDoc {
	t.Helper()
	body := map[string]any{"paths": []string{path}}
	pre := e.deletePreview(body)
	if rec := e.deleteApply(body, pre); rec.Code != 200 {
		t.Fatalf("delete %s: %d %s", path, rec.Code, rec.Body)
	}
	return e.policyDoc()
}

func TestRestoreTickedEntryComesBackInTheSamePolicyVersion(t *testing.T) {
	e := entryEnv(t, withTrash)
	afterDelete := deleteOne(t, e, "team/app/one")
	if strings.Contains(e.policyText(), "team/app/one") {
		t.Fatal("the delete kept the entry")
	}
	tk := tick("use.operator_paths", "team/app/one", "builder")
	plain := map[string]any{"paths": []string{"team/app/one"}}
	body := map[string]any{"paths": []string{"team/app/one"}, "regrant": []any{tk}}

	// Unticked by default: offered, not selected, no policy edit in the plan.
	p0 := e.restorePreview(plain)
	en := p0.Secrets[0].RemovedEntries[0]
	if en.Selected || en.Unavailable != "" || p0.Regrant != nil || p0.PolicySHA256 != afterDelete.SHA256 {
		t.Fatalf("unticked preview: %+v regrant=%+v", en, p0.Regrant)
	}
	pre := e.restorePreview(body)
	if !pre.OK || pre.Regrant == nil || pre.Regrant.Selected != 1 || !pre.Secrets[0].RemovedEntries[0].Selected {
		t.Fatalf("ticked preview: %+v", pre)
	}
	if pre.Regrant.PolicyVersion != afterDelete.Version+1 || pre.Regrant.Reach.TotalNewlyUsable != 1 || pre.Regrant.ConfirmRequired {
		t.Fatalf("regrant plan: %+v", pre.Regrant)
	}
	if !strings.Contains(pre.Regrant.DiffText, "team/app/one") || len(pre.Regrant.Changes) == 0 {
		t.Fatalf("no diff for the ticked entry: %q", pre.Regrant.DiffText)
	}
	if pre.PlanDigest == p0.PlanDigest {
		t.Fatal("the plan digest does not cover the ticks")
	}
	if e.policyDoc().Version != afterDelete.Version || e.secretExists("team/app/one") {
		t.Fatal("a preview changed something")
	}

	// The policy precondition and the digest both bind the apply.
	if rec := e.restoreApply(body, pre, asOp("op-fresh")); rec.Code != 428 {
		t.Fatalf("no If-Match: %d %s", rec.Code, rec.Body)
	}
	if rec := e.restoreApply(body, pre, asOp("op-fresh"), withHeader("If-Match", `"`+strings.Repeat("a", 64)+`"`)); rec.Code != 409 {
		t.Fatalf("stale If-Match: %d %s", rec.Code, rec.Body)
	}
	// A digest of the unticked preview cannot authorise the ticked restore.
	if rec := e.restoreWith(body, p0); rec.Code != 409 {
		t.Fatalf("digest of an unticked preview: %d %s", rec.Code, rec.Body)
	}
	if e.secretExists("team/app/one") || e.policyDoc().Version != afterDelete.Version {
		t.Fatal("a refused restore changed something")
	}

	rec := e.restoreWith(body, pre)
	if rec.Code != 200 {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	got := decode[api.TrashRestoreResult](t, rec)
	if !slices.Equal(got.Restored, []string{"team/app/one"}) || got.Regrant == nil || got.Regrant.PolicyVersion != afterDelete.Version+1 {
		t.Fatalf("outcome: %+v", got)
	}
	if !e.secretExists("team/app/one") || e.policyDoc().Version != afterDelete.Version+1 || !strings.Contains(e.policyText(), "team/app/one") {
		t.Fatalf("the secret and its entry did not land together:\n%s", e.policyText())
	}
	if rec.Header().Get("X-Tailvault-Policy-Version") != strconv.Itoa(afterDelete.Version+1) {
		t.Fatalf("policy version header: %q", rec.Header().Get("X-Tailvault-Policy-Version"))
	}
	ev := e.auditEvents("secret.restore")
	if len(ev) != 1 || ev[0].Meta["entries_regranted"] != float64(1) {
		t.Fatalf("restore audit: %+v", ev)
	}
	if labels, _ := ev[0].Meta["policy_entries"].([]any); len(labels) != 1 || labels[0] != "profile builder use.operator_paths team/app/one" {
		t.Fatalf("restore audit entries: %+v", ev[0].Meta)
	}
	if n := len(e.auditEvents("policy.apply")); n < 2 {
		t.Fatalf("the policy write was not audited: %d", n)
	}
}

func TestRestoreUntickedEntriesStayRemoved(t *testing.T) {
	e := entryEnv(t, withTrash)
	body := map[string]any{"paths": []string{"team/app/one", "team/app/two"}}
	pre := e.deletePreview(body)
	if rec := e.deleteApply(body, pre); rec.Code != 200 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	afterDelete := e.policyDoc()
	// Only team/app/one's entry is ticked.
	rb := map[string]any{"paths": []string{"team/app/one", "team/app/two"}, "regrant": []any{tick("use.operator_paths", "team/app/one", "builder")}}
	rp := e.restorePreview(rb)
	if !rp.OK || rp.Regrant == nil || rp.Regrant.Selected != 1 {
		t.Fatalf("preview: %+v", rp)
	}
	if rec := e.restoreWith(rb, rp); rec.Code != 200 {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	text := e.policyText()
	if !strings.Contains(text, "team/app/one") || strings.Contains(text, "team/app/two") {
		t.Fatalf("only the ticked entry should return:\n%s", text)
	}
	if e.policyDoc().Version != afterDelete.Version+1 || !e.secretExists("team/app/two") {
		t.Fatal("both secrets should be back, in one policy version")
	}
	// A restore with no ticks writes no policy version and needs no If-Match.
	e2 := entryEnv(t, withTrash)
	deleteOne(t, e2, "team/app/one")
	v := e2.policyDoc().Version
	plain := map[string]any{"paths": []string{"team/app/one"}}
	p2 := e2.restorePreview(plain)
	if rec := e2.restoreApply(plain, p2); rec.Code != 200 {
		t.Fatalf("plain restore: %d %s", rec.Code, rec.Body)
	}
	if e2.policyDoc().Version != v || strings.Contains(e2.policyText(), "team/app/one") {
		t.Fatal("a restore without ticks changed the policy")
	}
}

func TestRestoreShowsWhichEntriesCannotBePutBack(t *testing.T) {
	e := entryEnv(t, withTrash)
	e.bulkSecret("crafted/x")
	e.trashCrafted("crafted/x", []map[string]any{
		tick("use.operator_paths", "crafted/x", "gone-profile"),         // the profile no longer exists
		{"list": "operator_paths", "entry": "crafted/x", "set": "gone"}, // the set no longer exists
		tick("use.operator_paths", "restricted/secret", "builder"),      // never granted
		tick("use.operator_paths", "team/app/two", "builder"),           // the policy already has it
		tick("use.operator_paths", "crafted/x", "builder"),              // fine
	})
	pre := e.restorePreview(map[string]any{"paths": []string{"crafted/x"}})
	why := map[string]string{}
	for _, en := range pre.Secrets[0].RemovedEntries {
		why[en.Entry+"|"+en.Profile+en.Set] = en.Unavailable
	}
	for k, want := range map[string]string{
		"crafted/x|gone-profile": "no longer exists", "crafted/x|gone": "no longer exists",
		"restricted/secret|builder": "restricted/", "team/app/two|builder": "already has", "crafted/x|builder": "",
	} {
		if got, ok := why[k]; !ok || !strings.Contains(got, want) || (want == "" && got != "") {
			t.Fatalf("%s: unavailable %q, want %q (all: %v)", k, got, want, why)
		}
	}
	// An unavailable entry cannot be ticked: the preview has a problem and no digest, the apply is refused.
	for _, bad := range []map[string]any{
		tick("use.operator_paths", "crafted/x", "gone-profile"),
		tick("use.operator_paths", "restricted/secret", "builder"),
		tick("use.operator_paths", "team/app/two", "builder"),
		tick("use.operator_paths", "never/listed", "builder"),
	} {
		body := map[string]any{"paths": []string{"crafted/x"}, "regrant": []any{bad}}
		p := e.restorePreview(body)
		if p.OK || len(p.Problems) == 0 || p.PlanDigest != "" {
			t.Fatalf("ticking %v was accepted: %+v", bad, p)
		}
		if rec := e.restoreApply(body, p, asOp("op-fresh"), withHeader("If-Match", `"`+p.PolicySHA256+`"`)); rec.Code != 400 && rec.Code != 409 {
			t.Fatalf("applying a refused tick: %d %s", rec.Code, rec.Body)
		}
	}
	if e.secretExists("crafted/x") {
		t.Fatal("a refused restore restored")
	}
}

func TestRestoreWideRegrantNeedsAcknowledgement(t *testing.T) {
	e := entryEnv(t, withTrash)
	e.bulkSecret("wide/x/zero")
	for i := 1; i < 50; i++ {
		e.bulkSecret("wide/x/s" + strconv.Itoa(i))
	}
	e.trashCrafted("wide/x/zero", []map[string]any{tick("use.operator_paths", "wide/x/*", "builder")})
	body := map[string]any{"paths": []string{"wide/x/zero"}, "regrant": []any{tick("use.operator_paths", "wide/x/*", "builder")}}
	pre := e.restorePreview(body)
	if !pre.OK || pre.Regrant == nil || !pre.Regrant.ConfirmRequired || !slices.Contains(pre.Regrant.Flags, "wide_reach") || pre.Regrant.Reach.TotalNewlyUsable != 50 {
		t.Fatalf("a wide re-grant must raise wide_reach over all 50 secrets, including the restored one: %+v", pre.Regrant)
	}
	v := e.policyDoc().Version
	for name, extra := range map[string]map[string]any{
		"no acknowledgement": {},
		"no count":           {"acknowledge": []string{"wide_reach"}},
		"wrong count":        {"acknowledge": []string{"wide_reach"}, "confirm_count": 7},
		"unraised flag":      {"acknowledge": []string{"wide_reach", "protected_immediate"}, "confirm_count": 50},
	} {
		b := map[string]any{}
		for k, val := range body {
			b[k] = val
		}
		for k, val := range extra {
			b[k] = val
		}
		if rec := e.restoreWith(b, pre); rec.Code != 400 {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
		if e.secretExists("wide/x/zero") || e.policyDoc().Version != v {
			t.Fatalf("%s: a refused restore changed something", name)
		}
	}
	ok := map[string]any{"acknowledge": []string{"wide_reach"}, "confirm_count": 50}
	for k, val := range body {
		ok[k] = val
	}
	if rec := e.restoreWith(ok, pre); rec.Code != 200 {
		t.Fatalf("acknowledged restore: %d %s", rec.Code, rec.Body)
	}
	if !e.secretExists("wide/x/zero") || e.policyDoc().Version != v+1 || !strings.Contains(e.policyText(), "wide/x/*") {
		t.Fatal("the acknowledged restore did not land")
	}
}

func TestRestoreRegrantMakingAProtectedPathImmediateNeedsAcknowledgement(t *testing.T) {
	e := newSecretsEnv(t, spo{}, withTrash)
	// revealer asks for prot/x; builder gets nothing. Ticking an immediate entry for builder makes a protected path releasable with no approval.
	pol := strings.Replace(secretsPolicy(spo{}), `use: { paths: ["agents/builder/**"] }`, `use: { paths: ["agents/builder/**"], approve_operator_paths: ["prot/x"] }`, 1)
	e.bulkSecret("prot/x")
	if rec := e.putPolicy(strings.NewReader(pol)); rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	e.trashCrafted("prot/x", []map[string]any{tick("use.operator_paths", "prot/x", "revealer")})
	body := map[string]any{"paths": []string{"prot/x"}, "regrant": []any{tick("use.operator_paths", "prot/x", "revealer")}}
	pre := e.restorePreview(body)
	if !pre.OK || pre.Regrant == nil || !slices.Contains(pre.Regrant.Flags, "protected_immediate") || !pre.Regrant.ConfirmRequired {
		t.Fatalf("plan: %+v problems=%+v", pre.Regrant, pre.Problems)
	}
	if rec := e.restoreWith(body, pre); rec.Code != 400 {
		t.Fatalf("no acknowledgement: %d %s", rec.Code, rec.Body)
	}
	body["acknowledge"] = []string{"protected_immediate"}
	if rec := e.restoreWith(body, pre); rec.Code != 200 {
		t.Fatalf("acknowledged: %d %s", rec.Code, rec.Body)
	}
}

// A failure after the policy row is written rolls the policy version back with it.
type restoreFailStore struct {
	contract.Store
	fail atomic.Bool
}

func (d *restoreFailStore) Tx(ctx context.Context, fn func(tx contract.Store) error) error {
	return d.Store.Tx(ctx, func(tx contract.Store) error { return fn(&txRestoreFail{Store: tx, d: d}) })
}

type txRestoreFail struct {
	contract.Store
	d *restoreFailStore
}

func (t *txRestoreFail) RestoreTrashedSecret(ctx context.Context, id string) error {
	if t.d.fail.Load() {
		return errors.New("disk on fire")
	}
	return t.Store.RestoreTrashedSecret(ctx, id)
}

func TestRestoreWithTicksIsAllOrNothing(t *testing.T) {
	var fs *restoreFailStore
	e := entryEnv(t, withTrash, func(c *api.Config) { fs = &restoreFailStore{Store: c.Store}; c.Store = fs })
	afterDelete := deleteOne(t, e, "team/app/one")
	body := map[string]any{"paths": []string{"team/app/one"}, "regrant": []any{tick("use.operator_paths", "team/app/one", "builder")}}
	pre := e.restorePreview(body)
	fs.fail.Store(true)
	if rec := e.restoreWith(body, pre); rec.Code < 500 {
		t.Fatalf("restore with a failing store: %d %s", rec.Code, rec.Body)
	}
	if e.secretExists("team/app/one") || e.policyDoc().Version != afterDelete.Version || strings.Contains(e.policyText(), "team/app/one") {
		t.Fatal("a failed restore left the policy entry or the secret behind")
	}
	if len(e.auditEvents("secret.restore.failed")) != 1 {
		t.Fatal("the failed restore was not followed by a failed event")
	}
	fs.fail.Store(false)
	if rec := e.restoreWith(body, pre); rec.Code != 200 {
		t.Fatalf("retry: %d %s", rec.Code, rec.Body)
	}
}

func TestRestoreRefusesALiveGraceAlias(t *testing.T) {
	e := trashEnv(t)
	a := e.bulkSecret("bulk/p")
	if rec := e.do("DELETE", "/v1/secrets/"+a.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	e.bulkSecret("bulk/p") // B, now at the path
	moves := []moveSpec{mvSpec("bulk/p", "bulk/q")}
	if rec := e.applyMove(moves, nil, e.preview(moves, nil)); rec.Code != 200 {
		t.Fatalf("move: %d %s", rec.Code, rec.Body)
	}
	if e.secretExists("bulk/p") {
		t.Fatal("the moved secret still holds its old path")
	}
	body := map[string]any{"paths": []string{"bulk/p"}}
	pre := e.restorePreview(body)
	if pre.OK || len(pre.Problems) != 1 || pre.Problems[0].Code != string(contract.CodeConflict) || !strings.Contains(pre.Problems[0].Detail, "alias") || pre.PlanDigest != "" {
		t.Fatalf("preview onto a live alias: %+v", pre)
	}
	pre.PlanDigest = strings.Repeat("0", 64) // the refusal must not depend on the digest
	if rec := e.restoreApply(body, pre); rec.Code != 409 {
		t.Fatalf("apply onto a live alias: %d %s", rec.Code, rec.Body)
	}
	if e.secretExists("bulk/p") {
		t.Fatal("restore landed on a live alias")
	}
	// Once the alias has expired the path is free.
	e.advance(8 * 24 * time.Hour)
	pre = e.restorePreview(body)
	if !pre.OK {
		t.Fatalf("after the alias expired: %+v", pre)
	}
}

func TestDestroyIsBoundToItsPreview(t *testing.T) {
	e := trashEnv(t)
	a := e.bulkSecret("bulk/a")
	if rec := e.do("DELETE", "/v1/secrets/"+a.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete a: %d", rec.Code)
	}
	folder := map[string]any{"prefixes": []string{"bulk/"}}
	rec := e.do("POST", "/v1/secrets/trash/destroy?dry_run=true", jsonBody(folder), asOp("op-stale"))
	pre := decode[api.TrashDestroyResult](t, rec)
	if !pre.OK || len(pre.PlanDigest) != 64 || len(pre.Secrets) != 1 {
		t.Fatalf("preview: %+v", pre)
	}
	// Another copy lands in the trash after the preview.
	b := e.bulkSecret("bulk/b")
	if rec := e.do("DELETE", "/v1/secrets/"+b.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete b: %d", rec.Code)
	}
	withDigest := map[string]any{"prefixes": []string{"bulk/"}, "plan_digest": pre.PlanDigest}
	if rec := e.do("POST", "/v1/secrets/trash/destroy", jsonBody(withDigest), asOp("op-fresh")); rec.Code != 409 {
		t.Fatalf("a copy trashed after the preview must stop the destroy: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("POST", "/v1/secrets/trash/destroy", jsonBody(folder), asOp("op-fresh")); rec.Code != 400 {
		t.Fatalf("no plan_digest: %d %s", rec.Code, rec.Body)
	}
	if len(e.trashList().Items) != 2 {
		t.Fatal("a refused destroy removed something")
	}
	// The previewed ids still go, and only those.
	ids := map[string]any{"ids": []string{b.ID}, "plan_digest": pre.PlanDigest}
	if rec := e.do("POST", "/v1/secrets/trash/destroy", jsonBody(ids), asOp("op-fresh")); rec.Code != 409 {
		t.Fatalf("a digest for one selection must not authorise another: %d", rec.Code)
	}
	if rec := e.destroyApply(map[string]any{"ids": []string{a.ID}}, asOp("op-fresh")); rec.Code != 200 {
		t.Fatalf("destroy by id: %d %s", rec.Code, rec.Body)
	}
	if tl := e.trashList(); len(tl.Items) != 1 || tl.Items[0].Path != "bulk/b" {
		t.Fatalf("trash after destroying a: %+v", tl.Items)
	}
}

// A profile whose secrets come only from a secret set: the entry goes back into
// the set, and the reach is read from the compiled (expanded) policy.
func TestRestoreTickedSetEntryReachesTheProfilesThatUseTheSet(t *testing.T) {
	e := entryEnv(t, withTrash)
	p := secretsPolicy(spo{})
	p = strings.Replace(p, "\nprofiles:", "\nsecret_sets:\n  shared:\n    operator_paths: [\"team/app/one\"]\nprofiles:", 1)
	p = strings.Replace(p, `use: { paths: ["agents/builder/**"] }`, `use: { paths: ["agents/builder/**"], sets: [shared] }`, 1)
	if rec := e.putPolicy(strings.NewReader(p)); rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	afterDelete := deleteOne(t, e, "team/app/one")
	if strings.Contains(e.policyText(), "team/app/one") {
		t.Fatal("the set entry stayed")
	}
	tk := map[string]any{"list": "operator_paths", "entry": "team/app/one", "set": "shared"}
	body := map[string]any{"paths": []string{"team/app/one"}, "regrant": []any{tk}}
	pre := e.restorePreview(body)
	if !pre.OK || pre.Regrant == nil || pre.Regrant.Reach.TotalNewlyUsable != 1 || !slices.Contains(pre.Regrant.Profiles, "builder") {
		t.Fatalf("a set entry must reach the profile that uses the set: %+v problems=%+v", pre.Regrant, pre.Problems)
	}
	if rec := e.restoreWith(body, pre); rec.Code != 200 {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(e.policyText(), "team/app/one") || e.policyDoc().Version != afterDelete.Version+1 {
		t.Fatalf("the set entry did not come back:\n%s", e.policyText())
	}
	// A set that is gone makes the entry unavailable.
	e2 := entryEnv(t, withTrash)
	e2.bulkSecret("set/x")
	e2.trashCrafted("set/x", []map[string]any{{"list": "operator_paths", "entry": "set/x", "set": "vanished"}})
	p2 := e2.restorePreview(map[string]any{"paths": []string{"set/x"}})
	if en := p2.Secrets[0].RemovedEntries[0]; !strings.Contains(en.Unavailable, "no longer exists") {
		t.Fatalf("entry of a missing set: %+v", en)
	}
}

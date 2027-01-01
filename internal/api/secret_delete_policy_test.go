// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/secretdelete"
)

// Deleting a secret takes the policy entries that name it along, in the same
// transaction and policy version.

func (e *senv) deletePreview(body map[string]any) api.SecretBulkDeleteResult {
	e.t.Helper()
	rec := e.do("POST", "/v1/secrets/delete?dry_run=true", jsonBody(body), asOp("op-stale"))
	if rec.Code != 200 {
		e.t.Fatalf("delete preview: %d %s", rec.Code, rec.Body)
	}
	return decode[api.SecretBulkDeleteResult](e.t, rec)
}

// deleteApply sends the real run for a preview, as the CLI does.
func (e *senv) deleteApply(body map[string]any, pre api.SecretBulkDeleteResult, opts ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	b := map[string]any{"plan_digest": pre.PlanDigest}
	for k, v := range body {
		b[k] = v
	}
	all := append([]reqOpt{asOp("op-fresh"), withHeader("If-Match", `"`+pre.PolicySHA256+`"`)}, opts...)
	return e.do("POST", "/v1/secrets/delete", jsonBody(b), all...)
}

func (e *senv) policyDoc() contract.PolicyDoc {
	e.t.Helper()
	d, err := e.st.LatestPolicyDoc(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return d
}

func (e *senv) policyText() string { return string(e.policyDoc().YAML) }

func hasEntry(es []secretdelete.Entry, list, entry string) bool {
	return slices.ContainsFunc(es, func(x secretdelete.Entry) bool { return x.List == list && x.Entry == entry })
}

func TestDeleteTakesPolicyEntriesAlong(t *testing.T) {
	e := entryEnv(t) // builder: operator_paths [team/app/one], rotate.paths includes team/app/two
	before := e.policyDoc()
	if !strings.Contains(e.policyText(), "team/app/one") || !strings.Contains(e.policyText(), "team/app/two") {
		t.Fatalf("fixture policy lacks the entries:\n%s", e.policyText())
	}
	body := map[string]any{"paths": []string{"team/app/one", "team/app/two"}}
	pre := e.deletePreview(body)
	if !pre.OK || pre.PlanDigest == "" || pre.PolicySHA256 != before.SHA256 || pre.PolicyVersion != before.Version+1 {
		t.Fatalf("preview: %+v", pre)
	}
	if !hasEntry(pre.PolicyEdits, "use.operator_paths", "team/app/one") || !hasEntry(pre.PolicyEdits, "rotate.paths", "team/app/two") {
		t.Fatalf("preview lacks the entries: %+v", pre.PolicyEdits)
	}
	for _, en := range pre.PolicyEdits {
		if en.Profile == "" || en.Tier == "" {
			t.Fatalf("entry without profile or tier: %+v", en)
		}
	}
	if pre.DropsComments {
		t.Fatal("no comments in the stored policy, yet the preview warns about dropping them")
	}
	if e.policyDoc().Version != before.Version || !e.secretExists("team/app/one") {
		t.Fatal("preview changed something")
	}
	nAudit := len(e.auditEvents(""))

	rec := e.deleteApply(body, pre)
	if rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if e.secretExists("team/app/one") || e.secretExists("team/app/two") {
		t.Fatal("secret survived")
	}
	after := e.policyDoc()
	if after.Version != before.Version+1 {
		t.Fatalf("one policy version expected, got %d -> %d", before.Version, after.Version)
	}
	txt := e.policyText()
	if strings.Contains(txt, "team/app/one") || strings.Contains(txt, "team/app/two") {
		t.Fatalf("entries left in the policy:\n%s", txt)
	}
	if !strings.Contains(txt, "apps/**") {
		t.Fatalf("a wildcard entry was removed:\n%s", txt)
	}
	if rec.Header().Get("X-Tailvault-Policy-Version") != strconv.Itoa(after.Version) {
		t.Fatalf("version header: %v", rec.Header())
	}
	// Audit first: the delete events come before the policy change, with the entries named.
	evs := e.auditEvents("")[nAudit:]
	var actions []string
	for _, ev := range evs {
		actions = append(actions, ev.Action)
	}
	if len(actions) != 3 || actions[0] != "secret.delete" || actions[1] != "secret.delete" || actions[2] != "policy.apply" {
		t.Fatalf("audit order: %v", actions)
	}
	// Per secret: team/app/one has one entry, team/app/two has two.
	for i, want := range map[int]int{0: 1, 1: 2} {
		if got := metaInt(t, evs[i].Meta, "entries_removed"); got != want {
			t.Fatalf("entries_removed of event %d = %d, want %d: %v", i, got, want, evs[i].Meta)
		}
	}
	if ents, _ := evs[0].Meta["policy_entries"].([]string); len(ents) == 0 {
		if anys, _ := evs[0].Meta["policy_entries"].([]any); len(anys) == 0 {
			t.Fatalf("policy_entries missing: %v", evs[0].Meta)
		}
	}
	// The policy still compiles and the agent path is unchanged.
	if rec := e.do("GET", "/v1/policy", nil, asOp("op-fresh")); rec.Code != 200 {
		t.Fatal(rec.Body)
	}
}

func TestDeleteWithPolicyEffectNeedsPreconditionAndDigest(t *testing.T) {
	e := entryEnv(t)
	body := map[string]any{"paths": []string{"team/app/one"}}
	pre := e.deletePreview(body)
	fresh := asOp("op-fresh")

	// No If-Match: 428. No digest: 400. Nothing is deleted either way.
	if rec := e.do("POST", "/v1/secrets/delete", jsonBody(map[string]any{"paths": []string{"team/app/one"}, "plan_digest": pre.PlanDigest}), fresh); rec.Code != 428 {
		t.Fatalf("no If-Match: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("POST", "/v1/secrets/delete", jsonBody(body), fresh, withHeader("If-Match", `"`+pre.PolicySHA256+`"`)); rec.Code != 400 {
		t.Fatalf("no digest: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("POST", "/v1/secrets/delete", jsonBody(map[string]any{"paths": []string{"team/app/one"}, "plan_digest": strings.Repeat("0", 64)}), fresh, withHeader("If-Match", `"`+pre.PolicySHA256+`"`)); rec.Code != 409 {
		t.Fatalf("wrong digest: %d %s", rec.Code, rec.Body)
	}
	// A step-up is still required.
	if rec := e.do("POST", "/v1/secrets/delete", jsonBody(map[string]any{"paths": []string{"team/app/one"}, "plan_digest": pre.PlanDigest}), asOp("op-stale"), withHeader("If-Match", `"`+pre.PolicySHA256+`"`)); rec.Code != 401 {
		t.Fatalf("stale session: %d", rec.Code)
	}
	if !e.secretExists("team/app/one") || len(e.auditEvents("secret.delete")) != 0 {
		t.Fatal("a refused delete changed something")
	}
}

func TestDeleteRacesAPolicyEdit(t *testing.T) {
	e := entryEnv(t)
	body := map[string]any{"paths": []string{"team/app/one"}}
	pre := e.deletePreview(body)
	// Someone applies a policy between the preview and the apply.
	if code := e.withOperatorPaths(t, `["team/app/one", "smtp/other"]`); code != 200 {
		t.Fatalf("concurrent apply: %d", code)
	}
	rec := e.deleteApply(body, pre)
	if rec.Code != 409 {
		t.Fatalf("stale ETag: %d %s", rec.Code, rec.Body)
	}
	if !e.secretExists("team/app/one") || !strings.Contains(e.policyText(), "team/app/one") || len(e.auditEvents("secret.delete")) != 0 {
		t.Fatal("a stale plan changed something")
	}
	// A fresh preview applies.
	pre = e.deletePreview(body)
	if rec := e.deleteApply(body, pre); rec.Code != 200 {
		t.Fatalf("fresh plan: %d %s", rec.Code, rec.Body)
	}
}

func TestDeletePlansAgainInsideTheTransaction(t *testing.T) {
	e := entryEnv(t)
	e.bulkSecret("bulk/a")
	e.bulkSecret("bulk/b")
	body := map[string]any{"prefixes": []string{"bulk/"}}
	pre := e.deletePreview(body)
	e.bulkSecret("bulk/late") // created after the preview, under the same folder
	rec := e.deleteApply(body, pre)
	if rec.Code != 409 {
		t.Fatalf("a folder that grew must refuse: %d %s", rec.Code, rec.Body)
	}
	for _, p := range []string{"bulk/a", "bulk/b", "bulk/late"} {
		if !e.secretExists(p) {
			t.Fatalf("%s deleted by a stale plan", p)
		}
	}
	if len(e.auditEvents("secret.delete")) != 0 {
		// Nothing was announced: the mismatch is found before the audit.
		t.Fatalf("delete events for a refused plan: %d", len(e.auditEvents("secret.delete")))
	}
}

func TestDeleteWithoutPolicyEntriesNeedsNoPrecondition(t *testing.T) {
	e := entryEnv(t)
	e.bulkSecret("plain/x")
	before := e.policyDoc().Version
	rec := e.do("POST", "/v1/secrets/delete", jsonBody(map[string]any{"paths": []string{"plain/x"}}), asOp("op-fresh"))
	if rec.Code != 200 || e.secretExists("plain/x") {
		t.Fatalf("plain delete: %d %s", rec.Code, rec.Body)
	}
	if e.policyDoc().Version != before {
		t.Fatal("the policy was rewritten although it names nothing")
	}
}

func TestDeletePreviewSaysWhenCommentsAreDropped(t *testing.T) {
	e := entryEnv(t)
	p := strings.Replace(secretsPolicy(spo{}), `use: { paths: ["agents/builder/**"] }`, `use: { paths: ["agents/builder/**"], operator_paths: ["team/app/one"] } # keep this note`, 1)
	p = "# hand-written header\n" + p
	if rec := e.putPolicy(strings.NewReader(p)); rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	pre := e.deletePreview(map[string]any{"paths": []string{"team/app/one"}})
	if !pre.DropsComments || !strings.Contains(strings.Join(pre.Notes, " "), "comments") {
		t.Fatalf("comments not announced: %+v", pre)
	}
	// A delete that edits nothing in the policy keeps the comments and says nothing.
	e.bulkSecret("plain/x")
	pre = e.deletePreview(map[string]any{"paths": []string{"plain/x"}})
	if pre.DropsComments || len(pre.Notes) != 0 {
		t.Fatalf("no policy edit, yet: %+v", pre)
	}
}

func TestDeleteLastCreatePathClearsActivate(t *testing.T) {
	e := entryEnv(t)
	p := strings.Replace(secretsPolicy(spo{}), `create: { paths: ["agents/builder/**"], activate: auto }`, `create: { paths: ["agents/builder/only"], activate: auto }`, 1)
	p = strings.Replace(p, `rotate: { paths: ["apps/**", "github/pat", "agents/builder/**"], activate: approve }`, `rotate: { paths: ["agents/builder/only"], activate: approve }`, 1)
	if rec := e.putPolicy(strings.NewReader(p)); rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	e.bulkSecret("agents/builder/only")
	body := map[string]any{"paths": []string{"agents/builder/only"}}
	pre := e.deletePreview(body)
	if !pre.OK || len(pre.ActivateCleared) != 2 {
		t.Fatalf("preview: %+v", pre)
	}
	if rec := e.deleteApply(body, pre); rec.Code != 200 {
		t.Fatalf("a delete that empties create and rotate must not be refused by the policy compiler: %d %s", rec.Code, rec.Body)
	}
	txt := e.policyText()
	if strings.Contains(txt, "agents/builder/only") || strings.Contains(txt, "activate: auto") || strings.Contains(txt, "activate: approve") {
		t.Fatalf("activate left behind:\n%s", txt)
	}
	// Keeping the create entries leaves create alone, and the delete still applies.
	e.bulkSecret("agents/builder/only2")
	if rec := e.putPolicy(strings.NewReader(strings.Replace(p, `"agents/builder/only"`, `"agents/builder/only2"`, 2))); rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	body = map[string]any{"paths": []string{"agents/builder/only2"}, "keep_create": true}
	pre = e.deletePreview(body)
	for _, en := range pre.PolicyEdits {
		if en.List == "create.paths" {
			t.Fatalf("create entry planned although kept: %+v", en)
		}
	}
	if rec := e.deleteApply(body, pre); rec.Code != 200 || !strings.Contains(e.policyText(), "agents/builder/only2") {
		t.Fatalf("keep create: %d\n%s", rec.Code, e.policyText())
	}
}

func TestDeleteOffersEmptiedWildcardsButNeverRemovesThemUnasked(t *testing.T) {
	e := entryEnv(t)
	p := strings.Replace(secretsPolicy(spo{}), `use: { paths: ["agents/builder/**"] }`, `use: { paths: ["agents/builder/**"], operator_paths: ["team/old/*", "team/app/one"] }`, 1)
	if rec := e.putPolicy(strings.NewReader(p)); rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	e.bulkSecret("team/old/one")
	body := map[string]any{"paths": []string{"team/old/one"}}
	pre := e.deletePreview(body)
	if !pre.OK || len(pre.PolicyEdits) != 0 || len(pre.EmptyEntries) != 1 || pre.EmptyEntries[0].Entry != "team/old/*" || pre.EmptyEntries[0].Selected {
		t.Fatalf("preview: %+v", pre)
	}
	// Applied without the tick: the wildcard stays, the policy is not rewritten.
	before := e.policyDoc().Version
	e.bulkSecret("team/old/two")
	pre2 := e.deletePreview(map[string]any{"paths": []string{"team/old/one"}})
	if rec := e.deleteApply(map[string]any{"paths": []string{"team/old/one"}}, pre2); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if e.policyDoc().Version != before || !strings.Contains(e.policyText(), "team/old/*") {
		t.Fatal("a wildcard was touched without a tick")
	}
	// Ticked: removed with the delete, in one version.
	e.bulkSecret("team/old/three")
	body = map[string]any{"paths": []string{"team/old/two", "team/old/three"}}
	pre = e.deletePreview(body)
	if len(pre.EmptyEntries) != 1 {
		t.Fatalf("preview: %+v", pre)
	}
	body["clear_empty"] = []secretdelete.Ref{pre.EmptyEntries[0].Ref()}
	if rec := e.deleteApply(body, pre); rec.Code != 200 {
		t.Fatalf("ticked apply: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(e.policyText(), "team/old/*") || e.policyDoc().Version != before+1 {
		t.Fatalf("ticked wildcard left:\n%s", e.policyText())
	}
	// A tick for an entry the preview did not offer is refused.
	e.bulkSecret("team/x/y")
	bad := map[string]any{"paths": []string{"team/x/y"}, "clear_empty": []secretdelete.Ref{{List: "use.operator_paths", Entry: "apps/**", Profile: "builder"}}}
	rec := e.do("POST", "/v1/secrets/delete", jsonBody(bad), asOp("op-fresh"))
	if rec.Code != 409 || !e.secretExists("team/x/y") {
		t.Fatalf("unknown tick: %d %s", rec.Code, rec.Body)
	}
}

func TestDeleteSharedSetShowsEveryProfile(t *testing.T) {
	e := entryEnv(t)
	p := secretsPolicy(spo{})
	p = strings.Replace(p, "\nprofiles:", "\nsecret_sets:\n  shared:\n    operator_paths: [\"team/app/one\"]\nprofiles:", 1)
	p = strings.Replace(p, `use: { paths: ["agents/builder/**"] }`, `use: { paths: ["agents/builder/**"], sets: [shared] }`, 1)
	if rec := e.putPolicy(strings.NewReader(p)); rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	pre := e.deletePreview(map[string]any{"paths": []string{"team/app/one"}})
	var set *secretdelete.Entry
	for i := range pre.PolicyEdits {
		if pre.PolicyEdits[i].Set == "shared" {
			set = &pre.PolicyEdits[i]
		}
	}
	if set == nil || !slices.Contains(set.Profiles, "builder") {
		t.Fatalf("set entry without its profiles: %+v", pre.PolicyEdits)
	}
	if rec := e.deleteApply(map[string]any{"paths": []string{"team/app/one"}}, pre); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(e.policyText(), "team/app/one") {
		t.Fatalf("set entry left:\n%s", e.policyText())
	}
}

func TestSingleDeleteTakesEntriesAlongWithIfMatch(t *testing.T) {
	e := entryEnv(t)
	sec := e.mustSecret("team/app/one")
	fresh := asOp("op-fresh")
	if rec := e.do("DELETE", "/v1/secrets/"+sec.ID, nil, fresh); rec.Code != 428 {
		t.Fatalf("no If-Match: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("DELETE", "/v1/secrets/"+sec.ID, nil, fresh, withHeader("If-Match", `"`+strings.Repeat("a", 64)+`"`)); rec.Code != 409 {
		t.Fatalf("stale If-Match: %d %s", rec.Code, rec.Body)
	}
	if !e.secretExists("team/app/one") {
		t.Fatal("refused delete deleted")
	}
	etag := e.policyETag()
	before := e.policyDoc().Version
	if rec := e.do("DELETE", "/v1/secrets/"+sec.ID, nil, fresh, withHeader("If-Match", etag)); rec.Code != 204 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if e.secretExists("team/app/one") || strings.Contains(e.policyText(), "team/app/one") || e.policyDoc().Version != before+1 {
		t.Fatalf("single delete left the entry:\n%s", e.policyText())
	}
}

// The delete step fails after the policy row is written, inside the same
// transaction: the policy version goes with it.
func TestDeleteRollsBackPolicyWhenTheDeleteFails(t *testing.T) {
	var fs *delFailStore
	e := entryEnv(t, func(c *api.Config) { fs = &delFailStore{Store: c.Store}; c.Store = fs })
	before := e.policyDoc().Version
	body := map[string]any{"paths": []string{"team/app/one"}}
	pre := e.deletePreview(body)
	fs.fail.Store(true)
	rec := e.deleteApply(body, pre)
	if rec.Code < 500 {
		t.Fatalf("apply should fail: %d %s", rec.Code, rec.Body)
	}
	if !e.secretExists("team/app/one") || e.policyDoc().Version != before || !strings.Contains(e.policyText(), "team/app/one") {
		t.Fatal("a failed delete left a half-applied policy change")
	}
	e.wantFailedEvents(1, 1)
}

// entryPolicy is the builder test policy with operator entries for two team
// secrets and a literal rotate entry.
func entryPolicy() string {
	p := strings.Replace(secretsPolicy(spo{}), `use: { paths: ["agents/builder/**"] }`, `use: { paths: ["agents/builder/**"], operator_paths: ["team/app/one", "team/app/two"] }`, 1)
	return strings.Replace(p, `rotate: { paths: ["apps/**", "github/pat", "agents/builder/**"]`, `rotate: { paths: ["apps/**", "team/app/two", "agents/builder/**"]`, 1)
}

// entryEnv is a vault with the entryPolicy and the secrets team/app/one and team/app/two.
func entryEnv(t *testing.T, mutate ...func(*api.Config)) *senv {
	t.Helper()
	e := newSecretsEnv(t, spo{}, mutate...)
	e.bulkSecret("team/app/one")
	e.bulkSecret("team/app/two")
	if rec := e.putPolicy(strings.NewReader(entryPolicy())); rec.Code != 200 {
		t.Fatalf("entry policy: %d %s", rec.Code, rec.Body)
	}
	return e
}

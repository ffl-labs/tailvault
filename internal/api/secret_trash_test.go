// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/secretdelete"
)

// Trash and restore over the real store, audit chain, policy engine and agent
// authn: a delete moves a secret into the trash, a restore brings it back under
// the same id and path with every version, and a destroy removes it for good.

const trashRetention = 7 * 24 * time.Hour

func withTrash(c *api.Config) { c.TrashRetention = trashRetention }

// trashEnv is moveEnv with the trash on.
func trashEnv(t *testing.T, mutate ...func(*api.Config)) *senv {
	t.Helper()
	return moveEnv(t, append([]func(*api.Config){withTrash}, mutate...)...)
}

func (e *senv) trashList() api.TrashList {
	e.t.Helper()
	rec := e.do("GET", "/v1/secrets/trash", nil, asOp("op-stale")) // reading the trash needs no step-up
	if rec.Code != 200 {
		e.t.Fatalf("GET /v1/secrets/trash: %d %s", rec.Code, rec.Body)
	}
	return decode[api.TrashList](e.t, rec)
}

func (e *senv) trashedAt(path string) (api.TrashItem, bool) {
	for _, it := range e.trashList().Items {
		if it.Path == path {
			return it, true
		}
	}
	return api.TrashItem{}, false
}

func (e *senv) restorePreview(body map[string]any) api.TrashRestoreResult {
	e.t.Helper()
	rec := e.do("POST", "/v1/secrets/trash/restore?dry_run=true", jsonBody(body), asOp("op-stale"))
	if rec.Code != 200 {
		e.t.Fatalf("restore preview: %d %s", rec.Code, rec.Body)
	}
	return decode[api.TrashRestoreResult](e.t, rec)
}

func (e *senv) restoreApply(body map[string]any, pre api.TrashRestoreResult, opts ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	b := map[string]any{"plan_digest": pre.PlanDigest}
	for k, v := range body {
		b[k] = v
	}
	if len(opts) == 0 {
		opts = []reqOpt{asOp("op-fresh")}
	}
	return e.do("POST", "/v1/secrets/trash/restore", jsonBody(b), opts...)
}

func (e *senv) trashVersions(id string) []contract.SecretVersion {
	vs, err := e.st.ListTrashedSecretVersions(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return vs
}

func TestDeleteMovesToTrashAndRestoreBringsItBack(t *testing.T) {
	e := trashEnv(t)
	sec := e.bulkSecret("bulk/a")
	// A second version, so the restore has to bring back more than one.
	if rec := e.do("POST", "/v1/secrets/"+sec.ID+"/versions", jsonBody(map[string]any{"value": "bulk-CANARY-second"}), asOp("op-fresh")); rec.Code != 201 && rec.Code != 200 {
		t.Fatalf("rotate: %d %s", rec.Code, rec.Body)
	}
	before, _ := e.st.ListSecretVersions(context.Background(), sec.ID)
	beforeSec := e.mustSecret("bulk/a")

	if rec := e.do("DELETE", "/v1/secrets/"+sec.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if e.secretExists("bulk/a") {
		t.Fatal("a deleted secret is still live")
	}
	tl := e.trashList()
	if !tl.Enabled || tl.RetentionHours != 168 || len(tl.Items) != 1 {
		t.Fatalf("trash list: %+v", tl)
	}
	it := tl.Items[0]
	if it.ID != sec.ID || it.Path != "bulk/a" || it.Versions != 2 || it.DeletedBy == "" || !it.ExpiresAt.Equal(it.DeletedAt.Add(trashRetention)) {
		t.Fatalf("trash item: %+v", it)
	}
	// No live reader sees it: not the list, not a read by id, and the audit says it went to the trash.
	if rec := e.do("GET", "/v1/secrets/"+sec.ID, nil, asOp("op-fresh")); rec.Code != 404 {
		t.Fatalf("GET of a trashed secret: %d", rec.Code)
	}
	if rec := e.do("POST", "/v1/secrets/"+sec.ID+"/reveal", nil, asOp("op-fresh")); rec.Code != 404 {
		t.Fatalf("reveal of a trashed secret: %d", rec.Code)
	}
	evs := e.auditEvents("secret.delete")
	if len(evs) != 1 || evs[0].Meta["trashed"] != true {
		t.Fatalf("delete audit: %+v", evs)
	}

	pre := e.restorePreview(map[string]any{"paths": []string{"bulk/a"}})
	if !pre.OK || len(pre.Secrets) != 1 || pre.Secrets[0].Versions != 2 || len(pre.PlanDigest) != 64 {
		t.Fatalf("restore preview: %+v", pre)
	}
	if e.secretExists("bulk/a") {
		t.Fatal("a preview restored the secret")
	}
	rec := e.restoreApply(map[string]any{"paths": []string{"bulk/a"}}, pre)
	if rec.Code != 200 {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	if got := decode[api.TrashRestoreResult](t, rec); !slices.Equal(got.Restored, []string{"bulk/a"}) {
		t.Fatalf("restored: %+v", got)
	}
	afterSec := e.mustSecret("bulk/a")
	if afterSec.ID != sec.ID || !afterSec.CreatedAt.Equal(beforeSec.CreatedAt) || afterSec.CurrentVersion != beforeSec.CurrentVersion {
		t.Fatalf("restored secret differs: %+v vs %+v", afterSec, beforeSec)
	}
	after, _ := e.st.ListSecretVersions(context.Background(), sec.ID)
	if len(after) != len(before) {
		t.Fatalf("versions: %d, want %d", len(after), len(before))
	}
	for i := range before {
		if string(after[i].Envelope.Ciphertext) != string(before[i].Envelope.Ciphertext) || after[i].Fingerprint != before[i].Fingerprint {
			t.Fatalf("version %d changed by delete and restore", before[i].Version)
		}
	}
	if got := e.reveal(sec.ID); got != "bulk-CANARY-second" {
		t.Fatalf("restored value: %q", got)
	}
	if len(e.trashList().Items) != 0 {
		t.Fatal("the trash still lists a restored secret")
	}
	if ev := e.auditEvents("secret.restore"); len(ev) != 1 || ev[0].Target != "secret bulk/a" {
		t.Fatalf("restore audit: %+v", ev)
	}
}

func TestRestoreNeedsAPasskeyAndAFreshPreview(t *testing.T) {
	e := trashEnv(t)
	e.bulkSecret("bulk/a")
	e.bulkSecret("bulk/b")
	if rec := e.do("POST", "/v1/secrets/delete", jsonBody(map[string]any{"prefixes": []string{"bulk/"}}), asOp("op-fresh")); rec.Code != 200 {
		t.Fatalf("bulk delete: %d %s", rec.Code, rec.Body)
	}
	body := map[string]any{"prefixes": []string{"bulk/"}}
	pre := e.restorePreview(body)
	if len(pre.Secrets) != 2 {
		t.Fatalf("preview: %+v", pre)
	}
	if rec := e.restoreApply(body, pre, asOp("op-stale")); rec.Code != 401 {
		t.Fatalf("restore without a fresh passkey: %d", rec.Code)
	}
	if rec := e.do("POST", "/v1/secrets/trash/restore", jsonBody(body), asOp("op-fresh")); rec.Code != 400 {
		t.Fatalf("restore without a plan digest: %d", rec.Code)
	}
	bad := pre
	bad.PlanDigest = strings.Repeat("0", 64)
	if rec := e.restoreApply(body, bad); rec.Code != 409 {
		t.Fatalf("restore with another digest: %d", rec.Code)
	}
	// The trash changes after the preview: the apply is refused and nothing is restored.
	if rec := e.do("POST", "/v1/secrets/trash/destroy", jsonBody(map[string]any{"paths": []string{"bulk/b"}}), asOp("op-fresh")); rec.Code != 200 {
		t.Fatalf("destroy: %d %s", rec.Code, rec.Body)
	}
	if rec := e.restoreApply(body, pre); rec.Code != 409 {
		t.Fatalf("restore after the trash changed: %d %s", rec.Code, rec.Body)
	}
	if e.secretExists("bulk/a") || e.secretExists("bulk/b") {
		t.Fatal("a refused restore restored something")
	}
	// A preview on agent credentials is refused: the trash is operator-only.
	if rec := e.a.do("GET", "/v1/secrets/trash", nil); rec.Code == 200 {
		t.Fatalf("an agent read the trash: %d", rec.Code)
	}
}

func TestRestoreNeverOverwritesALiveSecret(t *testing.T) {
	e := trashEnv(t)
	old := e.bulkSecret("bulk/a")
	if rec := e.do("DELETE", "/v1/secrets/"+old.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	body := map[string]any{"paths": []string{"bulk/a"}}
	pre := e.restorePreview(body) // previewed while the path is free
	if !pre.OK {
		t.Fatalf("preview: %+v", pre)
	}
	// The path is free for a new secret, which is simply a create.
	fresh := e.bulkSecret("bulk/a")
	if fresh.ID == old.ID {
		t.Fatal("a re-create reused the trashed id")
	}
	// The stale preview is refused...
	if rec := e.restoreApply(body, pre); rec.Code != 409 {
		t.Fatalf("restore over a live secret: %d %s", rec.Code, rec.Body)
	}
	// ...and a fresh preview names the conflict.
	again := e.restorePreview(body)
	if again.OK || len(again.Problems) != 1 || again.Problems[0].Code != string(contract.CodeConflict) || !strings.Contains(again.Problems[0].Detail, "never overwrites") {
		t.Fatalf("conflict preview: %+v", again)
	}
	if again.PlanDigest != "" {
		t.Fatal("a plan with problems must not carry a digest")
	}
	if got := e.mustSecret("bulk/a"); got.ID != fresh.ID {
		t.Fatalf("the live secret was replaced: %+v", got)
	}
	if _, ok := e.trashedAt("bulk/a"); !ok {
		t.Fatal("a refused restore emptied the trash")
	}
}

func TestDestroyFlagAndRetentionZeroDeleteForGood(t *testing.T) {
	e := trashEnv(t)
	e.bulkSecret("bulk/a")
	e.bulkSecret("bulk/b")

	// A trash preview and a destroy preview are different plans: one cannot authorise the other.
	trashPre := e.deletePreview(map[string]any{"paths": []string{"bulk/a"}})
	destroyPre := e.deletePreview(map[string]any{"paths": []string{"bulk/a"}, "destroy": true})
	if !trashPre.Trash || destroyPre.Trash || trashPre.PlanDigest == destroyPre.PlanDigest || trashPre.RetentionHours != 168 {
		t.Fatalf("previews: trash=%v/%v digests equal=%v hours=%d", trashPre.Trash, destroyPre.Trash, trashPre.PlanDigest == destroyPre.PlanDigest, trashPre.RetentionHours)
	}
	rec := e.do("POST", "/v1/secrets/delete", jsonBody(map[string]any{"paths": []string{"bulk/a"}, "destroy": true, "plan_digest": trashPre.PlanDigest}), asOp("op-fresh"), withHeader("If-Match", `"`+trashPre.PolicySHA256+`"`))
	if rec.Code != 409 {
		t.Fatalf("destroy with a trash preview's digest: %d %s", rec.Code, rec.Body)
	}
	if !e.secretExists("bulk/a") {
		t.Fatal("a refused destroy deleted the secret")
	}
	if rec := e.deleteApply(map[string]any{"paths": []string{"bulk/a"}, "destroy": true}, destroyPre); rec.Code != 200 {
		t.Fatalf("destroy: %d %s", rec.Code, rec.Body)
	}
	if e.secretExists("bulk/a") || len(e.trashList().Items) != 0 {
		t.Fatal("a destroy left the secret live or in the trash")
	}
	if ev := e.auditEvents("secret.delete"); len(ev) != 1 || ev[0].Meta["trashed"] != false {
		t.Fatalf("destroy audit: %+v", ev)
	}
	// The single route takes ?destroy=true.
	b := e.mustSecret("bulk/b")
	if rec := e.do("DELETE", "/v1/secrets/"+b.ID+"?destroy=true", nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("single destroy: %d %s", rec.Code, rec.Body)
	}
	if len(e.trashList().Items) != 0 {
		t.Fatal("a single destroy went to the trash")
	}

	// Retention 0 turns the trash off: a delete destroys at once.
	off := moveEnv(t)
	c := off.bulkSecret("bulk/c")
	if pre := off.deletePreview(map[string]any{"paths": []string{"bulk/c"}}); pre.Trash {
		t.Fatalf("preview with the trash off: %+v", pre)
	}
	if rec := off.do("DELETE", "/v1/secrets/"+c.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	if tl := off.trashList(); tl.Enabled || len(tl.Items) != 0 {
		t.Fatalf("trash with retention 0: %+v", tl)
	}
}

func TestBulkDeleteToTrashRollsBackWhole(t *testing.T) {
	e := trashEnv(t)
	e.bulkSecret("bulk/a")
	e.bulkSecret("bulk/b")
	pre := e.deletePreview(map[string]any{"prefixes": []string{"bulk/"}})
	// One of the two is taken over before the apply (a service now references it): the re-plan refuses.
	if err := e.st.UpsertService(context.Background(), contract.ServiceRecord{Name: "late", SecretID: e.mustSecret("bulk/b").ID, Spec: contract.ServiceSpec{Secret: "bulk/b"}, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if rec := e.deleteApply(map[string]any{"prefixes": []string{"bulk/"}}, pre); rec.Code != 409 {
		t.Fatalf("apply after a reference appeared: %d %s", rec.Code, rec.Body)
	}
	if !e.secretExists("bulk/a") || !e.secretExists("bulk/b") || len(e.trashList().Items) != 0 {
		t.Fatal("a failed bulk delete left a secret in the trash or lost one")
	}
}

func TestTrashIsAuditedFirstAndFailsClosed(t *testing.T) {
	var failing failAudit
	e := trashEnv(t, func(c *api.Config) { failing = failAudit{inner: c.Audit}; c.Audit = &failing })
	a := e.bulkSecret("bulk/a")
	failing.fail.Store(true)
	if rec := e.do("DELETE", "/v1/secrets/"+a.ID, nil, asOp("op-fresh")); rec.Code != 500 {
		t.Fatalf("delete with no audit log: %d %s", rec.Code, rec.Body)
	}
	if !e.secretExists("bulk/a") || len(e.trashList().Items) != 0 {
		t.Fatal("a delete without an audit trail reached the trash")
	}
	failing.fail.Store(false)
	if rec := e.do("DELETE", "/v1/secrets/"+a.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	failing.fail.Store(true)
	body := map[string]any{"paths": []string{"bulk/a"}}
	pre := e.restorePreview(body)
	if rec := e.restoreApply(body, pre); rec.Code != 500 {
		t.Fatalf("restore with no audit log: %d %s", rec.Code, rec.Body)
	}
	if e.secretExists("bulk/a") {
		t.Fatal("a restore without an audit trail went through")
	}
	if rec := e.do("POST", "/v1/secrets/trash/destroy", jsonBody(body), asOp("op-fresh")); rec.Code != 500 {
		t.Fatalf("destroy with no audit log: %d %s", rec.Code, rec.Body)
	}
	if len(e.trashList().Items) != 1 {
		t.Fatal("a destroy without an audit trail removed the entry")
	}
}

func TestDestroyRemovesTheEntryForGood(t *testing.T) {
	e := trashEnv(t)
	a := e.bulkSecret("bulk/a")
	e.bulkSecret("bulk/sub/b")
	e.bulkSecret("keep/c")
	if rec := e.do("POST", "/v1/secrets/delete", jsonBody(map[string]any{"prefixes": []string{"bulk/"}, "paths": []string{"keep/c"}}), asOp("op-fresh")); rec.Code != 200 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	before := len(e.auditEvents("secret.destroy"))
	// A dry run lists what goes and changes nothing; a stale session is refused for the real run.
	rec := e.do("POST", "/v1/secrets/trash/destroy?dry_run=true", jsonBody(map[string]any{"prefixes": []string{"bulk/"}}), asOp("op-stale"))
	if rec.Code != 200 {
		t.Fatalf("destroy preview: %d %s", rec.Code, rec.Body)
	}
	if got := decode[api.TrashDestroyResult](t, rec); !got.OK || len(got.Secrets) != 2 {
		t.Fatalf("preview: %+v", got)
	}
	if rec := e.do("POST", "/v1/secrets/trash/destroy", jsonBody(map[string]any{"prefixes": []string{"bulk/"}}), asOp("op-stale")); rec.Code != 401 {
		t.Fatalf("destroy without a fresh passkey: %d", rec.Code)
	}
	if len(e.trashList().Items) != 3 {
		t.Fatal("a preview or a refused destroy changed the trash")
	}
	if rec := e.do("POST", "/v1/secrets/trash/destroy", jsonBody(map[string]any{"prefixes": []string{"bulk/"}}), asOp("op-fresh")); rec.Code != 200 {
		t.Fatalf("destroy: %d %s", rec.Code, rec.Body)
	}
	tl := e.trashList()
	if len(tl.Items) != 1 || tl.Items[0].Path != "keep/c" {
		t.Fatalf("trash after a folder destroy: %+v", tl.Items)
	}
	if len(e.trashVersions(a.ID)) != 0 {
		t.Fatal("versions of a destroyed secret remain")
	}
	if got := len(e.auditEvents("secret.destroy")) - before; got != 2 {
		t.Fatalf("secret.destroy events: %d, want 2", got)
	}
	// It cannot be restored any more.
	if rec := e.do("POST", "/v1/secrets/trash/restore?dry_run=true", jsonBody(map[string]any{"paths": []string{"bulk/a"}}), asOp("op-stale")); rec.Code != 200 {
		t.Fatalf("restore preview: %d", rec.Code)
	} else if got := decode[api.TrashRestoreResult](t, rec); got.OK || len(got.Problems) != 1 || got.Problems[0].Code != string(contract.CodeNotFound) {
		t.Fatalf("restore of a destroyed secret: %+v", got)
	}
}

func TestCreateAtATrashedPathAndCapIgnoreTheTrash(t *testing.T) {
	e := newSecretsEnv(t, spo{maxSecrets: 1}, withTrash)
	if code, _, body := e.create("agents/builder/one", map[string]any{"kind": "generic", "value": "v1"}); code != 201 {
		t.Fatalf("create: %d %s", code, body)
	}
	if code, _, _ := e.create("agents/builder/two", map[string]any{"kind": "generic", "value": "v"}); code != 403 {
		t.Fatalf("second create under cap 1: %d", code)
	}
	one := e.mustSecret("agents/builder/one")
	if rec := e.do("DELETE", "/v1/secrets/"+one.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	// An agent cannot see the trash, so it neither learns of the entry nor is blocked by it.
	if rec := e.a.do("GET", "/v1/agent/secrets", nil); rec.Code != 200 || strings.Contains(rec.Body.String(), "agents/builder/one") {
		t.Fatalf("agent list after a delete: %d %s", rec.Code, rec.Body)
	}
	if code, _ := e.useSecret("agents/builder/one"); code != 404 {
		t.Fatalf("use of a trashed path: %d, want 404", code)
	}
	if code, _, body := e.create("agents/builder/one", map[string]any{"kind": "generic", "value": "v2"}); code != 201 {
		t.Fatalf("create at a trashed path: %d %s", code, body)
	}
	// The trashed copy cannot come back over the new one.
	pre := e.restorePreview(map[string]any{"paths": []string{"agents/builder/one"}})
	if pre.OK {
		t.Fatalf("restore over a re-created secret: %+v", pre)
	}
}

func TestRestoreWarnsWhenAnAgentCanNowWriteThere(t *testing.T) {
	e := trashEnv(t)
	// apps/** is a rotate folder of the builder profile: a secret an operator wrote there can be replaced by an agent.
	op := e.operatorRotateApprove(t, "apps/svc-key", "original")
	plain := e.bulkSecret("bulk/plain")
	if rec := e.do("POST", "/v1/secrets/delete", jsonBody(map[string]any{"ids": []string{op.ID, plain.ID}}), asOp("op-fresh")); rec.Code != 200 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	pre := e.restorePreview(map[string]any{"ids": []string{op.ID, plain.ID}})
	byPath := map[string]api.TrashRestoreItem{}
	for _, s := range pre.Secrets {
		byPath[s.Path] = s
	}
	wantSentence := "agents of profile builder can write new versions"
	if w := byPath["apps/svc-key"].Warnings; !slices.ContainsFunc(w, func(s string) bool { return strings.Contains(s, wantSentence) }) {
		t.Fatalf("no landing warning for a secret in an agent write folder: %v", w)
	}
	if w := byPath["bulk/plain"].Warnings; slices.ContainsFunc(w, func(s string) bool { return strings.Contains(s, wantSentence) }) {
		t.Fatalf("landing warning for a folder no agent can write to: %v", w)
	}
	// The warning informs; it does not block.
	if !pre.OK {
		t.Fatalf("a warning blocked the restore: %+v", pre)
	}
}

func TestRestoreSettlesAnExpiredApprovalBeforeTheSecretIsUsable(t *testing.T) {
	e := trashEnv(t)
	op := e.operatorRotateApprove(t, "apps/svc-key", "original")
	code, r, body := e.rotate("apps/svc-key", map[string]any{"value": "agent-v2"})
	if code != 202 || r.Version != 2 {
		t.Fatalf("rotate: %d %s", code, body)
	}
	if rec := e.do("DELETE", "/v1/secrets/"+op.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	// The approval lapses while the secret waits in the trash.
	e.advance(contract.ApprovalTTL + time.Minute)
	body2 := map[string]any{"paths": []string{"apps/svc-key"}}
	pre := e.restorePreview(body2)
	if !slices.ContainsFunc(pre.Secrets[0].Warnings, func(s string) bool { return strings.Contains(s, "waiting for approval") }) {
		t.Fatalf("the preview does not mention the pending version: %v", pre.Secrets[0].Warnings)
	}
	if rec := e.restoreApply(body2, pre); rec.Code != 200 {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	// Checked straight after the restore, with no list or sweep in between.
	vs, _ := e.st.ListSecretVersions(context.Background(), op.ID)
	if len(vs) != 2 || vs[1].Status != contract.VersionRejected {
		t.Fatalf("the lapsed pending version was not settled on restore: %+v", vs)
	}
	if got := e.mustSecret("apps/svc-key"); got.CurrentVersion != 1 {
		t.Fatalf("current version after restore: %d", got.CurrentVersion)
	}
	if got := e.reveal(op.ID); got != "original" {
		t.Fatalf("value after restore: %q", got)
	}
}

func TestRestoreOfANeverActivatedSecretWithALapsedApprovalSettlesItAway(t *testing.T) {
	e := newSecretsEnv(t, spo{createMode: "approve"}, withTrash)
	if code, _, body := e.create("agents/builder/pending", map[string]any{"kind": "generic", "value": "v"}); code != 202 {
		t.Fatalf("create: %d %s", code, body)
	}
	sec := e.mustSecret("agents/builder/pending")
	if sec.CurrentVersion != 0 {
		t.Fatalf("setup: %+v", sec)
	}
	if rec := e.do("DELETE", "/v1/secrets/"+sec.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	e.advance(contract.ApprovalTTL + time.Minute)
	body := map[string]any{"paths": []string{"agents/builder/pending"}}
	pre := e.restorePreview(body)
	if !slices.ContainsFunc(pre.Secrets[0].Warnings, func(s string) bool { return strings.Contains(s, "never had an active version") }) {
		t.Fatalf("no warning: %v", pre.Secrets[0].Warnings)
	}
	rec := e.restoreApply(body, pre)
	if rec.Code != 200 {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	if got := decode[api.TrashRestoreResult](t, rec); len(got.Restored) != 0 {
		t.Fatalf("restored: %+v", got.Restored)
	}
	if e.secretExists("agents/builder/pending") {
		t.Fatal("a never-activated secret with a lapsed approval is live after restore")
	}
}

func TestRestoreShowsRemovedPolicyEntriesAndNeverPutsThemBack(t *testing.T) {
	e := entryEnv(t, withTrash) // builder: operator_paths [team/app/one, team/app/two]
	before := e.policyDoc()
	pre := e.deletePreview(map[string]any{"paths": []string{"team/app/one"}})
	if rec := e.deleteApply(map[string]any{"paths": []string{"team/app/one"}}, pre); rec.Code != 200 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	afterDelete := e.policyDoc()
	if afterDelete.Version != before.Version+1 || strings.Contains(e.policyText(), "team/app/one") {
		t.Fatalf("the delete did not take the entry along: v%d", afterDelete.Version)
	}
	it, ok := e.trashedAt("team/app/one")
	if !ok || len(it.RemovedEntries) == 0 {
		t.Fatalf("the trash record keeps no removed entries: %+v", it)
	}
	re := it.RemovedEntries[0]
	if re.List != "use.operator_paths" || re.Entry != "team/app/one" || re.Profile != "builder" || re.PolicyVersion != afterDelete.Version {
		t.Fatalf("removed entry: %+v", re)
	}
	body := map[string]any{"paths": []string{"team/app/one"}}
	rp := e.restorePreview(body)
	if len(rp.Secrets[0].RemovedEntries) == 0 || !slices.ContainsFunc(rp.Secrets[0].Warnings, func(s string) bool { return strings.Contains(s, "not put back") }) {
		t.Fatalf("restore preview does not list the removed entries: %+v", rp.Secrets[0])
	}
	if rec := e.restoreApply(body, rp); rec.Code != 200 {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	if e.policyDoc().Version != afterDelete.Version || strings.Contains(e.policyText(), "team/app/one") {
		t.Fatal("a restore changed the policy")
	}
	if got := e.mustSecret("team/app/one"); got.Path != "team/app/one" {
		t.Fatalf("restored: %+v", got)
	}
}

func TestCleanupLeavesEntriesOfTrashedSecretsAlone(t *testing.T) {
	e := leftoverEnv(t) // team/app/one is gone for good (entries stayed); ghost/never was never a secret
	two := e.mustSecret("team/app/two")
	// Move team/app/two into the trash the way a delete does, but leave its policy entries in place.
	if err := e.st.TrashSecret(context.Background(), two.ID, contract.TrashInfo{At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	pre := e.cleanupPreview(map[string]any{})
	var entries []string
	for _, en := range pre.Entries {
		entries = append(entries, en.List+" "+en.Entry)
	}
	if slices.Contains(entries, "use.operator_paths team/app/two") {
		t.Fatalf("an entry of a trashed secret is offered for removal: %v", entries)
	}
	for _, en := range pre.KeptEntries {
		if en.Entry == "team/app/two" {
			t.Fatalf("an entry of a trashed secret is listed as kept: %+v", en)
		}
	}
	if !slices.Contains(entries, "use.operator_paths team/app/one") || !slices.Contains(entries, "use.operator_paths ghost/never") {
		t.Fatalf("leftovers that point at nothing are no longer listed: %v", entries)
	}
	// Once the entry leaves the trash for good it is a leftover like any other.
	if err := e.st.DestroyTrashedSecret(context.Background(), two.ID); err != nil {
		t.Fatal(err)
	}
	pre = e.cleanupPreview(map[string]any{})
	if !slices.ContainsFunc(pre.Entries, func(en secretdelete.Entry) bool { return en.Entry == "team/app/two" }) {
		t.Fatalf("after the destroy the entry is a leftover: %+v", pre.Entries)
	}
}

func TestReaperPurgesExpiredTrashWithACountOnlyAuditEvent(t *testing.T) {
	var failing failAudit
	e := trashEnv(t, func(c *api.Config) { failing = failAudit{inner: c.Audit}; c.Audit = &failing })
	a := e.bulkSecret("bulk/a")
	if rec := e.do("DELETE", "/v1/secrets/"+a.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	ctx := context.Background()
	e.advance(trashRetention - time.Hour)
	if n := e.srv.PurgeTrash(ctx); n != 0 || len(e.trashList().Items) != 1 {
		t.Fatalf("purge before the retention ends: %d", n)
	}
	e.advance(2 * time.Hour)
	// The purge is audited first: with the log down nothing is purged.
	failing.fail.Store(true)
	if n := e.srv.PurgeTrash(ctx); n != 0 || len(e.trashList().Items) != 1 {
		t.Fatalf("purge with no audit log: %d", n)
	}
	failing.fail.Store(false)
	if n := e.srv.PurgeTrash(ctx); n != 1 || len(e.trashList().Items) != 0 {
		t.Fatalf("purge after the retention: %d", n)
	}
	evs := e.auditEvents("secret.trash.purge")
	if len(evs) != 1 || evs[0].Meta["count"] != float64(1) && evs[0].Meta["count"] != 1 {
		t.Fatalf("purge audit: %+v", evs)
	}
	if strings.Contains(evs[0].Target, "bulk/a") || strings.Contains(encode(evs[0].Meta), "bulk/a") || strings.Contains(encode(evs[0].Meta), a.ID) {
		t.Fatalf("the purge event names a secret: %+v", evs[0])
	}
}

func TestTurningTheTrashOffEmptiesIt(t *testing.T) {
	// A server started with retention 0 (trash off) over a database that still holds trash.
	off := moveEnv(t)
	off.bulkSecret("bulk/x")
	x := off.mustSecret("bulk/x")
	if err := off.st.TrashSecret(context.Background(), x.ID, contract.TrashInfo{At: off.clk.Now()}); err != nil {
		t.Fatal(err)
	}
	if n := off.srv.PurgeTrash(context.Background()); n != 1 || len(off.trashList().Items) != 0 {
		t.Fatalf("purge with retention 0: %d", n)
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

func (e *senv) useReport(query string) api.SecretUseReport {
	e.t.Helper()
	rec := e.do("GET", "/v1/secrets/use"+query, nil, asOp("op-fresh"))
	if rec.Code != 200 {
		e.t.Fatalf("GET /v1/secrets/use%s: %d %s", query, rec.Code, rec.Body)
	}
	return decode[api.SecretUseReport](e.t, rec)
}

func findUse(rep api.SecretUseReport, path string) *api.SecretUse {
	for i := range rep.Secrets {
		if rep.Secrets[i].Path == path {
			return &rep.Secrets[i]
		}
	}
	return nil
}

func (e *senv) appendUse(action, decision string, ts time.Time, meta map[string]any) {
	e.t.Helper()
	ev := contract.Event{TS: ts, ActorType: contract.ActorAgent, ActorID: e.a.id, Action: action, Target: "x", Decision: decision, Meta: meta}
	if _, err := e.audit.Append(context.Background(), ev); err != nil {
		e.t.Fatal(err)
	}
}

func TestSecretUseShowsRunAndReveal(t *testing.T) {
	e := moveEnv(t)
	if code, body := e.useSecret("smtp/pass"); code != 200 {
		t.Fatalf("use: %d %s", code, body)
	}
	gh := e.mustSecret("github/pat")
	e.reveal(gh.ID)

	rep := e.useReport("")
	smtp, pat, db := findUse(rep, "smtp/pass"), findUse(rep, "github/pat"), findUse(rep, "db/admin")
	if smtp == nil || pat == nil || db == nil {
		t.Fatalf("missing rows: %+v", rep)
	}
	if smtp.LastUsedVia != "run" || smtp.LastUsedBy == "" || smtp.LastUsedAt == nil || smtp.Uses90d != 1 {
		t.Errorf("run use: %+v", smtp)
	}
	if pat.LastUsedVia != "reveal" || pat.LastUsedBy != "operator" || pat.Uses90d != 1 {
		t.Errorf("reveal: %+v", pat)
	}
	if db.LastUsedAt != nil || db.Uses90d != 0 {
		t.Errorf("an unused secret shows use: %+v", db)
	}
	if body := e.do("GET", "/v1/secrets/use", nil, asOp("op-fresh")).Body.String(); strings.Contains(body, "CANARY") {
		t.Error("a value leaked into the use report")
	}
}

func TestSecretUseSurvivesAMoveWithoutGrace(t *testing.T) {
	e := moveEnv(t)
	if code, body := e.useSecret("smtp/pass"); code != 200 {
		t.Fatalf("use: %d %s", code, body)
	}
	zero := 0
	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	pre := e.preview(moves, &zero)
	if rec := e.applyMove(moves, &zero, pre); rec.Code != 200 {
		t.Fatalf("move: %d %s", rec.Code, rec.Body)
	}
	if al, _ := e.st.ListSecretAliases(context.Background()); len(al) != 0 {
		t.Fatalf("grace 0 stored aliases: %+v", al)
	}
	e.advance(time.Minute)
	rep := e.useReport("")
	got := findUse(rep, "mail/smtp/PASS")
	if got == nil || got.Uses90d != 1 || got.LastUsedAt == nil {
		t.Fatalf("the use before the move is lost: %+v", got)
	}
}

func TestSecretUseCountsAliasUseOnce(t *testing.T) {
	e := moveEnv(t)
	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	pre := e.preview(moves, nil)
	if rec := e.applyMove(moves, nil, pre); rec.Code != 200 {
		t.Fatalf("move: %d %s", rec.Code, rec.Body)
	}
	e.advance(time.Minute)
	if code, body := e.useSecret("smtp/pass"); code != 200 { // the old path, within grace
		t.Fatalf("alias use: %d %s", code, body)
	}
	if len(e.auditEvents("secret.alias_use")) != 1 {
		t.Fatal("the test needs one alias_use event")
	}
	got := findUse(e.useReport(""), "mail/smtp/PASS")
	if got == nil || got.Uses90d != 1 {
		t.Fatalf("one release through the old path counted %+v times", got)
	}
}

func TestSecretUseCountsOnlyAllowedUse(t *testing.T) {
	e := moveEnv(t)
	sec := e.bulkSecret("use/filed")
	now := e.clk.Now()
	e.appendUse("secret.use", "needs_approval", now, map[string]any{"paths": []string{"use/filed"}})
	e.appendUse("secret.use", "deny", now, map[string]any{"paths": []string{"use/filed"}})
	e.appendUse("secret.alias_use", "allow", now, map[string]any{"from": "use/filed", "to": "use/filed", "secret_id": sec.ID})
	if got := findUse(e.useReport(""), "use/filed"); got.Uses90d != 0 || got.LastUsedAt != nil {
		t.Fatalf("a filed request, a denial or an alias marker counted as use: %+v", got)
	}
	e.appendUse("secret.use", "allow", now, map[string]any{"paths": []string{"use/filed"}})
	if got := findUse(e.useReport(""), "use/filed"); got.Uses90d != 1 {
		t.Fatalf("allowed use missing: %+v", got)
	}
}

func TestSecretUseIgnoresHistoryOfAPredecessor(t *testing.T) {
	e := moveEnv(t)
	old := e.bulkSecret("reuse/key")
	e.advance(time.Minute)
	e.appendUse("secret.use", "allow", e.clk.Now(), map[string]any{"paths": []string{"reuse/key"}})
	e.advance(time.Minute)
	if findUse(e.useReport(""), "reuse/key").Uses90d != 1 {
		t.Fatal("setup: the use should show")
	}
	if rec := e.do("DELETE", "/v1/secrets/"+old.ID, nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	e.bulkSecret("reuse/key")
	got := findUse(e.useReport(""), "reuse/key")
	if got.Uses90d != 0 || got.LastUsedAt != nil {
		t.Fatalf("a secret recreated at an old path inherited the earlier secret's use: %+v", got)
	}
}

func TestSecretUseEventsCarrySecretIDs(t *testing.T) {
	e := moveEnv(t)
	if code, body := e.useSecret("smtp/pass"); code != 200 {
		t.Fatalf("use: %d %s", code, body)
	}
	evs := e.auditEvents("secret.use")
	if len(evs) == 0 {
		t.Fatal("no secret.use event")
	}
	ids, _ := evs[len(evs)-1].Meta["secret_ids"].([]any)
	if len(ids) != 1 || ids[0] != e.mustSecret("smtp/pass").ID {
		t.Fatalf("secret_ids: %v", evs[len(evs)-1].Meta)
	}
}

func TestSecretUseIdleList(t *testing.T) {
	e := moveEnv(t)
	idle := e.bulkSecret("idle/never")
	recent := e.bulkSecret("idle/recent")
	e.advance(100 * 24 * time.Hour)
	e.appendUse("secret.use", "allow", e.clk.Now().Add(-10*24*time.Hour), map[string]any{"paths": []string{"idle/recent"}, "secret_ids": []string{recent.ID}})
	fresh := e.bulkSecret("idle/new") // created today: too young to call idle

	rep := e.useReport("?idle_days=90")
	if findUse(rep, idle.Path) == nil {
		t.Fatalf("a never-used old secret is not listed: %+v", rep.Secrets)
	}
	for _, p := range []string{"idle/recent", fresh.Path, "smtp/pass", "github/pat"} {
		if findUse(rep, p) != nil {
			t.Errorf("%s must not be listed as idle", p)
		}
	}
	if rep.IdleDays != 90 {
		t.Errorf("idle_days: %d", rep.IdleDays)
	}
	all := e.useReport("")
	if u := findUse(all, "idle/never"); u == nil || !u.Idle {
		t.Errorf("idle flag: %+v", u)
	}
	for _, q := range []string{"?idle_days=0", "?idle_days=x", "?idle_days=99999"} {
		if rec := e.do("GET", "/v1/secrets/use"+q, nil, asOp("op-fresh")); rec.Code != 400 {
			t.Errorf("%s: %d", q, rec.Code)
		}
	}
}

// A secret named by a service or lease is used through the broker, which is
// audited by service name only: it is never idle, whatever the log says.
func TestSecretUseNeverCallsAReferencedSecretIdle(t *testing.T) {
	e := moveEnv(t)
	e.bulkSecret("old/plain")
	e.advance(200 * 24 * time.Hour)
	rep := e.useReport("?idle_days=90")
	for _, p := range []string{"github/pat", "smtp/pass"} {
		if findUse(rep, p) != nil {
			t.Errorf("%s is referenced by a service or lease but is listed idle", p)
		}
	}
	all := e.useReport("")
	if u := findUse(all, "github/pat"); u == nil || len(u.ReferencedBy) == 0 || u.Idle {
		t.Fatalf("referenced_by missing: %+v", u)
	}
	if u := findUse(all, "old/plain"); u == nil || !u.Idle || len(u.ReferencedBy) != 0 {
		t.Fatalf("an unreferenced old secret should be idle: %+v", u)
	}
}

func TestSecretUseSaysWhenTheLogIsTooYoung(t *testing.T) {
	e := moveEnv(t)
	rep := e.useReport("?idle_days=90")
	if rep.AuditSince == nil || rep.CoversIdleWindow {
		t.Fatalf("a young log must not claim to cover 90 days: %+v", rep)
	}
	e.advance(91 * 24 * time.Hour)
	if rep := e.useReport("?idle_days=90"); !rep.CoversIdleWindow {
		t.Fatalf("an old log covers the window: %+v", rep)
	}
}

func TestSecretUseIsOperatorOnly(t *testing.T) {
	e := moveEnv(t)
	for _, rec := range []*struct{ code int }{{e.a.do("GET", "/v1/secrets/use", nil).Code}, {e.do("GET", "/v1/secrets/use", nil).Code}} {
		if rec.code != 401 && rec.code != 403 {
			t.Errorf("a non-operator got %d", rec.code)
		}
	}
	// The agent-facing listing gains no use field.
	rec := e.a.do("GET", "/v1/agent/secrets", nil)
	for _, k := range []string{"last_used", "uses_90d", "idle"} {
		if strings.Contains(rec.Body.String(), k) {
			t.Errorf("agent listing contains %q", k)
		}
	}
}

func TestDeletePreviewNamesProfilesAndRecentUse(t *testing.T) {
	e := moveEnv(t)
	if code, body := e.useSecret("smtp/pass"); code != 200 {
		t.Fatalf("use: %d %s", code, body)
	}
	e.bulkSecret("plain/one")
	rec := e.do("POST", "/v1/secrets/delete?dry_run=true", jsonBody(map[string]any{"paths": []string{"smtp/pass", "plain/one"}}), asOp("op-stale"))
	if rec.Code != 200 {
		t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	plan := decode[api.SecretBulkDeleteResult](t, rec)
	by := map[string]api.BulkDeleteItem{}
	for _, it := range plan.Secrets {
		by[it.Path] = it
	}
	sm := by["smtp/pass"]
	if len(sm.Profiles) == 0 || sm.LastUsedAt == nil || len(sm.Warnings) < 2 {
		t.Errorf("a granted, recently used secret needs profiles and warnings: %+v", sm)
	}
	if pl := by["plain/one"]; len(pl.Warnings) != 0 || len(pl.Profiles) != 0 || pl.LastUsedAt != nil {
		t.Errorf("an unused secret nobody can reach must not warn: %+v", pl)
	}
	// A warning does not block the delete.
	if rec := e.do("POST", "/v1/secrets/delete", jsonBody(map[string]any{"paths": []string{"plain/one"}}), asOp("op-fresh")); rec.Code != 200 {
		t.Errorf("apply: %d %s", rec.Code, rec.Body)
	}
}

// svcFailStore fails ListServices while fail is set.
type svcFailStore struct {
	contract.Store
	fail *atomic.Bool
}

func (s svcFailStore) ListServices(ctx context.Context) ([]contract.ServiceRecord, error) {
	if s.fail.Load() {
		return nil, errors.New("services unavailable")
	}
	return s.Store.ListServices(ctx)
}

func TestSecretUseFailsClosedWhenServicesCannotBeRead(t *testing.T) {
	var fail atomic.Bool
	e := moveEnv(t, func(c *api.Config) { c.Store = svcFailStore{c.Store, &fail} })
	e.bulkSecret("old/plain")
	e.advance(200 * 24 * time.Hour)
	fail.Store(true)
	if rec := e.do("GET", "/v1/secrets/use?idle_days=90", nil, asOp("op-fresh")); rec.Code < 500 {
		t.Fatalf("the use report must not answer when services cannot be read: %d %s", rec.Code, rec.Body)
	}
	rec := e.do("POST", "/v1/secrets/delete?dry_run=true", jsonBody(map[string]any{"paths": []string{"old/plain"}}), asOp("op-stale"))
	if rec.Code < 500 {
		t.Fatalf("a delete preview must fail when services cannot be read: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("POST", "/v1/secrets/delete", jsonBody(map[string]any{"paths": []string{"old/plain"}}), asOp("op-fresh")); rec.Code < 500 || !e.secretExists("old/plain") {
		t.Fatalf("a bulk delete must be refused: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do("DELETE", "/v1/secrets/"+e.mustSecret("old/plain").ID, nil, asOp("op-fresh")); rec.Code < 500 || !e.secretExists("old/plain") {
		t.Fatalf("a single delete must be refused: %d %s", rec.Code, rec.Body)
	}
	fail.Store(false)
	if findUse(e.useReport("?idle_days=90"), "old/plain") == nil {
		t.Fatal("once services can be read again the secret is idle")
	}
}

func (e *senv) putStoredService(name, secret string) {
	e.t.Helper()
	svc := map[string]any{"upstream": "https://api.example.com", "inject": map[string]any{"header": "Authorization", "format": "Bearer {{secret}}"}, "secret": secret}
	if rec := e.do("PUT", "/v1/services/"+name, jsonBody(svc), asOp("op-fresh")); rec.Code != 200 {
		e.t.Fatalf("service: %d %s", rec.Code, rec.Body)
	}
}

func TestSecretUseKeepsASecretWhoseServiceWasRemovedInTheWindow(t *testing.T) {
	e := moveEnv(t)
	sec := e.bulkSecret("old/stored")
	e.advance(100 * 24 * time.Hour)
	e.putStoredService("temp-svc", "old/stored")
	e.advance(24 * time.Hour)
	if rec := e.do("DELETE", "/v1/services/temp-svc", nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete service: %d %s", rec.Code, rec.Body)
	}
	evs := e.auditEvents("service.delete")
	if len(evs) != 1 || evs[0].Meta["secret_id"] != sec.ID || evs[0].Meta["secret_path"] != "old/stored" {
		t.Fatalf("service.delete must name the secret: %+v", evs)
	}
	if findUse(e.useReport("?idle_days=90"), "old/stored") != nil {
		t.Fatal("a secret a service named yesterday must not be idle")
	}
	// Outside the window the reference no longer counts.
	e.advance(100 * 24 * time.Hour)
	if findUse(e.useReport("?idle_days=90"), "old/stored") == nil {
		t.Fatal("a reference removed long ago should no longer keep the secret out of the idle list")
	}
}

func TestSecretUseKeepsASecretWhoseLeaseWasRemovedInTheWindow(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	e.advance(200 * 24 * time.Hour)
	p := strings.Replace(secretsPolicy(spo{}), "      legacy-smtp:  { mode: static, secret: smtp/pass, ttl: 15m, approve: true }\n", "", 1)
	if rec := e.putPolicy(strings.NewReader(p)); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if u := findUse(e.useReport(""), "smtp/pass"); u == nil || u.Idle || len(u.EarlierReferences) == 0 {
		t.Fatalf("a lease removed today still counts: %+v", u)
	}
	e.advance(100 * 24 * time.Hour)
	if u := findUse(e.useReport(""), "smtp/pass"); u == nil || !u.Idle {
		t.Fatalf("a lease removed 100 days ago no longer counts: %+v", u)
	}
}

func TestSecretUseIgnoresAFailedMove(t *testing.T) {
	e := moveEnv(t)
	e.advance(10 * 24 * time.Hour)
	sec := e.mustSecret("smtp/pass")
	mv := map[string]any{"count": 1, "plan_digest": "abc123", "moves": []map[string]string{{"secret_id": sec.ID, "from": "smtp/pass", "to": "mail/never"}}}
	e.appendUse("secret.move", "allow", e.clk.Now(), mv)
	e.appendUse("secret.move.failed", "error", e.clk.Now(), map[string]any{"count": 1, "plan_digest": "abc123", "changed": false})
	e.advance(time.Hour)
	e.appendUse("secret.use", "allow", e.clk.Now(), map[string]any{"paths": []string{"smtp/pass"}})
	if u := findUse(e.useReport(""), "smtp/pass"); u == nil || u.Uses90d != 1 {
		t.Fatalf("a path-only use after a failed move must count: %+v", u)
	}
}

func TestSecretUseKeepsEarlierPathAfterAFailedMoveThenARealMove(t *testing.T) {
	e := moveEnv(t)
	e.advance(10 * 24 * time.Hour)
	sec := e.mustSecret("smtp/pass")
	mv := map[string]any{"count": 1, "plan_digest": "abc123", "moves": []map[string]string{{"secret_id": sec.ID, "from": "smtp/pass", "to": "mail/never"}}}
	e.appendUse("secret.move", "allow", e.clk.Now(), mv)
	e.appendUse("secret.move.failed", "error", e.clk.Now(), map[string]any{"count": 1, "plan_digest": "abc123", "changed": false})
	e.advance(time.Hour)
	e.appendUse("secret.use", "allow", e.clk.Now(), map[string]any{"paths": []string{"smtp/pass"}})
	e.advance(time.Hour)
	zero := 0
	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	pre := e.preview(moves, &zero)
	if rec := e.applyMove(moves, &zero, pre); rec.Code != 200 {
		t.Fatalf("move: %d %s", rec.Code, rec.Body)
	}
	e.advance(time.Hour)
	if u := findUse(e.useReport(""), "mail/smtp/PASS"); u == nil || u.Uses90d != 1 {
		t.Fatalf("a use before the real move, after a failed one, must count on the new path: %+v", u)
	}
}

func TestSecretUseNamesAnUnreadablePolicyVersion(t *testing.T) {
	e := moveEnv(t)
	e.bulkSecret("old/plain")
	e.advance(24 * time.Hour)
	latest, err := e.st.LatestPolicyDoc(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	bad := contract.PolicyDoc{Version: latest.Version + 1, YAML: []byte("services: [unterminated"), SHA256: "00", AppliedBy: "test", AppliedAt: e.clk.Now()}
	if err := e.st.InsertPolicyDoc(context.Background(), bad); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Hour)
	want := fmt.Sprintf("version %d", bad.Version)
	rec := e.do("GET", "/v1/secrets/use", nil, asOp("op-fresh"))
	if rec.Code < 500 || !strings.Contains(rec.Body.String(), want) {
		t.Fatalf("report must fail naming the version: %d %s", rec.Code, rec.Body)
	}
	rec = e.do("POST", "/v1/secrets/delete?dry_run=true", jsonBody(map[string]any{"paths": []string{"old/plain"}}), asOp("op-stale"))
	if rec.Code < 500 || !strings.Contains(rec.Body.String(), want) {
		t.Fatalf("delete preview must fail naming the version: %d %s", rec.Code, rec.Body)
	}
}

func TestSecretUseNamesARevokedAgent(t *testing.T) {
	e := moveEnv(t)
	if code, body := e.useSecret("smtp/pass"); code != 200 {
		t.Fatalf("use: %d %s", code, body)
	}
	if err := e.st.UpdateAgentStatus(context.Background(), e.a.id, contract.AgentRevoked, "op"); err != nil {
		t.Fatal(err)
	}
	u := findUse(e.useReport(""), "smtp/pass")
	if u == nil || u.LastUsedBy != "t" {
		t.Fatalf("a revoked agent must still be named: %+v", u)
	}
}

func (e *senv) withoutLease() {
	e.t.Helper()
	p := strings.Replace(secretsPolicy(spo{}), "      legacy-smtp:  { mode: static, secret: smtp/pass, ttl: 15m, approve: true }\n", "", 1)
	if rec := e.putPolicy(strings.NewReader(p)); rec.Code != 200 {
		e.t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
}

func TestSecretUseKeepsASecretWhoseServiceSwitchedAway(t *testing.T) {
	e := moveEnv(t)
	e.bulkSecret("svc/a")
	e.bulkSecret("svc/b")
	e.advance(100 * 24 * time.Hour)
	e.putStoredService("s", "svc/a")
	e.advance(99 * 24 * time.Hour) // the first save is now outside the window
	e.putStoredService("s", "svc/b")
	evs := e.auditEvents("service.upsert")
	last := evs[len(evs)-1]
	if last.Meta["previous_secret_path"] != "svc/a" || last.Meta["previous_secret_id"] != e.mustSecret("svc/a").ID {
		t.Fatalf("the switch must record the previous secret: %+v", last.Meta)
	}
	rep := e.useReport("?idle_days=90")
	if findUse(rep, "svc/a") != nil {
		t.Fatal("a secret a service read until today must not be idle")
	}
	if u := findUse(e.useReport(""), "svc/a"); u == nil || len(u.ReferencedBy) != 0 || len(u.EarlierReferences) != 1 {
		t.Fatalf("the old secret must carry an earlier reference: %+v", u)
	}
	if u := findUse(e.useReport(""), "svc/b"); u == nil || len(u.ReferencedBy) != 1 || len(u.EarlierReferences) != 0 {
		t.Fatalf("a current service is listed once: %+v", u)
	}
}

// Events written before the secret was recorded name the secret only by path.
func TestSecretUseReadsServiceEventsFromBeforeTheWindow(t *testing.T) {
	e := moveEnv(t)
	e.bulkSecret("old/stored")
	e.bulkSecret("old/other")
	e.advance(100 * 24 * time.Hour)
	svc := func(path string) map[string]any { return map[string]any{"secret": path} }
	ev := func(action string, ts time.Time, meta map[string]any) {
		e.t.Helper()
		if _, err := e.audit.Append(context.Background(), contract.Event{TS: ts, ActorType: contract.ActorOperator, ActorID: "op", Action: action, Target: "service legacy", Decision: "allow", Meta: meta}); err != nil {
			e.t.Fatal(err)
		}
	}
	ev("service.upsert", e.clk.Now().Add(-95*24*time.Hour), svc("old/stored")) // last save before the window
	ev("service.upsert", e.clk.Now().Add(-5*24*time.Hour), svc("old/other"))   // switched inside it
	rep := e.useReport("?idle_days=90")
	if findUse(rep, "old/stored") != nil || findUse(rep, "old/other") != nil {
		t.Fatalf("both secrets were read through the service in the window: %+v", rep.Secrets)
	}
	// A removal before the window leaves nothing in effect.
	ev("service.delete", e.clk.Now().Add(-93*24*time.Hour), nil)
	if findUse(e.useReport("?idle_days=90"), "old/stored") == nil {
		t.Fatal("a service deleted before the window no longer holds the secret")
	}
}

func TestSecretUseFollowsAMoveForARemovedLease(t *testing.T) {
	e := moveEnv(t)
	e.advance(200 * 24 * time.Hour)
	e.withoutLease()
	zero := 0
	moves := []moveSpec{mvSpec("smtp/pass", "mail/smtp/PASS")}
	pre := e.preview(moves, &zero)
	if rec := e.applyMove(moves, &zero, pre); rec.Code != 200 {
		t.Fatalf("move: %d %s", rec.Code, rec.Body)
	}
	e.advance(time.Hour)
	u := findUse(e.useReport(""), "mail/smtp/PASS")
	if u == nil || u.Idle || len(u.EarlierReferences) == 0 {
		t.Fatalf("a lease removed before the move still counts for the moved secret: %+v", u)
	}
	if findUse(e.useReport("?idle_days=90"), "mail/smtp/PASS") != nil {
		t.Fatal("the moved secret must not be in the idle list")
	}
}

func TestStoredServiceChangesAreAuditedFirst(t *testing.T) {
	var fa *failAudit
	e := moveEnv(t, func(c *api.Config) { fa = &failAudit{inner: c.Audit}; c.Audit = fa })
	e.bulkSecret("svc/a")
	e.bulkSecret("svc/b")
	e.putStoredService("s", "svc/a")
	fa.fail.Store(true)
	if rec := e.do("DELETE", "/v1/services/s", nil, asOp("op-fresh")); rec.Code < 500 {
		t.Fatalf("a delete must be refused when it cannot be audited: %d %s", rec.Code, rec.Body)
	}
	if _, err := e.st.GetServiceByName(context.Background(), "s"); err != nil {
		t.Fatal("the service must still exist after the refused delete")
	}
	svc := map[string]any{"upstream": "https://api.example.com", "inject": map[string]any{"header": "Authorization", "format": "Bearer {{secret}}"}, "secret": "svc/b"}
	if rec := e.do("PUT", "/v1/services/s", jsonBody(svc), asOp("op-fresh")); rec.Code < 500 {
		t.Fatalf("a change of secret must be refused when it cannot be audited: %d %s", rec.Code, rec.Body)
	}
	if rec, _ := e.st.GetServiceByName(context.Background(), "s"); rec.Spec.Secret != "svc/a" {
		t.Fatalf("the service changed without its audit record: %+v", rec.Spec)
	}
	if rec := e.do("PUT", "/v1/services/new", jsonBody(svc), asOp("op-fresh")); rec.Code < 500 {
		t.Fatalf("a new service must be refused when it cannot be audited: %d", rec.Code)
	}
	fa.fail.Store(false)
	if rec := e.do("DELETE", "/v1/services/s", nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("delete once audit works: %d %s", rec.Code, rec.Body)
	}
}

func TestSecretUseWorksWhenAllPolicyVersionsAreInTheWindow(t *testing.T) {
	e := moveEnv(t)
	e.bulkSecret("fresh/one")
	e.advance(24 * time.Hour)
	if u := findUse(e.useReport(""), "fresh/one"); u == nil || u.Idle {
		t.Fatalf("report on a young vault: %+v", u)
	}
	rec := e.do("POST", "/v1/secrets/delete?dry_run=true", jsonBody(map[string]any{"paths": []string{"fresh/one"}}), asOp("op-stale"))
	if rec.Code != 200 {
		t.Fatalf("delete preview on a young vault: %d %s", rec.Code, rec.Body)
	}
}

// docsStore serves the policy history through a cap on what one call returns.
type docsStore struct {
	contract.Store
	pad bool // always return exactly limit entries, as if the history had no end
}

func (s docsStore) ListPolicyDocs(ctx context.Context, limit int) ([]contract.PolicyDoc, error) {
	docs, err := s.Store.ListPolicyDocs(ctx, limit)
	if err == nil && s.pad && len(docs) > 0 {
		docs = []contract.PolicyDoc{docs[0]} // only the newest version, repeated below
	}
	if err != nil || !s.pad {
		return docs, err
	}
	for len(docs) < limit {
		docs = append(docs, docs[0])
	}
	return docs, nil
}

func TestSecretUseReadsPastTheFirstPageOfPolicyVersions(t *testing.T) {
	e := moveEnv(t)
	e.advance(100 * 24 * time.Hour)
	e.withoutLease() // the lease was in effect when the window began
	latest, err := e.st.LatestPolicyDoc(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 300; i++ { // more versions than the first page holds, all inside the window
		d := latest
		d.Version = latest.Version + i
		d.AppliedAt = e.clk.Now()
		if err := e.st.InsertPolicyDoc(context.Background(), d); err != nil {
			t.Fatal(err)
		}
	}
	e.advance(time.Hour)
	u := findUse(e.useReport(""), "smtp/pass")
	if u == nil || u.Idle || len(u.EarlierReferences) == 0 {
		t.Fatalf("the version in effect at the window start was not reached: %+v", u)
	}
}

func TestSecretUseFailsWhenPolicyHistoryIsCutOff(t *testing.T) {
	e := moveEnv(t, func(c *api.Config) { c.Store = docsStore{Store: c.Store, pad: true} })
	e.bulkSecret("old/plain")
	e.advance(200 * 24 * time.Hour)
	e.withoutLease() // the newest version is inside the window
	if rec := e.do("GET", "/v1/secrets/use?idle_days=90", nil, asOp("op-fresh")); rec.Code < 500 {
		t.Fatalf("a cut-off history must not give an answer: %d %s", rec.Code, rec.Body)
	}
}

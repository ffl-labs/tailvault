// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

func pbody(m map[string]any) *strings.Reader { return strings.NewReader(encode(m)) }

func ciProfile() map[string]any {
	return map[string]any{
		"name":    "ci",
		"tailnet": map[string]any{"tags": []string{"tag:ci"}},
		"services": map[string]any{
			"github": map[string]any{"allow": []any{map[string]any{"methods": []string{"GET"}, "paths": []string{"/repos/**"}}}},
		},
		"leases": map[string]any{"pg": map[string]any{"mode": "dynamic", "secret": "db/admin", "role": "ro", "ttl": "10m"}},
	}
}

func TestPolicyCRUDNoPolicyYet(t *testing.T) {
	e := newEnv(t)
	pl := decode[api.ProfileList](t, e.do("GET", "/v1/policy/profiles", nil, asOp("op-fresh")))
	if pl.Version != 0 || pl.Profiles == nil || len(pl.Profiles) != 0 {
		t.Fatalf("empty list: %+v", pl)
	}
	wantCode(t, e.do("GET", "/v1/policy/profiles/ci", nil, asOp("op-fresh")), contract.CodeNotFound)
	wantCode(t, e.do("PUT", "/v1/policy/profiles/ci", pbody(ciProfile()), asOp("op-fresh"), e.cond()), contract.CodeNotFound)
	wantCode(t, e.do("DELETE", "/v1/policy/services/x", nil, asOp("op-fresh"), e.cond()), contract.CodeNotFound)

	// the first entry creates version 1 of the document
	svc := map[string]any{"name": "github", "upstream": "https://api.github.com", "secret": "github/pat",
		"inject": map[string]any{"header": "Authorization", "format": "Bearer {{secret}}"}}
	rec := e.do("POST", "/v1/policy/services", pbody(svc), asOp("op-fresh"), e.cond())
	res := decode[api.PolicyMutationResult](t, rec)
	if rec.Code != 200 || res.Apply.Version != 1 || res.Service == nil || res.Service.Name != "github" {
		t.Fatalf("create first service: %d %s", rec.Code, rec.Body)
	}
	if _, ok := e.engine.Current().Services["github"]; !ok {
		t.Fatal("service not active")
	}
}

func TestPolicyProfileCRUD(t *testing.T) {
	e := newEnv(t)
	e.seed()

	// list + get
	pl := decode[api.ProfileList](t, e.do("GET", "/v1/policy/profiles", nil, asOp("op-stale")))
	var names []string
	for _, p := range pl.Profiles {
		names = append(names, p.Name)
	}
	if pl.Version != 1 || !slices.Equal(names, []string{"builder", "revealer"}) {
		t.Fatalf("list: %+v", names)
	}
	rec := e.do("GET", "/v1/policy/profiles/builder", nil, asOp("op-stale"))
	b := decode[api.ProfileResource](t, rec)
	if rec.Header().Get("ETag") == "" || b.ID == "" || b.Name != "builder" || b.Tailnet.Tags[0] != "tag:agent-test" ||
		b.Services["github"].Allow[0].Paths[0] != "/repos/acme/**" || b.Leases["pg-analytics"].Role != "readonly" || b.Services["github"].Rate.String() != "600/h" {
		t.Fatalf("get: %s", rec.Body)
	}
	wantCode(t, e.do("GET", "/v1/policy/profiles/nope", nil, asOp("op-stale")), contract.CodeNotFound)

	// create (needs step-up; dry run does not and stores nothing)
	wantCode(t, e.do("POST", "/v1/policy/profiles", pbody(ciProfile()), asOp("op-stale")), contract.CodeStepUpRequired)
	rec = e.do("POST", "/v1/policy/profiles?dry_run=true", pbody(ciProfile()), asOp("op-stale"))
	dry := decode[api.PolicyMutationResult](t, rec)
	if rec.Code != 200 || !dry.Apply.DryRun || dry.Profile == nil || len(dry.Apply.Changes) == 0 {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
	}
	if _, ok := e.engine.Current().Profiles["ci"]; ok {
		t.Fatal("dry run activated the profile")
	}
	rec = e.do("POST", "/v1/policy/profiles", pbody(ciProfile()), asOp("op-fresh"), e.cond())
	res := decode[api.PolicyMutationResult](t, rec)
	if rec.Code != 200 || res.Apply.Version != 2 || res.Profile == nil || res.Profile.ID == "" {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if _, ok := e.engine.Current().Profiles["ci"]; !ok {
		t.Fatal("created profile not active")
	}
	if _, ok := e.engine.Current().Profiles["builder"]; !ok {
		t.Fatal("create dropped an existing profile")
	}
	// duplicate
	p := wantCode(t, e.do("POST", "/v1/policy/profiles", pbody(ciProfile()), asOp("op-fresh"), e.cond()), contract.CodeConflict)
	if p.Fields["name"] == "" {
		t.Fatalf("duplicate fields: %+v", p.Fields)
	}
	// the stored document is valid YAML the CLI path accepts
	doc := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Body.Bytes()
	if _, errs := policy.CompileDoc(doc); len(errs) > 0 {
		t.Fatalf("stored doc invalid: %v\n%s", errs, doc)
	}
	if strings.Contains(string(doc), `enrollment: ""`) {
		t.Fatalf("empty enrollment leaked:\n%s", doc)
	}

	// update
	upd := ciProfile()
	upd["allow_reveal"] = true
	upd["tailnet"] = map[string]any{"tags": []string{"tag:ci", "tag:ci2"}}
	rec = e.do("PUT", "/v1/policy/profiles/ci", pbody(upd), asOp("op-fresh"), e.cond())
	res = decode[api.PolicyMutationResult](t, rec)
	if rec.Code != 200 || res.Apply.Version != 3 || !res.Profile.AllowReveal || len(res.Profile.Tailnet.Tags) != 2 {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}
	if got := e.engine.Current().Profiles["ci"]; !got.AllowReveal {
		t.Fatalf("update not active: %+v", got)
	}
	nm := ciProfile()
	nm["name"] = "missing"
	wantCode(t, e.do("PUT", "/v1/policy/profiles/missing", pbody(nm), asOp("op-fresh"), e.cond()), contract.CodeNotFound)
	// renaming through the body is refused, per field
	upd["name"] = "other"
	p = wantCode(t, e.do("PUT", "/v1/policy/profiles/ci", pbody(upd), asOp("op-fresh"), e.cond()), contract.CodeInvalidRequest)
	if p.Fields["name"] == "" {
		t.Fatalf("rename fields: %+v", p.Fields)
	}

	// delete
	wantCode(t, e.do("DELETE", "/v1/policy/profiles/ci", nil, asOp("op-stale")), contract.CodeStepUpRequired)
	rec = e.do("DELETE", "/v1/policy/profiles/ci", nil, asOp("op-fresh"), e.cond())
	res = decode[api.PolicyMutationResult](t, rec)
	if rec.Code != 200 || res.Deleted != "ci" || res.Apply.Version != 4 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if _, ok := e.engine.Current().Profiles["ci"]; ok {
		t.Fatal("deleted profile still active")
	}
	wantCode(t, e.do("DELETE", "/v1/policy/profiles/ci", nil, asOp("op-fresh"), e.cond()), contract.CodeNotFound)
	// every change was audited
	evs, _ := e.audit.Read(t.Context(), 0, 200)
	seen := map[string]int{}
	for _, ev := range evs {
		seen[ev.Action]++
	}
	if seen["policy.profile.create"] != 1 || seen["policy.profile.update"] != 1 || seen["policy.profile.delete"] != 1 {
		t.Fatalf("audit: %v", seen)
	}
}

func TestPolicyServiceCRUD(t *testing.T) {
	e := newEnv(t)
	e.seed()
	sl := decode[api.ServiceList](t, e.do("GET", "/v1/policy/services", nil, asOp("op-stale")))
	if len(sl.Services) != 2 || sl.Services[0].Name != "github" {
		t.Fatalf("list: %+v", sl)
	}
	gh := decode[api.ServiceResource](t, e.do("GET", "/v1/policy/services/github", nil, asOp("op-stale")))
	if gh.Upstream != "https://api.github.com" || gh.Inject.Header != "Authorization" || gh.Secret != "github/pat" {
		t.Fatalf("get: %+v", gh)
	}
	wantCode(t, e.do("GET", "/v1/policy/services/nope", nil, asOp("op-stale")), contract.CodeNotFound)

	svc := map[string]any{"name": "slack", "upstream": "https://slack.com/api", "secret": "smtp/pass", "log_bodies": true,
		"inject": map[string]any{"query": "token", "format": "{{secret}}"}}
	rec := e.do("POST", "/v1/policy/services", pbody(svc), asOp("op-fresh"), e.cond())
	res := decode[api.PolicyMutationResult](t, rec)
	if rec.Code != 200 || res.Service == nil || res.Service.Inject.Query != "token" {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if got := e.engine.Current().Services["slack"]; !got.LogBodies {
		t.Fatalf("not active: %+v", got)
	}
	wantCode(t, e.do("POST", "/v1/policy/services", pbody(svc), asOp("op-fresh"), e.cond()), contract.CodeConflict)

	svc["upstream"] = "https://slack.example/api"
	rec = e.do("PUT", "/v1/policy/services/slack", pbody(svc), asOp("op-fresh"), e.cond())
	if res = decode[api.PolicyMutationResult](t, rec); rec.Code != 200 || res.Service.Upstream != "https://slack.example/api" {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}
	svc["name"] = "nope"
	wantCode(t, e.do("PUT", "/v1/policy/services/nope", pbody(svc), asOp("op-fresh"), e.cond()), contract.CodeNotFound)

	rec = e.do("DELETE", "/v1/policy/services/slack", nil, asOp("op-fresh"), e.cond())
	if res = decode[api.PolicyMutationResult](t, rec); rec.Code != 200 || res.Deleted != "slack" {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if _, ok := e.engine.Current().Services["slack"]; ok {
		t.Fatal("deleted service still active")
	}
}

func TestPolicyValidationErrorsPerField(t *testing.T) {
	e := newEnv(t)
	e.seed()
	bad := map[string]any{
		"name":       "ci",
		"tailnet":    map[string]any{"tags": []string{"tag:ok", "nope"}},
		"enrollment": "auto", // needs key_ttl
		"services": map[string]any{
			"ghost":  map[string]any{"allow": []any{map[string]any{"methods": []string{"GET"}, "paths": []string{"/x"}}}},
			"github": map[string]any{"allow": []any{map[string]any{"methods": []string{"get"}, "paths": []string{"/x"}}}},
		},
		"leases": map[string]any{"l": map[string]any{"mode": "static", "secret": "smtp/pass", "ttl": "5m", "role": "x"}},
	}
	p := wantCode(t, e.do("POST", "/v1/policy/profiles", pbody(bad), asOp("op-fresh"), e.cond()), contract.CodeInvalidRequest)
	for _, f := range []string{"tailnet.tags[1]", "key_ttl", "services.ghost", "services.github.allow[0].methods[0]", "leases.l.role"} {
		if p.Fields[f] == "" {
			t.Errorf("no message for field %q; fields=%v", f, p.Fields)
		}
	}
	if len(p.Errors) == 0 || strings.HasPrefix(p.Errors[0].Path, "/profiles/") {
		t.Errorf("error paths should be relative to the object: %+v", p.Errors)
	}
	if _, ok := e.engine.Current().Profiles["ci"]; ok {
		t.Fatal("invalid profile was applied")
	}

	// a bad name lands on "name"
	b2 := ciProfile()
	b2["name"] = "Bad Name"
	p = wantCode(t, e.do("POST", "/v1/policy/profiles", pbody(b2), asOp("op-fresh"), e.cond()), contract.CodeInvalidRequest)
	if p.Fields["name"] == "" {
		t.Fatalf("name: %v", p.Fields)
	}
	b2["name"] = ""
	p = wantCode(t, e.do("POST", "/v1/policy/profiles", pbody(b2), asOp("op-fresh"), e.cond()), contract.CodeInvalidRequest)
	if p.Fields["name"] == "" {
		t.Fatalf("empty name: %v", p.Fields)
	}

	// decode-level problems are per field too
	b3 := ciProfile()
	b3["bogus"] = 1
	p = wantCode(t, e.do("POST", "/v1/policy/profiles", pbody(b3), asOp("op-fresh"), e.cond()), contract.CodeInvalidRequest)
	if p.Fields["bogus"] == "" {
		t.Fatalf("unknown field: %v", p.Fields)
	}
	b4 := ciProfile()
	b4["allow_reveal"] = "yes"
	p = wantCode(t, e.do("POST", "/v1/policy/profiles", pbody(b4), asOp("op-fresh"), e.cond()), contract.CodeInvalidRequest)
	if p.Fields["allow_reveal"] == "" {
		t.Fatalf("type error: %v", p.Fields)
	}
	wantCode(t, e.do("POST", "/v1/policy/profiles", strings.NewReader("{"), asOp("op-fresh"), e.cond()), contract.CodeInvalidRequest)

	// duration/rate and nested unknown fields are reported under their full dotted path
	for _, tc := range []struct {
		name, field string
		mut         func(m map[string]any)
	}{
		{"key_ttl", "key_ttl", func(m map[string]any) { m["key_ttl"] = "forever" }},
		{"lease ttl", "leases.pg.ttl", func(m map[string]any) {
			m["leases"] = map[string]any{"pg": map[string]any{"ttl": "bad"}}
		}},
		{"lease max_ttl", "leases.pg.max_ttl", func(m map[string]any) {
			m["leases"] = map[string]any{"pg": map[string]any{"max_ttl": "bad"}}
		}},
		{"service rate", "services.github.rate", func(m map[string]any) {
			m["services"] = map[string]any{"github": map[string]any{"rate": "lots"}}
		}},
		{"nested unknown", "leases.pg.bogus", func(m map[string]any) {
			m["leases"] = map[string]any{"pg": map[string]any{"bogus": 1}}
		}},
	} {
		bb := ciProfile()
		tc.mut(bb)
		p = wantCode(t, e.do("POST", "/v1/policy/profiles", pbody(bb), asOp("op-fresh"), e.cond()), contract.CodeInvalidRequest)
		if p.Fields[tc.field] == "" || p.Fields["_"] != "" || p.Fields["bogus"] != "" {
			t.Errorf("%s: want message under %q only; fields=%v", tc.name, tc.field, p.Fields)
		}
	}
	// a service rate on the service endpoint
	p = wantCode(t, e.do("POST", "/v1/policy/services", pbody(map[string]any{"name": "web2", "upstream": "https://example.com", "secret": "x", "rate": "lots"}), asOp("op-fresh"), e.cond()), contract.CodeInvalidRequest)
	if p.Fields["rate"] == "" || p.Fields["_"] != "" {
		t.Errorf("service rate: %v", p.Fields)
	}

	// services: http without internal, header managed by the broker, hosts missing the upstream
	sv := map[string]any{"name": "web", "upstream": "http://example.com", "secret": "bad path",
		"hosts":  []string{"other.example"},
		"inject": map[string]any{"header": "Host", "format": "{{secret}}{{secret}}"}}
	p = wantCode(t, e.do("POST", "/v1/policy/services", pbody(sv), asOp("op-fresh"), e.cond()), contract.CodeInvalidRequest)
	for _, f := range []string{"upstream", "secret", "inject.header", "inject.format"} {
		if p.Fields[f] == "" {
			t.Errorf("service: no message for %q; fields=%v", f, p.Fields)
		}
	}
	sv2 := map[string]any{"name": "web", "upstream": "https://example.com", "secret": "github/pat", "hosts": []string{"other.example"},
		"inject": map[string]any{"header": "X-Key", "format": "{{secret}}"}}
	p = wantCode(t, e.do("POST", "/v1/policy/services", pbody(sv2), asOp("op-fresh"), e.cond()), contract.CodeInvalidRequest)
	if p.Fields["hosts"] == "" {
		t.Errorf("hosts: %v", p.Fields)
	}
	// the active policy never moved
	if v := decode[api.ProfileList](t, e.do("GET", "/v1/policy/profiles", nil, asOp("op-fresh"))).Version; v != 1 {
		t.Fatalf("version moved to %d on rejected writes", v)
	}
}

func TestPolicyLinksAndTargets(t *testing.T) {
	e := newEnv(t)
	e.seed()
	b := decode[api.ProfileResource](t, e.do("GET", "/v1/policy/profiles/builder", nil, asOp("op-stale")))
	byField := map[string]api.PolicyLink{}
	for _, l := range b.Links {
		byField[l.Field] = l
	}
	if l := byField["services.github"]; l.Kind != "service" || !l.Exists || l.Label != "https://api.github.com" {
		t.Fatalf("service link: %+v", byField)
	}
	if l := byField["leases.pg-analytics.secret"]; l.Kind != "secret" || !l.Exists || l.ID == "" || l.Name != "db/admin" {
		t.Fatalf("secret link: %+v", byField)
	}
	if l := byField["tailnet.tags"]; l.Kind != "tag" || l.Name != "tag:agent-test" {
		t.Fatalf("tag link: %+v", byField)
	}
	// a dangling secret reference resolves as not existing (it is only a warning)
	ci := ciProfile()
	ci["leases"] = map[string]any{"pg": map[string]any{"mode": "dynamic", "secret": "db/missing", "role": "ro", "ttl": "10m"}}
	rec := e.do("POST", "/v1/policy/profiles", pbody(ci), asOp("op-fresh"), e.cond())
	res := decode[api.PolicyMutationResult](t, rec)
	if rec.Code != 200 || len(res.Apply.Warnings) == 0 {
		t.Fatalf("dangling secret: %d %s", rec.Code, rec.Body)
	}
	for _, l := range res.Profile.Links {
		if l.Kind == "secret" && l.Exists {
			t.Fatalf("dangling secret reported as existing: %+v", l)
		}
	}

	// link targets
	wantCode(t, e.do("GET", "/v1/policy/link-targets", nil), contract.CodeSessionExpired)
	rec = e.do("GET", "/v1/policy/link-targets", nil, asOp("op-stale"))
	lt := decode[api.LinkTargets](t, rec)
	if rec.Code != 200 || len(lt.Profiles) != 3 || lt.Profiles[0].Name != "builder" || lt.Profiles[0].ID == "" {
		t.Fatalf("profiles: %s", rec.Body)
	}
	if len(lt.Services) != 2 || lt.Services[0].ID != "github" || lt.Services[0].Label != "github (https://api.github.com)" {
		t.Fatalf("services: %+v", lt.Services)
	}
	var paths []string
	for _, s := range lt.Secrets {
		if s.ID == "" || !s.Active {
			t.Fatalf("secret target: %+v", s)
		}
		paths = append(paths, s.Path)
	}
	if !slices.Equal(paths, []string{"db/admin", "github/pat", "smtp/pass"}) {
		t.Fatalf("secrets: %v", paths)
	}
	var tags []string
	for _, tg := range lt.Tags {
		tags = append(tags, tg.Tag)
	}
	if !slices.Contains(tags, "tag:agent-test") || !slices.Contains(tags, "tag:ci") || !slices.Contains(lt.Enums.Methods, "PATCH") || len(lt.Enums.LeaseModes) != 3 {
		t.Fatalf("tags/enums: %v %+v", tags, lt.Enums)
	}
	// secret values never appear in pickers
	if strings.Contains(rec.Body.String(), secretGitHub) {
		t.Fatal("secret value leaked in link targets")
	}
}

func TestPolicyDeleteIsSafe(t *testing.T) {
	e := newEnv(t)
	e.seed()

	// a service some profile still grants cannot be deleted; dependents are listed
	p := wantCode(t, e.do("DELETE", "/v1/policy/services/github", nil, asOp("op-fresh"), e.cond()), contract.CodeConflict)
	if len(p.Dependents) != 1 || p.Dependents[0].Kind != "profile" || p.Dependents[0].Name != "builder" {
		t.Fatalf("service dependents: %+v", p.Dependents)
	}
	gh := decode[api.ServiceResource](t, e.do("GET", "/v1/policy/services/github", nil, asOp("op-fresh")))
	if len(gh.Dependents) != 1 || gh.Dependents[0].Name != "builder" {
		t.Fatalf("get shows dependents: %+v", gh.Dependents)
	}
	// "limited" is also used by builder
	wantCode(t, e.do("DELETE", "/v1/policy/services/limited", nil, asOp("op-fresh"), e.cond()), contract.CodeConflict)
	if _, ok := e.engine.Current().Services["github"]; !ok {
		t.Fatal("blocked delete removed the service")
	}

	// a profile with a live agent is blocked, unless forced
	a := e.bootstrap(nodeBuilder, "builder")
	p = wantCode(t, e.do("DELETE", "/v1/policy/profiles/builder", nil, asOp("op-fresh"), e.cond()), contract.CodeConflict)
	if len(p.Dependents) != 1 || p.Dependents[0].Kind != "agent" || p.Dependents[0].ID != a.id {
		t.Fatalf("profile dependents: %+v", p.Dependents)
	}
	b := decode[api.ProfileResource](t, e.do("GET", "/v1/policy/profiles/builder", nil, asOp("op-fresh")))
	if len(b.Dependents) != 1 {
		t.Fatalf("get shows dependents: %+v", b.Dependents)
	}
	if _, ok := e.engine.Current().Profiles["builder"]; !ok {
		t.Fatal("blocked delete removed the profile")
	}
	if rec := e.do("DELETE", "/v1/policy/profiles/builder?force=true", nil, asOp("op-fresh"), e.cond()); rec.Code != 200 {
		t.Fatalf("forced delete: %d %s", rec.Code, rec.Body)
	}
	// with the profile gone the service is deletable
	if rec := e.do("DELETE", "/v1/policy/services/github", nil, asOp("op-fresh"), e.cond()); rec.Code != 200 {
		// "limited" is still referenced by nobody now, github likewise
		t.Fatalf("delete freed service: %d %s", rec.Code, rec.Body)
	}
	// the document must keep at least one entry
	e.do("DELETE", "/v1/policy/services/limited", nil, asOp("op-fresh"), e.cond())
	p = wantCode(t, e.do("DELETE", "/v1/policy/profiles/revealer", nil, asOp("op-fresh"), e.cond()), contract.CodeInvalidRequest)
	if p.Fields["_"] == "" {
		t.Fatalf("empty policy should be a document-level error: %v", p.Fields)
	}
}

func TestPolicyIfMatchLostUpdate(t *testing.T) {
	e := newEnv(t)
	e.seed()
	rec := e.do("GET", "/v1/policy/profiles/builder", nil, asOp("op-fresh"))
	etag := rec.Header().Get("ETag")
	// someone else changes the policy
	if r := e.do("POST", "/v1/policy/profiles", pbody(ciProfile()), asOp("op-fresh"), e.cond()); r.Code != 200 {
		t.Fatal(r.Body)
	}
	b := decode[api.ProfileResource](t, rec)
	wantCode(t, e.do("PUT", "/v1/policy/profiles/builder", strings.NewReader(encode(b)), asOp("op-fresh"), withHeader("If-Match", etag)), contract.CodeConflict)
	fresh := e.do("GET", "/v1/policy/profiles/builder", nil, asOp("op-fresh")).Header().Get("ETag")
	if r := e.do("PUT", "/v1/policy/profiles/builder", strings.NewReader(encode(b)), asOp("op-fresh"), withHeader("If-Match", fresh)); r.Code != 200 {
		t.Fatalf("matching If-Match: %d %s", r.Code, r.Body)
	}
}

// allFieldsPolicy sets every field of the policy schema at least once
// (approve_operator_paths overlapping operator_paths, deny_query, log_bodies,
// query injection, hosts), so a structured round trip that drops one shows up
// as a compiled-policy difference.
const allFieldsPolicy = `version: 1
profiles:
  hermes:
    tailnet: { tags: [tag:hermes, tag:hermes-2] }
    enrollment: auto
    key_ttl: 24h
    allow_reveal: true
    services:
      github:
        allow: [{ methods: [GET, HEAD], paths: ["/repos/acme/**"] }]
        approve: [{ methods: [DELETE], paths: ["/**"] }]
        rate: 600/h
      wiki: { allow: [{ methods: [GET], paths: ["/*"] }] }
    leases:
      pg: { mode: dynamic, secret: db/admin, role: app_ro, ttl: 5m, max_ttl: 30m }
      ca: { mode: ssh_cert, secret: ssh/ca, principals: [deploy], ttl: 5m, max_ttl: 10m }
      st: { mode: static, secret: smtp/pass, ttl: 15m, approve: true }
    secrets:
      create: { paths: ["agents/hermes/**"], activate: auto }
      rotate: { paths: ["agents/hermes/**"], activate: approve }
      use:
        paths: ["agents/hermes/**"]
        operator_paths: ["shared/prod/cloudflare/*"]
        approve_operator_paths: ["shared/prod/cloudflare/global-api-key", "shared/t0/root/*"]
      kinds: [api_key, generic, db_admin]
      rate: 30/h
      max_secrets: 50
services:
  github:
    upstream: https://api.github.com
    hosts: [api.github.com, uploads.github.com]
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: github/pat
    log_bodies: true
    deny_query: [_method, x-http-method]
  wiki:
    upstream: http://wiki.tailnet.internal:8080
    internal: true
    inject: { query: token, format: "{{secret}}" }
    secret: wiki/token
`

// Existing YAML policies must load and survive a structured round trip: after
// GET -> PUT of every profile and service unchanged, the compiled policy is
// identical (the stored text is re-serialised; the meaning must not move).
func TestPolicyStructuredRoundTripOfExistingYAML(t *testing.T) {
	const operatorPaths = `version: 1
profiles:
  hermes:
    tailnet: { tags: [tag:hermes] }
    enrollment: auto
    key_ttl: 24h
    allow_reveal: true
    services: {}
    leases:
      ca: { mode: ssh_cert, secret: ssh/ca, principals: [deploy, ops], ttl: 5m, max_ttl: 10m }
      st: { mode: static, secret: smtp/pass, ttl: 15m, approve: true }
    secrets:
      create: { paths: ["agents/hermes/**"], activate: auto }
      rotate: { paths: ["agents/hermes/**"] }
      use:
        paths: ["agents/hermes/**"]
        operator_paths: ["shared/prod/dns/*"]
      kinds: [api_key, ssh_ca]
      rate: 30/h
      max_secrets: 50
`
	fixtures := map[string]string{"api-testpolicy": testPolicy, "operator_paths": operatorPaths, "all_fields": allFieldsPolicy, "secret_sets": setsAccessPolicy}
	for name, path := range map[string]string{
		"policy/testdata": "../policy/testdata/policy.yaml",
	} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		fixtures[name] = string(b)
	}
	for name, src := range fixtures {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			before, errs := policy.CompileDoc([]byte(src))
			if len(errs) > 0 {
				t.Skipf("fixture does not compile on its own: %v", errs)
			}
			if rec := e.putPolicy(strings.NewReader(src)); rec.Code != 200 {
				t.Fatalf("apply fixture: %d %s", rec.Code, rec.Body)
			}
			pl := decode[api.ProfileList](t, e.do("GET", "/v1/policy/profiles", nil, asOp("op-fresh")))
			sl := decode[api.ServiceList](t, e.do("GET", "/v1/policy/services", nil, asOp("op-fresh")))
			if len(pl.Profiles) != len(before.Policy().Profiles) || len(sl.Services) != len(before.Policy().Services) {
				t.Fatalf("list sizes %d/%d vs %d/%d", len(pl.Profiles), len(sl.Services), len(before.Policy().Profiles), len(before.Policy().Services))
			}
			for _, p := range pl.Profiles {
				if rec := e.do("PUT", "/v1/policy/profiles/"+p.Name, strings.NewReader(encode(p)), asOp("op-fresh"), e.cond()); rec.Code != 200 {
					t.Fatalf("round-trip profile %s: %d %s", p.Name, rec.Code, rec.Body)
				}
			}
			for _, s := range sl.Services {
				if rec := e.do("PUT", "/v1/policy/services/"+s.Name, strings.NewReader(encode(s)), asOp("op-fresh"), e.cond()); rec.Code != 200 {
					t.Fatalf("round-trip service %s: %d %s", s.Name, rec.Code, rec.Body)
				}
			}
			after := e.do("GET", "/v1/policy", nil, asOp("op-fresh")).Body.Bytes()
			c2, errs := policy.CompileDoc(after)
			if len(errs) > 0 {
				t.Fatalf("round-tripped doc invalid: %v\n%s", errs, after)
			}
			pa, pb := api.SortPolicyPathsForTest(before.Source()), c2.Source()
			pa.SHA256, pb.SHA256 = "", ""
			if !reflect.DeepEqual(pa, pb) {
				t.Fatalf("round trip changed the policy\n--- before\n%+v\n--- after\n%+v\n--- doc\n%s", pa, pb, after)
			}
			if ch := policy.Diff(before.Policy(), c2.Policy()); len(ch) != 0 {
				t.Fatalf("diff after round trip: %+v", ch)
			}
			// the same data read back through the API is unchanged too
			pl2 := decode[api.ProfileList](t, e.do("GET", "/v1/policy/profiles", nil, asOp("op-fresh")))
			for i := range pl.Profiles {
				pl.Profiles[i].ID, pl2.Profiles[i].ID = "", ""
			}
			if !reflect.DeepEqual(pl.Profiles, pl2.Profiles) {
				t.Fatalf("API view changed after round trip")
			}
		})
	}
}

// ---- OpenAPI contract scenarios (see contract_test.go) ----

func goodServiceBody(name string) map[string]any {
	return map[string]any{"name": name, "upstream": "https://example.com", "secret": "github/pat",
		"inject": map[string]any{"header": "X-Key", "format": "{{secret}}"}}
}

func policyScenListProfiles(*testing.T, *env, *agent) []call {
	return []call{{method: "GET", target: "/v1/policy/profiles", who: "opstale", expect: 200}}
}

func policyScenCreateProfile(*testing.T, *env, *agent) []call {
	return []call{
		jsonCall("POST", "/v1/policy/profiles?dry_run=true", "opstale", 200, ciProfile()),
		jsonCall("POST", "/v1/policy/profiles", "opstale", 401, ciProfile()), // step_up_required
		jsonCall("POST", "/v1/policy/profiles", "op", 200, renamed(ciProfile(), "ci2")),
		jsonCall("POST", "/v1/policy/profiles", "op", 409, renamed(ciProfile(), "builder")), // exists
		jsonCall("POST", "/v1/policy/profiles", "op", 400, map[string]any{"name": "bad", "tailnet": map[string]any{"tags": []string{"x"}}}),
	}
}

func policyScenGetProfile(*testing.T, *env, *agent) []call {
	return []call{
		{method: "GET", target: "/v1/policy/profiles/builder", who: "opstale", expect: 200},
		{method: "GET", target: "/v1/policy/profiles/nope", who: "opstale", expect: 404},
	}
}

func policyScenUpdateProfile(*testing.T, *env, *agent) []call {
	upd := ciProfile()
	upd["name"] = "builder"
	return []call{
		jsonCall("PUT", "/v1/policy/profiles/builder?dry_run=true", "opstale", 200, upd),
		jsonCall("PUT", "/v1/policy/profiles/builder", "opstale", 401, upd),
		jsonCall("PUT", "/v1/policy/profiles/builder", "op", 400, map[string]any{"name": "builder", "tailnet": map[string]any{"tags": []string{}}}),
		jsonCall("PUT", "/v1/policy/profiles/nope", "op", 404, renamed(ciProfile(), "nope")),
	}
}

func policyScenDeleteProfile(t *testing.T, e *env, _ *agent) []call {
	if rec := e.do("POST", "/v1/policy/profiles", jsonBody(ciProfile()), asOp("op-fresh"), e.cond()); rec.Code != 200 {
		t.Fatalf("fixture: %d %s", rec.Code, rec.Body)
	}
	return []call{
		{method: "DELETE", target: "/v1/policy/profiles/ci", who: "opstale", expect: 401},
		{method: "DELETE", target: "/v1/policy/profiles/ci?dry_run=true", who: "opstale", expect: 200},
		{method: "DELETE", target: "/v1/policy/profiles/ci", who: "op", expect: 200},
		{method: "DELETE", target: "/v1/policy/profiles/ci", who: "op", expect: 404},
	}
}

func policyScenListServices(*testing.T, *env, *agent) []call {
	return []call{{method: "GET", target: "/v1/policy/services", who: "opstale", expect: 200}}
}

func policyScenCreateService(*testing.T, *env, *agent) []call {
	return []call{
		jsonCall("POST", "/v1/policy/services?dry_run=true", "opstale", 200, goodServiceBody("web")),
		jsonCall("POST", "/v1/policy/services", "opstale", 401, goodServiceBody("web")),
		jsonCall("POST", "/v1/policy/services", "op", 200, goodServiceBody("web2")),
		jsonCall("POST", "/v1/policy/services", "op", 409, goodServiceBody("github")),
		jsonCall("POST", "/v1/policy/services", "op", 400, map[string]any{"name": "bad", "upstream": "http://x", "secret": "s", "inject": map[string]any{"format": "x"}}),
	}
}

func policyScenGetService(*testing.T, *env, *agent) []call {
	return []call{
		{method: "GET", target: "/v1/policy/services/github", who: "opstale", expect: 200},
		{method: "GET", target: "/v1/policy/services/nope", who: "opstale", expect: 404},
	}
}

func policyScenUpdateService(*testing.T, *env, *agent) []call {
	return []call{
		jsonCall("PUT", "/v1/policy/services/limited?dry_run=true", "opstale", 200, goodServiceBody("limited")),
		jsonCall("PUT", "/v1/policy/services/limited", "opstale", 401, goodServiceBody("limited")),
		jsonCall("PUT", "/v1/policy/services/limited", "op", 200, goodServiceBody("limited")),
		jsonCall("PUT", "/v1/policy/services/nope", "op", 404, goodServiceBody("nope")),
	}
}

func policyScenDeleteService(t *testing.T, e *env, _ *agent) []call {
	if rec := e.do("POST", "/v1/policy/services", jsonBody(goodServiceBody("web")), asOp("op-fresh"), e.cond()); rec.Code != 200 {
		t.Fatalf("fixture: %d %s", rec.Code, rec.Body)
	}
	return []call{
		{method: "DELETE", target: "/v1/policy/services/web", who: "opstale", expect: 401},
		{method: "DELETE", target: "/v1/policy/services/github", who: "op", expect: 409}, // still granted
		{method: "DELETE", target: "/v1/policy/services/web", who: "op", expect: 200},
		{method: "DELETE", target: "/v1/policy/services/web", who: "op", expect: 404},
	}
}

func policyScenLinkTargets(*testing.T, *env, *agent) []call {
	return []call{
		{method: "GET", target: "/v1/policy/link-targets", who: "opstale", expect: 200},
		{method: "GET", target: "/v1/policy/link-targets", who: "anon", expect: 401},
	}
}

func renamed(m map[string]any, name string) map[string]any {
	m["name"] = name
	return m
}

func TestPolicyStoredLegacyVersionStillServedAndNormalisedOnEdit(t *testing.T) {
	e := newEnv(t)
	const legacy = "version: 8\nprofiles:\n  ci:\n    tailnet: { tags: [tag:ci] }\n    services: {}\nservices: {}\n"
	if err := e.st.InsertPolicyDoc(context.Background(), contract.PolicyDoc{Version: 1, YAML: []byte(legacy), SHA256: "x", AppliedBy: "op", AppliedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	rec := e.do("GET", "/v1/policy/profiles", nil, asOp("op-fresh"))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ci"`) {
		t.Fatalf("legacy stored doc not readable: %d %s", rec.Code, rec.Body)
	}
	svc := map[string]any{"name": "github", "upstream": "https://api.github.com", "secret": "github/pat",
		"inject": map[string]any{"header": "Authorization", "format": "Bearer {{secret}}"}}
	rec = e.do("POST", "/v1/policy/services", pbody(svc), asOp("op-fresh"), e.cond())
	if rec.Code != 200 {
		t.Fatalf("edit legacy doc: %d %s", rec.Code, rec.Body)
	}
	d, err := e.st.LatestPolicyDoc(context.Background())
	if err != nil || d.Version != 2 || !strings.HasPrefix(string(d.YAML), "version: 1\n") {
		t.Fatalf("edit did not normalise to version: 1: %v v%d\n%s", err, d.Version, d.YAML)
	}
}

// OSS-5: link-targets reports the effective names and ports so the console's
// grant snippet matches the deployment; defaults when nothing is configured.
func TestLinkTargetsNetwork(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		e := newEnv(t)
		lt := decode[api.LinkTargets](t, e.do("GET", "/v1/policy/link-targets", nil, asOp("op-stale")))
		want := api.LinkNetwork{VaultTag: "tag:tailvault", CapAgent: "tailvault.local/cap/agent", Port: 8443, BrokerPort: 8080}
		if lt.Network != want {
			t.Fatalf("got %+v want %+v", lt.Network, want)
		}
	})
	t.Run("custom", func(t *testing.T) {
		contract.SetNetNames(contract.NetNames{CapPrefix: "example.com/vault/cap", TagServer: "tag:example-vault"})
		t.Cleanup(func() { contract.SetNetNames(contract.NetNames{}) })
		e := newEnv(t, func(c *api.Config) { c.Port, c.BrokerPort = 9443, 9080 })
		lt := decode[api.LinkTargets](t, e.do("GET", "/v1/policy/link-targets", nil, asOp("op-stale")))
		want := api.LinkNetwork{VaultTag: "tag:example-vault", CapAgent: "example.com/vault/cap/agent", Port: 9443, BrokerPort: 9080}
		if lt.Network != want {
			t.Fatalf("got %+v want %+v", lt.Network, want)
		}
	})
	t.Run("broker off", func(t *testing.T) {
		e := newEnv(t, func(c *api.Config) { c.BrokerOff = true })
		lt := decode[api.LinkTargets](t, e.do("GET", "/v1/policy/link-targets", nil, asOp("op-stale")))
		if lt.Network.BrokerPort != 0 {
			t.Fatalf("broker port %d with broker off", lt.Network.BrokerPort)
		}
	})
}

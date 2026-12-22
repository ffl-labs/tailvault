// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

func capByName(caps []contract.ServiceCapability, name string) *contract.ServiceCapability {
	for i := range caps {
		if caps[i].Name == name {
			return &caps[i]
		}
	}
	return nil
}

// A policy referencing secrets that do not exist yet is staged with warnings,
// not rejected; the diff shows the same warnings before Apply.
func TestPolicyDiffAndApplyWarnOnMissingSecretsButStillApply(t *testing.T) {
	e := newEnv(t)

	diff := decode[api.PolicyApplyResult](t, e.do("POST", "/v1/policy/diff", strings.NewReader(testPolicy), asOp("op-stale")))
	rec := e.putPolicy(strings.NewReader(testPolicy))
	if rec.Code != 200 {
		t.Fatalf("apply must succeed with missing secrets: %d %s", rec.Code, rec.Body)
	}
	res := decode[api.PolicyApplyResult](t, rec)
	if _, ok := e.engine.Current().Profiles["builder"]; !ok {
		t.Fatal("policy not activated")
	}
	for name, got := range map[string][]string{"diff": warnSummaries(diff), "apply": warnSummaries(res)} {
		joined := strings.Join(got, "\n")
		for _, want := range []string{"service github", "service limited", "lease pg-analytics of profile builder", "lease legacy-smtp of profile builder", `"github/pat"`, `"db/admin"`, `"smtp/pass"`} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s warnings lack %q:\n%s", name, want, joined)
			}
		}
	}
	for _, w := range res.Warnings {
		if w.Kind != "secret_missing" || w.Secret == "" {
			t.Errorf("bad warning %+v", w)
		}
	}

	// Once the secrets exist there is nothing to warn about, and the field is [] not null.
	e.seed2(t)
	rec = e.do("POST", "/v1/policy/diff", strings.NewReader(testPolicy), asOp("op-stale"))
	if !strings.Contains(rec.Body.String(), `"warnings":[]`) {
		t.Errorf("want empty warnings array: %s", rec.Body)
	}
}

func warnSummaries(r api.PolicyApplyResult) []string {
	var out []string
	for _, w := range r.Warnings {
		out = append(out, w.Summary)
	}
	return out
}

// seed2 stores the secrets testPolicy references (no policy apply).
func (e *env) seed2(t *testing.T) {
	t.Helper()
	for path, kind := range map[string]string{"github/pat": "api_key", "smtp/pass": "password", "db/admin": "db_admin"} {
		rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": path, "kind": kind, "value": "v-" + path}), asOp("op-fresh"))
		if rec.Code != 201 {
			t.Fatalf("secret %s: %d %s", path, rec.Code, rec.Body)
		}
	}
}

func TestWhoAmIAndServicesFlagMissingSecret(t *testing.T) {
	e := newEnv(t)
	if rec := e.putPolicy(strings.NewReader(testPolicy)); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	a := e.bootstrap(nodeBuilder, "builder")

	w := decode[contract.WhoAmI](t, a.do("GET", "/v1/whoami", nil))
	gh := capByName(w.Services, "github")
	if gh == nil || gh.Status != contract.ServiceStatusSecretMissing {
		t.Fatalf("whoami github = %+v", gh)
	}
	if gh.Secret != "" {
		t.Errorf("agents must not be shown secret paths: %+v", gh)
	}
	if got := capByName(decode[[]contract.ServiceCapability](t, a.do("GET", "/v1/services", nil)), "github"); got == nil || got.Status != "secret_missing" {
		t.Errorf("agent /v1/services github = %+v", got)
	}
	op := capByName(decode[[]contract.ServiceCapability](t, e.do("GET", "/v1/services", nil, asOp("op-stale"))), "github")
	if op == nil || op.Status != "secret_missing" || op.Secret != "github/pat" {
		t.Errorf("operator services github = %+v", op)
	}

	e.seed2(t)
	w = decode[contract.WhoAmI](t, a.do("GET", "/v1/whoami", nil))
	if gh := capByName(w.Services, "github"); gh == nil || gh.Status != "" {
		t.Fatalf("whoami github after secret created = %+v", gh)
	}
	op = capByName(decode[[]contract.ServiceCapability](t, e.do("GET", "/v1/services", nil, asOp("op-stale"))), "github")
	if op == nil || op.Status != "" || op.Secret != "github/pat" {
		t.Errorf("operator services github after = %+v", op)
	}
}

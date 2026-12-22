// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

// AUTH-6 regression (docs/security/findings-access-input.md): moved out of the
// securityaudit-tagged zz_audit_access_test.go once the fix landed.

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// AUTH-6: `use` (POST /v1/agent/secret-env) releases ANY agent-written secret
// that matches the caller's use glob, whoever wrote it. The addendum calls this
// the agent's "own namespace", but ownership is never checked: a second
// profile whose glob overlaps (e.g. a shared `ci/**`) reads the first
// profile's generated credentials in plaintext. Policy validation does not
// warn about overlapping use/create globs across profiles.
func TestAuditSecretUseIsBoundToWritingProfile(t *testing.T) {
	e := newEnv(t)
	e.seed()
	const doc = `
version: 1
profiles:
  builder:
    tailnet: { tags: [tag:agent-test] }
    enrollment: approve
    services: {}
    secrets:
      create: { paths: ["ci/**"], activate: auto }
      use:    { paths: ["ci/**"] }
  revealer:
    tailnet: { tags: [tag:agent-reveal] }
    enrollment: approve
    services: {}
    secrets:
      use: { paths: ["ci/**"] }
services: {}
`
	if rec := e.putPolicy(strings.NewReader(doc)); rec.Code != http.StatusOK {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	w := e.bootstrap(nodeBuilder, "builder")
	if rec := w.do("POST", "/v1/agent/secrets", contract.SecretWriteRequest{Path: "ci/deploy-key", Kind: contract.SecretAPIKey,
		Generate: &contract.GenerateSpec{Length: 32}, Reason: "deploy key"}); rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	other := e.bootstrap(nodeReveal, "revealer")
	rec := other.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "ci/deploy-key", Env: "K"}}, Reason: "x"})
	if rec.Code == http.StatusOK {
		m := decode[contract.SecretEnvResponse](t, rec).Material
		t.Errorf("profile revealer (agent %s) obtained profile builder's agent-written secret in plaintext (%d bytes)", other.id, len(m.Env["K"]))
	}
}

const useProfileDoc = `
version: 1
profiles:
  builder:
    tailnet: { tags: [tag:agent-test] }
    enrollment: approve
    services: {}
    secrets:
      create: { paths: ["ci/**"], activate: auto }
      use:    { paths: ["ci/**"] }
  revealer:
    tailnet: { tags: [tag:agent-reveal] }
    enrollment: approve
    services: {}
    secrets:
      use: { paths: ["ci/**"]%s }
services: {}
`

func envReq(path string) contract.SecretEnvRequest {
	return contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: path, Env: "K"}}, Reason: "x"}
}

// AUTH-6 / STORE-4 probe: an operator of the SAME profile rotates an
// agent-created secret. The agent `use` route must then refuse the operator's
// value (the current version is not agent-written), while the version the agent
// wrote itself was released before the rotate.
func TestSecretUseDecisionSurvivesOperatorRotate(t *testing.T) {
	e := newEnv(t)
	e.seed()
	if rec := e.putPolicy(strings.NewReader(strings.Replace(useProfileDoc, "%s", "", 1))); rec.Code != http.StatusOK {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	b := e.bootstrap(nodeBuilder, "builder")
	rec := b.do("POST", "/v1/agent/secrets", contract.SecretWriteRequest{Path: "ci/key", Kind: contract.SecretAPIKey,
		Generate: &contract.GenerateSpec{Length: 32}, Reason: "key"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	created := decode[contract.SecretWriteResponse](t, rec)

	// Before the rotate: the writing profile gets its own value.
	if rec := b.do("POST", "/v1/agent/secret-env", envReq("ci/key")); rec.Code != http.StatusOK {
		t.Fatalf("own agent-written secret must be released: %d %s", rec.Code, rec.Body)
	}
	// The agent's own fingerprint is shown in the list; it is the agent's value.
	rows := decode[[]contract.AgentSecret](t, b.do("GET", "/v1/agent/secrets", nil))
	if len(rows) != 1 || rows[0].Fingerprint != created.Fingerprint || !rows[0].CanUse {
		t.Fatalf("list before rotate = %+v (create fp %s)", rows, created.Fingerprint)
	}

	// A same-profile operator rotates it.
	if rec := e.do("POST", "/v1/secrets/"+created.ID+"/versions", jsonBody(map[string]string{"value": "operator-chosen-value"}), asOp("op-fresh")); rec.Code != http.StatusOK {
		t.Fatalf("operator rotate: %d %s", rec.Code, rec.Body)
	}
	if rec := b.do("POST", "/v1/agent/secret-env", envReq("ci/key")); rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "operator-chosen-value") {
		t.Fatalf("operator-written current version released to the agent: %d %s", rec.Code, rec.Body)
	}
	// And the operator's version carries no fingerprint for the agent, nor can_use.
	rows = decode[[]contract.AgentSecret](t, b.do("GET", "/v1/agent/secrets", nil))
	if len(rows) != 1 || rows[0].Fingerprint != "" || rows[0].CanUse {
		t.Fatalf("list after operator rotate = %+v", rows)
	}
}

// AUTH-6: from_profiles is the explicit opt-in. Listing the writer's profile
// releases its values; the default (and an unlisted profile) does not.
func TestSecretUseFromProfilesOptIn(t *testing.T) {
	e := newEnv(t)
	e.seed()
	put := func(extra string) {
		t.Helper()
		if rec := e.putPolicy(strings.NewReader(strings.Replace(useProfileDoc, "%s", extra, 1))); rec.Code != http.StatusOK {
			t.Fatalf("policy: %d %s", rec.Code, rec.Body)
		}
	}
	put("")
	b := e.bootstrap(nodeBuilder, "builder")
	if rec := b.do("POST", "/v1/agent/secrets", contract.SecretWriteRequest{Path: "ci/shared", Kind: contract.SecretAPIKey,
		Generate: &contract.GenerateSpec{Length: 32}, Reason: "key"}); rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	r := e.bootstrap(nodeReveal, "revealer")
	if rec := r.do("POST", "/v1/agent/secret-env", envReq("ci/shared")); rec.Code == http.StatusOK {
		t.Fatal("default: cross-profile release")
	}
	put(`, from_profiles: [builder]`)
	rec := r.do("POST", "/v1/agent/secret-env", envReq("ci/shared"))
	if rec.Code != http.StatusOK || decode[contract.SecretEnvResponse](t, rec).Material.Env["K"] == "" {
		t.Fatalf("from_profiles opt-in: %d %s", rec.Code, rec.Body)
	}
	// An unknown or self-referencing profile is a validation error.
	for _, bad := range []string{`, from_profiles: [nobody]`, `, from_profiles: [revealer]`} {
		if rec := e.putPolicy(strings.NewReader(strings.Replace(useProfileDoc, "%s", bad, 1))); rec.Code != http.StatusBadRequest && rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("%s accepted: %d %s", bad, rec.Code, rec.Body)
		}
	}
}

// AUTH-6: the policy diff warns about cross-profile glob overlap.
func TestPolicyDiffWarnsOnCrossProfileUseOverlap(t *testing.T) {
	e := newEnv(t)
	e.seed()
	rec := e.do("POST", "/v1/policy/diff", strings.NewReader(strings.Replace(useProfileDoc, "%s", "", 1)), asOp("op-fresh"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"use_overlap"`) {
		t.Fatalf("diff: %d %s", rec.Code, rec.Body)
	}
	rec = e.do("POST", "/v1/policy/diff", strings.NewReader(strings.Replace(useProfileDoc, "%s", `, from_profiles: [builder]`, 1)), asOp("op-fresh"))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"use_overlap"`) {
		t.Fatalf("opted-in overlap still warns: %d %s", rec.Code, rec.Body)
	}
}

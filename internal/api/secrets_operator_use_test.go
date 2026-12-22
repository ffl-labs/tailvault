// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// withOperatorPaths rewrites the builder's use rule to add operator_paths.
func (e *senv) withOperatorPaths(t *testing.T, list string) int {
	t.Helper()
	p := strings.Replace(secretsPolicy(spo{}), `use: { paths: ["agents/builder/**"] }`,
		`use: { paths: ["agents/builder/**"], operator_paths: `+list+` }`, 1)
	return e.putPolicy(strings.NewReader(p)).Code
}

// MIG-2: use.operator_paths releases operator-imported secrets the operator
// listed explicitly, audited, to run --secret only; nothing else widens.
func TestUseOperatorPaths(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	use := func(path string) (int, string) {
		rec := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: path, Env: "OPK"}}, Reason: "gateway start"})
		return rec.Code, rec.Body.String()
	}
	// Without operator_paths an operator secret is never released, even under a use.paths match.
	if code, body := use("smtp/pass"); code < 400 || strings.Contains(body, secretSMTP) {
		t.Fatalf("operator secret released without operator_paths: %d %s", code, body)
	}
	if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "agents/builder/op-owned", "kind": "api_key", "value": "op-owned-value"}), asOp("op-fresh")); rec.Code != 201 {
		t.Fatal(rec.Body)
	}
	if code, body := use("agents/builder/op-owned"); code < 400 || strings.Contains(body, "op-owned-value") {
		t.Fatalf("use.paths alone released an operator secret: %d %s", code, body)
	}

	// "**" is refused outright; a missing leading-slash rule too.
	if code := e.withOperatorPaths(t, `["smtp/**"]`); code < 400 {
		t.Fatalf("operator_paths with ** accepted: %d", code)
	}
	if code := e.withOperatorPaths(t, `["**"]`); code < 400 {
		t.Fatalf("operator_paths ** accepted: %d", code)
	}
	if code := e.withOperatorPaths(t, `["smtp/pass"]`); code != 200 {
		t.Fatalf("apply operator_paths: %d", code)
	}

	// Listed folder: released, audited with the operator paths, value only in the response.
	code, body := use("smtp/pass")
	if code != 200 {
		t.Fatalf("listed operator secret: %d %s", code, body)
	}
	var sr contract.SecretEnvResponse
	if err := json.Unmarshal([]byte(body), &sr); err != nil || sr.Material.Env["OPK"] != secretSMTP {
		t.Fatalf("value not released: %s", body)
	}
	// Not listed: still denied, and the value never appears.
	for _, p := range []string{"db/admin", "github/pat", "smtp/nested/deeper", "agents/builder/op-owned"} {
		if code, body := use(p); code < 400 || strings.Contains(body, secretSMTP) || strings.Contains(body, "op-owned-value") {
			t.Errorf("%s: %d %s", p, code, body)
		}
	}
	// The agent still cannot read values back through any list/whoami surface.
	rec := e.a.do("GET", "/v1/agent/secrets", nil)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), secretSMTP) {
		t.Errorf("list: %d %s", rec.Code, rec.Body)
	}
	var list []contract.AgentSecret
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	var usable []string
	for _, s := range list {
		if s.CanUse {
			usable = append(usable, s.Path)
		}
	}
	if len(usable) != 1 || usable[0] != "smtp/pass" {
		t.Errorf("can_use rows: %v", usable)
	}
	rec = e.a.do("GET", "/v1/whoami", nil)
	if strings.Contains(rec.Body.String(), secretSMTP) || !strings.Contains(rec.Body.String(), "smtp/pass") {
		t.Errorf("whoami: %s", rec.Body)
	}

	evs, _ := e.audit.Read(context.Background(), 0, 1000)
	n := 0
	for _, ev := range evs {
		b, _ := json.Marshal(ev)
		if strings.Contains(string(b), secretSMTP) {
			t.Errorf("audit event contains the value: %s", b)
		}
		if ev.Action == "secret.use" && ev.Decision == "allow" {
			n++
			if ops, _ := ev.Meta["operator_paths"].([]any); len(ops) != 1 || ops[0] != "smtp/pass" {
				t.Errorf("secret.use event does not name the operator secret: %s", b)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d allow secret.use events, want 1", n)
	}
	if strings.Contains(e.log.String(), secretSMTP) {
		t.Error("server log contains the value")
	}
}

// A 130-name batch (the Hermes gateway) goes through one call.
func TestRunSecretBatchOf130(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	var items []contract.SecretEnvItem
	for i := range 130 {
		_ = i
		items = append(items, contract.SecretEnvItem{Path: "agents/builder/missing", Env: "N" + strings.Repeat("x", i%7) + string(rune('A'+i%26)) + strings.Repeat("_", 0) + itoa(i)})
	}
	rec := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: items})
	if rec.Code != 404 { // all valid names; refused only because the secret does not exist
		t.Fatalf("130 items: %d %s", rec.Code, rec.Body)
	}
	items = append(items, make([]contract.SecretEnvItem, 200)...)
	if rec := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: items}); rec.Code != 400 {
		t.Fatalf("over the cap: %d", rec.Code)
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

// Lease-backend kinds are never released raw through operator_paths, even
// when the operator listed their exact path: the SSH CA key and the PG admin
// credential stay behind short-lived leases.
func TestUseOperatorPathsRefusesLeaseBackendKinds(t *testing.T) {
	e := newSecretsEnv(t, spo{})
	for path, kind := range map[string]string{"smtp/ca": "ssh_ca", "smtp/dba": "db_admin", "smtp/ok": "api_key"} {
		if rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": path, "kind": kind, "value": "value-of-" + kind}), asOp("op-fresh")); rec.Code != 201 {
			t.Fatalf("import %s: %d %s", path, rec.Code, rec.Body)
		}
	}
	if code := e.withOperatorPaths(t, `["smtp/ca", "smtp/dba", "smtp/ok"]`); code != 200 {
		t.Fatalf("apply operator_paths: %d", code)
	}
	use := func(path string) (int, string) {
		rec := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: path, Env: "OPK"}}, Reason: "t"})
		return rec.Code, rec.Body.String()
	}
	if code, body := use("smtp/ok"); code != 200 || !strings.Contains(body, "value-of-api_key") {
		t.Fatalf("ordinary kind: %d %s", code, body)
	}
	for _, p := range []string{"smtp/ca", "smtp/dba"} {
		code, body := use(p)
		if code != 404 || strings.Contains(body, "value-of-") {
			t.Errorf("%s released: %d %s", p, code, body)
		}
	}
	// A mixed batch is refused whole: no partial environment.
	rec := e.a.do("POST", "/v1/agent/secret-env", contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "smtp/ok", Env: "A"}, {Path: "smtp/ca", Env: "B"}}, Reason: "t"})
	if rec.Code != 404 || strings.Contains(rec.Body.String(), "value-of-") {
		t.Errorf("mixed batch: %d %s", rec.Code, rec.Body)
	}
}

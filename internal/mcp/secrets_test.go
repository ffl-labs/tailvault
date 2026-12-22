// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package mcp_test

import (
	"strings"
	"testing"
)

const writtenCanary = "CANARY-written-by-agent-value-98765"

// S26: create_secret / rotate_secret / list_my_secrets are write-only. The
// canary value an agent sends through MCP must never come back in any result.
func TestSecretToolsAreWriteOnly(t *testing.T) {
	e := newEnv(t)
	pol := strings.Replace(testPolicy, "    leases:\n", `    secrets:
      create: { paths: ["agents/builder/**"], activate: auto }
      rotate: { paths: ["agents/builder/**", "github/pat"], activate: approve }
      use: { paths: ["agents/builder/**"] }
    leases:
`, 1)
	if rec := e.putPolicy(pol); rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	cs := e.bootstrap().connect(t)

	// descriptions steer to generate and warn about model context
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range tools.Tools {
		if tl.Name == "create_secret" || tl.Name == "rotate_secret" {
			for _, frag := range []string{"generate", "model context", "--from-stdin"} {
				if !strings.Contains(tl.Description, frag) {
					t.Errorf("%s description lacks %q: %s", tl.Name, frag, tl.Description)
				}
			}
		}
	}

	res, text := call(t, cs, "create_secret", map[string]any{"path": "agents/builder/gen", "kind": "api_key", "generate": map[string]any{"length": 40}, "reason": "demo"})
	if res.IsError || !strings.Contains(text, `"status": "active"`) || !strings.Contains(text, `"fingerprint"`) {
		t.Fatalf("generate create: %v %s", res.IsError, text)
	}
	res, text = call(t, cs, "create_secret", map[string]any{"path": "agents/builder/lit", "kind": "api_key", "value": writtenCanary, "reason": "demo"})
	if res.IsError || strings.Contains(text, writtenCanary) || !strings.Contains(text, `"fingerprint"`) {
		t.Fatalf("value create: %v %s", res.IsError, text)
	}
	// duplicate create is a conflict, outside the namespace is refused
	if res, text = call(t, cs, "create_secret", map[string]any{"path": "agents/builder/lit", "kind": "api_key", "generate": map[string]any{}, "reason": "again"}); !res.IsError || !strings.Contains(text, "conflict") {
		t.Fatalf("duplicate create: %v %s", res.IsError, text)
	}
	if res, text = call(t, cs, "create_secret", map[string]any{"path": "apps/other/x", "kind": "api_key", "generate": map[string]any{}, "reason": "no"}); !res.IsError || !strings.Contains(text, "path_not_allowed") {
		t.Fatalf("outside namespace: %v %s", res.IsError, text)
	}
	// rotation of an operator secret listed under rotate needs approval
	res, text = call(t, cs, "rotate_secret", map[string]any{"path": "github/pat", "value": writtenCanary + "-rot", "reason": "scheduled"})
	if res.IsError || !strings.Contains(text, "pending_approval") || !strings.Contains(text, `"approval_id"`) || strings.Contains(text, writtenCanary) {
		t.Fatalf("rotate: %v %s", res.IsError, text)
	}
	res, text = call(t, cs, "list_my_secrets", nil)
	if res.IsError || !strings.Contains(text, "agents/builder/gen") || strings.Contains(text, writtenCanary) {
		t.Fatalf("list_my_secrets: %v %s", res.IsError, text)
	}
	_, text = call(t, cs, "whoami", nil)
	if !strings.Contains(text, "agents/builder/**") || strings.Contains(text, writtenCanary) {
		t.Fatalf("whoami lacks namespaces: %s", text)
	}
}

const adhocCanary = "CANARY-operator-imported-value-424242"

// MIG-4: operator-imported secrets under operator_paths / approve_operator_paths
// show up in list_my_secrets and whoami as metadata only; MCP has no tool that
// injects or reads them, so the value never reaches a tool result.
func TestAdhocUseSecretsNeverReachMCP(t *testing.T) {
	e := newEnv(t)
	pol := strings.Replace(testPolicy, "    leases:\n", `    secrets:
      use: { operator_paths: ["shared/prod/dns/*"], approve_operator_paths: ["shared/prod/proxmox/*"] }
    leases:
`, 1)
	if rec := e.putPolicy(pol); rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	for _, p := range []string{"shared/prod/dns/TOKEN", "shared/prod/proxmox/ROOT"} {
		if rec := e.op("POST", "/v1/secrets", map[string]any{"path": p, "kind": "api_key", "value": adhocCanary}); rec.Code != 201 {
			t.Fatalf("import %s: %d %s", p, rec.Code, rec.Body)
		}
	}
	cs := e.bootstrap().connect(t)
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range tools.Tools {
		if strings.Contains(tl.Name, "use") || strings.Contains(tl.Name, "env") || strings.Contains(tl.Name, "get") || strings.Contains(tl.Name, "read") {
			t.Errorf("MCP tool %q could release a secret value", tl.Name)
		}
	}
	res, text := call(t, cs, "list_my_secrets", nil)
	if res.IsError || strings.Contains(text, adhocCanary) || !strings.Contains(text, "shared/prod/proxmox/ROOT") || !strings.Contains(text, "use_needs_approval") {
		t.Fatalf("list_my_secrets: %v %s", res.IsError, text)
	}
	_, text = call(t, cs, "whoami", nil)
	if strings.Contains(text, adhocCanary) || !strings.Contains(text, "shared/prod/proxmox/*") {
		t.Fatalf("whoami: %s", text)
	}
}

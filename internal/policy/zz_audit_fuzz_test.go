// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

// Security audit (docs/security/findings-access-input.md): native fuzzing of
// the policy YAML parser/compiler and of every decision entry point on a
// document that compiled. Run with
//
//	go test ./internal/policy -run '^$' -fuzz FuzzAuditCompileDoc -fuzztime 2m
//
// Invariants: no panic, no hang, a compiled policy answers Decide /
// DecideSecret without panicking, and an invalid document never compiles.

import (
	"context"
	"os"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

const auditSeedPolicy = `
version: 1
profiles:
  builder:
    tailnet: { tags: [tag:agent-test] }
    enrollment: approve
    services:
      github:
        allow:
          - { methods: [GET], paths: ["/repos/acme/**", "/boom"] }
        approve:
          - { methods: [DELETE], paths: ["/repos/acme/*/x*"] }
        rate: 600/h
    leases:
      pg: { mode: dynamic, secret: db/admin, role: readonly, ttl: 30m, max_ttl: 4h }
      smtp: { mode: static, secret: smtp/pass, ttl: 15m, approve: true }
    secrets:
      create: { paths: ["agents/builder/**"], activate: auto }
      rotate: { paths: ["agents/builder/**"] }
      use: { paths: ["agents/builder/*"] }
      kinds: [api_key, generic]
      rate: 10/m
      max_secrets: 50
services:
  github:
    upstream: https://api.github.com
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: github/pat
`

func FuzzAuditCompileDoc(f *testing.F) {
	f.Add([]byte(auditSeedPolicy))
	if b, err := os.ReadFile("testdata/policy.yaml"); err == nil {
		f.Add(b)
	}
	for _, s := range []string{
		"version: 1\nprofiles: {}\n",
		"a: &x {b: 1}\nc: *x\n",
		"version: 1\nprofiles:\n  p:\n    <<: {tailnet: {tags: [x]}}\n",
		"version: 1\n---\nversion: 2\n",
		"version: !!binary AAAA\n",
		"version: 1\nprofiles:\n  p:\n    services:\n      s:\n        allow: [{methods: [GET], paths: ['/**/**/**']}]\n",
	} {
		f.Add([]byte(s))
	}
	callers := []contract.Caller{
		{Kind: contract.CallerAgent, AgentID: "agt_1", Profile: "builder", Tags: []string{"tag:agent-test"}},
		{Kind: contract.CallerAgent, AgentID: "agt_2", Profile: "p", Tags: []string{"x"}},
		{},
	}
	actions := []contract.Action{
		{Kind: contract.ActionHTTP, Service: "github", Method: "GET", Path: "/repos/acme/x"},
		{Kind: contract.ActionHTTP, Service: "github", Method: "DELETE", Path: "/repos/acme/a/xyz"},
		{Kind: contract.ActionHTTP, Service: "s", Method: "GET", Path: "/a/%2e%2e/b"},
		{Kind: contract.ActionLease, Lease: "pg"},
		{Kind: contract.ActionReveal, Lease: "smtp"},
	}
	f.Fuzz(func(t *testing.T, doc []byte) {
		c, errs := policy.CompileDoc(doc)
		if len(errs) > 0 {
			if c != nil {
				// A document with errors must never become usable.
				e := policy.NewEngine()
				if _, err := e.Load(context.Background(), doc); err == nil {
					t.Fatalf("Load accepted a document CompileDoc rejected: %v", errs)
				}
			}
			return
		}
		if c == nil {
			t.Fatal("no errors but nil Compiled")
		}
		_ = c.Policy()
		for _, cl := range callers {
			for _, a := range actions {
				_ = c.Decide(cl, a)
			}
			for _, op := range []contract.SecretOp{contract.SecretOpCreate, contract.SecretOpRotate, contract.SecretOpUse} {
				_ = c.DecideSecret(cl, contract.SecretAction{Op: op, Path: "agents/builder/k", Kind: contract.SecretAPIKey})
			}
		}
	})
}

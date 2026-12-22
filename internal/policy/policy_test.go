// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// specExample is the document from SPEC §5, verbatim apart from the product
// rename (tag:agent-claude is unchanged).
const specExample = `version: 1
profiles:
  claude-code-builder:
    tailnet: { tags: [tag:agent-claude] }
    enrollment: approve        # approve | auto
    services:
      github:
        allow:
          - { methods: [GET], paths: ["/repos/acme/**", "/user"] }
          - { methods: [POST, PATCH], paths: ["/repos/acme/*/pulls/**", "/repos/acme/*/issues/**"] }
        approve: [{ methods: [DELETE], paths: ["/**"] }]
        rate: 600/h
      anthropic: { allow: [{ methods: [POST], paths: ["/v1/messages"] }], rate: 3000/h }
    leases:
      pg-analytics: { mode: dynamic, role: readonly, ttl: 30m, max_ttl: 4h }
      ssh-prod:     { mode: ssh_cert, principals: [deploy], ttl: 10m, approve: true }
      legacy-smtp:  { mode: static, ttl: 15m, approve: true }
services:
  github:
    upstream: https://api.github.com
    hosts: [api.github.com]
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: github/pat-acme
  anthropic:
    upstream: https://api.anthropic.com
    inject: { header: x-api-key, format: "{{secret}}" }
    secret: llm/anthropic
`

func TestSpecExampleLoads(t *testing.T) {
	e := policy.NewEngine()
	p, err := e.Load(context.Background(), []byte(specExample))
	if err != nil {
		t.Fatal(err)
	}
	if p.Version != 1 || p.SHA256 == "" {
		t.Fatalf("version/sha: %+v", p)
	}
	r := p.Profiles["claude-code-builder"].Services["github"].Allow[1]
	if r.ID != "claude-code-builder/github/allow/1" {
		t.Fatalf("rule id = %q", r.ID)
	}
	if p.Profiles["claude-code-builder"].Services["github"].Rate != (contract.Rate{N: 600, Per: time.Hour}) {
		t.Fatal("rate not parsed")
	}
	if p.Profiles["claude-code-builder"].Leases["ssh-prod"].Name != "ssh-prod" {
		t.Fatal("lease name not set")
	}
}

// mutate returns testdata/policy.yaml with old replaced by new (must occur once).
func mutate(t *testing.T, old, new string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Count(s, old) != 1 {
		t.Fatalf("mutation anchor %q occurs %d times", old, strings.Count(s, old))
	}
	return []byte(strings.Replace(s, old, new, 1))
}

func TestUnknownFieldRejected(t *testing.T) {
	cases := []struct {
		name, old, new, path string
	}{
		{"top level", "version: 1", "version: 1\nextra: 1", "/extra"},
		{"profile", "    enrollment: approve\n", "    enrollment: approve\n    bogus: true\n", "/profiles/claude-code-builder/bogus"},
		{"tailnet", `tailnet: { tags: ["tag:idle"] }`, `tailnet: { tags: ["tag:idle"], extra: x }`, "/profiles/idle/tailnet/extra"},
		{"rule typo", `{ methods: [GET], paths: ["/pages/*", "/search"] }`, `{ method: [GET], paths: ["/pages/*"] }`, "/profiles/reader/services/wiki/allow/0/method"},
		{"service rules", "        rate: 2/s\n", "        rate: 2/s\n        deny: []\n", "/profiles/reader/services/github/deny"},
		{"lease", `legacy-smtp: { mode: static, ttl: 5m, approve: true }`, `legacy-smtp: { mode: static, ttl: 5m, approve: true, publickey: x }`, "/profiles/ci-bot/leases/legacy-smtp/publickey"},
		{"lease request-time field", `legacy-smtp: { mode: static, ttl: 5m, approve: true }`, `legacy-smtp: { mode: static, ttl: 5m, approve: true, reason: x }`, "/profiles/ci-bot/leases/legacy-smtp/reason"},
		{"service", "    secret: llm/anthropic\n", "    secret: llm/anthropic\n    timeout: 5s\n", "/services/anthropic/timeout"},
		{"inject", `inject: { query: token, format: "{{secret}}" }`, `inject: { query: token, format: "{{secret}}", extra: 1 }`, "/services/wiki/inject/extra"},
		{"internal-only json name leaks", "    secret: llm/anthropic\n", "    secret: llm/anthropic\n    name: nope\n", "/services/anthropic/name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := policy.NewEngine()
			errs := e.Validate(mutate(t, tc.old, tc.new))
			var hit *contract.ValidationError
			for i := range errs {
				if errs[i].Path == tc.path {
					hit = &errs[i]
				}
			}
			if hit == nil {
				t.Fatalf("no error at %s; got %v", tc.path, errs)
			}
			if !strings.Contains(hit.Message, "unknown field") || hit.Line == 0 {
				t.Fatalf("want unknown-field error with a line, got %+v", *hit)
			}
			if _, err := e.Load(context.Background(), mutate(t, tc.old, tc.new)); err == nil {
				t.Fatal("Load accepted a document with an unknown field")
			}
			if e.Compiled() != nil {
				t.Fatal("failed Load must not activate anything")
			}
		})
	}
}

func TestInvalidDocuments(t *testing.T) {
	cases := []struct {
		name     string
		old, new string
		path     string // expected error path
		contains string
	}{
		{"bad rate", "rate: 600/h", "rate: 600/w", "/profiles/claude-code-builder/services/github/rate", "unit"},
		{"zero rate", "rate: 2/s", "rate: 0/s", "/profiles/reader/services/github/rate", "positive"},
		{"bad duration", "ttl: 30m, max_ttl: 4h", "ttl: 30mm, max_ttl: 4h", "/profiles/claude-code-builder/leases/pg-analytics/ttl", "invalid"},
		{"lowercase method", "methods: [DELETE]", "methods: [delete]", "/profiles/claude-code-builder/services/github/approve/0/methods/0", "upper case"},
		{"wildcard method", "methods: [DELETE]", "methods: ['*']", "/profiles/claude-code-builder/services/github/approve/0/methods/0", "one of"},
		{"path without slash", `"/repos/acme/**", "/user"`, `"/repos/acme/**", "user"`, "/profiles/claude-code-builder/services/github/allow/0/paths/1", "must start"},
		{"*** glob", `"/repos/acme/**", "/user"`, `"/repos/acme/***", "/user"`, "/profiles/claude-code-builder/services/github/allow/0/paths/0", `"**" must be a whole segment`},
		{"partial ** glob", `"/repos/acme/**", "/user"`, `"/repos/acme/x**", "/user"`, "/profiles/claude-code-builder/services/github/allow/0/paths/0", `"**" must be a whole segment`},
		{"regex-ish glob", `"/repos/acme/**", "/user"`, `"/repos/acme/[a-z]", "/user"`, "/profiles/claude-code-builder/services/github/allow/0/paths/0", "unsupported character"},
		{"dotdot glob", `"/repos/acme/**", "/user"`, `"/repos/acme/../x", "/user"`, "/profiles/claude-code-builder/services/github/allow/0/paths/0", ".."},
		{"trailing slash glob", `"/repos/acme/**", "/user"`, `"/repos/acme/", "/user"`, "/profiles/claude-code-builder/services/github/allow/0/paths/0", "empty segment"},
		{"empty methods", "methods: [DELETE]", "methods: []", "/profiles/claude-code-builder/services/github/approve/0/methods", "at least one"},
		{"service not defined", "      anthropic: { allow", "      nosuch: { allow", "/profiles/claude-code-builder/services/nosuch", "not defined"},
		{"auto without key_ttl", "    key_ttl: 24h\n", "", "/profiles/ci-bot/key_ttl", "key_ttl"},
		{"key_ttl without auto", "    enrollment: approve\n", "    enrollment: approve\n    key_ttl: 1h\n", "/profiles/claude-code-builder/key_ttl", "only applies"},
		{"bad enrollment", "enrollment: auto", "enrollment: yolo", "/profiles/ci-bot/enrollment", "enrollment"},
		{"bad tag", `["tag:ci"]`, `["ci"]`, "/profiles/ci-bot/tailnet/tags/0", "tag:name"},
		{"static without approve", "legacy-smtp: { mode: static, ttl: 15m, approve: true }", "legacy-smtp: { mode: static, ttl: 15m }", "/profiles/claude-code-builder/leases/legacy-smtp/approve", "approval"},
		{"ssh ttl too long", "ssh-prod: { mode: ssh_cert, principals: [deploy], ttl: 10m", "ssh-prod: { mode: ssh_cert, principals: [deploy], ttl: 11m", "/profiles/claude-code-builder/leases/ssh-prod/ttl", "10m"},
		{"ssh without principals", "principals: [deploy], ", "", "/profiles/claude-code-builder/leases/ssh-prod/principals", "principal"},
		{"ssh principal injection", "principals: [deploy]", `principals: ["deploy,root"]`, "/profiles/claude-code-builder/leases/ssh-prod/principals/0", "principal"},
		{"dynamic role injection", "role: readonly", `role: "readonly; DROP ROLE x"`, "/profiles/claude-code-builder/leases/pg-analytics/role", "identifier"},
		{"dynamic without role", "role: readonly, ", "", "/profiles/claude-code-builder/leases/pg-analytics/role", "identifier"},
		{"role on static", "legacy-smtp: { mode: static, ttl: 15m", "legacy-smtp: { mode: static, role: x, ttl: 15m", "/profiles/claude-code-builder/leases/legacy-smtp/role", "only applies"},
		{"max_ttl below ttl", "ttl: 30m, max_ttl: 4h", "ttl: 30m, max_ttl: 10m", "/profiles/claude-code-builder/leases/pg-analytics/max_ttl", "at least ttl"},
		{"zero ttl", "ttl: 30m, max_ttl: 4h", "ttl: 0s, max_ttl: 4h", "/profiles/claude-code-builder/leases/pg-analytics/ttl", "positive"},
		{"bad lease mode", "mode: dynamic, role: readonly", "mode: teleport, role: readonly", "/profiles/claude-code-builder/leases/pg-analytics/mode", "mode"},
		{"plain http upstream", "upstream: https://api.anthropic.com", "upstream: http://api.anthropic.com", "/services/anthropic/upstream", "https"},
		{"upstream creds", "upstream: https://api.anthropic.com", "upstream: https://u:p@api.anthropic.com", "/services/anthropic/upstream", "credentials"},
		{"upstream not in hosts", "hosts: [api.github.com]", "hosts: [evil.example.com]", "/services/github/hosts", "upstream host"},
		{"two inject targets", `inject: { header: x-api-key, format: "{{secret}}" }`, `inject: { header: x-api-key, query: k, format: "{{secret}}" }`, "/services/anthropic/inject", "exactly one"},
		{"no inject target", `inject: { header: x-api-key, format: "{{secret}}" }`, `inject: { format: "{{secret}}" }`, "/services/anthropic/inject", "exactly one"},
		{"reserved header", "header: x-api-key", "header: Host", "/services/anthropic/inject/header", "broker"},
		{"missing placeholder", `format: "Bearer {{secret}}"`, `format: "Bearer"`, "/services/github/inject/format", "exactly once"},
		{"double placeholder", `format: "Bearer {{secret}}"`, `format: "{{secret}}{{secret}}"`, "/services/github/inject/format", "exactly once"},
		{"crlf in format", `format: "Bearer {{secret}}"`, `format: "Bearer {{secret}}\r\nX-Evil: 1"`, "/services/github/inject/format", "control"},
		{"secret traversal", "secret: github/pat-acme", "secret: github/../admin", "/services/github/secret", "not valid"},
		{"secret missing", "    secret: llm/anthropic\n", "", "/services/anthropic/secret", "required"},
		{"version zero", "version: 1", "version: 0", "/version", "required"},
		{"profile name", "  idle:\n", "  Idle Profile:\n", "/profiles/Idle Profile", "must match"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errs := policy.NewEngine().Validate(mutate(t, tc.old, tc.new))
			if len(errs) == 0 {
				t.Fatal("document accepted")
			}
			if tc.path == "" {
				return
			}
			for _, e := range errs {
				if e.Path == tc.path && strings.Contains(e.Message, tc.contains) {
					if e.Line == 0 {
						t.Errorf("error has no source line: %+v", e)
					}
					return
				}
			}
			t.Fatalf("want error at %s containing %q; got %v", tc.path, tc.contains, errs)
		})
	}
}

func TestSyntaxProblems(t *testing.T) {
	cases := map[string]string{
		"empty":           "",
		"whitespace":      "  \n",
		"not a mapping":   "- a\n- b\n",
		"scalar":          "hello",
		"two documents":   specExample + "---\nversion: 1\n",
		"duplicate key":   "version: 1\nversion: 2\nservices: {}\n",
		"type mismatch":   "version: one\nservices: {}\n",
		"list for map":    "version: 1\nservices: [a]\n",
		"bad yaml":        "version: [1\n",
		"no content":      "version: 1\n",
		"too big":         "version: 1\n# " + strings.Repeat("x", policy.MaxDocBytes),
		"merge key":       "version: 1\nservices: {}\n<<: {}\n",
		"tags as scalar":  strings.Replace(specExample, "tags: [tag:agent-claude]", "tags: tag:agent-claude", 1),
		"null tailnet":    strings.Replace(specExample, "tailnet: { tags: [tag:agent-claude] }", "tailnet:", 1),
		"rate as mapping": strings.Replace(specExample, "rate: 600/h", "rate: {n: 6}", 1),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			errs := policy.NewEngine().Validate([]byte(doc))
			if len(errs) == 0 {
				t.Fatal("document accepted")
			}
			if _, err := policy.NewEngine().Load(context.Background(), []byte(doc)); err == nil {
				t.Fatal("Load accepted it")
			}
		})
	}
}

// TestRejectedYAMLFeatures: each document is valid except for the one feature
// under test, and the error must name that feature, so removing a guard cannot
// be masked by an unrelated failure.
func TestRejectedYAMLFeatures(t *testing.T) {
	const rule = `{ methods: [GET], paths: ["/repos/acme/**", "/user"] }`
	cases := []struct {
		name string
		doc  []byte
		want string
	}{
		{"anchor and alias reuse a rule",
			mutate2(t, map[string]string{
				`- ` + rule: `- &r ` + rule,
				`anthropic: { allow: [{ methods: [POST], paths: ["/v1/messages"] }], rate: 3000/h }`: `anthropic: { allow: [*r] }`,
			}), "anchors"},
		{"anchor without alias", mutate(t, `- `+rule, `- &r `+rule), "anchors"},
		{"merge key in struct", mutate(t, `tailnet: { tags: ["tag:idle"] }`, `tailnet: { <<: {}, tags: ["tag:idle"] }`), "merge"},
		{"merge key in services map", mutate(t, "    services: {}\n", "    services: { <<: {} }\n"), "merge"},
		{"merge key in leases map", mutate(t, `      pg-analytics: { mode: dynamic, role: ci_reader, ttl: 15m }`,
			"      <<: { x: 1 }\n      pg-analytics: { mode: dynamic, role: ci_reader, ttl: 15m }"), "merge"},
		{"null tag item", mutate(t, `tags: ["tag:ci"]`, `tags: ["tag:ci", ~]`), "null"},
		{"null rule item", mutate(t, `        allow: [{ methods: [GET, HEAD], paths: ["/**"] }]`, `        allow: [~]`), "null"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errs := policy.NewEngine().Validate(tc.doc)
			if len(errs) == 0 {
				t.Fatal("document accepted")
			}
			var msgs []string
			for _, e := range errs {
				msgs = append(msgs, e.Message)
			}
			if !strings.Contains(strings.ToLower(strings.Join(msgs, "; ")), tc.want) {
				t.Fatalf("errors %v do not mention %q", msgs, tc.want)
			}
			if _, err := policy.NewEngine().Load(context.Background(), tc.doc); err == nil {
				t.Fatal("Load accepted it")
			}
		})
	}
}

// mutate2 applies several single-occurrence replacements.
func mutate2(t *testing.T, repl map[string]string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for old, new := range repl {
		if strings.Count(s, old) < 1 {
			t.Fatalf("mutation anchor %q not found", old)
		}
		s = strings.Replace(s, old, new, 1)
	}
	return []byte(s)
}

func TestLoadErrorIsProblem(t *testing.T) {
	_, err := policy.NewEngine().Load(context.Background(), []byte("version: 1\nbogus: 1\n"))
	var p *contract.Problem
	if !errors.As(err, &p) || p.Code != contract.CodeInvalidRequest || len(p.Errors) == 0 {
		t.Fatalf("want invalid_request Problem with errors, got %#v", err)
	}
}

func TestFailedLoadKeepsActivePolicy(t *testing.T) {
	e := loadEngine(t)
	before := e.Current()
	if _, err := e.Load(context.Background(), []byte("version: 1\nbogus: 1\n")); err == nil {
		t.Fatal("expected error")
	}
	after := e.Current()
	if after.SHA256 != before.SHA256 || after.Version != 1 {
		t.Fatalf("active policy changed: %d %s", after.Version, after.SHA256)
	}
	d := e.Decide(context.Background(), callerFor("cb"), contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "GET", Path: "/user"})
	if !d.IsAllow() {
		t.Fatalf("decision after failed load: %+v", d)
	}
}

func TestDenyByDefaultBeforeLoad(t *testing.T) {
	e := policy.NewEngine()
	d := e.Decide(context.Background(), callerFor("cb"), contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "GET", Path: "/user"})
	if d.Effect != contract.EffectDeny || d.Code != contract.CodeNotGranted {
		t.Fatalf("%+v", d)
	}
	if got := e.Current(); got.Version != 0 || got.Profiles != nil {
		t.Fatalf("Current before Load = %+v", got)
	}
}

func TestCurrentReturnsIsolatedCopy(t *testing.T) {
	e := loadEngine(t)
	p := e.Current()
	p.Profiles["claude-code-builder"].Services["github"].Allow[0].Paths[0] = "/**"
	delete(p.Profiles, "reader")
	p.Services["github"] = contract.ServiceSpec{}
	d := e.Decide(context.Background(), callerFor("cb"), contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "GET", Path: "/repos/other/x"})
	if d.IsAllow() {
		t.Fatal("mutating Current() widened the live policy")
	}
	q := e.Current()
	if _, ok := q.Profiles["reader"]; !ok || q.Services["github"].Upstream == "" {
		t.Fatal("Current() aliases engine state")
	}
}

func TestDecisionAllowedListAndLease(t *testing.T) {
	e := loadEngine(t)
	d := e.Decide(context.Background(), callerFor("cb"), contract.Action{Kind: contract.ActionHTTP, Service: "anthropic", Method: "GET", Path: "/v1/messages"})
	if d.Code != contract.CodeMethodNotAllowed || len(d.Allowed) != 1 || d.Allowed[0] != "POST /v1/messages" {
		t.Fatalf("%+v", d)
	}
	d = e.Decide(context.Background(), callerFor("cb"), contract.Action{Kind: contract.ActionLease, Lease: "ssh-prod"})
	if d.Lease == nil || d.Lease.Name != "ssh-prod" || d.Lease.Mode != contract.LeaseSSHCert || d.Lease.Principals[0] != "deploy" {
		t.Fatalf("lease spec not returned: %+v", d.Lease)
	}
	d.Lease.Principals[0] = "root"
	d2 := e.Decide(context.Background(), callerFor("cb"), contract.Action{Kind: contract.ActionLease, Lease: "ssh-prod"})
	if d2.Lease.Principals[0] != "deploy" {
		t.Fatal("Decision.Lease aliases policy state")
	}
}

func TestRateLimit(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e := policy.NewEngine(policy.WithClock(func() time.Time { return now }))
	doc, _ := os.ReadFile("testdata/policy.yaml")
	if _, err := e.Load(context.Background(), doc); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rd := callerFor("rd")
	get := contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "GET", Path: "/x"}
	// reader: 2/s on github.
	for i := range 2 {
		if d := e.Decide(ctx, rd, get); !d.IsAllow() {
			t.Fatalf("request %d: %+v", i, d)
		}
	}
	d := e.Decide(ctx, rd, get)
	if d.Effect != contract.EffectDeny || d.Code != contract.CodeRateLimited || d.RetryAfterS != 1 || d.RuleID != "reader/github/rate" {
		t.Fatalf("3rd request: %+v", d)
	}
	// Other services and profiles are independent buckets.
	if d := e.Decide(ctx, rd, contract.Action{Kind: contract.ActionHTTP, Service: "wiki", Method: "GET", Path: "/search"}); !d.IsAllow() {
		t.Fatalf("wiki: %+v", d)
	}
	// Denied requests don't consume tokens, and don't get a rate answer at all.
	if d := e.Decide(ctx, rd, contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "POST", Path: "/x"}); d.Code != contract.CodeMethodNotAllowed {
		t.Fatalf("%+v", d)
	}
	now = now.Add(500 * time.Millisecond) // 1 token refills at 2/s
	if d := e.Decide(ctx, rd, get); !d.IsAllow() {
		t.Fatalf("after refill: %+v", d)
	}
	if d := e.Decide(ctx, rd, get); d.Code != contract.CodeRateLimited {
		t.Fatalf("expected limited again: %+v", d)
	}
	now = now.Add(time.Hour) // refill is capped at N
	for i := range 2 {
		if d := e.Decide(ctx, rd, get); !d.IsAllow() {
			t.Fatalf("burst %d: %+v", i, d)
		}
	}
	if d := e.Decide(ctx, rd, get); d.Code != contract.CodeRateLimited {
		t.Fatalf("burst must be capped at N: %+v", d)
	}
}

func TestRateLimitRetryAfterScalesWithRate(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e := policy.NewEngine(policy.WithClock(func() time.Time { return now }))
	doc := strings.Replace(specExample, "rate: 600/h", "rate: 1/m", 1)
	if _, err := e.Load(context.Background(), []byte(doc)); err != nil {
		t.Fatal(err)
	}
	a := contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "GET", Path: "/user"}
	c := callerFor("cb")
	if !e.Decide(context.Background(), c, a).IsAllow() {
		t.Fatal("first should pass")
	}
	d := e.Decide(context.Background(), c, a)
	if d.Code != contract.CodeRateLimited || d.RetryAfterS != 60 {
		t.Fatalf("%+v", d)
	}
	now = now.Add(45 * time.Second)
	if d := e.Decide(context.Background(), c, a); d.RetryAfterS != 15 {
		t.Fatalf("retry_after = %d, want 15", d.RetryAfterS)
	}
}

func TestRateLimitChangeOnReloadAppliesNewRate(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e := policy.NewEngine(policy.WithClock(func() time.Time { return now }))
	ctx := context.Background()
	if _, err := e.Load(ctx, []byte(strings.Replace(specExample, "rate: 600/h", "rate: 1/h", 1))); err != nil {
		t.Fatal(err)
	}
	a := contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "GET", Path: "/user"}
	c := callerFor("cb")
	e.Decide(ctx, c, a)
	if e.Decide(ctx, c, a).Code != contract.CodeRateLimited {
		t.Fatal("want limited at 1/h")
	}
	if _, err := e.Load(ctx, []byte(specExample)); err != nil {
		t.Fatal(err)
	}
	if !e.Decide(ctx, c, a).IsAllow() {
		t.Fatal("raising the rate on reload should take effect")
	}
}

func TestApprovalPathsAreNotRateCounted(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e := policy.NewEngine(policy.WithClock(func() time.Time { return now }))
	ctx := context.Background()
	e.Load(ctx, []byte(strings.Replace(specExample, "rate: 600/h", "rate: 1/h", 1)))
	del := contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "DELETE", Path: "/repos/acme/x"}
	for range 5 {
		if d := e.Decide(ctx, callerFor("cb"), del); d.Effect != contract.EffectNeedsApproval {
			t.Fatalf("%+v", d)
		}
	}
}

func TestConcurrentDecideAndLoad(t *testing.T) {
	e := loadEngine(t)
	doc, _ := os.ReadFile("testdata/policy.yaml")
	var wg sync.WaitGroup
	ctx := context.Background()
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 200 {
				e.Decide(ctx, callerFor("rd"), contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "GET", Path: fmt.Sprintf("/x/%d/%d", i, j)})
				_ = e.Current()
				if j%50 == 0 {
					if _, err := e.Load(ctx, doc); err != nil {
						t.Error(err)
					}
				}
			}
		}()
	}
	wg.Wait()
}

func TestEffectiveTTL(t *testing.T) {
	e := loadEngine(t)
	pg := e.Current().Profiles["claude-code-builder"].Leases["pg-analytics"]
	smtp := e.Current().Profiles["claude-code-builder"].Leases["legacy-smtp"]
	cases := []struct {
		l    contract.LeaseSpec
		req  time.Duration
		want time.Duration
		err  bool
	}{
		{pg, 0, 30 * time.Minute, false},
		{pg, time.Hour, time.Hour, false},
		{pg, 4 * time.Hour, 4 * time.Hour, false},
		{pg, 4*time.Hour + time.Second, 0, true},
		{pg, -time.Second, 0, true},
		{smtp, 0, 15 * time.Minute, false},
		{smtp, 15 * time.Minute, 15 * time.Minute, false},
		{smtp, 16 * time.Minute, 0, true}, // no max_ttl: ttl is the ceiling
	}
	for i, tc := range cases {
		got, err := policy.EffectiveTTL(tc.l, tc.req)
		if (err != nil) != tc.err || got != tc.want {
			t.Errorf("case %d: got %v, %v", i, got, err)
		}
	}
}

func TestEnrollmentDefaultsToApprove(t *testing.T) {
	p := loadEngine(t).Current()
	if p.Profiles["reader"].Enrollment != contract.EnrollApprove {
		t.Fatalf("got %q", p.Profiles["reader"].Enrollment)
	}
	if p.Profiles["ci-bot"].Enrollment != contract.EnrollAuto || p.Profiles["ci-bot"].KeyTTL.D() != 24*time.Hour {
		t.Fatalf("ci-bot: %+v", p.Profiles["ci-bot"])
	}
}

func TestParseRateSpec(t *testing.T) {
	ok := map[string]contract.Rate{"600/h": {N: 600, Per: time.Hour}, "1/s": {N: 1, Per: time.Second}, "30/m": {N: 30, Per: time.Minute}, "5/d": {N: 5, Per: 24 * time.Hour}}
	for s, want := range ok {
		got, err := contract.ParseRate(s)
		if err != nil || got != want {
			t.Errorf("%s: %v %v", s, got, err)
		}
	}
	for _, s := range []string{"", "600", "/h", "0/h", "-1/h", "1.5/h", "600/w", "600/hour", "a/h", "600 /h"} {
		if _, err := contract.ParseRate(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

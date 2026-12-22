// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

import (
	"flag"
	"os"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

var update = flag.Bool("update", false, "rewrite testdata/diff_golden.txt (review the result by hand)")

func baseDoc(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func edit(t *testing.T, doc string, pairs ...string) string {
	t.Helper()
	for i := 0; i < len(pairs); i += 2 {
		if strings.Count(doc, pairs[i]) != 1 {
			t.Fatalf("anchor %q occurs %d times", pairs[i], strings.Count(doc, pairs[i]))
		}
		doc = strings.Replace(doc, pairs[i], pairs[i+1], 1)
	}
	return doc
}

func diffText(t *testing.T, oldDoc, newDoc string) string {
	t.Helper()
	ch, errs := policy.DiffDocs([]byte(oldDoc), []byte(newDoc))
	if len(errs) > 0 {
		t.Fatalf("diff: %v", errs)
	}
	return policy.FormatDiff(ch)
}

func TestDiffHeadlineExample(t *testing.T) {
	base := baseDoc(t)
	without := edit(t, base, "        approve: [{ methods: [DELETE], paths: [\"/**\"] }]\n", "")
	got := diffText(t, without, base)
	want := "+ claude-code-builder gains DELETE on github with approval: /**\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	// Granting it outright (allow tier) reads the way the task describes.
	granted := edit(t, without, "methods: [POST, PATCH], paths:", "methods: [POST, PATCH, DELETE], paths:")
	got = diffText(t, without, granted)
	if !strings.Contains(got, "claude-code-builder gains DELETE on github: /repos/acme/*/issues/**, /repos/acme/*/pulls/**\n") {
		t.Fatalf("got:\n%s", got)
	}
	// And the reverse reads as a loss.
	if got := diffText(t, granted, without); !strings.HasPrefix(got, "- claude-code-builder loses DELETE on github:") {
		t.Fatalf("reverse:\n%s", got)
	}
}

func TestDiffNoChange(t *testing.T) {
	base := baseDoc(t)
	if got := diffText(t, base, base); got != "" {
		t.Fatalf("self diff:\n%s", got)
	}
}

// Reordering rules, methods, paths, profiles and map keys is not a semantic change.
func TestDiffIgnoresOrdering(t *testing.T) {
	base := baseDoc(t)
	reordered := edit(t, base,
		`- { methods: [POST, PATCH], paths: ["/repos/acme/*/pulls/**", "/repos/acme/*/issues/**"] }`,
		`- { methods: [PATCH, POST], paths: ["/repos/acme/*/issues/**", "/repos/acme/*/pulls/**"] }`,
		`- { methods: [GET], paths: ["/repos/acme/**", "/user"] }
          - `, `- `,
		`          - { methods: [PATCH, POST]`, `          - { methods: [GET], paths: ["/user", "/repos/acme/**"] }
          - { methods: [PATCH, POST]`,
		`tailnet: { tags: ["tag:ro", "tag:ro-extra"] }`, `tailnet: { tags: ["tag:ro-extra", "tag:ro"] }`,
	)
	if got := diffText(t, base, reordered); got != "" {
		t.Fatalf("ordering produced a diff:\n%s", got)
	}
}

func TestDiffGolden(t *testing.T) {
	base := baseDoc(t)
	next := edit(t, base,
		// cb: DELETE no longer needs approval (moves to allow), new PUT grant, github rate doubled, anthropic rate dropped.
		"        approve: [{ methods: [DELETE], paths: [\"/**\"] }]\n        rate: 600/h\n",
		"        approve: [{ methods: [PUT], paths: [\"/repos/acme/*/contents/**\"] }]\n        rate: 1200/h\n",
		`- { methods: [GET], paths: ["/repos/acme/**", "/user"] }
          - { methods: [POST, PATCH]`, `- { methods: [GET, DELETE], paths: ["/repos/acme/**", "/user", "/orgs/acme/**"] }
          - { methods: [POST, PATCH]`,
		`anthropic: { allow: [{ methods: [POST], paths: ["/v1/messages"] }], rate: 3000/h }`,
		`anthropic: { allow: [{ methods: [POST], paths: ["/v1/messages"] }] }`,
		// cb leases: pg ttl up, ssh-prod loses approval and gains a principal, smtp removed, new lease added.
		"pg-analytics: { mode: dynamic, role: readonly, ttl: 30m, max_ttl: 4h }",
		"pg-analytics: { mode: dynamic, role: readonly, ttl: 1h, max_ttl: 4h }\n      pg-write: { mode: dynamic, role: writer, ttl: 5m, approve: true }",
		"ssh-prod: { mode: ssh_cert, principals: [deploy], ttl: 10m, approve: true }",
		"ssh-prod: { mode: ssh_cert, principals: [deploy, root], ttl: 10m }",
		"      legacy-smtp: { mode: static, ttl: 15m, approve: true }\n  ci-bot:", "  ci-bot:",
		// ci-bot: reveal off, key_ttl shorter, new tag, approve rule becomes allow-only removal.
		"    key_ttl: 24h\n    allow_reveal: true\n", "    key_ttl: 12h\n",
		`tailnet: { tags: ["tag:ci"] }`, `tailnet: { tags: ["tag:ci", "tag:ci-fleet"] }`,
		`          - { methods: [GET], paths: ["/repos/acme/*/actions/secrets/**"] }
`, "",
		// reader: rate removed on github, wiki loses /search, enrollment auto.
		`tailnet: { tags: ["tag:ro", "tag:ro-extra"] }`, "tailnet: { tags: [\"tag:ro\", \"tag:ro-extra\"] }\n    enrollment: auto\n    key_ttl: 1h",
		"        rate: 2/s\n", "",
		`paths: ["/pages/*", "/search"]`, `paths: ["/pages/*"]`,
		// idle profile removed; new profile added.
		"  idle:\n    tailnet: { tags: [\"tag:idle\"] }\n    services: {}\n",
		"  newbie:\n    tailnet: { tags: [\"tag:new\"] }\n    services:\n      anthropic: { allow: [{ methods: [POST], paths: [\"/v1/messages\"] }], rate: 10/m }\n    leases:\n      pg-analytics: { mode: dynamic, role: ro, ttl: 5m }\n",
		// services: upstream moved, log_bodies on, wiki removed from reader first so remove def.
		"    upstream: https://api.anthropic.com\n", "    upstream: https://api.anthropic.example\n    log_bodies: true\n",
		"    secret: github/pat-acme\n", "    secret: github/pat-acme-2\n",
	)
	// wiki: drop reader's wiki grant entirely, then the service.
	next = edit(t, next,
		"      wiki:\n        allow: [{ methods: [GET], paths: [\"/pages/*\"] }]\n", "",
		"  wiki:\n    upstream: http://wiki.tailnet.internal:8080\n    internal: true\n    inject: { query: token, format: \"{{secret}}\" }\n    secret: wiki/token\n",
		"  search:\n    upstream: https://search.example.com\n    inject: { header: x-key, format: \"{{secret}}\" }\n    secret: search/key\n",
	)
	got := diffText(t, base, next)
	// Run it repeatedly: output must be byte-identical (map iteration is random).
	for i := range 30 {
		if again := diffText(t, base, next); again != got {
			t.Fatalf("run %d produced different output:\n%s\n--- vs ---\n%s", i, again, got)
		}
	}
	const golden = "testdata/diff_golden.txt"
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("diff output changed (run with -update and review):\n--- got ---\n%s--- want ---\n%s", got, want)
	}
}

func TestDiffChangeStructure(t *testing.T) {
	base := baseDoc(t)
	next := edit(t, base, "rate: 600/h", "rate: 1200/h")
	ch, errs := policy.DiffDocs([]byte(base), []byte(next))
	if len(errs) > 0 || len(ch) != 1 {
		t.Fatalf("%v %v", ch, errs)
	}
	c := ch[0]
	if c.Kind != "rate_changed" || c.Direction != policy.Widened || c.Profile != "claude-code-builder" || c.Service != "github" || c.Scope != "profile" {
		t.Fatalf("%+v", c)
	}
	if got := policy.FormatDiff(ch); got != "+ claude-code-builder on github: rate limit 600/h → 1200/h\n" {
		t.Fatalf("%q", got)
	}
	// Narrowing.
	ch, _ = policy.DiffDocs([]byte(next), []byte(base))
	if ch[0].Direction != policy.Narrowed {
		t.Fatalf("%+v", ch[0])
	}
}

// Removing a service from a profile only narrows access; its rate limit going
// away with it must not be reported as a widening.
func TestDiffServiceRemovedNoRateWidening(t *testing.T) {
	base := baseDoc(t)
	next := edit(t, base, "      anthropic: { allow: [{ methods: [POST], paths: [\"/v1/messages\"] }], rate: 3000/h }\n", "")
	ch, errs := policy.DiffDocs([]byte(base), []byte(next))
	if len(errs) > 0 || len(ch) == 0 {
		t.Fatalf("%v %v", ch, errs)
	}
	for _, c := range ch {
		if c.Direction != policy.Narrowed || strings.Contains(c.Kind, "rate") {
			t.Errorf("unexpected change %+v", c)
		}
	}
	if got := policy.FormatDiff(ch); !strings.Contains(got, "- claude-code-builder loses POST on anthropic") || strings.Contains(got, "rate") {
		t.Fatalf("%s", got)
	}
	// And the reverse is a pure grant, again with no separate rate line.
	rev, _ := policy.DiffDocs([]byte(next), []byte(base))
	for _, c := range rev {
		if c.Direction != policy.Widened || strings.Contains(c.Kind, "rate") {
			t.Errorf("unexpected reverse change %+v", c)
		}
	}
}

func TestDiffRejectsInvalidInput(t *testing.T) {
	_, errs := policy.DiffDocs([]byte("version: 1\nbogus: 1\n"), []byte(baseDoc(t)))
	if len(errs) == 0 || !strings.HasPrefix(errs[0].Message, "old policy: ") {
		t.Fatalf("%v", errs)
	}
	_, errs = policy.DiffDocs([]byte(baseDoc(t)), []byte("nope: 1"))
	if len(errs) == 0 || !strings.HasPrefix(errs[0].Message, "new policy: ") {
		t.Fatalf("%v", errs)
	}
}

func TestDiffAgainstEmptyPolicy(t *testing.T) {
	p := loadEngine(t).Current()
	ch := policy.Diff(contract.Policy{}, p)
	if len(ch) == 0 {
		t.Fatal("no changes against empty policy")
	}
	for _, c := range ch {
		if c.Scope == "profile" && c.Direction == policy.Narrowed {
			t.Errorf("adding a policy cannot narrow access: %+v", c)
		}
	}
	rev := policy.Diff(p, contract.Policy{})
	if len(rev) == 0 {
		t.Fatal("expected removals")
	}
}

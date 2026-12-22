// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

import (
	"bufio"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

var abbrev = map[string]string{"cb": "claude-code-builder", "ci": "ci-bot", "rd": "reader", "id": "idle"}

var defaultTag = map[string]string{
	"claude-code-builder": "tag:agent-claude", "ci-bot": "tag:ci", "reader": "tag:ro", "idle": "tag:idle",
}

func loadEngine(t testing.TB) *policy.Engine {
	t.Helper()
	doc, err := os.ReadFile("testdata/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	e := policy.NewEngine()
	if _, err := e.Load(context.Background(), doc); err != nil {
		t.Fatalf("load testdata/policy.yaml: %v", err)
	}
	return e
}

func expand(s string) string {
	switch s {
	case "-":
		return ""
	case "<empty>":
		return ""
	}
	if pre, rest, ok := strings.Cut(s, "/"); ok {
		if full, ok := abbrev[pre]; ok {
			return full + "/" + rest
		}
	}
	return s
}

// callerFor parses "cb", "cb@tag:a,tag:b", "cb@-" and "(none)".
func callerFor(spec string) contract.Caller {
	name, tags, hasTags := strings.Cut(spec, "@")
	if name == "(none)" {
		return contract.Caller{Kind: contract.CallerAgent, Tags: []string{"tag:agent-claude"}}
	}
	if full, ok := abbrev[name]; ok {
		name = full
	}
	c := contract.Caller{Kind: contract.CallerAgent, Profile: name}
	switch {
	case !hasTags:
		c.Tags = []string{defaultTag[name]}
	case tags != "-":
		c.Tags = strings.Split(tags, ",")
	}
	return c
}

// TestGoldenDecisions replays the hand-written table in testdata and requires
// at least 200 rows (acceptance: golden table of 200 decisions).
func TestGoldenDecisions(t *testing.T) {
	e := loadEngine(t)
	f, err := os.Open("testdata/golden_decisions.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for ln := 1; sc.Scan(); ln++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, " | ")
		if len(cols) != 8 {
			t.Fatalf("line %d: want 8 columns, got %d: %q", ln, len(cols), line)
		}
		n++
		kind, who, target, method, path := cols[0], cols[1], cols[2], cols[3], cols[4]
		wantEffect, wantCode, wantRule := cols[5], expand(cols[6]), expand(cols[7])
		a := contract.Action{Kind: contract.ActionKind(expand(kind))}
		switch a.Kind {
		case contract.ActionHTTP:
			a.Service, a.Method, a.Path = expand(target), expand(method), expand(path)
		default:
			a.Lease = expand(target)
		}
		got := e.Compiled().Decide(callerFor(who), a) // pure: rate limits are tested separately
		if string(got.Effect) != wantEffect || string(got.Code) != wantCode || got.RuleID != wantRule {
			t.Errorf("line %d %q:\n  got  effect=%s code=%s rule=%q\n  want effect=%s code=%s rule=%q",
				ln, line, got.Effect, got.Code, got.RuleID, wantEffect, wantCode, wantRule)
		}
	}
	if n < 200 {
		t.Fatalf("golden table has %d decisions, want >= 200", n)
	}
	t.Logf("%d golden decisions", n)
}

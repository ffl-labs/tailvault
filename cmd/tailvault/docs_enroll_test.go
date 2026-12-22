// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

// Docs for one-step enrollment: the operator needs at most one one-time tailnet step plus one
// approval per agent, the agent instructions say what the CLI says and never push an agent into YAML, ACL or
// auth-key steps, and the old four-step flow is labelled legacy.

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/hostnode"
)

// plain drops markdown code ticks and collapses white space, so a doc may format a message but not reword it.
func plain(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "`", "")), " ")
}

// section returns the text from heading `from` up to the next heading line that starts with `until`.
func section(t *testing.T, doc, from, until string) string {
	t.Helper()
	i := strings.Index(doc, from)
	if i < 0 {
		t.Fatalf("no %q", from)
	}
	rest := doc[i+len(from):]
	j := strings.Index(rest, "\n"+until)
	if j < 0 {
		return doc[i:]
	}
	return doc[i : i+len(from)+j]
}

// Every message an agent can be told appears in agent-enrollment.md exactly as the CLI prints it.
func TestAgentEnrollmentDocQuotesTheCLIMessages(t *testing.T) {
	doc := plain(readRepo(t, "docs/guide/agent-enrollment.md"))
	want := map[string]string{}
	for _, c := range contract.EnrollMessageKeys() { // every fixed message, so a new situation cannot be missed
		want[string(c.Code)+"/"+string(c.Sit)] = contract.EnrollProblem(c.Code, c.Sit, contract.EnrollVars{}).Detail
	}
	if len(want) < 8 {
		t.Fatalf("only %d fixed messages enumerated", len(want))
	}
	for code, m := range cli.EnrollFallbackMessages() {
		want["cli/"+string(code)] = m
	}
	want["local/unreachable"] = "Tell the operator in one sentence and stop. Do not change network or tailnet settings."
	want["local/no-tailscaled"] = hostnode.ErrNoTailscaled.Error()
	for name, msg := range want {
		if !strings.Contains(doc, plain(msg)) {
			t.Errorf("docs/guide/agent-enrollment.md does not quote the CLI message for %s:\n%s", name, msg)
		}
	}
	// Every code with a CLI exit number in the table has that number right.
	for _, row := range regexp.MustCompile("(?m)^\\| `([a-z_]+)` \\((\\d+)\\) \\|").FindAllStringSubmatch(readRepo(t, "docs/guide/agent-enrollment.md"), -1) {
		var found bool
		for _, c := range contract.ErrorCodes() {
			if string(c) == row[1] {
				found = true
				if got := strconv.Itoa(c.ExitCode()); got != row[2] {
					t.Errorf("docs say %s exits %s, the contract says %s", row[1], row[2], got)
				}
			}
		}
		if !found {
			t.Errorf("docs name unknown error code %s", row[1])
		}
	}
}

// What an agent reads must never tell it to do the forbidden things; they may appear only as things not to do.
var forbidden = regexp.MustCompile(`(?i)policy yaml|yaml|tailnet policy|\bacl\b|auth ?key|tskey|tailscale (up|set|logout|login)|advertise-tags|retag|start tailscaled|socks`)
var negation = regexp.MustCompile(`(?i)\b(never|do not|don't|must not|not|no|without|stop|refus|nothing)\b`)

func lintAgentText(t *testing.T, where, text string) {
	t.Helper()
	for _, sentence := range regexp.MustCompile(`[.!?\n]+\s`).Split(plain(text), -1) {
		if forbidden.MatchString(sentence) && !negation.MatchString(sentence) {
			t.Errorf("%s tells an agent about a forbidden step without forbidding it:\n  %s", where, sentence)
		}
	}
}

func TestAgentInstructionsNeverInventYAMLACLOrAuthKeySteps(t *testing.T) {
	doc := readRepo(t, "docs/guide/agent-enrollment.md")
	i := strings.Index(doc, "```text")
	j := strings.Index(doc[i+7:], "```")
	if i < 0 || j < 0 {
		t.Fatal("agent-enrollment.md has no ```text snippet")
	}
	snippet := doc[i+7 : i+7+j]
	for _, want := range []string{"tailvault enroll <vault-url>", "--same-as <profile>", "Please approve request <id>", "word for word", "Never write policy YAML", "auth key", "tailscale up"} {
		if !strings.Contains(snippet, want) {
			t.Errorf("the agent snippet lacks %q", want)
		}
	}
	lintAgentText(t, "agent snippet", snippet)

	// The one-step part of /llms.txt section 0 is the same instruction.
	s0 := between(t, api.LLMSTxt(), "## 0. ", "\n## 1. ")
	oneStep := s0[:strings.Index(s0, "LEGACY")]
	for _, para := range strings.Split(oneStep, "\n\n") {
		if strings.HasPrefix(strings.TrimSpace(para), "HARD RULE") {
			continue // the rule that states the prohibitions
		}
		lintAgentText(t, "llms.txt section 0 (one-step part)", para)
	}
	// Every message the CLI/server can print has the same property (they are what the agent relays).
	for code, m := range cli.EnrollFallbackMessages() {
		lintAgentText(t, "CLI message for "+string(code), m)
	}
	for _, c := range contract.EnrollMessageKeys() {
		lintAgentText(t, "fixed message for "+string(c.Code)+"/"+string(c.Sit), contract.EnrollProblem(c.Code, c.Sit, contract.EnrollVars{}).Detail)
	}
}

// Operator docs: one one-time step, then exactly one operator action per agent. The old flow is labelled legacy.
func TestOperatorDocShowsOneSetupAndOneApprovalPerAgent(t *testing.T) {
	op := readRepo(t, "docs/guide/operator.md")
	sec := section(t, op, "## 2. Onboard an agent host", "## 3. ")

	// One-time setup: exactly one block to paste, and it is what the generator prints.
	setup := section(t, sec, "### One-time setup", "### Per agent")
	if n := strings.Count(setup, "```hujson"); n != 1 {
		t.Fatalf("one-time setup has %d blocks to paste, want exactly 1", n)
	}
	block := between(t, setup, "```hujson\n", "\n```")
	var out, errb bytes.Buffer
	if code := Main([]string{"policy", "generate", "--enrollment"}, &out, &errb); code != 0 {
		t.Fatalf("policy generate --enrollment: %d %s", code, errb.String())
	}
	// Compare without white space, commas and // comments: the generator adds comments and trailing commas.
	norm := func(s string) string {
		s = regexp.MustCompile(`(?m)//.*$`).ReplaceAllString(s, "")
		return regexp.MustCompile(`[\s,]+`).ReplaceAllString(s, "")
	}
	generated := norm(out.String())
	for _, line := range strings.Split(strings.TrimPrefix(block, "```hujson\n"), "\n") {
		l := norm(line)
		if l == "" || l == "]" {
			continue
		}
		if !strings.Contains(generated, l) {
			t.Errorf("operator.md's setup block has a line the generator does not print (%q); the doc must show what `policy generate --enrollment` emits", l)
		}
	}
	if !strings.Contains(setup, "tailvault policy generate --enrollment") {
		t.Error("the setup step does not name the generator")
	}

	// Per agent: two rows, only one of them the operator's.
	per := section(t, sec, "### Per agent", "### Legacy")
	var rows []string
	for _, l := range strings.Split(per, "\n") {
		if regexp.MustCompile(`^\| \d+ \|`).MatchString(l) {
			rows = append(rows, l)
		}
	}
	if len(rows) != 2 {
		t.Fatalf("per-agent flow has %d steps, want 2 (tell the agent the URL; approve):\n%s", len(rows), per)
	}
	var operatorActions int
	for _, r := range rows {
		if strings.Contains(r, "(the only operator action)") {
			operatorActions++
		}
	}
	if operatorActions != 1 || !strings.Contains(rows[0], "vault URL") || !strings.Contains(rows[1], "Approve with passkey") {
		t.Errorf("per-agent steps are not 'tell the URL' + 'approve with passkey': %v", rows)
	}
	for _, bad := range []string{"auth key", "tagOwners", "advertise-tags", "policy.yaml"} {
		if strings.Contains(per, bad) && !strings.Contains(per, "never") && !strings.Contains(per, "no ") {
			t.Errorf("the per-agent section mentions %q", bad)
		}
	}

	// The old four steps sit under a Legacy heading, in every document that teaches them.
	legacy := section(t, sec, "### Legacy", "## 3. ")
	for _, want := range []string{"**Legacy.**", "**Tag the host.**", "**Grant it.**", "**Define the profile**", "**Enroll** on the agent host", "**Approve** in the UI"} {
		if !strings.Contains(legacy, want) {
			t.Errorf("operator.md legacy section lacks %q", want)
		}
	}
	if strings.Contains(setup+per, "**Tag the host.**") {
		t.Error("the old manual steps leaked above the Legacy heading")
	}
	qs := readRepo(t, "docs/guide/agent-quickstart.md")
	if i, j := strings.Index(qs, "### Legacy: manual node setup"), strings.Index(qs, "**Why a separate node.**"); i < 0 || j < i {
		t.Error("agent-quickstart.md: the manual node setup is not under a Legacy heading")
	}
	if i, j := strings.Index(qs, "### One-step enrollment"), strings.Index(qs, "### Legacy: manual node setup"); i < 0 || j < i {
		t.Error("agent-quickstart.md: one-step enrollment must come before the legacy flow")
	}
	ll := api.LLMSTxt()
	if i, j := strings.Index(ll, "LEGACY"), strings.Index(ll, "--socks5-server=localhost:"); i < 0 || j < i {
		t.Error("llms.txt: the SOCKS5 node setup is not under the LEGACY label")
	}
	if i, j := strings.Index(ll, "tailvault enroll <vault-url> --same-as"), strings.Index(ll, "LEGACY"); i < 0 || j < i {
		t.Error("llms.txt: the one-step command must come before the legacy block")
	}
}

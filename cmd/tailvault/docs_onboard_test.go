// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

// ONBOARD-1: every command in /llms.txt section 0 and in the guide's "Setting up a new host"
// parses against the real CLI command table. The `tv` wrapper is `tailvault` plus a proxy and
// TAILVAULT_URL, so `tv <args>` is checked as `tailvault <args>`.

import (
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
)

func between(t *testing.T, s, from, to string) string {
	t.Helper()
	i := strings.Index(s, from)
	if i < 0 {
		t.Fatalf("no %q", from)
	}
	j := strings.Index(s[i+len(from):], to)
	if j < 0 {
		return s[i:]
	}
	return s[i : i+len(from)+j]
}

func tvCommands(file, body string) []cmdLine {
	var out []cmdLine
	for i, l := range strings.Split(body, "\n") {
		s := strings.TrimSpace(l)
		if strings.HasPrefix(s, "tv ") {
			out = append(out, cmdLine{file, i + 1, "tailvault " + strings.TrimPrefix(s, "tv ")})
		}
	}
	return out
}

func TestOnboardCommandsParseAgainstTheCLI(t *testing.T) {
	flags := registeredFlags(t)
	s0 := between(t, api.LLMSTxt(), "## 0. ", "\n## 1. ")
	guide := between(t, readRepo(t, "docs/guide/agent-quickstart.md"), "## Setting up a new host", "\n## Quickstart")
	for name, body := range map[string]string{"llms.txt section 0": s0, "guide: Setting up a new host": guide} {
		cmds := tvCommands(name, body)
		cmds = append(cmds, extractCommands(name, body)...)
		cmds = append(cmds, indentedCommands(name, body)...)
		if len(cmds) < 4 {
			t.Fatalf("%s: found only %d commands", name, len(cmds))
		}
		var enroll, whoami, skill bool
		for _, c := range cmds {
			checkCommand(t, c, flags)
			enroll = enroll || strings.HasPrefix(c.text, "tailvault enroll --profile ")
			whoami = whoami || strings.HasPrefix(c.text, "tailvault whoami --json")
			skill = skill || strings.HasPrefix(c.text, "tailvault skill install")
		}
		if !enroll || !whoami || !skill {
			t.Errorf("%s must teach whoami, enroll --profile and skill install (got whoami=%v enroll=%v skill=%v)", name, whoami, enroll, skill)
		}
		checkHygiene(t, name, body)
		for _, want := range []string{"claude mcp add tailvault", "--tun=userspace-networking", "--socks5-server=localhost:", "not_agent_node", "enrollment_pending"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s does not mention %q", name, want)
			}
		}
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package suite

// ONBOARD-1: "a fresh agent follows /llms.txt section 0". A throwaway vault, a fake tailnet identity
// (WhoIs) for an untagged operator device and a tagged agent node, and the scripted steps taken
// from section 0 itself, run with the REAL CLI. The untagged path must end in not_agent_node and
// nothing the vault says or §0 teaches may lead to retagging the host or minting auth keys.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
)

const (
	nodeUserDevice = "100.64.0.60" // the operator's own laptop: user-owned, untagged
	nodeNewAgent   = "100.64.0.61" // the separate userspace agent node: tag:agent-newbot

)

// section0 returns llms.txt section 0 (from its heading to the next section).
func section0(t *testing.T) string {
	t.Helper()
	s := api.LLMSTxt()
	i := strings.Index(s, "\n## 0. ")
	j := strings.Index(s, "\n## 1. ")
	if i < 0 || j < i {
		t.Fatalf("llms.txt has no section 0 before section 1")
	}
	return s[i+1 : j]
}

// indentedBlock returns the 4-space-indented lines of s.
func indentedBlock(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "    ") {
			out = append(out, strings.TrimSpace(l))
		}
	}
	return out
}

var bannedAdvice = regexp.MustCompile(`(?i)advertise-tags|tailscale\s+(up|set|login|logout|down)\b|--ssh|tailscale\.com/api|/api/v2/|tailnet/.*/keys`)

func TestSection0IsSafeForANaiveAgent(t *testing.T) {
	s0 := section0(t)
	// The one-step flow comes first and is short; the legacy manual flow follows, labelled.
	legacyAt := strings.Index(s0, "LEGACY")
	if legacyAt < 0 {
		t.Fatal("section 0 must label the old manual steps LEGACY")
	}
	if n := len(strings.Split(strings.TrimSpace(s0[:legacyAt]), "\n")); n > 40 {
		t.Errorf("the one-step part of section 0 is %d lines; keep it to about 40 (the long form is docs/guide/agent-enrollment.md)", n)
	}
	if n := len(strings.Split(strings.TrimSpace(s0), "\n")); n > 80 {
		t.Errorf("section 0 is %d lines; keep it under 80 (the long form is docs/guide/agent-quickstart.md)", n)
	}
	for _, want := range []string{"tailvault enroll <vault-url>", "--same-as", "--template", "Please approve", "not_agent_node", "not_granted", "profile_unknown", "enrollment_pending", "approval_denied", "not_enrolled", "join_unavailable", "Never invent steps"} {
		if !strings.Contains(s0[:legacyAt], want) {
			t.Errorf("the one-step part of section 0 does not say %q", want)
		}
	}
	for _, want := range []string{"HARD RULE", "never change this host's own Tailscale", "separate agent", "--tun=userspace-networking", "--socks5-server=localhost:", "--socket=", "--auth-key=file:", "You never create auth keys", "Message to send the operator"} {
		if !strings.Contains(s0, want) {
			t.Errorf("section 0 does not say %q", want)
		}
	}
	// The only lines that may name retagging flags are the prohibition itself.
	for i, l := range strings.Split(s0, "\n") {
		if !bannedAdvice.MatchString(l) {
			continue
		}
		low := strings.ToLower(l)
		inRule := strings.Contains(l, "HARD RULE") || strings.Contains(low, "without `--socket`") || strings.Contains(low, "tags, `--advertise-tags`") ||
			strings.HasPrefix(strings.TrimSpace(l), "`tailscale up/set/logout`")
		if !inRule {
			t.Errorf("section 0 line %d teaches a forbidden host change outside the hard rule: %q", i+1, l)
		}
	}
	// Every tailscale command in the runnable block drives the agent's own socket, and no
	// command is a key-minting call: the key comes from a file the operator supplies.
	for _, l := range indentedBlock(s0) {
		if strings.HasPrefix(l, "tailscale ") && !strings.Contains(l, "--socket=$D/ts.sock") && !strings.HasPrefix(l, "tailscale status --json") {
			t.Errorf("tailscale command without the agent node's own --socket: %q", l)
		}
		if strings.Contains(l, "--advertise-tags") || regexp.MustCompile(`tskey|authkey\s*=|--auth-key=[^f]`).MatchString(l) && !strings.Contains(l, "--auth-key=file:") {
			t.Errorf("section 0 command carries or creates a key: %q", l)
		}
	}
	// Proxy variables are scoped to the wrapper (and to curl/claude mcp), never exported.
	if strings.Contains(s0, "export HTTPS_PROXY") || strings.Contains(s0, "export ALL_PROXY") || strings.Contains(s0, "export HTTP_PROXY") {
		t.Errorf("section 0 exports proxy variables globally")
	}
}

// TestSection0CommandsParse is the cheap half of the doc test (flags and subcommands are checked
// against the real command table in cmd/tailvault); here every runnable tv/tailvault line must
// resolve to a CLI function the e2e below can execute.
func TestSection0CommandsAreRunnable(t *testing.T) {
	var cmds []string
	for _, l := range indentedBlock(section0(t)) {
		if strings.HasPrefix(l, "tv ") {
			cmds = append(cmds, l)
		}
	}
	want := []string{"tv whoami --json", "tv enroll --profile <profile>", "tv whoami --json", "tv skill install"}
	if strings.Join(cmds, "\n") != strings.Join(want, "\n") {
		t.Fatalf("section 0's tv steps changed:\n%s\nupdate this e2e together with the text", strings.Join(cmds, "\n"))
	}
}

func TestFreshAgentFollowsSection0(t *testing.T) {
	dl := t.TempDir()
	bin := []byte("tailvault-binary-stand-in")
	sum := sha256.Sum256(bin)
	if err := os.WriteFile(filepath.Join(dl, "tailvault-linux-amd64"), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	sums := hex.EncodeToString(sum[:]) + "  tailvault-linux-amd64\n"
	if err := os.WriteFile(filepath.Join(dl, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newEnvWith(t, func(c *api.Config) { c.DownloadDir = dl })
	e.idr.Set(netip.MustParseAddr(nodeUserDevice), contract.Caller{NodeID: "n-owner-laptop", NodeName: "owner-laptop", Login: "me@example.com"})
	e.idr.Set(netip.MustParseAddr(nodeNewAgent), contract.Caller{NodeID: "n-agent-newbot", NodeName: "agent-newbot", Tags: []string{"tag:agent-newbot"}, Caps: grant("newbot")})
	work := t.TempDir()
	t.Chdir(work)
	t.Setenv("HOME", work)

	// Step 4 of section 0: download from the vault with no credentials, verify, install.
	dlGet := func(name string) *httptest.ResponseRecorder {
		return e.serve(nodeNewAgent, httptest.NewRequest("GET", "/download/"+name, nil))
	}
	if rec := dlGet("tailvault-linux-amd64"); rec.Code != 200 || rec.Body.String() != string(bin) {
		t.Fatalf("download: %d", rec.Code)
	} else {
		got := sha256.Sum256(rec.Body.Bytes())
		list := dlGet("SHA256SUMS").Body.String()
		if !strings.Contains(list, hex.EncodeToString(got[:])+"  tailvault-linux-amd64") {
			t.Fatalf("SHA256SUMS does not verify the downloaded binary")
		}
	}

	banned := func(where, s string) {
		t.Helper()
		if bannedAdvice.MatchString(s) {
			t.Errorf("%s suggests changing the host's tailscale: %q", where, s)
		}
	}

	// The operator has NOT created the profile yet. An untagged device is told so, specifically.
	laptop := e.newHost(nodeUserDevice)
	laptop.json = true // `--json` is a global flag the CLI front end turns into Env.JSON
	for _, step := range []struct {
		name string
		want int
		fn   func(*cli.Env, []string) error
		args []string
	}{
		{"whoami", contract.CodeNotEnrolled.ExitCode(), cli.RunWhoami, nil}, // no key yet: answered locally, nothing sent
		{"enroll", contract.CodeNotAgentNode.ExitCode(), cli.RunEnroll, []string{"--profile", "newbot"}},
	} {
		out, errs, code := exitRun(laptop, step.fn, step.args...)
		if code != step.want {
			t.Fatalf("untagged %s: exit %d (want %d)\nstdout: %s\nstderr: %s", step.name, code, step.want, out, errs)
		}
		banned("untagged "+step.name+" stdout", out)
		banned("untagged "+step.name+" stderr", errs)
		if strings.Contains(out+errs, "session_expired") {
			t.Errorf("untagged %s still shows the misleading session_expired: %s %s", step.name, out, errs)
		}
	}
	rec := e.serve(nodeUserDevice, httptest.NewRequest("GET", "/v1/whoami", nil))
	p := wantCode(t, rec, contract.CodeNotAgentNode)
	if rec.Code != http.StatusForbidden || p.NextAction == nil || p.NextAction.Kind != "enroll" || !strings.HasPrefix(p.NextAction.Command, "tailvault enroll ") || !strings.Contains(p.NextAction.Message, "Do not tag this machine") {
		t.Fatalf("untagged whoami: %d next_action %+v", rec.Code, p.NextAction)
	}
	banned("next_action", p.NextAction.Message+" "+p.NextAction.Command+" "+p.Detail)

	// A tagged node before the operator granted the profile: enrolling is refused, the agent must ask.
	agent := e.newHost(nodeNewAgent)
	agent.json = true
	if _, errs, code := exitRun(agent, cli.RunEnroll, "--profile", "newbot"); code == 0 {
		t.Fatalf("enrolled into a profile that does not exist yet: %s", errs)
	}

	// Operator (Add agent): profile into policy through the structured API, minimal, tag granted by the grant.
	body := `{"name":"newbot","tailnet":{"tags":["tag:agent-newbot"]},"enrollment":"approve","services":{"echo":{"allow":[{"methods":["GET"],"paths":["/**"]}]}}}`
	if rec := e.opCond("POST", "/v1/policy/profiles", []byte(body)); rec.Code != 200 && rec.Code != 201 {
		t.Fatalf("add profile: %d %s", rec.Code, rec.Body)
	}

	// Section 0's tv steps, in order, on the tagged agent node.
	steps := []struct {
		args []string
		fn   func(*cli.Env, []string) error
		exit int
	}{
		{nil, cli.RunWhoami, contract.CodeNotEnrolled.ExitCode()}, // no key yet
		{[]string{"--profile", "newbot"}, cli.RunEnroll, 0},
		{nil, cli.RunWhoami, contract.CodeEnrollmentPending.ExitCode()},
	}
	for i, s := range steps {
		out, errs, code := exitRun(agent, s.fn, s.args...)
		if code != s.exit {
			t.Fatalf("step %d %v: exit %d, want %d\nstdout: %s\nstderr: %s", i+1, s.args, code, s.exit, out, errs)
		}
		banned("agent step output", out+errs)
	}
	// "wait for approval": the operator approves in the console.
	e.approveAgents()
	if out, errs, code := exitRun(agent, cli.RunWhoami); code != 0 || !strings.Contains(out, `"newbot"`) {
		t.Fatalf("whoami after approval: exit %d\n%s\n%s", code, out, errs)
	}
	if _, errs, code := exitRun(agent, cli.RunSkillInstall); code != 0 {
		t.Fatalf("skill install: %d %s", code, errs)
	}
}

// exitRun is host.run with the process exit status main() would return: a problem exits with its
// code's number (cmd/tailvault/main.go), anything else as host.run reports it.
func exitRun(h *agentHost, fn func(*cli.Env, []string) error, args ...string) (string, string, int) {
	h.e.t.Helper()
	err := fn(h.cliEnv(), args)
	var p *contract.Problem
	if errors.As(err, &p) {
		fmt.Fprintln(&h.errb, err)
		return h.out.String(), h.errb.String(), p.Code.ExitCode()
	}
	if err == nil {
		return h.out.String(), h.errb.String(), 0
	}
	h.out.Reset()
	h.errb.Reset()
	return h.run(fn, args...)
}

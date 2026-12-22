// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package suite

// DOCS-2: every runnable example command in /llms.txt and the agent quickstart is
// executed with the REAL agent CLI against a throwaway in-process vault (real store,
// policy, approvals, broker). A documented command that no longer parses, names a flag
// the command does not have, or fails for a reason other than "waiting for approval" or
// "already exists" breaks this test. Commands that need infrastructure the harness does
// not have are listed in docSkip with the reason; nothing is skipped silently.

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
)

const docPolicy = `
version: 1
profiles:
  builder:
    tailnet: { tags: [tag:agent-test] }
    enrollment: approve
    services:
      github: { allow: [{ methods: [GET, POST], paths: ["/**"] }], rate: 100000/h }
    leases:
      pg-analytics: { mode: static, secret: smtp/pass, ttl: 30m, approve: true }
    secrets:
      create: { paths: ["agents/**", "apps/**"], activate: auto }
      rotate: { paths: ["agents/**", "apps/**", "github/pat-acme"], activate: auto }
      use:
        paths: ["agents/**"]
        operator_paths: ["shared/prod/dns/*", "shared/prod/tailscale/*", "apps/myapp/*"]
        approve_operator_paths: ["shared/prod/cloudflare/CF_API_TOKEN"]
      kinds: [api_key, password, generic]
      rate: 1000/h
      max_secrets: 100
services:
  github:
    upstream: http://api.test
    internal: true
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: api/key
`

// docSkip lists documented commands the harness cannot run, by first words.
var docSkip = map[string]string{
	"enroll":  "needs an operator approval round trip and a real tailnet URL; covered by TestEnrollment in this suite",
	"mcp":     "stdio bridge that never returns; covered by internal/cli tests",
	"access":  "the example uses --wait, which blocks until an operator decides; covered by TestAccessRequestE2E* in this suite",
	"approve": "run by runOperatorExamples below (needs the operator cookie, not the agent identity)",
	"policy":  "run by runOperatorExamples below (needs the operator cookie, not the agent identity)",
	"audit":   "run by runOperatorExamples below (needs the operator cookie, not the agent identity)",
	"backup":  "needs a keyd and a snapshot target; covered by cmd/tailvault backup tests",
	"restore": "needs a keyd and a snapshot target; covered by cmd/tailvault backup tests",
	"server":  "starts the server",
	"keyd":    "starts the key daemon",
	"version": "",
}

// docCommands returns the runnable `tailvault ...` lines of a document: indented
// (4+ spaces) or fenced lines, with backslash continuations joined. Inline prose
// fragments are checked by the drift test in cmd/tailvault instead.
func docCommands(body string) []string {
	var out []string
	lines := strings.Split(body, "\n")
	fence := false
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			fence = !fence
			continue
		}
		if !fence && !strings.HasPrefix(l, "    ") {
			continue
		}
		s := strings.TrimSpace(l)
		for strings.HasSuffix(s, "\\") && i+1 < len(lines) {
			i++
			s = strings.TrimSuffix(s, "\\") + " " + strings.TrimSpace(lines[i])
		}
		s = strings.TrimPrefix(s, "$ ")
		if idx := strings.LastIndex(s, "| tailvault "); idx >= 0 {
			s = "STDIN " + s[idx+2:]
		}
		if strings.HasPrefix(s, "tailvault ") || strings.HasPrefix(s, "STDIN tailvault ") {
			out = append(out, s)
		}
	}
	return out
}

var placeholderTok = regexp.MustCompile(`<[^<>]*>`)

// docFields splits a command like a shell would for the cases docs use: single and
// double quotes, a trailing `# comment`.
func docFields(s string) []string {
	var out []string
	var cur strings.Builder
	var q rune
	has := false
	flush := func() {
		if has {
			out = append(out, cur.String())
		}
		cur.Reset()
		has = false
	}
	for _, r := range s {
		switch {
		case q != 0:
			if r == q {
				q = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			q, has = r, true
		case r == ' ' || r == '\t':
			if has && cur.String() == "#" {
				cur.Reset()
				has = false
				return out
			}
			flush()
		default:
			cur.WriteRune(r)
			has = true
		}
	}
	flush()
	if n := len(out); n > 0 && out[n-1] == "#" {
		out = out[:n-1]
	}
	// drop a trailing comment started mid-line: ... # text
	for i, f := range out {
		if f == "#" {
			return out[:i]
		}
	}
	return out
}

func TestDocExamplesRunAgainstThrowawayVault(t *testing.T) {
	canaries := map[string]string{
		"shared/prod/dns/CF_API_TOKEN":        "tvcanary-doc-cf-6a1f",
		"shared/prod/tailscale/TS_AUTHKEY":    "tvcanary-doc-ts-92be",
		"shared/prod/cloudflare/CF_API_TOKEN": "tvcanary-doc-cfa-3c40",
		"apps/myapp/db-password":              "tvcanary-doc-db-0e77",
		"github/pat-acme":                     "tvcanary-doc-gh-b5d2",
	}
	docs := map[string]string{
		"internal/api/llms.txt":          api.LLMSTxt(),
		"docs/guide/agent-quickstart.md": mustRead(t, "../../docs/guide/agent-quickstart.md"),
	}
	for name, body := range docs {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			if rec := e.putPolicy([]byte(docPolicy)); rec.Code != 200 {
				t.Fatalf("apply policy: %d %s", rec.Code, rec.Body)
			}
			for path, v := range canaries {
				if rec := e.op("POST", "/v1/secrets", mustJSON(map[string]any{"path": path, "kind": "api_key", "value": v})); rec.Code != 201 {
					t.Fatalf("seed %s: %d %s", path, rec.Code, rec.Body)
				}
			}
			host := e.newHost(nodeBuilder)
			if _, errs, code := host.run(cli.RunEnroll, "--profile", "builder", "--name", "doc"); code != 0 {
				t.Fatalf("enroll: %s", errs)
			}
			e.approveAgents()

			work := t.TempDir()
			t.Chdir(work)
			t.Setenv("HOME", work)
			for _, f := range []string{"new-token", "gateway.map", "secrets.map", "names.map"} {
				content := "tvdoc-file-value\n"
				if strings.HasSuffix(f, ".map") {
					content = "# names and paths only\nTS_AUTHKEY=shared/prod/tailscale/TS_AUTHKEY\nCF_API_TOKEN=shared/prod/dns/CF_API_TOKEN\n"
				}
				if err := os.WriteFile(filepath.Join(work, f), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			funcs := map[string]func(*cli.Env, []string) error{
				"whoami": cli.RunWhoami, "services": cli.RunServices, "curl": cli.RunCurl, "run": cli.RunRun,
				"secret create": cli.RunSecretCreate, "secret rotate": cli.RunSecretRotate,
				"secret list": cli.RunSecretList, "secret ls": cli.RunSecretList,
				"lease": cli.RunLease, "lease list": cli.RunLeaseList, "lease revoke": cli.RunLeaseRevoke,
				"skill install": cli.RunSkillInstall,
			}
			seen := map[string]bool{}
			ran := 0
			for _, line := range docCommands(body) {
				if seen[line] {
					continue
				}
				seen[line] = true
				stdin := ""
				if strings.HasPrefix(line, "STDIN ") {
					line = strings.TrimPrefix(line, "STDIN ")
					stdin = "tvdoc-stdin-value\n"
				}
				if placeholderTok.MatchString(line) && !strings.Contains(line, "<this-host>") {
					line = placeholderTok.ReplaceAllString(line, "X")
				}
				f := docFields(line)
				if len(f) < 2 || f[0] != "tailvault" {
					continue
				}
				args := f[1:]
				if args[0] == "import" {
					runImportExample(t, e, name, line, args[1:], work, canaries)
					ran++
					continue
				}
				if reason, skip := docSkip[args[0]]; skip {
					t.Logf("skip %q: %s", line, reason)
					continue
				}
				var fn func(*cli.Env, []string) error
				n := 1
				if len(args) > 1 && !strings.HasPrefix(args[1], "-") {
					fn = funcs[args[0]+" "+args[1]]
					n = 2
				}
				if fn == nil {
					fn = funcs[args[0]]
					n = 1
				}
				if fn == nil {
					t.Errorf("%s: no runner for documented command %q (add it to docSkip with a reason or to funcs)", name, line)
					continue
				}
				rest := append([]string{}, args[n:]...)
				host.json = false
				var cleaned []string
				for _, a := range rest {
					if a == "--json" {
						host.json = true
						continue
					}
					cleaned = append(cleaned, a)
				}
				rest = cleaned
				if args[0] == "run" {
					for i, a := range rest {
						if a == "--" {
							rest = append(rest[:i:i], "--", "sh", "-c", "true")
							break
						}
					}
				}
				if slicesContains(rest, "--wait") && !slicesContains(rest, "--wait-timeout") {
					rest = append(rest, "--wait-timeout", "30ms")
				}
				host.e.t.Helper()
				cliEnv := host.cliEnv()
				cliEnv.Stdin = strings.NewReader(stdin)
				err := fn(cliEnv, rest)
				code := 0
				if err != nil {
					code = exitOf(err)
				}
				out := host.out.String() + host.errb.String()
				for p, v := range canaries {
					if strings.Contains(out, v) {
						t.Errorf("%q printed the value of %s", line, p)
					}
				}
				ok := code == 0 || code == 19 || code == 29 || (code == 26 && strings.Contains(line, "lse_123"))
				if !ok {
					t.Errorf("%s: documented command %q exited %d: %v\n%s", name, line, code, err, out)
				}
				t.Logf("exit %d: %s", code, line)
				ran++
			}
			runOperatorExamples(t, e, work)
			if ran < 10 {
				t.Errorf("%s: only %d example commands ran; did the extractor break?", name, ran)
			}
			t.Logf("%s: ran %d documented commands", name, ran)
		})
	}
}

func slicesContains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// exitOf is the process exit status the real binary would report for err.
func exitOf(err error) int {
	var xe *cli.ExitError
	if errors.As(err, &xe) {
		return xe.Code
	}
	return contract.AsProblem(err).Code.ExitCode()
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

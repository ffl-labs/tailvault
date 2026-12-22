// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/policy"
)

func readRepo(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Agent keys are node-bound, so the CI template must enrol in the job and
// must not read any Tailvault credential from GitHub secrets.
func TestGitHubActionsTemplateEnrolsInJobWithoutStoredKey(t *testing.T) {
	for _, f := range []string{"integrations/github-actions/secrets-via-tailvault.yml", "integrations/github-actions/README.md"} {
		s := readRepo(t, f)
		if m := regexp.MustCompile(`secrets\.TAILVAULT\w*`).FindString(s); m != "" {
			t.Errorf("%s reads a Tailvault credential from GitHub secrets: %s", f, m)
		}
	}
	wf := readRepo(t, "integrations/github-actions/secrets-via-tailvault.yml")
	for _, bad := range []string{"TAILVAULT_AGENT_KEY", "TAILVAULT_CONFIG_JSON", "agent.key", "config.json"} {
		if strings.Contains(wf, bad) {
			t.Errorf("workflow must not mention %s", bad)
		}
	}
	enroll := strings.Index(wf, "enroll --profile")
	run := strings.Index(wf, "run\n          --secrets-from")
	if enroll < 0 || run < 0 || enroll > run {
		t.Errorf("workflow must enrol (%d) before tailvault run --secrets-from (%d)", enroll, run)
	}
	for _, want := range []string{"tag:agent-ci", "tailscale/github-action", "--url"} {
		if !strings.Contains(wf, want) {
			t.Errorf("workflow lacks %q", want)
		}
	}
	// The enroll line must stay the legacy auto form: any of these flags (or a positional URL)
	// switches the CLI to the one-request flow, which needs a human approval on every run.
	for _, line := range strings.Split(wf, "\n") {
		if !strings.Contains(line, "tailvault enroll") {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, bad := range []string{"--reason", "--template", "--same-as"} {
			if strings.Contains(line, bad) {
				t.Errorf("workflow enroll line must not use %s: %s", bad, line)
			}
		}
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "enroll" && i+1 < len(fields) && !strings.HasPrefix(fields[i+1], "-") {
				t.Errorf("workflow enroll line must not take a positional URL: %s", line)
			}
		}
		if !strings.Contains(line, "--profile") || !strings.Contains(line, "--url") {
			t.Errorf("workflow enroll line must be `enroll --profile P --url U`: %s", line)
		}
	}
	if strings.Contains(wf, "go install") || strings.Contains(wf, "setup-go") {
		t.Error("workflow must install from the vault's /download route, not build with Go")
	}
	if !strings.Contains(wf, "/download/tailvault-linux-amd64") {
		t.Error("workflow must download the binary from the vault's /download route")
	}
	rd := readRepo(t, "integrations/github-actions/README.md")
	for _, want := range []string{"tailvault.local/cap/agent", "enrollment: auto", "key_ttl", "tailnet:", "No Tailvault key goes into GitHub secrets"} {
		if !strings.Contains(rd, want) {
			t.Errorf("README lacks %q", want)
		}
	}
}

// Map files are ENV_NAME=path (the --secret flag is path=ENV_NAME).
func TestExampleMapsAreEnvNameEqualsPath(t *testing.T) {
	envName := regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	for _, f := range []string{"integrations/github-actions/example.map", "integrations/systemd/example.map"} {
		n := 0
		for _, line := range strings.Split(readRepo(t, f), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			n++
			name, path, ok := strings.Cut(line, "=")
			if !ok || !envName.MatchString(name) || !strings.Contains(path, "/") {
				t.Errorf("%s: %q is not ENV_NAME=path", f, line)
			}
		}
		if n == 0 {
			t.Errorf("%s has no entries", f)
		}
	}
}

// Policy fragments shown in the docs must be valid policy, so readers can paste them.
func TestDocPolicyFragmentsCompile(t *testing.T) {
	fence := regexp.MustCompile("(?s)```yaml\n(.*?)```")
	n := 0
	for _, f := range []string{"integrations/github-actions/README.md", "docs/integrations/running-agents.md", "docs/integrations/hermes-example.md"} {
		for _, m := range fence.FindAllStringSubmatch(readRepo(t, f), -1) {
			body := m[1]
			if !strings.Contains(body, "profiles:") {
				continue
			}
			n++
			// Placeholders stand for names the reader supplies.
			body = strings.NewReplacer("<CI_PROFILE>", "ci-example", "<PROFILE_NAME>", "example-profile", "<app>", "exampleapp").Replace(body)
			body = regexp.MustCompile(`<[A-Z_]+>`).ReplaceAllString(body, "example")
			doc := body
			if !strings.Contains(doc, "tailnet:") { // fragments omit the required tag pin
				doc = regexp.MustCompile(`(?m)^  ([a-z-]+):\n`).ReplaceAllString(doc, "  $1:\n    tailnet: { tags: [\"tag:agent-example\"] }\n")
			}
			if !strings.Contains(doc, "version:") {
				doc = "version: 1\n" + doc
			}
			if _, errs := policy.CompileDoc([]byte(doc)); len(errs) > 0 {
				t.Errorf("%s: policy fragment does not compile: %v\n%s", f, errs, doc)
			}
		}
	}
	if n < 3 {
		t.Errorf("expected at least 3 policy fragments, found %d", n)
	}
}

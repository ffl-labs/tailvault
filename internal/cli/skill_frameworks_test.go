// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/cli"
)

func golden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "skill", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSkillInstallDefaultOutputUnchanged(t *testing.T) {
	// The goldens were captured from the pre-framework implementation.
	r := newRig(t)
	dir := t.TempDir()
	if err := r.run(cli.RunSkillInstall, "--dir", dir, "--target", "both"); err != nil {
		t.Fatal(err)
	}
	skill, _ := os.ReadFile(filepath.Join(dir, ".claude", "skills", "tailvault", "SKILL.md"))
	if string(skill) != golden(t, "claude-code-default.golden") {
		t.Error("default SKILL.md differs from the pre-framework output")
	}
	md, _ := os.ReadFile(filepath.Join(dir, "CLAUDE.md"))
	if string(md) != golden(t, "agents-md-block.golden") {
		t.Error("CLAUDE.md block differs from the pre-framework output")
	}
	// Explicit --framework claude-code is the same as the default.
	dir2 := t.TempDir()
	if err := r.run(cli.RunSkillInstall, "--framework", "claude-code", "--dir", dir2); err != nil {
		t.Fatal(err)
	}
	skill2, _ := os.ReadFile(filepath.Join(dir2, ".claude", "skills", "tailvault", "SKILL.md"))
	if string(skill2) != string(skill) {
		t.Error("--framework claude-code differs from the default")
	}
}

func TestSkillInstallFrameworkGoldens(t *testing.T) {
	cases := []struct {
		name   string
		args   []string
		golden string
		want   []string // substrings that prove the right content
	}{
		{"mcp-generic", []string{"--framework", "mcp-generic"}, "mcp-generic.golden", []string{`"command": "tailvault"`, `"mcp"`}},
		{"github-actions", []string{"--framework", "github-actions"}, "github-actions.golden", []string{"enroll --profile", "--secrets-from", "--retry-for"}},
		{"systemd", []string{"--framework", "systemd"}, "systemd.golden", []string{"[Service]", "tailvault run --secrets-from", "<SERVICE_NAME>", "LoadCredential"}},
		{"codex-config", []string{"--framework", "codex", "--target", "config"}, "codex-config.golden", []string{"[mcp_servers.tailvault]"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			if err := r.run(cli.RunSkillInstall, c.args...); err != nil {
				t.Fatal(err)
			}
			got := r.stdout.String()
			if got != golden(t, c.golden) {
				t.Errorf("output differs from testdata/skill/%s", c.golden)
			}
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("missing %q", w)
				}
			}
		})
	}
}

func TestSkillInstallCodexWritesAgentsMDIdempotently(t *testing.T) {
	r := newRig(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "AGENTS.md")
	os.WriteFile(path, []byte("# Mine\n\nKeep.\n"), 0o644)
	for i := 0; i < 3; i++ {
		if err := r.run(cli.RunSkillInstall, "--framework", "codex", "--dir", dir); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(path)
	s := string(b)
	if !strings.HasPrefix(s, "# Mine\n\nKeep.\n") || strings.Count(s, "tailvault:begin") != 1 {
		t.Errorf("AGENTS.md not upserted cleanly:\n%s", s)
	}
	if !strings.Contains(s, "tailvault curl") {
		t.Error("AGENTS.md lacks the instructions")
	}
	if _, err := os.Stat(filepath.Join(dir, ".claude")); err == nil {
		t.Error("codex install wrote Claude files")
	}
}

func TestSkillInstallUnknownFramework(t *testing.T) {
	r := newRig(t)
	dir := t.TempDir()
	err := r.run(cli.RunSkillInstall, "--framework", "emacs", "--dir", dir)
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, w := range []string{`unknown framework "emacs"`, "claude-code", "codex", "mcp-generic", "github-actions", "systemd"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("error %q lacks %q", err, w)
		}
	}
	if m, _ := os.ReadDir(dir); len(m) != 0 {
		t.Error("unknown framework wrote files")
	}
}

func TestSkillInstallBadCombinations(t *testing.T) {
	for _, args := range [][]string{
		{"--framework", "systemd", "--target", "both"},
		{"--framework", "mcp-generic", "--global"},
		{"--framework", "codex", "--target", "skill"},
		{"--framework", "codex", "--target", "config", "--dir", "x"},
		{"--framework", "claude-code", "--target", "agents-md"},
	} {
		if err := newRig(t).run(cli.RunSkillInstall, args...); err == nil {
			t.Errorf("%v: expected a usage error", args)
		}
	}
}

func TestSkillInstallList(t *testing.T) {
	r := newRig(t)
	if err := r.run(cli.RunSkillInstall, "--list"); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"claude-code", "codex", "mcp-generic", "github-actions", "systemd"} {
		if !strings.Contains(r.stdout.String(), f) {
			t.Errorf("--list lacks %s", f)
		}
	}
	r.json = true
	if err := r.run(cli.RunSkillInstall, "--list"); err != nil {
		t.Fatal(err)
	}
	var fw []cli.Framework
	if err := json.Unmarshal(r.stdout.Bytes(), &fw); err != nil || len(fw) != 5 {
		t.Errorf("json list: %v %s", err, r.stdout.String())
	}
}

func TestSkillInstallPrintTouchesNoFile(t *testing.T) {
	r := newRig(t)
	dir := t.TempDir()
	if err := r.run(cli.RunSkillInstall, "--dir", dir, "--print", "--target", "both"); err != nil {
		t.Fatal(err)
	}
	if m, _ := os.ReadDir(dir); len(m) != 0 {
		t.Error("--print wrote files")
	}
	if !strings.Contains(r.stdout.String(), "name: tailvault") {
		t.Error("--print produced nothing")
	}
}

func TestSkillInstallAuto(t *testing.T) {
	r := newRig(t)
	dir := t.TempDir()
	if err := r.run(cli.RunSkillInstall, "--framework", "auto", "--dir", dir); err == nil {
		t.Error("auto with nothing to detect must fail")
	}
	os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte("x\n"), 0o644)
	if err := r.run(cli.RunSkillInstall, "--framework", "auto", "--dir", dir); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.stderr.String(), "detected framework codex") {
		t.Errorf("auto did not say what it chose: %q", r.stderr.String())
	}
}

// Placeholder rules (spec section 5 rule 3): only reserved example names may
// appear. leakPattern finds host-like or address-like values; templateLeaks
// drops the allowed ones.
var (
	leakPattern = regexp.MustCompile(`(?i)(\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|[a-z0-9-]+(\.[a-z0-9-]+)*\.ts\.net|/home/[a-z]|/Users/[A-Za-z]|ghp_[A-Za-z0-9]|AKIA[A-Z0-9]{8}|tskey-)`)
	allowedRe   = regexp.MustCompile(`(?i)^([a-z0-9-]+\.)*example\.ts\.net$|^100\.64\.0\.1$|^192\.0\.2\.\d{1,3}$|^198\.51\.100\.\d{1,3}$|^203\.0\.113\.\d{1,3}$`)
)

// templateLeaks returns the environment-specific values in b that are not
// reserved example names.
func templateLeaks(b []byte) []string {
	var out []string
	for _, m := range leakPattern.FindAll(b, -1) {
		if !allowedRe.Match(m) {
			out = append(out, string(m))
		}
	}
	return out
}

func TestTemplateLeakRules(t *testing.T) {
	for _, ok := range []string{"https://vault.example.ts.net:8443", "tailvault.example.ts.net", "100.64.0.1", "192.0.2.7", "198.51.100.9", "203.0.113.200", "/path/to/tailvault"} {
		if l := templateLeaks([]byte("x " + ok + " y")); len(l) != 0 {
			t.Errorf("%q must be allowed, got %v", ok, l)
		}
	}
	for _, bad := range []string{"https://vault.tail1234.ts.net", "vault.my-tailnet.ts.net:8443", "100.64.0.2", "10.0.0.5", "8.8.8.8", "/home/alice/.config", "/Users/Bob/x", "ghp_abcdef", "tskey-auth-xyz", "AKIAABCDEFGH1234"} {
		if l := templateLeaks([]byte("x " + bad + " y")); len(l) == 0 {
			t.Errorf("%q must be flagged", bad)
		}
	}
}

// Templates ship publicly: no host, address or home path, only placeholders.
func TestIntegrationTemplatesHaveNoEnvironmentValues(t *testing.T) {
	err := filepath.WalkDir("../../integrations", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := os.ReadFile(p)
		if l := templateLeaks(b); len(l) > 0 {
			t.Errorf("%s contains environment-specific values %q", p, l)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The checked-in snippets people copy by hand must equal what the CLI writes.
func TestIntegrationSnippetsMatchCLIOutput(t *testing.T) {
	for _, c := range []struct{ file, fw, target string }{
		{"claude-code/CLAUDE.md.snippet", "claude-code", "claude-md"},
		{"codex/AGENTS.md.snippet", "codex", "agents-md"},
	} {
		got, err := os.ReadFile(filepath.Join("../../integrations", c.file))
		if err != nil {
			t.Fatal(err)
		}
		r := newRig(t)
		if err := r.run(cli.RunSkillInstall, "--framework", c.fw, "--print", "--target", c.target); err != nil {
			t.Fatal(err)
		}
		if string(got) != r.stdout.String() {
			t.Errorf("integrations/%s differs from `skill install --print` output; regenerate it", c.file)
		}
	}
}

// `skill install --framework github-actions|systemd|mcp-generic` prints the
// documented files, not copies.
func TestPrintFrameworksEmitDocumentedFiles(t *testing.T) {
	for fw, file := range map[string]string{"github-actions": "github-actions/secrets-via-tailvault.yml", "systemd": "systemd/tailvault-app@.service", "mcp-generic": "_shared/mcp-server.json"} {
		want, err := os.ReadFile(filepath.Join("../../integrations", file))
		if err != nil {
			t.Fatal(err)
		}
		r := newRig(t)
		if err := r.run(cli.RunSkillInstall, "--framework", fw); err != nil {
			t.Fatal(err)
		}
		if r.stdout.String() != string(want) {
			t.Errorf("%s output differs from integrations/%s", fw, file)
		}
	}
}

func TestNoDuplicateTemplates(t *testing.T) {
	for _, gone := range []string{"github-actions/tailvault-run.yml", "systemd/tailvault-app.service"} {
		if _, err := os.Stat(filepath.Join("../../integrations", gone)); err == nil {
			t.Errorf("duplicate template %s must not exist", gone)
		}
	}
}

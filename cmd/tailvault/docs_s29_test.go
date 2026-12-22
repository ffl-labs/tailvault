// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

// S29: the drift test also covers the agent-facing texts (/llms.txt and the
// text `skill install` writes), requires every command and API path added by
// S21 and S26-S28 to be documented, and compiles the policy examples in the
// guides with the real policy compiler.

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/policy"
)

func guideFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(repoRoot, "docs/guide/*.md"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no guides found: %v", err)
	}
	return append(files, filepath.Join(repoRoot, "README.md"))
}

// indentedCommands finds `    tailvault …` lines, the way llms.txt shows commands.
func indentedCommands(file, body string) []cmdLine {
	var out []cmdLine
	for i, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, "    tailvault ") {
			out = append(out, cmdLine{file, i + 1, strings.TrimSpace(l)})
		}
	}
	return out
}

// skillText is exactly what `tailvault skill install` writes into SKILL.md.
func skillText(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var out, errb bytes.Buffer
	e := &cli.Env{Ctx: context.Background(), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb}
	if err := cli.RunSkillInstall(e, []string{"--dir", dir}); err != nil {
		t.Fatalf("skill install: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, ".claude/skills/tailvault/SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAgentTextsDocs(t *testing.T) {
	flags := registeredFlags(t)
	texts := map[string]string{"/llms.txt": api.LLMSTxt(), "skill install": skillText(t)}
	for name, body := range texts {
		cmds := extractCommands(name, body)
		cmds = append(cmds, indentedCommands(name, body)...)
		if len(cmds) < 5 {
			t.Fatalf("%s: extractor found only %d commands", name, len(cmds))
		}
		for _, c := range cmds {
			checkCommand(t, c, flags)
		}
		checkPaths(t, name, body)
		checkHygiene(t, name, body)
	}
	// The new secret commands must be taught to agents in both texts.
	for name, body := range texts {
		for _, want := range []string{"tailvault secret create", "tailvault secret rotate", "tailvault run --secret", "--generate"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s does not mention %q", name, want)
			}
		}
	}
}

// commandPath resolves a documented command to its table path, e.g. "import scan".
func commandPath(c cmdLine) string {
	toks := shellFields(c.text)
	if len(toks) < 2 || toks[0] != "tailvault" {
		return ""
	}
	rest, cmds := toks[1:], commands()
	var path []string
	for len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		next := lookup(cmds, rest[0])
		if next == nil {
			break
		}
		path = append(path, next.Name)
		cmds, rest = next.Sub, rest[1:]
		if len(cmds) == 0 {
			break
		}
	}
	return strings.Join(path, " ")
}

func leafCommands(cmds []command, prefix []string, out map[string]string) {
	for _, c := range cmds {
		p := append(append([]string{}, prefix...), c.Name)
		if len(c.Sub) > 0 {
			leafCommands(c.Sub, p, out)
			continue
		}
		out[strings.Join(p, " ")] = c.Slice
	}
}

func TestGuideCoversNewCommandsAndPaths(t *testing.T) {
	var cmds []cmdLine
	var bodies strings.Builder
	for _, f := range guideFiles(t) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		cmds = append(cmds, extractCommands(f, string(b))...)
		bodies.Write(b)
	}
	documented := map[string]bool{}
	for _, c := range cmds {
		documented[commandPath(c)] = true
	}
	leaves := map[string]string{}
	leafCommands(commands(), nil, leaves)
	checked := 0
	for path, slice := range leaves {
		switch slice {
		case "S21", "S26", "S27", "S28":
			checked++
			if !documented[path] {
				t.Errorf("command %q (%s) is not shown in any guide or the README as `tailvault %s …`", path, slice, path)
			}
		}
	}
	if checked < 11 {
		t.Errorf("expected at least 11 S21/S26-S28 commands, saw %d (did the command table change shape?)", checked)
	}
	// `run --secret` is a flag of an older command; require the flag itself.
	if !strings.Contains(bodies.String(), "tailvault run --secret ") {
		t.Error("no guide shows `tailvault run --secret`")
	}
	for _, p := range []string{
		"/v1/agent/secrets", "/v1/agent/secrets/{path}/versions", "/v1/agent/secret-env",
		"/v1/imports/check", "/v1/imports/events",
	} {
		if !pathExists(openAPIPaths(t), strings.NewReplacer("{path}", "x/y").Replace(p)) && !pathExists(openAPIPaths(t), p) {
			t.Errorf("%s is not in api/openapi.yaml; update this list", p)
		}
		if !strings.Contains(bodies.String(), p) {
			t.Errorf("API path %s is not mentioned in any guide", p)
		}
	}
}

func TestGuidePolicyExamplesCompile(t *testing.T) {
	seen := 0
	for _, f := range guideFiles(t) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var cur []string
		in, yamlFence := false, false
		for i, l := range strings.Split(string(b), "\n") {
			if fenceRe.MatchString(l) {
				if in && yamlFence {
					doc := strings.Join(cur, "\n")
					if strings.HasPrefix(doc, "version:") && strings.Contains(doc, "\nprofiles:") { // complete documents; fragments are skipped
						seen++
						if _, errs := policy.CompileDoc([]byte(doc)); len(errs) > 0 {
							t.Errorf("%s:%d: policy example does not compile: %+v", f, i, errs)
						}
					}
				}
				in = !in
				yamlFence = in && strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(l), "`")) == "yaml"
				cur = nil
				continue
			}
			if in && yamlFence {
				cur = append(cur, l)
			}
		}
	}
	if seen < 3 {
		t.Errorf("expected at least 3 policy examples (operator §4 and the two secrets examples), compiled %d", seen)
	}
}

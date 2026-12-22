// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/ffl-labs/tailvault/integrations"
)

const (
	snippetBegin = "<!-- tailvault:begin -->"
	snippetEnd   = "<!-- tailvault:end -->"
)

// snippetBody is the operating manual for a coding agent. It never contains
// a secret and tells the agent never to ask for one. The text lives in
// integrations/_shared/agent-instructions.md (embedded), the single source of
// truth shared with people who copy files from integrations/.
var snippetBody = mustTemplate("_shared/agent-instructions.md")

func mustTemplate(name string) string {
	b, err := integrations.FS.ReadFile(name)
	if err != nil {
		panic("embedded template missing: " + name)
	}
	return string(b)
}

func skillFileContent() string {
	return "---\nname: tailvault\ndescription: Use Tailvault to call authenticated APIs and obtain database/SSH credentials without ever seeing the secret. Use whenever a task needs a token, API key, password or credentialed service.\n---\n\n# Tailvault\n\n" + snippetBody
}

func snippetBlock() string { return snippetBegin + "\n" + snippetBody + snippetEnd + "\n" }

// SkillInstallResult is the --json output of `tailvault skill install`.
type SkillInstallResult struct {
	Written   []string `json:"written"`
	Framework string   `json:"framework,omitempty"`
	// Content is set only for output that is printed, not written.
	Content string `json:"content,omitempty"`
}

// Framework describes one `--framework` choice.
type Framework struct {
	Name    string `json:"name"`
	Summary string `json:"summary"`
	Kind    string `json:"kind"` // "install" writes files; "print" writes stdout only
}

// Frameworks lists the supported frameworks in display order.
func Frameworks() []Framework {
	return []Framework{
		{"claude-code", "Claude Code: .claude/skills/tailvault/SKILL.md and/or CLAUDE.md (default)", "install"},
		{"codex", "Codex CLI and other AGENTS.md readers: AGENTS.md; --target config prints the config.toml block", "install"},
		{"mcp-generic", "any stdio MCP client: prints the server entry (command tailvault, args mcp)", "print"},
		{"github-actions", "example workflow that runs a step under `tailvault run`: printed, edit the placeholders", "print"},
		{"systemd", "example unit that starts a service under `tailvault run`: printed, edit the placeholders", "print"},
	}
}

const frameworkHelp = "framework to emit for: claude-code (default), codex, mcp-generic, github-actions, systemd, or auto (detect from the directory); see --list"

func frameworkNames() string {
	var n []string
	for _, f := range Frameworks() {
		n = append(n, f.Name)
	}
	return strings.Join(n, ", ")
}

// printTemplates maps print-only frameworks to their embedded template.
var printTemplates = map[string]string{
	"mcp-generic":    "_shared/mcp-server.json",
	"github-actions": "github-actions/secrets-via-tailvault.yml",
	"systemd":        "systemd/tailvault-app@.service",
}

// detectFramework picks a framework from what exists in the project dir.
func detectFramework(root string) (string, error) {
	exists := func(p string) bool { _, err := os.Stat(filepath.Join(root, p)); return err == nil }
	switch {
	case exists(".claude"):
		return "claude-code", nil
	case exists("AGENTS.md") || exists(".codex"):
		return "codex", nil
	}
	return "", usagef("--framework auto found no .claude/, AGENTS.md or .codex/ in %s; name one: %s", root, frameworkNames())
}

// RunSkillInstall implements `tailvault skill install`.
func RunSkillInstall(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault skill install", flag.ContinueOnError)
	framework := fs.String("framework", "claude-code", frameworkHelp)
	list := fs.Bool("list", false, "list the supported frameworks and exit")
	target := fs.String("target", "", "what to write. claude-code: skill (default; .claude/skills/tailvault/SKILL.md), claude-md or both. codex: agents-md (default) or config (prints the config.toml block)")
	global := fs.Bool("global", false, "install for the user (~/.claude, ~/.codex) instead of the current project")
	dir := fs.String("dir", "", "project directory (default: current directory)")
	printOnly := fs.Bool("print", false, "write the content to stdout and touch no file")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || (*global && *dir != "") {
		return usagef("usage: tailvault skill install [--framework NAME] [--target T] [--global | --dir PROJECT] [--print] | --list")
	}
	if *list {
		fw := Frameworks()
		if e.JSON {
			return e.printJSON(fw)
		}
		for _, f := range fw {
			fmt.Fprintf(e.Stdout, "%-15s %s\n", f.Name, f.Summary)
		}
		return nil
	}
	name := *framework
	if name == "auto" {
		if *global {
			return usagef("--framework auto needs a project directory; do not combine it with --global")
		}
		if name, err = detectFramework(firstNonEmpty(*dir, ".")); err != nil {
			return err
		}
		fmt.Fprintf(e.Stderr, "detected framework %s\n", name)
	}
	known := false
	for _, f := range Frameworks() {
		known = known || f.Name == name
	}
	if !known {
		return usagef("unknown framework %q (supported: %s)", name, frameworkNames())
	}
	if path, ok := printTemplates[name]; ok {
		if *target != "" || *global || *dir != "" {
			return usagef("framework %s only prints a template; --target, --global and --dir do not apply", name)
		}
		return emitContent(e, name, mustTemplate(path))
	}
	if name == "codex" {
		return installCodex(e, *target, *global, *dir, *printOnly)
	}
	return installClaudeCode(e, *target, *global, *dir, *printOnly)
}

func emitContent(e *Env, name, content string) error {
	if e.JSON {
		return e.printJSON(SkillInstallResult{Written: []string{}, Framework: name, Content: content})
	}
	_, err := fmt.Fprint(e.Stdout, content)
	return err
}

func installClaudeCode(e *Env, target string, global bool, dir string, printOnly bool) error {
	target = firstNonEmpty(target, "skill")
	if target != "skill" && target != "claude-md" && target != "both" {
		return usagef("framework claude-code: --target must be skill, claude-md or both")
	}
	if printOnly {
		var out string
		if target == "skill" || target == "both" {
			out += skillFileContent()
		}
		if target == "claude-md" || target == "both" {
			out += snippetBlock()
		}
		return emitContent(e, "claude-code", out)
	}
	var root string // directory that contains .claude/ or CLAUDE.md
	var claudeMD string
	if global {
		h, err := os.UserHomeDir()
		if err != nil {
			return localf("cannot find a home directory: %v", err)
		}
		root = filepath.Join(h, ".claude")
		claudeMD = filepath.Join(root, "CLAUDE.md")
	} else {
		root = firstNonEmpty(dir, ".")
		claudeMD = filepath.Join(root, "CLAUDE.md")
		root = filepath.Join(root, ".claude")
	}
	var written []string
	if target == "skill" || target == "both" {
		p := filepath.Join(root, "skills", "tailvault", "SKILL.md")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return localf("create %s: %v", filepath.Dir(p), err)
		}
		if err := os.WriteFile(p, []byte(skillFileContent()), 0o644); err != nil {
			return localf("write %s: %v", p, err)
		}
		written = append(written, p)
	}
	if target == "claude-md" || target == "both" {
		if err := upsertSnippet(claudeMD); err != nil {
			return err
		}
		written = append(written, claudeMD)
	}
	return reportWritten(e, "claude-code", written)
}

func installCodex(e *Env, target string, global bool, dir string, printOnly bool) error {
	target = firstNonEmpty(target, "agents-md")
	switch target {
	case "config":
		if global || dir != "" {
			return usagef("framework codex: --target config only prints the block; --global and --dir do not apply")
		}
		return emitContent(e, "codex", mustTemplate("codex/config.toml.snippet"))
	case "agents-md":
	default:
		return usagef("framework codex: --target must be agents-md or config")
	}
	if printOnly {
		return emitContent(e, "codex", snippetBlock())
	}
	var path string
	if global {
		h, err := os.UserHomeDir()
		if err != nil {
			return localf("cannot find a home directory: %v", err)
		}
		path = filepath.Join(h, ".codex", "AGENTS.md")
	} else {
		path = filepath.Join(firstNonEmpty(dir, "."), "AGENTS.md")
	}
	if err := upsertSnippet(path); err != nil {
		return err
	}
	return reportWritten(e, "codex", []string{path})
}

func reportWritten(e *Env, framework string, written []string) error {
	if e.JSON {
		return e.printJSON(SkillInstallResult{Written: written, Framework: framework})
	}
	for _, w := range written {
		fmt.Fprintf(e.Stdout, "wrote %s\n", w)
	}
	return nil
}

// upsertSnippet appends the marked block to path or replaces the previous one
// in place, so re-running is idempotent and never touches the rest of the file.
func upsertSnippet(path string) error {
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return localf("read %s: %v", path, err)
	}
	var out []byte
	i, j := bytes.Index(old, []byte(snippetBegin)), bytes.Index(old, []byte(snippetEnd))
	switch {
	case i >= 0 && j > i:
		out = append(append(append([]byte{}, old[:i]...), snippetBlock()...), bytes.TrimPrefix(old[j+len(snippetEnd):], []byte("\n"))...)
	case i >= 0 || j >= 0:
		return localf("%s has an unbalanced %s marker; fix it by hand", path, snippetBegin)
	default:
		out = old
		if len(out) > 0 && !strings.HasSuffix(string(out), "\n") {
			out = append(out, '\n')
		}
		if len(out) > 0 {
			out = append(out, '\n')
		}
		out = append(out, snippetBlock()...)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return localf("create %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		return localf("write %s: %v", path, err)
	}
	return nil
}

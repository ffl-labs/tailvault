// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package deploy_test

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// SEC-2 / SUPPLY-1: the CI workflow and build-path tools must be pinned and least-privilege.

var shaRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

type workflow struct {
	Permissions any            `yaml:"permissions"`
	Env         map[string]any `yaml:"env"`
	Jobs        map[string]struct {
		Permissions any               `yaml:"permissions"`
		Env         map[string]string `yaml:"env"`
		Steps       []struct {
			Uses string         `yaml:"uses"`
			With map[string]any `yaml:"with"`
			Run  string         `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func loadWorkflow(t *testing.T, path string) (workflow, string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var w workflow
	if err := yaml.Unmarshal(raw, &w); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return w, string(raw)
}

const ciPath = "../.github/workflows/ci.yml"

func TestCIActionsPinnedToSHA(t *testing.T) {
	w, _ := loadWorkflow(t, ciPath)
	n := 0
	for name, j := range w.Jobs {
		for _, s := range j.Steps {
			if s.Uses == "" {
				continue
			}
			n++
			_, ref, ok := strings.Cut(s.Uses, "@")
			if !ok || !shaRe.MatchString(ref) {
				t.Errorf("job %s: uses %q is not pinned to a 40-hex commit SHA", name, s.Uses)
			}
		}
	}
	if n == 0 {
		t.Fatal("no uses: steps found; parser is not seeing the workflow")
	}
}

func TestCIPermissionsLeastPrivilege(t *testing.T) {
	w, _ := loadWorkflow(t, ciPath)
	check := func(where string, p any) {
		m, ok := p.(map[string]any)
		if !ok {
			t.Errorf("%s: permissions must be a map of exactly contents: read, got %#v", where, p)
			return
		}
		if len(m) != 1 || m["contents"] != "read" {
			t.Errorf("%s: permissions must be exactly {contents: read}, got %#v", where, m)
		}
	}
	if w.Permissions == nil {
		t.Fatal("top-level permissions missing")
	}
	check("top-level", w.Permissions)
	for name, j := range w.Jobs {
		if j.Permissions != nil {
			check("job "+name, j.Permissions)
		}
	}
}

func TestCIGoVersionFromGoMod(t *testing.T) {
	w, _ := loadWorkflow(t, ciPath)
	found := false
	for name, j := range w.Jobs {
		if j.Env["GOTOOLCHAIN"] != "local" && w.Env["GOTOOLCHAIN"] != "local" {
			t.Errorf("job %s: GOTOOLCHAIN must be local", name)
		}
		for _, s := range j.Steps {
			if strings.HasPrefix(s.Uses, "actions/checkout@") && s.With["persist-credentials"] != false {
				t.Errorf("job %s: checkout must set persist-credentials: false", name)
			}
			if !strings.HasPrefix(s.Uses, "actions/setup-go@") {
				continue
			}
			found = true
			if _, bad := s.With["go-version"]; bad {
				t.Errorf("job %s: go-version is hard-coded; use go-version-file: go.mod", name)
			}
			if s.With["go-version-file"] != "go.mod" {
				t.Errorf("job %s: go-version-file must be go.mod, got %v", name, s.With["go-version-file"])
			}
		}
	}
	if !found {
		t.Fatal("no setup-go step found")
	}
}

const depSubmissionPath = "../.github/workflows/dependency-submission.yml"

// The dependency-submission workflow is the only one allowed contents: write, and
// only per job: it must stay SHA-pinned, GitHub-only and cover both Go modules.
func TestDependencySubmissionWorkflow(t *testing.T) {
	w, raw := loadWorkflow(t, depSubmissionPath)
	if m, ok := w.Permissions.(map[string]any); !ok || len(m) != 1 || m["contents"] != "read" {
		t.Errorf("top-level permissions must be exactly {contents: read}, got %#v", w.Permissions)
	}
	modPaths := map[string]bool{}
	for name, j := range w.Jobs {
		if m, ok := j.Permissions.(map[string]any); !ok || len(m) != 1 || m["contents"] != "write" {
			t.Errorf("job %s: permissions must be exactly {contents: write}, got %#v", name, j.Permissions)
		}
		if j.Env["GOTOOLCHAIN"] != "local" {
			t.Errorf("job %s: GOTOOLCHAIN must be local", name)
		}
		for _, s := range j.Steps {
			if s.Run != "" {
				t.Errorf("job %s: run steps are not allowed in a write-scoped job", name)
			}
			_, ref, ok := strings.Cut(s.Uses, "@")
			if !ok || !shaRe.MatchString(ref) {
				t.Errorf("job %s: uses %q is not pinned to a 40-hex commit SHA", name, s.Uses)
			}
			if strings.HasPrefix(s.Uses, "actions/checkout@") && s.With["persist-credentials"] != false {
				t.Errorf("job %s: checkout must set persist-credentials: false", name)
			}
			if strings.HasPrefix(s.Uses, "actions/go-dependency-submission@") {
				p, _ := s.With["go-mod-path"].(string)
				modPaths[p] = true
			}
		}
	}
	for _, want := range []string{"go.mod", "tools/go.mod"} {
		if !modPaths[want] {
			t.Errorf("no dependency submission for %s", want)
		}
	}
	if strings.Contains(raw, "pull_request") {
		t.Error("dependency submission must not run on pull_request")
	}
	if n := strings.Count(raw, "github.server_url == 'https://github.com'"); n != len(w.Jobs) {
		t.Errorf("every job must be guarded to run on GitHub only (%d guards, %d jobs)", n, len(w.Jobs))
	}
}

func TestNoUnpinnedToolInstalls(t *testing.T) {
	for _, p := range []string{"../Makefile", ciPath} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		s := string(raw)
		if strings.Contains(s, "@latest") {
			t.Errorf("%s contains @latest", p)
		}
		if strings.Contains(s, "npx --yes") || strings.Contains(s, "go install") {
			t.Errorf("%s runs an unpinned fetch (npx --yes / go install)", p)
		}
	}
	mk, _ := os.ReadFile("../Makefile")
	for _, want := range []string{
		"go tool -modfile=tools/go.mod staticcheck ./...",
		"go tool -modfile=tools/go.mod govulncheck -db $(GOVULNCHECK_DB) ./...",
		"GOVULNCHECK_DB ?= https://vuln.go.dev",
		"npm ci --prefix tools --ignore-scripts",
		"tools/node_modules/.bin/redocly lint api/openapi.yaml",
	} {
		if !strings.Contains(string(mk), want) {
			t.Errorf("Makefile missing %q", want)
		}
	}
	if strings.Contains(string(mk), "skipping") {
		t.Error("Makefile must fail closed, not skip missing scanners (SUPPLY-9)")
	}
	assertFailClosed(t, string(mk))
	gm, err := os.ReadFile("../tools/go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"honnef.co/go/tools/cmd/staticcheck", "golang.org/x/vuln/cmd/govulncheck"} {
		if !strings.Contains(string(gm), want) {
			t.Errorf("tools/go.mod missing tool directive %s", want)
		}
	}
	if _, err := os.Stat("../tools/go.sum"); err != nil {
		t.Errorf("tools/go.sum not committed: %v", err)
	}
}

func TestToolsPackageLockHasIntegrity(t *testing.T) {
	raw, err := os.ReadFile("../tools/package-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	var lock struct {
		Packages map[string]struct {
			Resolved  string `json:"resolved"`
			Integrity string `json:"integrity"`
			Link      bool   `json:"link"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		t.Fatal(err)
	}
	n := 0
	for k, p := range lock.Packages {
		if k == "" || p.Link {
			continue
		}
		n++
		if p.Integrity == "" {
			t.Errorf("package-lock entry %q has no integrity", k)
		}
	}
	if n == 0 {
		t.Fatal("package-lock has no package entries")
	}
	var pkg struct {
		Dev map[string]string `json:"devDependencies"`
	}
	pj, err := os.ReadFile("../tools/package.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(pj, &pkg); err != nil {
		t.Fatal(err)
	}
	v := pkg.Dev["@redocly/cli"]
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(v) {
		t.Errorf("@redocly/cli must be an exact version, got %q", v)
	}
}

func TestDependabotCoversEcosystems(t *testing.T) {
	raw, err := os.ReadFile("../.github/dependabot.yml")
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Updates []struct {
			Eco string `yaml:"package-ecosystem"`
			Dir string `yaml:"directory"`
		} `yaml:"updates"`
	}
	if err := yaml.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, u := range d.Updates {
		have[u.Eco+" "+u.Dir] = true
	}
	for _, w := range []string{"gomod /", "gomod /tools", "npm /ui", "npm /tools", "github-actions /", "docker /", "docker-compose /deploy/compose"} {
		if !have[w] {
			t.Errorf("dependabot.yml missing %q", w)
		}
	}
}

// makeTarget returns the dependency line and recipe lines of a Makefile target.
func makeTarget(mk, name string) (deps string, recipe []string, ok bool) {
	lines := strings.Split(mk, "\n")
	for i, l := range lines {
		if !strings.HasPrefix(l, name+":") {
			continue
		}
		deps = strings.TrimSpace(strings.TrimPrefix(l, name+":"))
		for _, r := range lines[i+1:] {
			if strings.HasPrefix(r, "\t") {
				recipe = append(recipe, r)
			} else if strings.TrimSpace(r) != "" && !strings.HasPrefix(r, "#") {
				break
			}
		}
		return deps, recipe, true
	}
	return "", nil, false
}

var failOpenRe = regexp.MustCompile(`\|\||command\s+-v|\bwhich\b|\bexit\s+0|\btrue\b|;\s*:|\|\s*:`)

// assertFailClosed enforces SUPPLY-9: scanner/lint recipes cannot be skipped or swallowed.
func assertFailClosed(t *testing.T, mk string) {
	t.Helper()
	ciDeps, _, ok := makeTarget(mk, "ci")
	if !ok {
		t.Fatal("Makefile has no ci target")
	}
	for _, tgt := range []string{"staticcheck", "govulncheck", "openapi-lint"} {
		found := false
		for _, d := range strings.Fields(ciDeps) {
			if d == tgt {
				found = true
			}
		}
		if !found {
			t.Errorf("ci must depend on %s (got %q)", tgt, ciDeps)
		}
		_, recipe, ok := makeTarget(mk, tgt)
		if !ok || len(recipe) == 0 {
			t.Errorf("target %s missing or empty", tgt)
			continue
		}
		for _, l := range recipe {
			body := strings.TrimLeft(l, "\t ")
			if strings.HasPrefix(body, "-") || strings.HasPrefix(body, "@-") {
				t.Errorf("%s: recipe ignores errors via '-' prefix: %q", tgt, l)
			}
			if failOpenRe.MatchString(l) {
				t.Errorf("%s: recipe can fail open (||, command -v, which, exit 0, true): %q", tgt, l)
			}
		}
	}
}

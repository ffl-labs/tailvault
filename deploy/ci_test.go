// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package deploy_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// SEC-2 / SUPPLY-1: the CI workflow and build-path tools must be pinned and least-privilege.

var shaRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

type workflowStep struct {
	Uses            string         `yaml:"uses"`
	With            map[string]any `yaml:"with"`
	Run             string         `yaml:"run"`
	If              any            `yaml:"if"`
	ContinueOnError any            `yaml:"continue-on-error"`
	Shell           string         `yaml:"shell"`
	Env             map[string]any `yaml:"env"`
	Name            string         `yaml:"name"`
	// Extra holds every key not decoded above (working-directory, timeout-minutes, id, ...).
	Extra map[string]any `yaml:",inline"`
}

type workflowDefaults struct {
	Run struct {
		Shell            string `yaml:"shell"`
		WorkingDirectory string `yaml:"working-directory"`
	} `yaml:"run"`
}

type workflowJob struct {
	Uses            string            `yaml:"uses"`
	Needs           any               `yaml:"needs"`
	Permissions     any               `yaml:"permissions"`
	Env             map[string]string `yaml:"env"`
	Defaults        workflowDefaults  `yaml:"defaults"`
	If              any               `yaml:"if"`
	Secrets         any               `yaml:"secrets"`
	Outputs         map[string]any    `yaml:"outputs"`
	ContinueOnError any               `yaml:"continue-on-error"`
	Steps           []workflowStep    `yaml:"steps"`
	Strategy        struct {
		Matrix map[string]any `yaml:"matrix"`
	} `yaml:"strategy"`
}

type workflow struct {
	On          map[string]any         `yaml:"on"`
	Permissions any                    `yaml:"permissions"`
	Env         map[string]any         `yaml:"env"`
	Defaults    workflowDefaults       `yaml:"defaults"`
	Jobs        map[string]workflowJob `yaml:"jobs"`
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

const (
	wfDir       = "../.github/workflows/"
	ciPath      = wfDir + "ci.yml"
	releasePath = wfDir + "release.yml"
)

// workflowPaths lists every committed workflow; the pin, permission and
// toolchain rules apply to all of them, not just ci.yml.
func workflowPaths(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, pat := range []string{"../.github/workflows/*.yml", "../.github/workflows/*.yaml"} {
		m, err := filepath.Glob(pat)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, m...)
	}
	if len(out) < 6 {
		t.Fatalf("expected ci, leak-gate, code-scanning, dependency-submission, pr-title and release workflows, found %v", out)
	}
	return out
}

func TestCIActionsPinnedToSHA(t *testing.T) {
	n := 0
	for _, path := range workflowPaths(t) {
		w, _ := loadWorkflow(t, path)
		for name, j := range w.Jobs {
			// The only unpinned form allowed is a job calling a reusable workflow of this repository.
			if j.Uses != "" && !strings.HasPrefix(j.Uses, "./.github/workflows/") {
				t.Errorf("%s job %s: job-level uses %q must be a local ./.github/workflows/ file", path, name, j.Uses)
			}
			for _, s := range j.Steps {
				if s.Uses == "" {
					continue
				}
				n++
				_, ref, ok := strings.Cut(s.Uses, "@")
				if !ok || !shaRe.MatchString(ref) {
					t.Errorf("%s job %s: uses %q is not pinned to a 40-hex commit SHA", path, name, s.Uses)
				}
			}
		}
	}
	if n == 0 {
		t.Fatal("no uses: steps found; parser is not seeing the workflows")
	}
}

// permissionAllow is the explicit per-workflow, per-job permission allow-list. A job that sets
// no permissions inherits the workflow's top-level ones, which must equal `top`. A job that sets
// permissions must equal its entry in `jobs` ("*" matches every job of the workflow), or
// {contents: read} when it has none. A new workflow or write scope has to be added here on purpose.
type perms = map[string]string

var readOnly = perms{"contents": "read"}

var permissionAllow = map[string]struct {
	top  perms
	jobs map[string]perms
}{
	"ci.yml":        {top: readOnly},
	"ci-macos.yml":  {top: readOnly},
	"leak-gate.yml": {top: readOnly},
	// CodeQL and gosec upload SARIF to code scanning.
	"codeql.yml": {top: readOnly, jobs: map[string]perms{
		"codeql": {"contents": "read", "security-events": "write"},
		"gosec":  {"contents": "read", "security-events": "write"},
	}},
	// The dependency submission API needs contents: write, per job only
	// (TestDependencySubmissionWorkflow pins the rest).
	"dependency-submission.yml": {top: readOnly, jobs: map[string]perms{
		"*": {"contents": "write"},
	}},
	// Reads the PR title from the event; no checkout and no scope beyond reading the PR.
	"pr-title.yml": {top: perms{}, jobs: map[string]perms{
		"pr-title": {"pull-requests": "read"},
	}},
	// Only the release job may write: the GitHub release, GHCR, the OIDC token for keyless signing
	// and the provenance attestations. Every other job (validate, dry-run) is read-only, and ci-check only reads
	// workflow runs (actions: read).
	"release.yml": {top: readOnly, jobs: map[string]perms{
		"release":  {"contents": "write", "packages": "write", "id-token": "write", "attestations": "write"},
		"ci-check": {"actions": "read", "contents": "read"},
	}},
}

func asPerms(p any) (perms, bool) {
	m, ok := p.(map[string]any)
	if !ok {
		return nil, false
	}
	out := perms{}
	for k, v := range m {
		s, ok := v.(string)
		if !ok {
			return nil, false
		}
		out[k] = s
	}
	return out, true
}

func samePerms(a, b perms) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestCIPermissionsLeastPrivilege(t *testing.T) {
	seen := map[string]bool{}
	for _, path := range workflowPaths(t) {
		file := filepath.Base(path)
		seen[file] = true
		allow, ok := permissionAllow[file]
		if !ok {
			t.Errorf("%s: no entry in permissionAllow; add one deliberately", file)
			continue
		}
		w, _ := loadWorkflow(t, path)
		if w.Permissions == nil {
			t.Errorf("%s: top-level permissions missing", file)
			continue
		}
		if top, ok := asPerms(w.Permissions); !ok || !samePerms(top, allow.top) {
			t.Errorf("%s: top-level permissions must be exactly %v, got %#v", file, allow.top, w.Permissions)
		}
		for name, j := range w.Jobs {
			if j.Permissions == nil {
				continue
			}
			want, ok := allow.jobs[name]
			if !ok {
				want, ok = allow.jobs["*"]
			}
			if !ok {
				want = readOnly
			}
			if got, ok := asPerms(j.Permissions); !ok || !samePerms(got, want) {
				t.Errorf("%s job %s: permissions must be exactly %v, got %#v", file, name, want, j.Permissions)
			}
		}
		for name := range allow.jobs {
			if _, ok := w.Jobs[name]; name != "*" && !ok {
				t.Errorf("%s: permissionAllow names job %q, which does not exist", file, name)
			}
		}
	}
	for file := range permissionAllow {
		if !seen[file] {
			t.Errorf("permissionAllow has an entry for %s, which does not exist", file)
		}
	}
}

func TestCIRequiredJobsPresent(t *testing.T) {
	w, _ := loadWorkflow(t, ciPath)
	// The ruleset requires the status check "ci": the gate job must need every other job.
	gate, ok := w.Jobs["ci"]
	if !ok {
		t.Error(`ci.yml has no "ci" gate job (the required status check)`)
	} else {
		needs := map[string]bool{}
		if l, ok := gate.Needs.([]any); ok {
			for _, n := range l {
				if s, ok := n.(string); ok {
					needs[s] = true
				}
			}
		}
		for name := range w.Jobs {
			if name != "ci" && !needs[name] {
				t.Errorf("ci.yml gate job \"ci\" does not need %q", name)
			}
		}
	}
	// Each job must have a decoded step whose run field contains the command; comments
	// and other jobs do not count.
	required := map[string][]string{
		"lint":        {"make fmt-check", "license-check", "staticcheck"},
		"govulncheck": {"make govulncheck"},
		"test":        {"go test -race -timeout 30m ./...", "make e2e-p95"},
		"docs-drift":  {"go test", "TestDrift"},
		"build":       {"go build ./...", "go vet ./..."},
		"cross-build": {"go build"},
		"ui":          {"make ui-test"},
		"openapi":     {"make openapi-lint"},
		"repro":       {"scripts/repro-build.sh"},
	}
	for job, wants := range required {
		j, ok := w.Jobs[job]
		if !ok {
			t.Errorf("ci.yml missing job %q", job)
			continue
		}
		for _, want := range wants {
			found := false
			for _, st := range j.Steps {
				if strings.Contains(st.Run, want) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("ci.yml job %q has no step running %q", job, want)
			}
		}
	}
	// repro: the positive step must run the script without the perturbation, and a
	// separate negative-control step must set REPRO_PERTURB=1.
	positive, negative := false, false
	for _, st := range w.Jobs["repro"].Steps {
		run := strings.TrimSpace(st.Run)
		if !strings.Contains(run, "scripts/repro-build.sh") {
			continue
		}
		if strings.Contains(run, "REPRO_PERTURB=1") {
			negative = true
		} else if strings.HasPrefix(run, "TARGETS=") {
			positive = true
		}
	}
	if !positive {
		t.Error(`ci.yml job "repro" has no step starting with TARGETS= that runs scripts/repro-build.sh without REPRO_PERTURB`)
	}
	if !negative {
		t.Error(`ci.yml job "repro" has no negative-control step running scripts/repro-build.sh with REPRO_PERTURB=1`)
	}
	// build: the OS matrix is checked on the decoded strategy, not the raw text.
	oses, _ := w.Jobs["build"].Strategy.Matrix["os"].([]any)
	for _, want := range []string{"ubuntu-latest", "windows-latest"} {
		got := false
		for _, o := range oses {
			if o == want {
				got = true
			}
		}
		if !got {
			t.Errorf("ci.yml job \"build\" strategy.matrix.os does not contain %q", want)
		}
	}
	// macOS lives in ci-macos.yml so the release gate (which calls ci.yml) never waits on
	// hosted macOS capacity; it must still build and vet there.
	for _, o := range oses {
		if s, _ := o.(string); strings.HasPrefix(s, "macos") {
			t.Errorf("ci.yml job \"build\" runs %q; macOS belongs in ci-macos.yml, outside the release gate", s)
		}
	}
	mw, mraw := loadWorkflow(t, wfDir+"ci-macos.yml")
	mj, ok := mw.Jobs["build-macos"]
	if !ok || !strings.Contains(mraw, "runs-on: macos-15-intel") {
		t.Error(`ci-macos.yml has no "build-macos" job on macos-15-intel`)
	}
	for _, want := range []string{"go build ./...", "go vet ./..."} {
		got := false
		for _, st := range mj.Steps {
			if strings.Contains(st.Run, want) {
				got = true
			}
		}
		if !got {
			t.Errorf("ci-macos.yml job build-macos has no step running %q", want)
		}
	}
	if strings.Contains(mraw, "workflow_call") {
		t.Error("ci-macos.yml must not be callable: it stays outside the release gate")
	}
	_, cq := loadWorkflow(t, "../.github/workflows/codeql.yml")
	for _, want := range []string{"github/codeql-action/init@", "github/codeql-action/analyze@", "gosec"} {
		if !strings.Contains(cq, want) {
			t.Errorf("codeql.yml does not contain %q", want)
		}
	}
	gm, err := os.ReadFile("../tools/go.mod")
	if err != nil || !strings.Contains(string(gm), "github.com/securego/gosec/v2/cmd/gosec") {
		t.Errorf("tools/go.mod must pin gosec as a tool (err=%v)", err)
	}
}

func TestCIGoVersionFromGoMod(t *testing.T) {
	found := false
	for _, path := range workflowPaths(t) {
		checkGoToolchain(t, path, &found)
	}
	if !found {
		t.Fatal("no setup-go step found")
	}
}

func checkGoToolchain(t *testing.T, path string, found *bool) {
	t.Helper()
	w, _ := loadWorkflow(t, path)
	for name, j := range w.Jobs {
		if j.Uses != "" {
			continue // the called workflow is checked on its own
		}
		// pr-title runs no Go and checks out nothing: it only reads the event payload.
		if filepath.Base(path) != "pr-title.yml" && j.Env["GOTOOLCHAIN"] != "local" && w.Env["GOTOOLCHAIN"] != "local" {
			t.Errorf("%s job %s: GOTOOLCHAIN must be local", filepath.Base(path), name)
		}
		for _, s := range j.Steps {
			if strings.HasPrefix(s.Uses, "actions/checkout@") && s.With["persist-credentials"] != false {
				t.Errorf("job %s: checkout must set persist-credentials: false", name)
			}
			if !strings.HasPrefix(s.Uses, "actions/setup-go@") {
				continue
			}
			*found = true
			if _, bad := s.With["go-version"]; bad {
				t.Errorf("job %s: go-version is hard-coded; use go-version-file: go.mod", name)
			}
			if s.With["go-version-file"] != "go.mod" {
				t.Errorf("job %s: go-version-file must be go.mod, got %v", name, s.With["go-version-file"])
			}
		}
	}
}

const depSubmissionPath = "../.github/workflows/dependency-submission.yml"

const depShimRun = `scripts/go-mod-graph-shim.sh "$RUNNER_TEMP/go-shim"
echo "$RUNNER_TEMP/go-shim" >> "$GITHUB_PATH"`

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
				// The one allowed script: it gets no token (checkout does not persist it).
				if strings.TrimSpace(s.Run) != depShimRun {
					t.Errorf("job %s: only the go mod graph shim may run in a write-scoped job", name)
				}
				continue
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
	paths := append([]string{"../Makefile", "../deploy/sbom.sh"}, workflowPaths(t)...)
	for _, p := range paths {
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
	for _, want := range []string{
		"github.com/goreleaser/goreleaser/v2", "github.com/sigstore/cosign/v3/cmd/cosign",
		"github.com/anchore/syft/cmd/syft", "github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod",
	} {
		if !strings.Contains(string(gm), want) {
			t.Errorf("tools/go.mod missing tool directive %s", want)
		}
	}
	if _, err := os.Stat("../tools/go.sum"); err != nil {
		t.Errorf("tools/go.sum not committed: %v", err)
	}
	sb, _ := os.ReadFile("../deploy/sbom.sh")
	if !strings.Contains(string(sb), "go tool -modfile=tools/go.mod cyclonedx-gomod") {
		t.Error("deploy/sbom.sh must run the cyclonedx-gomod pinned in tools/go.mod")
	}
	lv, _ := os.ReadFile("../scripts/release-local-verify.sh")
	if strings.Contains(string(lv), "--insecure-ignore-tlog") {
		t.Error("release-local-verify.sh uses the deprecated --insecure-ignore-tlog; use --rekor-threshold=0")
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
	for _, w := range []string{"gomod /", "gomod /tools", "npm /ui", "npm /tools", "github-actions /", "docker /", "docker /deploy/release", "docker-compose /deploy/compose"} {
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

// SUPPLY-4: the ui job audits the npm tree (dev dependencies included, because the
// toolchain produces the shipped bundle), rebuilds the SPA from the lockfile and fails
// if the committed internal/ui/dist differs from that rebuild. The steps are checked
// inside the ui job, in order, and must be fail-closed: no `if`, no
// `continue-on-error`, no shell masking, at job or step level.
var (
	// npm reads npm_config_* from the environment (case-insensitive), so
	// `npm_config_omit=dev npm audit` weakens the audit exactly like --omit=dev.
	npmConfigRe = regexp.MustCompile(`(?i)npm_config_`)
)

const (
	uiDiffCmd   = "git diff --exit-code -- internal/ui/dist"
	uiStatusCmd = "git status --porcelain -- internal/ui/dist"
	uiDistRun   = uiDiffCmd + ` && test -z "$(` + uiStatusCmd + `)"`
)

var (
	uiBuildCmds = []string{"cd ui", "npm ci", "npm audit --audit-level=high", "npm run build"}
	// NODE_ENV=production makes npm default omit to dev, silently skipping dev deps.
	nodeEnvRe = regexp.MustCompile(`(?i)^NODE_ENV$`)
)

func conditional(v any) bool { return v != nil }

// checkUIJob returns every way the ui job fails to enforce SUPPLY-4. It takes the whole
// workflow because workflow-level env and defaults apply to the ui job too.
//
// GHA runs `run:` under `bash -eo pipefail {0}` only by default. Under `bash -e` a failing
// non-final member of an `&&` list does not exit, so a multi-line run with any trailing
// command lets a failed audit skip the build and still pass. Both SUPPLY-4 steps must
// therefore be a single line, and no shell override is accepted anywhere that applies.
func checkUIJob(w workflow) []string {
	j := w.Jobs["ui"]
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }

	if conditional(j.If) {
		add("ui job has an `if:` (%v); it must always run", j.If)
	}
	if conditional(j.ContinueOnError) {
		add("ui job sets continue-on-error (%v)", j.ContinueOnError)
	}
	if w.Defaults.Run.Shell != "" {
		add("workflow defaults.run.shell is set (%q); it would change how the ui steps fail", w.Defaults.Run.Shell)
	}
	if j.Defaults.Run.Shell != "" {
		add("ui job defaults.run.shell is set (%q); it would change how the ui steps fail", j.Defaults.Run.Shell)
	}
	if w.Defaults.Run.WorkingDirectory != "" {
		add("workflow defaults.run.working-directory is set (%q); the dist pathspec would resolve elsewhere", w.Defaults.Run.WorkingDirectory)
	}
	if j.Defaults.Run.WorkingDirectory != "" {
		add("ui job defaults.run.working-directory is set (%q); the dist pathspec would resolve elsewhere", j.Defaults.Run.WorkingDirectory)
	}
	for k := range w.Env {
		if npmConfigRe.MatchString(k) {
			add("workflow env sets %s; npm_config_* can weaken npm audit", k)
		}
		if nodeEnvRe.MatchString(k) {
			add("workflow env sets %s; NODE_ENV=production omits dev deps from npm audit", k)
		}
	}
	for k := range j.Env {
		if npmConfigRe.MatchString(k) {
			add("ui job env sets %s; npm_config_* can weaken npm audit", k)
		}
		if nodeEnvRe.MatchString(k) {
			add("ui job env sets %s; NODE_ENV=production omits dev deps from npm audit", k)
		}
	}
	for i, s := range j.Steps {
		if s.Shell != "" {
			add("ui step %d sets shell %q; the default `bash -eo pipefail` must apply", i, s.Shell)
		}
		for k := range s.Env {
			if npmConfigRe.MatchString(k) {
				add("ui step %d env sets %s; npm_config_* can weaken npm audit", i, k)
			}
			if nodeEnvRe.MatchString(k) {
				add("ui step %d env sets %s; NODE_ENV=production omits dev deps from npm audit", i, k)
			}
		}
		if conditional(s.If) {
			add("ui step %d has `if: %v`; every ui step must run unconditionally", i, s.If)
		}
		if conditional(s.ContinueOnError) {
			add("ui step %d sets continue-on-error (%v)", i, s.ContinueOnError)
		}
	}
	idx := func(sub string) int {
		for i, s := range j.Steps {
			if strings.Contains(s.Run, sub) {
				return i
			}
		}
		return -1
	}
	build, diff := idx("npm run build"), idx(uiDiffCmd)
	if build < 0 {
		add("ui job has no `npm run build` step")
	} else {
		// Exact allow-list: any extra flag, abbreviation, inline env, `env` wrapper,
		// pipe or trailing command is a different command list and is rejected.
		s := j.Steps[build].Run
		parts := strings.Split(s, "&&")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		if !slices.Equal(parts, uiBuildCmds) {
			add("ui build step must be exactly %q joined by &&, got %q", strings.Join(uiBuildCmds, " && "), s)
		}
	}
	// The two SUPPLY-4 steps may carry only `name` and `run`: any other key
	// (working-directory, env, if, shell, timeout-minutes, ...) can change what they do.
	for _, i := range []int{build, diff} {
		if i < 0 {
			continue
		}
		st := j.Steps[i]
		if st.Uses != "" || st.With != nil || st.If != nil || st.ContinueOnError != nil ||
			st.Shell != "" || st.Env != nil || len(st.Extra) > 0 {
			add("ui step %d (SUPPLY-4) may only have `name` and `run` keys", i)
		}
	}
	if diff < 0 {
		add("ui job has no `%s` step", uiDiffCmd)
	} else {
		s := j.Steps[diff].Run
		if build >= 0 && diff != build+1 {
			add("dist drift step must come immediately after the build step (build=%d, dist=%d)", build, diff)
		}
		if strings.TrimSpace(s) != uiDistRun {
			add("dist drift step must be exactly %q, got %q", uiDistRun, s)
		}
	}
	if idx("make ui-test") < 0 {
		add("ui job must keep `make ui-test` (no duplicate job: audit and drift live in the same job)")
	}
	return errs
}

func TestCIUIJobAuditsAndChecksDistDrift(t *testing.T) {
	w, _ := loadWorkflow(t, ciPath)
	_, ok := w.Jobs["ui"]
	if !ok {
		t.Fatal("ci.yml has no ui job")
	}
	for _, e := range checkUIJob(w) {
		t.Error(e)
	}
}

// Every way of turning the audit or the drift check off must be caught. Each mutation
// edits the real ci.yml text, so the table also fails if the anchor text moves.
func TestCIUIJobCheckDetectsMutations(t *testing.T) {
	_, raw := loadWorkflow(t, ciPath)
	const (
		auditStep = "        run: cd ui && npm ci && npm audit --audit-level=high && npm run build\n"
		diffStep  = "        run: git diff --exit-code -- internal/ui/dist"
		diffFull  = diffStep + " && test -z \"$(" + uiStatusCmd + ")\"\n"

		buildBlock = "      - name: npm audit and clean rebuild (SUPPLY-4)\n" + auditStep
		diffBlock  = "      - name: committed dist must match a clean rebuild (SUPPLY-4)\n" + diffFull
	)
	uiTestLine := "      - run: make ui-test\n"
	for _, c := range []struct{ name, old, new string }{
		{"audit removed", "npm audit --audit-level=high && ", ""},
		{"audit after build", "npm audit --audit-level=high && npm run build", "npm run build && npm audit --audit-level=high"},
		{"audit omit dev", "npm audit --audit-level=high", "npm audit --audit-level=high --omit=dev"},
		{"audit production", "npm audit --audit-level=high", "npm audit --audit-level=high --production"},
		{"audit level critical", "--audit-level=high", "--audit-level=critical"},
		{"audit masked ||", auditStep, "        run: cd ui && npm ci && (npm audit --audit-level=high || true) && npm run build\n"},
		{"audit masked set +e", auditStep, "        run: set +e; cd ui && npm ci && npm audit --audit-level=high && npm run build\n"},
		{"audit if false", auditStep, auditStep + "        if: false\n"},
		{"audit continue-on-error", auditStep, auditStep + "        continue-on-error: true\n"},
		{"dist diff removed", diffFull, "        run: echo skip\n"},
		{"dist diff masked ||", diffStep, diffStep + " || true"},
		{"dist diff masked ; true", diffStep, diffStep + "; true"},
		{"dist diff continue-on-error", diffStep, "        continue-on-error: true\n" + diffStep},
		{"dist diff if false", diffStep, "        if: false\n" + diffStep},
		{"dist diff before build", buildBlock + diffBlock, diffBlock + buildBlock},
		{"untracked check dropped", " && test -z \"$(" + uiStatusCmd + ")\"", ""},
		{"make ui-test removed", uiTestLine, ""},
		// Review round 2: edits that keep every substring but fail open.
		{"audit step trailing line", auditStep, "        run: |\n          cd ui && npm ci && npm audit --audit-level=high && npm run build\n          echo done\n"},
		{"dist step trailing line", diffFull, "        run: |\n          git diff --exit-code -- internal/ui/dist && test -z \"$(" + uiStatusCmd + ")\"\n          echo done\n"},
		{"audit step shell bash {0}", auditStep, auditStep + "        shell: bash {0}\n"},
		{"audit piped to tee", "npm audit --audit-level=high &&", "npm audit --audit-level=high | tee audit.txt &&"},
		{"dist step shell sh", diffFull, diffFull + "        shell: sh\n"},
		{"job defaults shell", "  ui:\n", "  ui:\n    defaults:\n      run:\n        shell: bash {0}\n"},
		{"workflow defaults shell", "\njobs:\n", "\ndefaults:\n  run:\n    shell: bash {0}\njobs:\n"},
		{"inline npm_config_omit", "npm audit --audit-level=high", "npm_config_omit=dev npm audit --audit-level=high"},
		{"inline NPM_CONFIG_OMIT", "npm audit --audit-level=high", "NPM_CONFIG_OMIT=dev npm audit --audit-level=high"},
		{"step env npm_config_omit", auditStep, auditStep + "        env:\n          npm_config_omit: dev\n"},
		{"step env NPM_CONFIG_PRODUCTION", auditStep, auditStep + "        env:\n          NPM_CONFIG_PRODUCTION: 'true'\n"},
		{"job env npm_config_omit", "  ui:\n", "  ui:\n    env:\n      npm_config_omit: dev\n"},
		// Review round 3: audit-disabling edits a flag deny-list cannot enumerate.
		{"audit level none last wins", "npm audit --audit-level=high", "npm audit --audit-level=high --audit-level=none"},
		{"audit abbreviated --audit-l=none", "npm audit --audit-level=high", "npm audit --audit-level=high --audit-l=none"},
		{"audit abbreviated --produc", "npm audit --audit-level=high", "npm audit --audit-level=high --produc"},
		{"inline NODE_ENV=production", "npm audit --audit-level=high", "NODE_ENV=production npm audit --audit-level=high"},
		{"env wrapper NODE_ENV=production", "npm audit --audit-level=high", "env NODE_ENV=production npm audit --audit-level=high"},
		{"step env NODE_ENV", auditStep, auditStep + "        env:\n          NODE_ENV: production\n"},
		{"job env NODE_ENV", "  ui:\n", "  ui:\n    env:\n      NODE_ENV: production\n"},
		{"workflow env NODE_ENV", "  GOTOOLCHAIN: local\n", "  GOTOOLCHAIN: local\n  NODE_ENV: production\n"},
		{"dist step weakened", "git diff --exit-code -- internal/ui/dist &&", "git diff --exit-code --quiet -- internal/ui/dist &&"},
		// Review round 4: other step keys and steps between build and dist.
		{"dist step working-directory", diffFull, diffFull + "        working-directory: ui\n"},
		{"build step working-directory", auditStep, auditStep + "        working-directory: ui\n"},
		{"dist step timeout-minutes", diffFull, diffFull + "        timeout-minutes: 1\n"},
		{"dist step env", diffFull, diffFull + "        env:\n          FOO: bar\n"},
		{"step between build and dist", diffBlock, "      - run: git checkout -- internal/ui/dist\n" + diffBlock},
		{"job defaults working-directory", "  ui:\n", "  ui:\n    defaults:\n      run:\n        working-directory: ui\n"},
		{"workflow defaults working-directory", "\njobs:\n", "\ndefaults:\n  run:\n    working-directory: ui\njobs:\n"},
		{"workflow env npm_config_omit", "  GOTOOLCHAIN: local\n", "  GOTOOLCHAIN: local\n  npm_config_omit: dev\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(raw, c.old) {
				t.Fatalf("anchor %q not found in ci.yml", c.old)
			}
			mut := strings.Replace(raw, c.old, c.new, 1)
			var w workflow
			if err := yaml.Unmarshal([]byte(mut), &w); err != nil {
				t.Fatalf("mutated yaml does not parse: %v", err)
			}
			if len(checkUIJob(w)) == 0 {
				t.Errorf("mutation %q left the ui job check green", c.name)
			}
		})
	}
}

// ci.yml and leak-gate.yml are callable so the release workflow can gate on them, and the ui job
// needs Go as well as Node: the journey's Playwright webServer is `go run ../e2e/passkeyjourney`,
// and under GOTOOLCHAIN=local the runner's preinstalled Go would refuse go.mod's version.
func TestCICallableAndUIJobHasGo(t *testing.T) {
	for _, f := range []string{"ci.yml", "leak-gate.yml"} {
		w, _ := loadWorkflow(t, wfDir+f)
		if _, ok := w.On["workflow_call"]; !ok {
			t.Errorf("%s must declare workflow_call so release.yml can run it on the tag", f)
		}
	}
	w, _ := loadWorkflow(t, ciPath)
	hasGo, hasNode := false, false
	for _, s := range w.Jobs["ui"].Steps {
		hasGo = hasGo || strings.HasPrefix(s.Uses, "actions/setup-go@")
		hasNode = hasNode || strings.HasPrefix(s.Uses, "actions/setup-node@")
	}
	if !hasGo || !hasNode {
		t.Errorf("ui job needs setup-go and setup-node (setup-go=%v setup-node=%v)", hasGo, hasNode)
	}
}

// Every job that runs Go needs setup-go (GOTOOLCHAIN=local never downloads a toolchain).
func TestCIGoJobsHaveSetupGo(t *testing.T) {
	needsGo := regexp.MustCompile(`\bgo (build|vet|test|run|tool)\b|\bmake (test|build|vet|snapshot|repro|release-tools|staticcheck|govulncheck|fmt-check|license-check|leakcheck|ui-test|e2e-p95)\b|scripts/repro-build\.sh|scripts/leak|scripts/license`)
	for _, path := range workflowPaths(t) {
		w, _ := loadWorkflow(t, path)
		for name, j := range w.Jobs {
			uses, runs := false, false
			for _, s := range j.Steps {
				uses = uses || strings.HasPrefix(s.Uses, "actions/setup-go@")
				runs = runs || needsGo.MatchString(s.Run)
			}
			if runs && !uses {
				t.Errorf("%s job %s runs Go but has no actions/setup-go step", filepath.Base(path), name)
			}
		}
	}
}

func TestNoPrivilegedTriggers(t *testing.T) {
	for _, path := range workflowPaths(t) {
		w, _ := loadWorkflow(t, path)
		for _, bad := range []string{"pull_request_target", "workflow_run"} {
			if _, ok := w.On[bad]; ok {
				t.Errorf("%s: trigger %s is not allowed", filepath.Base(path), bad)
			}
		}
	}
}

// pr-title reads the PR title from the event only: no checkout, no commands.
func TestPRTitleWorkflow(t *testing.T) {
	w, _ := loadWorkflow(t, wfDir+"pr-title.yml")
	for name, j := range w.Jobs {
		for _, s := range j.Steps {
			if strings.HasPrefix(s.Uses, "actions/checkout@") || s.Run != "" {
				t.Errorf("job %s: pr-title must not check out code or run commands", name)
			}
		}
	}
}

// releaseValidateRun is the audited validate script; any edit must be reviewed against the gates.
const releaseValidateRun = `set -euo pipefail
if [ "$EVENT" = workflow_dispatch ] && [ "$DRY_RUN" != true ]; then
  echo "::error::a manual run is a dry run only; publish by pushing a version tag" >&2
  exit 1
fi
if [ "$REF_TYPE" != tag ]; then
  [ "$EVENT" = workflow_dispatch ] || { echo "::error::not a tag: $REF_NAME" >&2; exit 1; }
  echo "dry run from branch $REF_NAME: no tag to validate"
  exit 0
fi
if ! [[ "$REF_NAME" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "::error::tag '$REF_NAME' is not vMAJOR.MINOR.PATCH[-prerelease]" >&2
  exit 1
fi
# fetch-depth: 0 already fetched refs/remotes/origin/*; no credentials here, so no fetch.
if ! git rev-parse --verify --quiet refs/remotes/origin/main >/dev/null; then
  echo "::error::refs/remotes/origin/main is missing; cannot check reachability from main" >&2
  exit 1
fi
if ! git merge-base --is-ancestor "$GITHUB_SHA" refs/remotes/origin/main; then
  echo "::error::tag $REF_NAME ($GITHUB_SHA) is not reachable from main" >&2
  exit 1
fi
echo "tag $REF_NAME at $GITHUB_SHA is valid and reachable from main"
`

// The release workflow's gates (docs/design/oss-3-release-engineering.md §3.3): nothing is
// published from a bad tag, from a commit outside main, or before CI and the leak gate pass.
func TestReleaseWorkflowGates(t *testing.T) {
	w, raw := loadWorkflow(t, releasePath)
	if _, ok := w.On["push"]; !ok {
		t.Error("release must trigger on tag push")
	}
	wd, ok := w.On["workflow_dispatch"].(map[string]any)
	if !ok {
		t.Fatal("release needs workflow_dispatch for the dry run")
	}
	if in, _ := wd["inputs"].(map[string]any); in["dry_run"] == nil {
		t.Error("workflow_dispatch needs a dry_run input")
	}
	needs := func(job string) []string {
		var out []string
		switch n := w.Jobs[job].Needs.(type) {
		case string:
			out = []string{n}
		case []any:
			for _, v := range n {
				out = append(out, fmt.Sprint(v))
			}
		}
		return out
	}
	for _, job := range []string{"validate", "ci", "leak-gate", "release", "dry-run", "ci-check"} {
		if _, ok := w.Jobs[job]; !ok {
			t.Fatalf("release.yml missing job %q", job)
		}
	}
	if w.Jobs["ci"].Uses != "./.github/workflows/ci.yml" || w.Jobs["leak-gate"].Uses != "./.github/workflows/leak-gate.yml" {
		t.Error("ci and leak-gate jobs must call the local ci.yml and leak-gate.yml workflows")
	}
	for _, j := range []string{"ci", "leak-gate", "ci-check"} {
		if !slices.Contains(needs(j), "validate") {
			t.Errorf("job %s must need validate", j)
		}
	}
	for _, j := range []string{"release", "dry-run"} {
		for _, n := range []string{"validate", "ci-check", "ci", "leak-gate"} {
			if !slices.Contains(needs(j), n) {
				t.Errorf("job %s must need %s", j, n)
			}
		}
	}
	if !slices.Contains(needs("ci"), "ci-check") {
		t.Error("ci must need ci-check")
	}
	if _, ok := w.Jobs["reproduce"]; ok {
		t.Error("release.yml must not have a post-release reproduce job (CI's repro job covers reproducibility)")
	}
	for name, j := range w.Jobs {
		for _, s := range j.Steps {
			if strings.Contains(s.Run, "reproduce-release.sh") {
				t.Errorf("job %s must not run scripts/reproduce-release.sh (it is a manual tool)", name)
			}
		}
	}
	// ci-check: skip the CI re-run only when the tagged commit already passed ci.yml as a push run on main.
	cc := w.Jobs["ci-check"]
	if cc.Uses != "" || cc.If != nil || cc.ContinueOnError != nil {
		t.Error("ci-check must be a plain job: no uses, if or continue-on-error")
	}
	if cc.Outputs["passed"] != "${{ steps.check.outputs.passed }}" {
		t.Errorf("ci-check must output passed from its check step, got %v", cc.Outputs)
	}
	var ccRun []string
	for _, s := range cc.Steps {
		if s.Uses != "" {
			t.Errorf("ci-check must not use actions (gh and jq are preinstalled), got %q", s.Uses)
		}
		ccRun = append(ccRun, s.Run)
	}
	ccr := strings.Join(strings.Fields(strings.Join(ccRun, "\n")), " ")
	for _, want := range []string{
		"actions/workflows/ci.yml/runs", "head_sha=$GITHUB_SHA", "event=push", "branch=main", "status=success",
		`.head_sha == $sha`, `.event == "push"`, `.head_branch == "main"`, `.conclusion == "success"`,
		"passed=false", "passed=true", `[ "$EVENT" = push ]`, `>> "$GITHUB_OUTPUT"`,
	} {
		if !strings.Contains(ccr, want) {
			t.Errorf("ci-check must contain %q", want)
		}
	}
	if strings.Count(ccr, "passed=true") != 1 {
		t.Error("ci-check must set passed=true in exactly one place (fail closed)")
	}
	if !strings.Contains(raw, `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`) {
		t.Error("validate must check the tag format")
	}
	if !strings.Contains(raw, "git merge-base --is-ancestor") || !strings.Contains(raw, "origin/main") {
		t.Error("validate must check that the tag commit is reachable from main")
	}
	for job, want := range map[string]string{
		"release": "push",
		"dry-run": "workflow_dispatch",
	} {
		got, _ := w.Jobs[job].If.(string)
		for _, sub := range []string{
			"!cancelled()",
			"github.event_name == '" + want + "'",
			"needs.validate.result == 'success'",
			"needs.leak-gate.result == 'success'",
			"(needs.ci.result == 'success' || (needs.ci.result == 'skipped' && needs.ci-check.outputs.passed == 'true'))",
		} {
			if !strings.Contains(got, sub) {
				t.Errorf("job %s: if must contain %q, got %v", job, sub, w.Jobs[job].If)
			}
		}
		if strings.Contains(got, "always()") || strings.Contains(got, "||") && !strings.Contains(got, "&& (needs.ci.result == 'success' || (needs.ci.result == 'skipped' && needs.ci-check.outputs.passed == 'true'))") {
			t.Errorf("job %s: if has an unexpected bypass: %v", job, w.Jobs[job].If)
		}
		wantIf := "${{ !cancelled() && github.event_name == '" + want + "' && needs.validate.result == 'success' && needs.leak-gate.result == 'success' && (needs.ci.result == 'success' || (needs.ci.result == 'skipped' && needs.ci-check.outputs.passed == 'true')) }}"
		if got != wantIf {
			t.Errorf("job %s: if must be exactly %q, got %q", job, wantIf, got)
		}
	}
	if got, _ := w.Jobs["ci"].If.(string); got != "${{ needs.ci-check.outputs.passed != 'true' }}" {
		t.Errorf("ci must run unless ci-check passed, got %v", w.Jobs["ci"].If)
	}
	for _, job := range []string{"validate", "release", "dry-run"} {
		if w.Jobs[job].ContinueOnError != nil {
			t.Errorf("job %s must not set continue-on-error", job)
		}
	}
	if w.Jobs["validate"].If != nil {
		t.Error("validate must not have an if")
	}
	if w.Jobs["ci"].Secrets != nil {
		t.Error("ci must not receive secrets (ci.yml needs none)")
	}
	if w.Defaults.Run.Shell != "" || w.Defaults.Run.WorkingDirectory != "" ||
		w.Jobs["validate"].Defaults.Run.Shell != "" || w.Jobs["validate"].Defaults.Run.WorkingDirectory != "" {
		t.Error("no defaults.run shell/working-directory at workflow level or on validate (a custom shell can skip the script)")
	}
	if len(w.Jobs["validate"].Env) != 0 {
		t.Error("validate job must not set env (BASH_ENV etc. could alter the script)")
	}
	if !reflect.DeepEqual(w.Env, map[string]any{"GOTOOLCHAIN": "local"}) {
		t.Errorf("workflow env must be exactly GOTOOLCHAIN=local, got %v", w.Env)
	}
	validateRuns := 0
	for _, s := range w.Jobs["validate"].Steps {
		if s.If != nil || s.ContinueOnError != nil {
			t.Errorf("validate step %q must not have if or continue-on-error", s.Name)
		}
		if s.Shell != "" || s.Run != "" && len(s.Extra) != 0 {
			t.Errorf("validate step %q: no shell override (a custom shell can skip the script) and no extra keys, got shell %q %v", s.Name, s.Shell, s.Extra)
		}
		if s.Run != "" {
			wantEnv := map[string]any{
				"EVENT":    "${{ github.event_name }}",
				"DRY_RUN":  "${{ inputs.dry_run }}",
				"REF_TYPE": "${{ github.ref_type }}",
				"REF_NAME": "${{ github.ref_name }}",
			}
			if !reflect.DeepEqual(s.Env, wantEnv) {
				t.Errorf("validate step env must be exactly %v, got %v", wantEnv, s.Env)
			}
			validateRuns++
			if s.Run != releaseValidateRun {
				t.Errorf("validate run differs from the audited script:\n%s", s.Run)
			}
		}
	}
	if validateRuns != 1 {
		t.Errorf("validate must have exactly one run step, got %d", validateRuns)
	}
	snap := false
	for _, s := range w.Jobs["dry-run"].Steps {
		snap = snap || strings.Contains(s.Run, "make snapshot")
	}
	if !snap {
		t.Error("dry-run must run `make snapshot` (goreleaser --snapshot)")
	}
}

func TestReleaseWorkflow(t *testing.T) {
	w, raw := loadWorkflow(t, releasePath)
	j, ok := w.Jobs["release"]
	if !ok {
		t.Fatal("release job missing")
	}
	login := false
	for _, s := range j.Steps {
		if strings.HasPrefix(s.Uses, "docker/login-action@") {
			login = s.With["registry"] == "ghcr.io" && s.With["password"] == "${{ secrets.GITHUB_TOKEN }}"
		}
	}
	if !login {
		t.Error("release job must log in to ghcr.io with secrets.GITHUB_TOKEN")
	}
	for _, want := range []string{
		"GITHUB_REPOSITORY_OWNER: ${{ github.repository_owner }}",
		"GITHUB_REPOSITORY: ${{ github.repository }}",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("release must pass %q to goreleaser", want)
		}
	}
	if strings.Contains(raw, "COSIGN_KEY") || strings.Contains(raw, "COSIGN_PRIVATE_KEY") || strings.Contains(raw, "--key") {
		t.Error("signing must be keyless: no long-lived cosign key")
	}
	for _, want := range []string{"cosign sign --yes", "cosign attest --yes --type cyclonedx", "actions/attest-build-provenance@", "subject-checksums: dist/checksums.txt"} {
		if !strings.Contains(raw, want) {
			t.Errorf("release workflow is missing %q", want)
		}
	}
	if strings.Contains(raw, "secrets.") && strings.Count(raw, "secrets.") != strings.Count(raw, "secrets.GITHUB_TOKEN") {
		t.Error("release must use only GITHUB_TOKEN and OIDC; no other secrets")
	}
	g, err := os.ReadFile("../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"sboms:", "cyclonedx-json=$document", "signs:", "sign-blob", "${artifact}.sigstore.json"} {
		if !strings.Contains(string(g), want) {
			t.Errorf(".goreleaser.yaml is missing %q", want)
		}
	}
	if strings.Contains(string(g), "--key") {
		t.Error(".goreleaser.yaml must sign keyless")
	}
}

// The GitHub release goes to the repository the workflow runs in (the one `gh release upload`
// and docs/VERIFYING.md use), never to a hard-coded slug; archive entries are normalised so one
// commit gives identical archives; the image is labelled Apache-2.0.
func TestGoreleaserRepoAndReproducibleArchives(t *testing.T) {
	raw, err := os.ReadFile("../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	type info struct {
		Owner string `yaml:"owner"`
		Group string `yaml:"group"`
		Mtime string `yaml:"mtime"`
	}
	var g struct {
		Release struct {
			GitHub struct {
				Owner string `yaml:"owner"`
				Name  string `yaml:"name"`
			} `yaml:"github"`
		} `yaml:"release"`
		Archives []struct {
			Files []struct {
				Src  string `yaml:"src"`
				Info info   `yaml:"info"`
			} `yaml:"files"`
			BuildsInfo info `yaml:"builds_info"`
		} `yaml:"archives"`
	}
	if err := yaml.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	gh := g.Release.GitHub
	if !strings.Contains(gh.Owner, ".Env.GITHUB_REPOSITORY") || !strings.Contains(gh.Name, ".Env.GITHUB_REPOSITORY") {
		t.Errorf("release.github must derive owner/name from GITHUB_REPOSITORY, got %q / %q", gh.Owner, gh.Name)
	}
	if len(g.Archives) == 0 {
		t.Fatal("no archives configured")
	}
	want := info{Owner: "root", Group: "root", Mtime: "{{ .CommitDate }}"}
	for _, a := range g.Archives {
		if a.BuildsInfo != want {
			t.Errorf("builds_info must be %+v, got %+v", want, a.BuildsInfo)
		}
		have := map[string]bool{}
		for _, f := range a.Files {
			have[f.Src] = true
			if f.Info != want {
				t.Errorf("archive file %q needs info %+v, got %+v", f.Src, want, f.Info)
			}
		}
		for _, w := range []string{"LICENSE", "NOTICE", "README.md", "CHANGELOG.md"} {
			if !have[w] {
				t.Errorf("archive files must include %s", w)
			}
		}
	}
	if !strings.Contains(string(raw), "org.opencontainers.image.licenses: Apache-2.0") {
		t.Error("image licence label must be Apache-2.0")
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package migrationdocs holds consistency tests for a rotation-checklist
// directory (MIG-1): the rotation checklist must cover exactly the imported
// names, and the docs must never contain secret values.
//
// By default the tests run against the fixture in testdata/ (fake names only).
// Set TAILVAULT_MIGRATION_DOCS to a directory holding the same three files to
// check real data; the real files live in the private ops repo, not here.
package migrationdocs

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// ownData is true when running against $TAILVAULT_MIGRATION_DOCS instead of the
// fixture. Assertions that name fixture-specific folders are skipped in that mode.
var ownData = os.Getenv("TAILVAULT_MIGRATION_DOCS") != ""

// docDir is the directory under test: $TAILVAULT_MIGRATION_DOCS, else the fixture.
var docDir = func() string {
	if d := os.Getenv("TAILVAULT_MIGRATION_DOCS"); d != "" {
		return d
	}
	return "testdata"
}()

type entry struct {
	Path        string   `yaml:"path"`
	Tier        string   `yaml:"tier"`
	Kind        string   `yaml:"kind"`
	Provider    string   `yaml:"provider"`
	Rotate      string   `yaml:"rotate"`
	RotateDocs  []string `yaml:"rotate_docs"`
	Action      string   `yaml:"action"`
	Consumers   string   `yaml:"consumers"`
	Blast       string   `yaml:"blast_radius"`
	Scoped      string   `yaml:"scoped_or_short_lived"`
	Followup    string   `yaml:"tailvault_followup"`
	Duplicates  []string `yaml:"duplicates"`
	Status      string   `yaml:"status"`
	AfterMIG2   bool     `yaml:"rotate_after_mig2"`
	Underlying  string   `yaml:"underlying_tier"`
	HermesEnv   string   `yaml:"hermes_env_loaded"`
	PlaybookKey string   `yaml:"playbook"`
}

type dupGroup struct {
	ID          string   `yaml:"id"`
	Description string   `yaml:"description"`
	Confidence  string   `yaml:"confidence"`
	Paths       []string `yaml:"paths"`
	Status      string   `yaml:"status"`
}

// checklist lists every legal top-level key. The YAML is decoded with
// KnownFields(true), so any extra key (for example a stray `value:`) fails.
type checklist struct {
	Version       int               `yaml:"version"`
	Generated     string            `yaml:"generated"`
	Note          string            `yaml:"note"`
	SourceList    string            `yaml:"source_list"`
	Tiers         map[string]string `yaml:"tiers"`
	HermesFolders []string          `yaml:"hermes_auto_loaded_folders"`
	Entries       []entry           `yaml:"entries"`
	Duplicates    []dupGroup        `yaml:"duplicates"`
}

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(docDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// sourceNames parses imported-names.txt: import log lines "+ <path>"; the
// "###", "N created" and "reminder:" lines are log noise.
func sourceNames(t *testing.T) []string {
	t.Helper()
	var names []string
	for i, l := range strings.Split(read(t, "imported-names.txt"), "\n") {
		l = strings.TrimRight(l, "\r")
		switch {
		case l == "", strings.HasPrefix(l, "### "), strings.HasPrefix(l, "reminder:"):
		case regexp.MustCompile(`^\d+ created$`).MatchString(l):
		case strings.HasPrefix(l, "+ "):
			p := strings.TrimPrefix(l, "+ ")
			if strings.ContainsAny(p, " =\t") || strings.Count(p, "/") < 2 {
				t.Fatalf("imported-names.txt:%d does not look like a bare path: %q", i+1, p)
			}
			names = append(names, p)
		default:
			t.Fatalf("imported-names.txt:%d unexpected line (names only allowed): %q", i+1, l)
		}
	}
	return names
}

func loadChecklist(t *testing.T) checklist {
	t.Helper()
	var c checklist
	dec := yaml.NewDecoder(strings.NewReader(read(t, "rotation-checklist.yaml")))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSourceListHasUniquePaths(t *testing.T) {
	names := sourceNames(t)
	if len(names) == 0 {
		t.Fatal("source list is empty")
	}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Errorf("duplicate source path %s", n)
		}
		seen[n] = true
	}
}

func TestEveryImportedPathAppearsExactlyOnceInYAML(t *testing.T) {
	names := sourceNames(t)
	c := loadChecklist(t)
	count := map[string]int{}
	for _, e := range c.Entries {
		count[e.Path]++
	}
	for _, n := range names {
		if count[n] != 1 {
			t.Errorf("path %s appears %d times in rotation-checklist.yaml, want 1", n, count[n])
		}
		delete(count, n)
	}
	for p := range count {
		t.Errorf("rotation-checklist.yaml has path not in the source list: %s", p)
	}
	if len(c.Entries) != len(names) {
		t.Errorf("entries = %d, names = %d", len(c.Entries), len(names))
	}
}

func TestMarkdownListsEveryPath(t *testing.T) {
	md := read(t, "rotation-checklist.md")
	for _, n := range sourceNames(t) {
		if !strings.Contains(md, "`"+n+"`") {
			t.Errorf("rotation-checklist.md is missing %s", n)
		}
	}
}

func TestEntryFields(t *testing.T) {
	c := loadChecklist(t)
	validTier := map[string]bool{"T0": true, "T1": true, "T2": true, "T3": true, "RETIRED": true}
	for _, e := range c.Entries {
		if !validTier[e.Tier] {
			t.Errorf("%s: bad tier %q", e.Path, e.Tier)
		}
		if e.Status != "" {
			t.Errorf("%s: status must be blank for the human, got %q", e.Path, e.Status)
		}
		if e.Provider == "" || e.Consumers == "" || e.Blast == "" || e.Scoped == "" || e.Followup == "" || e.Rotate == "" {
			t.Errorf("%s: missing a required field", e.Path)
		}
		switch e.Tier {
		case "T3":
			if !strings.Contains(e.Rotate, "No rotation; consider moving to plain config") {
				t.Errorf("%s: T3 entry must say no rotation / plain config", e.Path)
			}
		case "RETIRED":
			if e.Action != "revoke-at-source-then-delete" && e.Action != "delete-after-confirming-unused" {
				t.Errorf("%s: retired entry has action %q", e.Path, e.Action)
			}
			if e.Action == "revoke-at-source-then-delete" && !strings.Contains(e.Rotate, "revoke at source, then delete") {
				t.Errorf("%s: retired credential must recommend revoke-then-delete", e.Path)
			}
		default:
			hasSteps := len(e.RotateDocs) > 0 || strings.Contains(strings.ToLower(e.Rotate), "replace")
			if !hasSteps || len(e.Rotate) < 40 {
				t.Errorf("%s: non-T3 entry needs rotate steps with docs or an explicit replace note", e.Path)
			}
			if e.Action != "rotate" {
				t.Errorf("%s: action = %q, want rotate", e.Path, e.Action)
			}
		}
		for _, u := range e.RotateDocs {
			if !strings.HasPrefix(u, "https://") {
				t.Errorf("%s: doc link must be https: %s", e.Path, u)
			}
		}
	}
}

// Nothing that is plainly a credential by name may be marked T3 (config).
func TestNoCredentialNamedEntryIsT3(t *testing.T) {
	cred := regexp.MustCompile(`(PASSWORD|PASS|_PW|SECRET|TOKEN|_KEY|PSK|AUTHKEY|_PIT|_P8|API_KEY)$|^(PASS|API_KEY|PASSWORD)$`)
	allowed := regexp.MustCompile(`_PUBLISHABLE_KEY$`)
	for _, e := range loadChecklist(t).Entries {
		name := e.Path[strings.LastIndex(e.Path, "/")+1:]
		if e.Tier == "T3" && cred.MatchString(name) && !allowed.MatchString(name) {
			t.Errorf("%s: credential-looking name marked T3", e.Path)
		}
	}
	// Admin/identity folders must not be lower than T0 unless the entry is an identifier.
	for _, e := range loadChecklist(t).Entries {
		if ownData {
			break // the fragments below name fixture folders
		}
		for _, frag := range []string{"/example-hypervisor", "/example-mesh/", "/example-deploy/", "/example-dns", "/example-admin/"} {
			if strings.Contains(e.Path, frag) && (e.Tier == "T1" || e.Tier == "T2") {
				t.Errorf("%s: admin system entry rated %s, expected T0 (or T3 for identifiers)", e.Path, e.Tier)
			}
		}
	}
}

func TestDuplicatesReferenceRealPathsAndHaveBlankStatus(t *testing.T) {
	known := map[string]bool{}
	for _, n := range sourceNames(t) {
		known[n] = true
	}
	c := loadChecklist(t)
	if len(c.Duplicates) == 0 {
		t.Fatal("no duplicates section")
	}
	ids := map[string]bool{}
	for _, d := range c.Duplicates {
		ids[d.ID] = true
		if d.Status != "" {
			t.Errorf("%s: status must be blank", d.ID)
		}
		if len(d.Paths) < 2 {
			t.Errorf("%s: duplicate group needs >= 2 paths", d.ID)
		}
		for _, p := range d.Paths {
			if !known[p] {
				t.Errorf("%s: unknown path %s", d.ID, p)
			}
		}
	}
	for _, e := range c.Entries {
		for _, id := range e.Duplicates {
			if !ids[id] {
				t.Errorf("%s: references unknown duplicate id %s", e.Path, id)
			}
		}
	}
}

// valuePatterns detect credential-shaped strings in docs. Names and doc URLs
// are fine; values are not.
var valuePatterns = map[string]*regexp.Regexp{
	"pem block":         regexp.MustCompile(`-----BEGIN [A-Z ]*(PRIVATE KEY|CERTIFICATE|PGP)`),
	"openai/stripe key": regexp.MustCompile(`\b(sk|rk|pk)_(live|test)_[A-Za-z0-9]{8,}|\bsk-[A-Za-z0-9_-]{16,}`),
	"github token":      regexp.MustCompile(`\b(ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{16,}`),
	"slack token":       regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`),
	"aws key":           regexp.MustCompile(`\b(AKIA|ASIA)[A-Z0-9]{16}\b`),
	"telegram token":    regexp.MustCompile(`\b\d{8,10}:[A-Za-z0-9_-]{30,}`),
	"jwt":               regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.`),
	"url credentials":   regexp.MustCompile(`[a-z][a-z0-9+.-]*://[^/\s:@"]+:[^/\s@"]+@`),
	"long hex":          regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`),
	"long token":        regexp.MustCompile(`[A-Za-z0-9]{32,}`),
	"bearer value":      regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]{20,}`),
}

// A NAME=value assignment where NAME is one of the imported names.
func assignmentFinder(t *testing.T) *regexp.Regexp {
	t.Helper()
	set := map[string]bool{}
	for _, n := range sourceNames(t) {
		set[n[strings.LastIndex(n, "/")+1:]] = true
	}
	var alts []string
	for n := range set {
		alts = append(alts, regexp.QuoteMeta(n))
	}
	return regexp.MustCompile(`\b(` + strings.Join(alts, "|") + `)\s*[=:]\s*["']?[^\s"'` + "`" + `|)]{1,}`)
}

func TestDocsContainNoSecretValues(t *testing.T) {
	assign := assignmentFinder(t)
	for _, f := range []string{"rotation-checklist.md", "rotation-checklist.yaml", "imported-names.txt"} {
		body := read(t, f)
		for what, re := range valuePatterns {
			if m := re.FindString(body); m != "" {
				t.Errorf("%s: looks like a %s (%d chars)", f, what, len(m))
			}
		}
		if f == "imported-names.txt" {
			continue
		}
		// YAML keys such as `path: "..."` never use an imported name as the key,
		// but a rotate step could say `FOO=bar`; reject that shape.
		for _, m := range assign.FindAllString(body, -1) {
			t.Errorf("%s: NAME=value assignment of an imported name (%d chars)", f, len(m))
		}
	}
}

func TestOrderOfOperationsPresent(t *testing.T) {
	md := read(t, "rotation-checklist.md")
	for _, want := range []string{"## Order of operations", "T0 first", "new version", "30 days", "MIG-2", "Revoke the old credential"} {
		if !strings.Contains(md, want) {
			t.Errorf("order of operations missing %q", want)
		}
	}
}

// TestHermesConsumedFlaggedAfterMIG2 derives the expectation from the
// auto-loaded folder list (a copy of the old sources file, names
// only) recorded in the YAML: credentials in those folders must wait for
// MIG-2; credentials elsewhere must not.
func TestHermesConsumedFlaggedAfterMIG2(t *testing.T) {
	c := loadChecklist(t)
	loaded := map[string]bool{}
	for _, f := range c.HermesFolders {
		loaded[strings.TrimSuffix(f, "/")] = true
	}
	if len(loaded) < 3 {
		t.Fatalf("hermes_auto_loaded_folders has %d entries, want the full sources list", len(loaded))
	}
	// Folders that hold the highest-risk credentials and are NOT auto-loaded
	// must never be delayed behind MIG-2.
	notLoaded := []string{"shared/prod/example-network", "example-project/prod/legacy"}
	for _, f := range notLoaded {
		if ownData {
			break // fixture-specific folders
		}
		if loaded[f] {
			t.Errorf("%s must not be in hermes_auto_loaded_folders", f)
		}
	}
	for _, f := range []string{"example-agent/prod", "shared/prod/example-mesh", "shared/prod/example-deploy"} {
		if ownData {
			break // fixture-specific folders
		}
		if !loaded[f] {
			t.Errorf("%s should be in hermes_auto_loaded_folders", f)
		}
	}
	for _, e := range c.Entries {
		i := strings.LastIndex(e.Path, "/")
		folder := e.Path[:i]
		inLoaded := loaded[folder]
		if inLoaded && !strings.HasPrefix(e.HermesEnv, "yes") {
			t.Errorf("%s: folder is auto-loaded but hermes_env_loaded = %q", e.Path, e.HermesEnv)
		}
		if !inLoaded && !strings.HasPrefix(e.HermesEnv, "no") {
			t.Errorf("%s: folder is not auto-loaded but hermes_env_loaded = %q", e.Path, e.HermesEnv)
		}
		identity := strings.Contains(e.Path, "/hermes-agent/") && e.Kind == "credential" && e.Tier != "RETIRED"
		want := (inLoaded && e.Kind == "credential" && e.Tier != "RETIRED") || identity
		if e.AfterMIG2 != want {
			t.Errorf("%s: rotate_after_mig2 = %v, want %v", e.Path, e.AfterMIG2, want)
		}
	}
	// The T0 credentials in non-auto-loaded folders must not wait.
	for _, e := range c.Entries {
		if e.Tier == "T0" && e.Kind == "credential" && !strings.Contains(e.Path, "/hermes-agent/") && !loaded[e.Path[:strings.LastIndex(e.Path, "/")]] && e.AfterMIG2 {
			t.Errorf("%s: not auto-loaded, must not wait for MIG-2", e.Path)
		}
	}
}

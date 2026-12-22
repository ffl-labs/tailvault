// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer_test

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/importer"
)

var update = flag.Bool("update", false, "rewrite golden files")

// ---- in-memory vault (Sink) ----

type vsecret struct {
	contract.Secret
	value string
	hist  []string
}

type fakeVault struct {
	mu       sync.Mutex
	secrets  map[string]*vsecret
	events   []importer.EventBatch
	checks   int
	failPath string // Create fails for this path
	noStep   bool   // Check answers step-up required
}

func newVault() *fakeVault { return &fakeVault{secrets: map[string]*vsecret{}} }

func (v *fakeVault) List(_ context.Context, prefix string) ([]contract.Secret, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []contract.Secret
	for p, s := range v.secrets {
		if strings.HasPrefix(p, prefix) {
			out = append(out, s.Secret)
		}
	}
	return out, nil
}

func (v *fakeVault) Create(_ context.Context, r importer.CreateRequest) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if r.Path == v.failPath {
		return contract.NewProblem(contract.CodeInternal, "boom")
	}
	if _, ok := v.secrets[r.Path]; ok {
		return contract.NewProblem(contract.CodeInvalidRequest, "exists")
	}
	v.secrets[r.Path] = &vsecret{Secret: contract.Secret{ID: "sec_" + r.Path, Path: r.Path, Kind: r.Kind, CurrentVersion: 1, Metadata: r.Metadata}, value: r.Value, hist: []string{r.Value}}
	return nil
}

func (v *fakeVault) Rotate(_ context.Context, id, value string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, s := range v.secrets {
		if s.ID == id {
			s.value = value
			s.hist = append(s.hist, value)
			s.CurrentVersion++
			return nil
		}
	}
	return contract.NewProblem(contract.CodeNotFound, "no such secret")
}

func (v *fakeVault) Check(_ context.Context, items []importer.CheckItem) (map[string]string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.checks++
	if v.noStep {
		return nil, contract.NewProblem(contract.CodeStepUpRequired, "step-up required")
	}
	out := map[string]string{}
	for _, it := range items {
		s, ok := v.secrets[it.Path]
		switch {
		case !ok:
			out[it.Path] = "absent"
		case importer.Fingerprint(it.Path, s.value) == it.Fingerprint:
			out[it.Path] = importer.StateSame
		default:
			out[it.Path] = importer.StateDifferent
		}
	}
	return out, nil
}

func (v *fakeVault) Events(_ context.Context, b importer.EventBatch) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.events = append(v.events, b)
	return nil
}

func (v *fakeVault) value(path string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	if s, ok := v.secrets[path]; ok {
		return s.value
	}
	return "<absent>"
}

// ---- helpers ----

func td(name string) string { return filepath.Join("testdata", "formats", name) }

func items(t *testing.T, file, format string, all bool) []importer.Item {
	t.Helper()
	src := &importer.FileSource{Path: td(file), Fmt: format, All: all}
	its, err := src.Items(context.Background())
	if err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	return its
}

func render(its []importer.Item) string {
	var b strings.Builder
	for _, it := range its {
		skip := ""
		if it.Skip != "" {
			skip = "  SKIP: " + it.Skip
		}
		fmt.Fprintf(&b, "%s | %s = %q%s\n", it.Path, it.Name, it.Value, skip)
	}
	return b.String()
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", "golden", name+".golden")
	if *update {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("missing golden %s (run with -update): %v", p, err)
	}
	if string(want) != got {
		t.Errorf("%s differs from golden.\n--- want\n%s\n--- got\n%s", name, want, got)
	}
}

func run(t *testing.T, v *fakeVault, its []importer.Item, o importer.Options) (importer.Report, error) {
	t.Helper()
	return importer.Run(context.Background(), staticSource{its}, v, o)
}

type staticSource struct{ its []importer.Item }

func (staticSource) Format() string                                   { return "test" }
func (s staticSource) Items(context.Context) ([]importer.Item, error) { return s.its, nil }

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ---- golden fixtures, one per format ----

func TestGoldenFormats(t *testing.T) {
	cases := []struct{ file, format string }{
		{"dotenv.env", "auto"},
		{"nested.json", "auto"},
		{"nested.yaml", "auto"},
		{"k8s-secret.yaml", "auto"},
		{"compose.yaml", "auto"},
		{"vars.tfvars", "auto"},
		{"generic.txt", "auto"},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			golden(t, c.file, render(items(t, c.file, c.format, false)))
		})
	}
	t.Run("compose-all", func(t *testing.T) {
		golden(t, "compose.yaml.all", render(items(t, "compose.yaml", "auto", true)))
	})
}

func TestSniff(t *testing.T) {
	for name, want := range map[string]string{
		".env": "dotenv", ".env.production": "dotenv", "prod.env": "dotenv", "x.tfvars": "tfvars", "x.tfvars.json": "json",
		"a.json": "json", "docker-compose.yml": "compose", "cfg.yaml": "yaml",
	} {
		got, err := importer.Sniff(name, []byte("a: 1\n"))
		if err != nil || got != want {
			t.Errorf("Sniff(%q) = %q, %v; want %q", name, got, err, want)
		}
	}
	if f, _ := importer.Sniff("s.yaml", []byte("apiVersion: v1\nkind: Secret\ndata:\n  a: Yg==\n")); f != "k8s" {
		t.Errorf("k8s content: %q", f)
	}
	if f, _ := importer.Sniff("c.yaml", []byte("services:\n  a: {}\n")); f != "compose" {
		t.Errorf("compose content: %q", f)
	}
	if f, _ := importer.Sniff("noext", []byte("A=1\nB=2\n")); f != "generic" {
		t.Errorf("generic content: %q", f)
	}
	if f, _ := importer.Sniff("noext", []byte(`{"a":"b"}`)); f != "json" {
		t.Errorf("json content: %q", f)
	}
	if _, err := importer.Sniff("noext", []byte("just prose\n")); err == nil {
		t.Error("prose must not sniff")
	}
}

func TestDotenvEdgeCases(t *testing.T) {
	ps, err := importer.ParseDotenv([]byte("A=\"x\\ny\"\nB='x\\ny'\nC=a b  # c\nD=\"unterminated\n"))
	var pe *importer.ParseError
	if err == nil || !asParseErr(err, &pe) || pe.Line != 4 {
		t.Fatalf("unterminated quote: %v %v", ps, err)
	}
	if strings.Contains(err.Error(), "unterminated\n") || strings.Contains(err.Error(), "x") && strings.Contains(err.Error(), "y") && false {
		t.Fatal("error quotes content")
	}
	ps, err = importer.ParseDotenv([]byte("A=\"x\\ny\"\nB='x\\ny'\nC=a b  # c\n"))
	if err != nil || len(ps) != 3 || ps[0].Value != "x\ny" || ps[1].Value != `x\ny` || ps[2].Value != "a b" {
		t.Fatalf("%+v %v", ps, err)
	}
}

func asParseErr(err error, target **importer.ParseError) bool {
	pe, ok := err.(*importer.ParseError)
	*target = pe
	return ok
}

func TestParsersNeverPanicOrEchoValues(t *testing.T) {
	inputs := []string{"", "=", "A", "A=\"", "A='", "A=`", "export", "export A", "A=\\", "\x00\xff=1", strings.Repeat("A=\"", 100),
		"A=\"\\", "\r\r\r", "a: [", "{", "a:\n  - b\n -c", "&a [*a]", "x = <<EOT\nabc", "x = \"abc", "x = {", "/* unterminated", "x = [\"a\", {"}
	for _, in := range inputs {
		importer.ParseDotenv([]byte(in))
		importer.ParseTFVars([]byte(in))
		for _, f := range []string{"json", "yaml", "k8s", "compose", "tfvars", "dotenv", "generic"} {
			(&importer.FileSource{Path: "x", Fmt: f, Data: []byte(in)}).Items(context.Background())
		}
	}
	// a parse error never carries file content
	_, err := (&importer.FileSource{Path: "x.json", Fmt: "json", Data: []byte(`{"k": "SECRETVALUE-123" oops}`)}).Items(context.Background())
	if err == nil || strings.Contains(err.Error(), "SECRETVALUE") {
		t.Fatalf("err = %v", err)
	}
	_, err = (&importer.FileSource{Path: "x.yaml", Fmt: "yaml", Data: []byte("k: SECRETVALUE-123\n  bad: [")}).Items(context.Background())
	if err == nil || strings.Contains(err.Error(), "SECRETVALUE") {
		t.Fatalf("err = %v", err)
	}
}

func FuzzDotenv(f *testing.F) {
	for _, s := range []string{"A=1", "A=\"x\ny\"", "export A='b'", "# c\nA=b # d", "A=`t`"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		ps, err := importer.ParseDotenv(b)
		if err != nil {
			return
		}
		for _, p := range ps {
			if p.Start < 0 || p.End < p.Start || p.End > len(b) {
				t.Fatalf("bad span %+v for %q", p, b)
			}
		}
	})
}

func FuzzYAML(f *testing.F) {
	for _, s := range []string{"a: b", "a: &x [1]\nb: *x", "k: {a: {b: c}}", "- a\n- b", "a: |\n  multi\n  line"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		(&importer.FileSource{Path: "f.yaml", Fmt: "yaml", Data: b}).Items(context.Background())
		(&importer.FileSource{Path: "f.yaml", Fmt: "k8s", Data: b}).Items(context.Background())
	})
}

func TestYAMLAliasBombIsBounded(t *testing.T) {
	const n = 1000
	var keys strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&keys, "k%d: v\n", i)
	}
	indent := func(s, p string) string {
		return p + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n"+p) + "\n"
	}
	var refs strings.Builder
	for i := 0; i < n; i++ {
		refs.WriteString("  - *a\n")
	}
	var svcs strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&svcs, "  s%d:\n    environment: *a\n", i)
	}
	var kitems strings.Builder
	for i := 0; i < n; i++ {
		kitems.WriteString("  - *a\n")
	}
	var efRefs, efSvcs strings.Builder
	for i := 0; i < n; i++ {
		efRefs.WriteString("  - nope.env\n")
		fmt.Fprintf(&efSvcs, "  s%d:\n    env_file: *e\n", i)
	}
	shapes := map[string]struct{ format, doc string }{
		"compose-env_file": {"compose", "x: &e\n" + efRefs.String() + "services:\n" + efSvcs.String()},
		"yaml":             {"yaml", "a: &a\n" + indent(keys.String(), "  ") + "b:\n" + refs.String()},
		"compose":          {"compose", "x: &a\n" + indent(keys.String(), "  ") + "services:\n" + svcs.String()},
		"k8s": {"k8s", "x: &a\n  kind: Secret\n  metadata: {name: s}\n  stringData:\n" + indent(keys.String(), "    ") +
			"kind: List\nitems:\n" + kitems.String()},
	}
	for name, sh := range shapes {
		t.Run(name, func(t *testing.T) {
			if len(sh.doc) > 100<<10 {
				t.Fatalf("probe too big: %d", len(sh.doc))
			}
			var m0, m1 runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&m0)
			items, err := (&importer.FileSource{Path: "bomb.yaml", Fmt: sh.format, Data: []byte(sh.doc), All: true}).Items(context.Background())
			runtime.ReadMemStats(&m1)
			if err == nil || !strings.Contains(err.Error(), "too many values") {
				t.Fatalf("alias bomb accepted: %d items, err=%v", len(items), err)
			}
			if grew := int64(m1.TotalAlloc - m0.TotalAlloc); grew > 200<<20 {
				t.Fatalf("allocated %d MiB before giving up", grew>>20)
			}
		})
	}
}

// ---- mapping ----

func TestMappingPrefixTemplateAndNormalisation(t *testing.T) {
	v := newVault()
	its := []importer.Item{
		{Path: "db", Name: "PASSWORD", Value: "p1", Origin: "o"},
		{Name: "top level", Value: "p2", Origin: "o"},
	}
	rep, err := run(t, v, its, importer.Options{Prefix: "app//", Template: "{project}/{env}/{path}/{NAME}", Vars: map[string]string{"project": "web", "env": "prod"}, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range rep.Items {
		got = append(got, it.Target)
	}
	want := []string{"app/web/prod/db/PASSWORD", "app/web/prod/top_level"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("targets %v want %v", got, want)
	}
	// lower-case name variable
	rep, _ = run(t, v, its[:1], importer.Options{Template: "x/{name}", DryRun: true})
	if rep.Items[0].Target != "x/password" {
		t.Fatalf("%v", rep.Items)
	}
	// --no-normalize rejects
	rep, _ = run(t, v, its[1:], importer.Options{NoNormalize: true, DryRun: true})
	if rep.Items[0].Action != importer.ActionSkip || !strings.Contains(rep.Items[0].Reason, "invalid path") {
		t.Fatalf("%v", rep.Items)
	}
}

func TestMappingRejectsTraversal(t *testing.T) {
	v := newVault()
	evil := []importer.Item{
		{Name: "..", Value: "v"},
		{Name: ".", Value: "v"},
		{Path: "../up", Name: "A", Value: "v"},
		{Path: "a/./b", Name: "A", Value: "v"},
		{Path: "..", Name: "A", Value: "v"},
	}
	rep, err := run(t, v, evil, importer.Options{Prefix: "safe", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range rep.Items {
		if it.Action != importer.ActionSkip {
			t.Errorf("traversal item not skipped: %+v", it)
		}
	}
	// "/" in a name can never add levels or escape
	rep, _ = run(t, v, []importer.Item{{Name: "a/../../b", Value: "v"}}, importer.Options{Prefix: "safe", DryRun: true})
	if rep.Items[0].Target != "safe/a_.._.._b" {
		t.Fatalf("name with slashes: %+v", rep.Items[0])
	}
	// hostile prefix / var / template
	for _, o := range []importer.Options{
		{Prefix: "../x"}, {Prefix: "a/../b"}, {Vars: map[string]string{"p": ".."}},
		{Template: "{path}/../{NAME}"}, {Template: "{nope}/{NAME}"}, {Template: "{NAME"},
	} {
		o.DryRun = true
		rep, err := run(t, v, []importer.Item{{Name: "A", Value: "v"}}, o)
		if err == nil && (len(rep.Items) == 0 || rep.Items[0].Action != importer.ActionSkip) {
			t.Errorf("options %+v accepted: %+v", o, rep.Items)
		}
	}
	// a var containing "/" must not glue to neighbouring text
	rep, _ = run(t, v, []importer.Item{{Name: "A", Value: "v"}}, importer.Options{Template: "pre{x}/{NAME}", Vars: map[string]string{"x": "a/b"}, DryRun: true})
	if rep.Items[0].Action != importer.ActionSkip {
		t.Fatalf("%+v", rep.Items[0])
	}
	if len(v.secrets) != 0 {
		t.Fatal("dry run wrote")
	}
}

func TestKindInference(t *testing.T) {
	for _, c := range []struct {
		name, value string
		want        contract.SecretKind
	}{
		{"DB_PASSWORD", "x", contract.SecretPassword}, {"STRIPE_API_KEY", "x", contract.SecretAPIKey},
		{"GITHUB_TOKEN", "x", contract.SecretAPIKey}, {"REGION", "eu", contract.SecretGeneric},
		{"misc", "ghp_" + strings.Repeat("a", 36), contract.SecretAPIKey}, {"pwd", "x", contract.SecretPassword},
	} {
		if got := importer.InferKind(c.name, c.value); got != c.want {
			t.Errorf("InferKind(%s) = %s want %s", c.name, got, c.want)
		}
	}
	v := newVault()
	rep, _ := run(t, v, []importer.Item{{Name: "X_TOKEN", Value: "v"}}, importer.Options{DefaultKind: contract.SecretPassword, DryRun: true})
	if rep.Items[0].Kind != "password" {
		t.Fatalf("--kind override: %+v", rep.Items[0])
	}
	if _, err := run(t, v, nil, importer.Options{DefaultKind: "db_admin"}); err == nil {
		t.Fatal("db_admin must not be selectable")
	}
}

// ---- plan, conflicts, idempotence ----

func TestDryRunDiffIsStableAndMasked(t *testing.T) {
	const canary = "CANARY-dryrun-value-0xBEEF"
	its := []importer.Item{
		{Name: "B_TOKEN", Value: canary + "b", Origin: "import:test:x", Line: 2},
		{Name: "A_TOKEN", Value: canary + "a", Origin: "import:test:x", Line: 1},
		{Name: "EMPTY", Value: "", Origin: "import:test:x", Line: 3},
	}
	var first string
	for i := 0; i < 5; i++ {
		v := newVault()
		// shuffle input order
		in := append([]importer.Item(nil), its...)
		if i%2 == 1 {
			in[0], in[1] = in[1], in[0]
		}
		rep, err := run(t, v, in, importer.Options{Prefix: "p", DryRun: true})
		if err != nil {
			t.Fatal(err)
		}
		out := mustJSON(t, rep)
		if strings.Contains(out, canary) {
			t.Fatalf("report leaks value: %s", out)
		}
		if i == 0 {
			first = out
		} else if out != first {
			t.Fatalf("dry-run diff not stable:\n%s\n%s", first, out)
		}
		if len(v.secrets) != 0 || len(v.events) != 0 {
			t.Fatal("dry run wrote")
		}
		for _, it := range rep.Items {
			if it.Masked != "****("+fmt.Sprint(len(map[string]string{"A_TOKEN": canary + "a", "B_TOKEN": canary + "b", "EMPTY": ""}[strings.TrimPrefix(it.Target, "p/")]))+")" {
				t.Errorf("mask %q for %s", it.Masked, it.Target)
			}
		}
	}
	if !strings.Contains(first, `"action":"create"`) || !strings.Contains(first, `"action":"skip"`) {
		t.Fatalf("%s", first)
	}
	// fingerprints are 12 hex digits of sha256(target NUL value)
	if got := importer.Fingerprint("p/A_TOKEN", canary+"a"); len(got) != 12 {
		t.Fatalf("fingerprint %q", got)
	}
	if importer.Fingerprint("p/x", "v") == importer.Fingerprint("p/y", "v") {
		t.Fatal("fingerprint must depend on the target")
	}
}

func TestRerunIsAllSkips(t *testing.T) {
	v := newVault()
	its := items(t, "dotenv.env", "dotenv", false)
	o := importer.Options{Prefix: "import-test"}
	r1, err := run(t, v, its, o)
	if err != nil || r1.Counts[importer.ActionCreate] == 0 {
		t.Fatalf("%v %+v", err, r1.Counts)
	}
	r2, err := run(t, v, its, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range r2.Items {
		if it.Action != importer.ActionSkip {
			t.Errorf("re-run: %+v", it)
		}
	}
	if r2.Counts[importer.ActionCreate] != 0 || r2.Counts[importer.ActionNewVersion] != 0 {
		t.Fatalf("%+v", r2.Counts)
	}
	for _, s := range v.secrets {
		if s.CurrentVersion != 1 {
			t.Errorf("%s version %d", s.Path, s.CurrentVersion)
		}
	}
}

func TestConflictModes(t *testing.T) {
	setup := func() (*fakeVault, []importer.Item) {
		v := newVault()
		if _, err := run(t, v, []importer.Item{{Name: "A", Value: "one"}, {Name: "B", Value: "bee"}}, importer.Options{Prefix: "c"}); err != nil {
			t.Fatal(err)
		}
		return v, []importer.Item{{Name: "A", Value: "two"}, {Name: "B", Value: "bee"}, {Name: "C", Value: "new"}}
	}

	// skip (default): differing value untouched, others proceed
	v, in := setup()
	rep, err := run(t, v, in, importer.Options{Prefix: "c"})
	if err != nil || v.value("c/A") != "one" || v.value("c/C") != "new" {
		t.Fatalf("skip: %v %s", err, mustJSON(t, rep))
	}
	if rep.Counts[importer.ActionSkip] != 2 || rep.Counts[importer.ActionCreate] != 1 {
		t.Fatalf("skip counts %+v", rep.Counts)
	}

	// new-version: differing value rotated once, identical untouched
	v, in = setup()
	rep, err = run(t, v, in, importer.Options{Prefix: "c", Mode: importer.ConflictNewVersion})
	if err != nil || v.value("c/A") != "two" || v.secrets["c/A"].CurrentVersion != 2 || v.secrets["c/B"].CurrentVersion != 1 {
		t.Fatalf("new-version: %v %s", err, mustJSON(t, rep))
	}
	if rep.Counts[importer.ActionNewVersion] != 1 || rep.Counts[importer.ActionCreate] != 1 {
		t.Fatalf("%+v", rep.Counts)
	}
	// ...and a re-run adds nothing, although the creation metadata is stale
	rep, err = run(t, v, in, importer.Options{Prefix: "c", Mode: importer.ConflictNewVersion})
	if err != nil || rep.Counts[importer.ActionNewVersion] != 0 || rep.Counts[importer.ActionCreate] != 0 || v.secrets["c/A"].CurrentVersion != 2 {
		t.Fatalf("new-version re-run: %v %s", err, mustJSON(t, rep))
	}

	// fail: whole import refused before any write
	v, in = setup()
	before := len(v.secrets)
	rep, err = run(t, v, in, importer.Options{Prefix: "c", Mode: importer.ConflictFail})
	if err == nil || contract.AsProblem(err).Code != contract.CodeInvalidRequest {
		t.Fatalf("fail: err=%v", err)
	}
	if len(v.secrets) != before || v.value("c/A") != "one" || len(v.events) != 1 /* only setup's */ {
		t.Fatal("fail mode wrote")
	}
	if rep.Counts[importer.ActionConflict] != 1 {
		t.Fatalf("%+v", rep.Counts)
	}
	// fail mode on a pure re-run is fine (idempotent)
	if _, err := run(t, v, []importer.Item{{Name: "B", Value: "bee"}}, importer.Options{Prefix: "c", Mode: importer.ConflictFail}); err != nil {
		t.Fatalf("fail mode re-run: %v", err)
	}
	if _, err := run(t, v, nil, importer.Options{Mode: "bogus"}); err == nil {
		t.Fatal("bogus mode accepted")
	}
}

func TestStepUpRequiredSurfaces(t *testing.T) {
	v := newVault()
	run(t, v, []importer.Item{{Name: "A", Value: "one"}}, importer.Options{})
	v.secrets["A"].CurrentVersion = 2 // rotated elsewhere: metadata no longer authoritative
	v.noStep = true
	_, err := run(t, v, []importer.Item{{Name: "A", Value: "one"}}, importer.Options{})
	if contract.AsProblem(err).Code != contract.CodeStepUpRequired {
		t.Fatalf("want step_up_required, got %v", err)
	}
}

func TestDuplicatesAndLimits(t *testing.T) {
	v := newVault()
	big := strings.Repeat("x", 70000)
	rep, err := run(t, v, []importer.Item{
		{Name: "A", Value: "1", Line: 1}, {Name: "A", Value: "1", Line: 2}, {Name: "A", Value: "2", Line: 3}, {Name: "BIG", Value: big},
		{Name: "SK", Value: "v", Skip: "because"},
	}, importer.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Counts[importer.ActionCreate] != 1 || rep.Counts[importer.ActionSkip] != 4 || v.value("A") != "1" {
		t.Fatalf("%s", mustJSON(t, rep))
	}
	if _, err := run(t, v, []importer.Item{{Name: "A", Value: "1"}, {Name: "A", Value: "9"}}, importer.Options{Mode: importer.ConflictFail}); err == nil {
		t.Fatal("conflicting duplicates must fail in fail mode")
	}
}

func TestWriteFailureIsReportedAndOthersProceed(t *testing.T) {
	v := newVault()
	v.failPath = "p/B"
	rep, err := run(t, v, []importer.Item{{Name: "A", Value: "1"}, {Name: "B", Value: "2"}, {Name: "C", Value: "3"}}, importer.Options{Prefix: "p"})
	if err != nil || !rep.Failed() || rep.Counts[importer.ActionFailed] != 1 || rep.Counts[importer.ActionCreate] != 2 {
		t.Fatalf("%v %s", err, mustJSON(t, rep))
	}
	if v.value("p/C") != "3" {
		t.Fatal("later items must still be imported")
	}
}

// ---- audit and metadata ----

func TestAuditSummaryOriginAndNoValues(t *testing.T) {
	const canary = "CANARY-audit-0xC0FFEE"
	v := newVault()
	rep, err := run(t, v, []importer.Item{
		{Name: "A_TOKEN", Value: canary + "1", Origin: "import:dotenv:.env", Line: 1, Metadata: map[string]any{"k": "v"}},
		{Name: "B_TOKEN", Value: canary + "2", Origin: "import:dotenv:.env", Line: 2},
	}, importer.Options{Prefix: "p", File: ".env", Format: "dotenv"})
	if err != nil {
		t.Fatal(err)
	}
	if len(v.events) != 1 {
		t.Fatalf("events %d", len(v.events))
	}
	ev := v.events[0]
	if ev.Format != "dotenv" || ev.Origin != "import:dotenv:.env" || ev.Counts[importer.ActionCreate] != 2 || len(ev.Items) != 2 {
		t.Fatalf("%+v", ev)
	}
	if strings.Contains(mustJSON(t, ev), canary) || strings.Contains(mustJSON(t, rep), canary) {
		t.Fatal("value in audit batch or report")
	}
	md := v.secrets["p/A_TOKEN"].Metadata
	if md["import_origin"] != "import:dotenv:.env" || md["source"] != "import" || md["k"] != "v" {
		t.Fatalf("metadata %v", md)
	}
	if strings.Contains(fmt.Sprint(md), canary) {
		t.Fatal("value in metadata")
	}
	// value never reaches formatted output of the types that carry it
	it := importer.Item{Name: "N", Value: canary}
	cr := importer.CreateRequest{Path: "p", Value: canary}
	for _, s := range []string{fmt.Sprintf("%v %+v %#v %s", it, it, it, it), fmt.Sprintf("%v %+v %#v", cr, cr, cr), mustJSON(t, it)} {
		if strings.Contains(s, canary) {
			t.Fatalf("leak: %s", s)
		}
	}
	// dry runs record nothing
	v2 := newVault()
	run(t, v2, []importer.Item{{Name: "A", Value: "x"}}, importer.Options{DryRun: true})
	if len(v2.events) != 0 {
		t.Fatal("dry run recorded an event")
	}
}

// ---- formats through the core ----

func TestNestedJSONAndYAMLMapping(t *testing.T) {
	for _, f := range []string{"nested.json", "nested.yaml"} {
		v := newVault()
		rep, err := run(t, v, items(t, f, "auto", false), importer.Options{Prefix: "n"})
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		_ = rep
		if got := v.value("n/db/password"); !strings.HasPrefix(got, "pw-from-") {
			t.Errorf("%s: n/db/password = %q", f, got)
		}
		if got := v.value("n/db/pool/max"); got != "10" {
			t.Errorf("%s: n/db/pool/max = %q", f, got)
		}
		if got := v.value("n/list/1/deep"); !strings.HasPrefix(got, "inside") {
			t.Errorf("%s: n/list/1/deep = %q", f, got)
		}
	}
	// flat JSON
	v := newVault()
	_, err := run(t, v, mustItems(t, "flat.json", "json", []byte(`{"A":"1","B":"2"}`)), importer.Options{Prefix: "f"})
	if err != nil || v.value("f/A") != "1" || v.value("f/B") != "2" {
		t.Fatalf("flat json: %v", err)
	}
	// template placing nested keys differently
	v = newVault()
	run(t, v, items(t, "nested.json", "auto", false), importer.Options{Template: "{project}/{NAME}", Vars: map[string]string{"project": "pj"}})
	if v.value("pj/password") != "pw-from-json" {
		t.Fatalf("template without {path}: %v", keys(v))
	}
}

func mustItems(t *testing.T, name, format string, data []byte) []importer.Item {
	t.Helper()
	its, err := (&importer.FileSource{Path: name, Fmt: format, Data: data}).Items(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return its
}

func keys(v *fakeVault) []string {
	var k []string
	for p := range v.secrets {
		k = append(k, p)
	}
	sort.Strings(k)
	return k
}

func TestK8sBase64(t *testing.T) {
	its := items(t, "k8s-secret.yaml", "auto", false)
	got := map[string]string{}
	skip := map[string]string{}
	for _, it := range its {
		k := it.Path + "/" + it.Name
		if it.Skip != "" {
			skip[k] = it.Skip
		} else {
			got[k] = it.Value
		}
	}
	want := map[string]string{
		"prod/app-secrets/password": "super-secret-pass", "prod/app-secrets/token": "token-from-base64", // unpadded accepted
		"prod/app-secrets/plain": "plain-string-data", "prod/app-secrets/both": "new-value", // stringData wins
		"default/second/only": "second-value",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if skip["prod/app-secrets/broken"] == "" || skip["prod/app-secrets/bin"] == "" {
		t.Errorf("skips: %v", skip)
	}
	// the ConfigMap is ignored
	for k := range got {
		if strings.Contains(k, "not-a-secret") {
			t.Errorf("configmap imported: %s", k)
		}
	}
	// namespace/name is the default folder and is usable as a template var
	v := newVault()
	run(t, v, its, importer.Options{Template: "k8s/{namespace}/{secret}/{NAME}"})
	if v.value("k8s/prod/app-secrets/password") != "super-secret-pass" {
		t.Fatalf("%v", keys(v))
	}
}

func TestComposeWithAndWithoutAll(t *testing.T) {
	names := func(all bool) map[string]bool {
		m := map[string]bool{}
		for _, it := range items(t, "compose.yaml", "auto", all) {
			if it.Skip == "" {
				m[it.Path+"/"+it.Name] = true
			}
		}
		return m
	}
	def, all := names(false), names(true)
	for _, k := range []string{"web/DB_PASSWORD", "web/API_TOKEN", "worker/QUEUE_SECRET", "web/SMTP_PASSWORD", "worker/DATABASE_URL"} {
		if !def[k] {
			t.Errorf("default must import %s: %v", k, def)
		}
	}
	for _, k := range []string{"web/LOG_LEVEL", "worker/REGION", "web/APP_NAME"} {
		if def[k] {
			t.Errorf("default must not import %s", k)
		}
		if !all[k] {
			t.Errorf("--all must import %s", k)
		}
	}
	// references to other variables are never imported, even with --all
	for _, k := range []string{"web/FROM_HOST", "web/DEFAULTED_SECRET", "worker/PASSTHROUGH"} {
		if def[k] || all[k] {
			t.Errorf("%s must not be imported", k)
		}
	}
	// env_file outside the project directory is refused, not read
	for _, it := range items(t, "compose.yaml", "auto", true) {
		if it.Name == "env_file" && !strings.Contains(it.Skip, "outside") && !strings.Contains(it.Skip, "not found") {
			t.Errorf("env_file skip: %q", it.Skip)
		}
	}
}

func TestComposeEnvFileCannotEscapeViaSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.env")
	os.WriteFile(outside, []byte("STOLEN_SECRET=value-from-outside\n"), 0o600)
	os.Symlink(outside, filepath.Join(dir, "link.env"))
	os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services:\n  a:\n    env_file: link.env\n"), 0o600)
	its, err := (&importer.FileSource{Path: filepath.Join(dir, "compose.yaml"), Fmt: "compose", All: true}).Items(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range its {
		if it.Value != "" || strings.Contains(it.Name, "STOLEN") {
			t.Fatalf("symlinked env_file was read: %+v", it)
		}
	}
}

func TestTFVarsOnlyStrings(t *testing.T) {
	names := map[string]string{}
	for _, it := range items(t, "vars.tfvars", "auto", false) {
		names[it.Name] = it.Value
	}
	for _, n := range []string{"count_of", "enabled", "tags", "names", "interp", "comment", "owner", "secret"} {
		if _, ok := names[n]; ok {
			t.Errorf("%s must not be imported: %v", n, names)
		}
	}
	if names["db_password"] != "tf-db-password" || names["api_token"] != `tf "quoted" token` || names["region"] != "eu-west-1" {
		t.Errorf("%v", names)
	}
}

func TestFileErrorsDoNotLeak(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.env")
	os.WriteFile(p, []byte("A=\"SECRET-in-bad-file"), 0o600)
	_, err := (&importer.FileSource{Path: p}).Items(context.Background())
	if err == nil || strings.Contains(err.Error(), "SECRET-in") {
		t.Fatalf("%v", err)
	}
	if _, err := (&importer.FileSource{Path: dir}).Items(context.Background()); err == nil {
		t.Fatal("directory accepted")
	}
	if _, err := (&importer.FileSource{Path: filepath.Join(dir, "nope.env")}).Items(context.Background()); err == nil {
		t.Fatal("missing file accepted")
	}
	if _, err := (&importer.FileSource{Path: p, Fmt: "bogus", Data: []byte("a=b")}).Items(context.Background()); err == nil {
		t.Fatal("bogus format accepted")
	}
	var buf bytes.Buffer
	_ = buf
}

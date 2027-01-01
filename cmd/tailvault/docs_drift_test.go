// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

// DOCS-2 drift tests. They fail when the agent-facing docs, the OpenAPI spec
// or `--help` fall behind the code:
//
//	(a) every CLI command/subcommand is taught in llms.txt and agent-quickstart.md
//	(b) every contract error code (with its next_action) is in llms.txt
//	(c) every route the server registers is in api/openapi.yaml (method + path)
//	(d) every flag a command registers is listed by that command's --help

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// operatorOnly commands are not part of an agent's workflow. They must be
// documented somewhere in the guides (README/docs/guide) but not necessarily
// in llms.txt or the agent quickstart. Everything else is agent-facing and
// must be in both: a new command lands here or in the docs, never silently.
var operatorOnly = map[string]bool{
	"server": true, "policy": true, "audit": true, "rotate": true, "recovery": true, "keyd": true, "keyd init": true, "keyd reseal": true, "keyd rotate": true,
	"policy apply": true, "policy diff": true, "policy cleanup": true, "policy export": true, "policy generate": true,
	"audit tail": true, "audit verify": true,
	"rotate mk": true, "restore": true, "backup": true, "backup verify": true,
	"recovery verify": true, "recovery regenerate": true,
	"version": true, "secret move": true, "secret delete": true, "secret restore": true, "secret trash": true, "secret trash ls": true, "secret trash list": true, "secret trash destroy": true, "rewrap-keyd": true,
	"secret export-folder": true, "transfer": true, "transfer keygen": true, "import transfer": true,
}

func readRepo(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func allCommandPaths(cmds []command, prefix []string, out *[]string) {
	for _, c := range cmds {
		p := append(append([]string{}, prefix...), c.Name)
		*out = append(*out, strings.Join(p, " "))
		allCommandPaths(c.Sub, p, out)
	}
}

// (a)
func lookupPath(p string) *command {
	cmds := commands()
	var cur *command
	for _, w := range strings.Fields(p) {
		cur = lookup(cmds, w)
		if cur == nil {
			return &command{}
		}
		cmds = cur.Sub
	}
	return cur
}

func TestDriftCommandsAreTaughtToAgents(t *testing.T) {
	llms := api.LLMSTxt()
	quick := readRepo(t, "docs/guide/agent-quickstart.md")
	var guides strings.Builder
	for _, pat := range []string{"README.md", "docs/guide/*.md", "docs/*.md", "deploy/*.md", "deploy/*/*.md"} {
		files, _ := filepath.Glob(filepath.Join(repoRoot, pat))
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			guides.Write(b)
		}
	}
	var paths []string
	allCommandPaths(commands(), nil, &paths)
	if len(paths) < 40 {
		t.Fatalf("only %d command paths; did the command table change shape?", len(paths))
	}
	for _, p := range paths {
		want := "tailvault " + p
		if operatorOnly[p] && !strings.HasPrefix(p, "import ") {
			if len(lookupPath(p).Sub) > 0 {
				continue // a parent: its subcommands are checked on their own
			}
			if !strings.Contains(guides.String(), want) && !strings.Contains(llms, want) {
				t.Errorf("operator command %q is not shown as `%s` in any guide", p, want)
			}
			continue
		}
		if !strings.Contains(llms, want) {
			t.Errorf("command %q is missing from internal/api/llms.txt (expected %q)", p, want)
		}
		if !strings.Contains(quick, want) {
			t.Errorf("command %q is missing from docs/guide/agent-quickstart.md (expected %q)", p, want)
		}
	}
	// Flags of `run` that agents must learn, and the policy fields behind them.
	for name, body := range map[string]string{"llms.txt": llms, "agent-quickstart.md": quick} {
		for _, want := range []string{"--secrets-from", "--secret ", "--wait", "secret ls", "pending_approval", "operator_paths", "/v1/policy", "tailvault import"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s does not mention %q", name, want)
			}
		}
	}
}

// (b)
func TestDriftLLMSHasEveryErrorCode(t *testing.T) {
	llms := api.LLMSTxt()
	rows := map[string]string{}
	for _, l := range strings.Split(llms, "\n") {
		if !strings.HasPrefix(l, "| ") {
			continue
		}
		cells := strings.Split(strings.Trim(l, "| "), "|")
		if len(cells) >= 3 {
			for _, code := range strings.Split(cells[0], "/") {
				rows[strings.TrimSpace(code)] = strings.TrimSpace(cells[len(cells)-1])
			}
		}
	}
	for _, c := range contract.ErrorCodes() {
		next, ok := rows[string(c)]
		if !ok {
			t.Errorf("error code %q has no row in llms.txt's error table", c)
			continue
		}
		if next == "" {
			t.Errorf("error code %q: llms.txt row names no next_action", c)
		}
	}
	// Exit codes quoted in llms.txt must be the real ones.
	for _, c := range contract.ErrorCodes() {
		want := regexp.MustCompile(`\b` + regexp.QuoteMeta(itoa(c.ExitCode())) + ` ` + string(c) + `\b`)
		if !want.MatchString(strings.ReplaceAll(llms, "\n", " ")) {
			t.Errorf("llms.txt does not list exit code %d for %s", c.ExitCode(), c)
		}
	}
}

func itoa(n int) string {
	var b [8]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			break
		}
	}
	return string(b[i:])
}

var routeLitRe = regexp.MustCompile(`"((?:GET|POST|PUT|DELETE|PATCH) /[^" ]*)"`)

// serverRoutes returns every "METHOD /path" the vault registers. API routes
// are literals in internal/api/api.go; the passkey/alert routes are constants in
// internal/authn/human and the unseal routes in internal/unseal; /b/ and /mcp
// are mounted as prefixes.
func serverRoutes(t *testing.T) []string {
	t.Helper()
	set := map[string]bool{}
	scan := func(rel string, re *regexp.Regexp) {
		for _, m := range re.FindAllStringSubmatch(readRepo(t, rel), -1) {
			set[m[1]] = true
		}
	}
	scan("internal/api/api.go", routeLitRe)
	for _, f := range []string{"internal/authn/human/http.go", "internal/authn/human/alerts.go"} {
		scan(f, regexp.MustCompile(`Route\w+\s*=\s*"((?:GET|POST|PUT|DELETE|PATCH) /[^"]*)"`))
	}
	un := readRepo(t, "internal/unseal/http.go")
	for _, m := range regexp.MustCompile(`mux\.HandleFunc\("(GET|POST) "\+(Path\w+)`).FindAllStringSubmatch(un, -1) {
		p := regexp.MustCompile(m[2] + `\s*=\s*"([^"]+)"`).FindStringSubmatch(un)
		if p == nil {
			t.Fatalf("cannot resolve %s in internal/unseal/http.go", m[2])
		}
		set[m[1]+" "+p[1]] = true
	}
	var out []string
	for r := range set {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// (c)
func TestDriftEveryRouteIsInOpenAPI(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal([]byte(readRepo(t, "api/openapi.yaml")), &doc); err != nil {
		t.Fatal(err)
	}
	routes := serverRoutes(t)
	if len(routes) < 60 {
		t.Fatalf("found only %d routes; did the router change shape?", len(routes))
	}
	find := func(method, route string) bool {
		for p, ops := range doc.Paths {
			rsegs := strings.Split(strings.Trim(route, "/"), "/")
			if _, ok := ops[strings.ToLower(method)]; !ok {
				continue
			}
			psegs := strings.Split(strings.Trim(p, "/"), "/")
			if len(rsegs) > 0 && strings.HasSuffix(rsegs[len(rsegs)-1], "...}") {
				// {rest...} swallows one or more segments (agent secret paths).
				if len(psegs) < len(rsegs) {
					continue
				}
				rsegs = rsegs[:len(rsegs)-1]
				psegs = psegs[:len(rsegs)]
			} else if len(psegs) != len(rsegs) {
				continue
			}
			ok := true
			for i := range rsegs {
				if strings.HasPrefix(rsegs[i], "{") && strings.HasPrefix(psegs[i], "{") {
					continue
				}
				if rsegs[i] != psegs[i] {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
		return false
	}
	for _, r := range routes {
		method, route, _ := strings.Cut(r, " ")
		if !find(method, route) {
			t.Errorf("route %q is registered by the server but missing from api/openapi.yaml", r)
		}
	}
	// Prefix mounts.
	if _, ok := doc.Paths["/mcp"]; !ok {
		t.Error("/mcp is missing from api/openapi.yaml")
	}
	if _, ok := doc.Paths["/b/{service}/{path}"]; !ok {
		t.Error("/b/{service}/{path} is missing from api/openapi.yaml")
	}
}

func helpOutput(t *testing.T, path string) string {
	t.Helper()
	var out, errb bytes.Buffer
	args := append(strings.Fields(path), "--help")
	if code := Main(args, &out, &errb); code != exitOK {
		t.Fatalf("tailvault %s --help: exit %d: %s", path, code, errb.String())
	}
	return out.String()
}

// The README must link every guide, and the DOCS-2 texts must be clean.
func TestDriftReadmeLinksEveryGuide(t *testing.T) {
	readme := readRepo(t, "README.md")
	files, err := filepath.Glob(filepath.Join(repoRoot, "docs/guide/*.md"))
	if err != nil || len(files) < 9 {
		t.Fatalf("guides: %v (%d)", err, len(files))
	}
	for _, f := range files {
		rel := "docs/guide/" + filepath.Base(f)
		if !strings.Contains(readme, "("+rel) {
			t.Errorf("README.md does not link %s", rel)
		}
	}
	for _, rel := range []string{"docs/SPEC-addendum-agent-writes.md", "docs/SPEC-addendum-on-demand-use.md", "docs/SPEC-addendum-security-hardening.md"} {
		if !strings.Contains(readme, "("+rel) {
			t.Errorf("README.md does not link %s", rel)
		}
	}
}

func TestDriftNewDocsAreClean(t *testing.T) {
	for _, rel := range []string{"README.md", "docs/SPEC-addendum-on-demand-use.md", "docs/guide/operator.md", "docs/guide/agent-quickstart.md"} {
		body := readRepo(t, rel)
		checkHygiene(t, rel, body)
		for _, c := range extractCommands(rel, body) {
			checkCommand(t, c, registeredFlags(t))
		}
	}
	// No agent-facing text promises a value read-back.
	for name, body := range map[string]string{"llms.txt": api.LLMSTxt(), "quickstart": readRepo(t, "docs/guide/agent-quickstart.md")} {
		low := strings.ToLower(body)
		for _, bad := range []string{"read the secret back", "returns the secret value", "get your secret value", "preloaded", "env-preloaded"} {
			if strings.Contains(low, bad) {
				t.Errorf("%s contains %q", name, bad)
			}
		}
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

// TestGuideDocs keeps docs/guide/*.md and README.md honest: every `tailvault …`
// command must resolve in the CLI command table, every flag must be registered
// by the Go code that implements that command, every API path must exist in
// api/openapi.yaml, relative links must resolve, and the guides must use the
// Tailvault naming without real hostnames or IPs.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const repoRoot = "../.."

// flagSources lists, per command path, the functions whose bodies register its
// flags (a method is "Type.name"). `--json`, `-h` and `--help` are global.
var flagSources = map[string][]string{
	"server":               {"runServer"},
	"keyd":                 {"Options.flags"},
	"keyd init":            {"Options.flags"},
	"keyd reseal":          {"Options.flags"},
	"enroll":               {"RunEnroll", "enrollFlagSet"},
	"whoami":               {"RunWhoami"},
	"services":             {"RunServices"},
	"curl":                 {"RunCurl"},
	"run":                  {"RunRun", "leaseFlags.register"},
	"secret create":        {"RunSecretCreate", "secretFlags.register"},
	"secret rotate":        {"RunSecretRotate", "secretFlags.register"},
	"secret list":          {"RunSecretList"},
	"secret ls":            {"RunSecretList"},
	"secret move":          {"RunSecretMove"},
	"secret delete":        {"RunSecretDelete"},
	"secret restore":       {"RunSecretRestore"},
	"secret trash ls":      {"RunSecretTrashList"},
	"secret trash list":    {"RunSecretTrashList"},
	"secret trash destroy": {"RunSecretTrashDestroy"},
	"policy cleanup":       {"RunPolicyCleanup"},
	"secret export-folder": {"RunSecretExportFolder"},
	"transfer keygen":      {"RunTransferKeygen"},
	"import transfer":      {"RunImportTransfer"},
	"rewrap-keyd":          {"RunKeydRewrap", "operatorFlags.register"},
	"lease":                {"RunLease", "leaseFlags.register"},
	"lease list":           {"RunLeaseList"},
	"lease revoke":         {"RunLeaseRevoke"},
	"approve":              {"RunApprove", "operatorFlags.register"},
	"access request":       {"RunAccessRequest"},
	"policy apply":         {"runPolicy", "operatorFlags.register"},
	"policy diff":          {"runPolicy", "operatorFlags.register"},
	"policy export":        {"RunPolicyExport", "operatorFlags.register"},
	"policy generate":      {"runPolicyGenerate"},
	"audit tail":           {"RunAuditTail", "operatorFlags.register"},
	"audit verify":         {"RunAuditVerify", "operatorFlags.register"},
	"restore":              {"runRestore"},
	"backup":               {"runBackup"},
	"recovery verify":      {"runRecoveryVerify"},
	"backup verify":        {"runBackupVerify"},
	"recovery regenerate":  {"runRecoveryRegenerate"},
	"import infisical":     {"CLI.Run"},
	"import file":          {"CLI.RunFile", "common.register"},
	"import scan":          {"CLI.RunScan", "common.register"},
	"import bitwarden":     {"BitwardenSpec", "common.register"},
	"import 1password":     {"OnePasswordSpec", "common.register"},
	"import vault":         {"VaultSpec", "common.register"},
	"import keepass":       {"KeePassSpec", "common.register"},
	"import doppler":       {"DopplerSpec", "common.register"},
	"mcp":                  {"RunMCP"},
	"skill install":        {"RunSkillInstall"},
	"version":              {},
	"rotate mk":            {"runRotateMK"},
	"keyd rotate":          {"RotateOptions.Register", "runKeydRotate"},
}

var flagCallNames = map[string]bool{
	"String": true, "StringVar": true, "Bool": true, "BoolVar": true,
	"Duration": true, "DurationVar": true, "Int": true, "IntVar": true, "Var": true,
}

// registeredFlags parses the Go packages that implement the CLI and returns
// funcName -> flag names registered in that function body.
func registeredFlags(t *testing.T) map[string]map[string]bool {
	t.Helper()
	dirs := []string{".", "../../internal/cli", "../../internal/keyd", "../../internal/importer/infisical", "../../internal/importer", "../../internal/importer/bitwarden", "../../internal/importer/onepassword", "../../internal/importer/hashivault", "../../internal/importer/keepass", "../../internal/importer/doppler"}
	out := map[string]map[string]bool{}
	for _, d := range dirs {
		fset := token.NewFileSet()
		ents, err := os.ReadDir(d)
		if err != nil {
			t.Fatalf("read %s: %v", d, err)
		}
		var files []*ast.File
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join(d, e.Name()), nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", e.Name(), err)
			}
			files = append(files, f)
		}
		{
			for _, f := range files {
				for _, decl := range f.Decls {
					fd, ok := decl.(*ast.FuncDecl)
					if !ok || fd.Body == nil {
						continue
					}
					name := fd.Name.Name
					if fd.Recv != nil && len(fd.Recv.List) == 1 {
						rt := fd.Recv.List[0].Type
						if st, ok := rt.(*ast.StarExpr); ok {
							rt = st.X
						}
						if id, ok := rt.(*ast.Ident); ok {
							name = id.Name + "." + name
						}
					}
					set := map[string]bool{}
					ast.Inspect(fd.Body, func(n ast.Node) bool {
						call, ok := n.(*ast.CallExpr)
						if !ok {
							return true
						}
						sel, ok := call.Fun.(*ast.SelectorExpr)
						if !ok || !flagCallNames[sel.Sel.Name] {
							return true
						}
						for i := 0; i < len(call.Args) && i < 2; i++ {
							if bl, ok := call.Args[i].(*ast.BasicLit); ok && bl.Kind == token.STRING {
								s, _ := strconv.Unquote(bl.Value)
								set[s] = true
								break
							}
						}
						return true
					})
					if len(set) > 0 {
						out[name] = set
					}
				}
			}
		}
	}
	return out
}

// cmdLine is one documented command with its location.
type cmdLine struct {
	file string
	line int
	text string
}

var (
	fenceRe  = regexp.MustCompile("^\\s*```")
	inlineRe = regexp.MustCompile("`([^`\n]+)`")
)

// extractCommands returns every `tailvault …` command in a markdown file, from
// code fences (joining backslash continuations) and inline code spans.
func extractCommands(file string, body string) []cmdLine {
	var out []cmdLine
	lines := strings.Split(body, "\n")
	inFence := false
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if fenceRe.MatchString(l) {
			inFence = !inFence
			continue
		}
		if inFence {
			s := strings.TrimSpace(l)
			s = strings.TrimPrefix(s, "$ ")
			start := i + 1
			for strings.HasSuffix(s, "\\") && i+1 < len(lines) {
				i++
				s = strings.TrimSuffix(s, "\\") + " " + strings.TrimSpace(lines[i])
			}
			if strings.HasPrefix(s, "tailvault ") {
				out = append(out, cmdLine{file, start, s})
			} else if idx := strings.Index(s, "| tailvault "); idx >= 0 {
				out = append(out, cmdLine{file, start, s[idx+2:]})
			}
			continue
		}
		for _, m := range inlineRe.FindAllStringSubmatch(l, -1) {
			if s := strings.TrimSpace(m[1]); strings.HasPrefix(s, "tailvault ") {
				out = append(out, cmdLine{file, i + 1, s})
			}
		}
	}
	return out
}

var placeholderRe = regexp.MustCompile(`<[^<>\n]*>`)

// shellFields splits s on spaces, honouring single and double quotes, and stops
// at the first shell operator outside quotes. <placeholders> become one word.
func shellFields(s string) []string {
	s = placeholderRe.ReplaceAllString(s, "X")
	var out []string
	var cur strings.Builder
	var quote rune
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
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, has = r, true
		case r == ' ' || r == '\t':
			flush()
		case r == '|' || r == ';' || r == '>' || r == '<' || r == '#':
			flush()
			return out
		default:
			cur.WriteRune(r)
			has = true
		}
	}
	flush()
	return out
}

func lookup(cmds []command, name string) *command {
	for i := range cmds {
		if cmds[i].Name == name {
			return &cmds[i]
		}
	}
	return nil
}

func TestGuideDocs(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repoRoot, "docs/guide/*.md"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no guides found: %v", err)
	}
	files = append(files, filepath.Join(repoRoot, "README.md"))
	flags := registeredFlags(t)

	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		body := string(b)
		rel := strings.TrimPrefix(f, repoRoot+"/")

		for _, c := range extractCommands(rel, body) {
			checkCommand(t, c, flags)
		}
		checkPaths(t, rel, body)
		checkLinks(t, f, rel, body)
		checkHygiene(t, rel, body)
	}
}

func checkCommand(t *testing.T, c cmdLine, flags map[string]map[string]bool) {
	t.Helper()
	toks := shellFields(c.text)
	if len(toks) < 2 || toks[0] != "tailvault" {
		return
	}
	rest := toks[1:]
	cmds := commands()
	var path []string
	var cur *command
	for len(rest) > 0 {
		if strings.HasPrefix(rest[0], "-") {
			break
		}
		next := lookup(cmds, rest[0])
		if next == nil {
			if cur == nil {
				t.Errorf("%s:%d: unknown command %q in %q", c.file, c.line, rest[0], c.text)
				return
			}
			break // positional argument
		}
		cur, cmds = next, next.Sub
		path = append(path, next.Name)
		rest = rest[1:]
		if len(cmds) == 0 {
			break
		}
	}
	if cur == nil {
		return // only global flags, e.g. `tailvault --help`
	}
	key := strings.Join(path, " ")
	registered := map[string]bool{"json": true, "h": true, "help": true}
	src, known := flagSources[key]
	if !known {
		// A parent with subcommands (e.g. `audit`) has no flags of its own.
		if len(cur.Sub) == 0 {
			t.Errorf("%s:%d: command %q has no entry in flagSources; add one in docs_test.go", c.file, c.line, key)
		}
	}
	for _, fn := range src {
		for name := range flags[fn] {
			registered[name] = true
		}
	}
	for _, tok := range rest {
		if tok == "--" {
			break // the child command's own arguments follow
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			continue
		}
		name := strings.TrimLeft(tok, "-")
		if i := strings.Index(name, "="); i >= 0 {
			name = name[:i]
		}
		if !registered[name] {
			t.Errorf("%s:%d: command %q: flag %q is not registered by %v", c.file, c.line, key, tok, src)
		}
	}
}

var apiPathRe = regexp.MustCompile("(?:^|[\\s`(\"'=])((?:/v1/|/b/|/mcp\\b|/llms\\.txt|/openapi\\.json)[A-Za-z0-9_./{}-]*)")

// openAPIPaths returns the path templates of api/openapi.yaml.
func openAPIPaths(t *testing.T) [][]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, "api/openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	var out [][]string
	for p := range doc.Paths {
		out = append(out, strings.Split(strings.Trim(p, "/"), "/"))
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) < len(out[j]) })
	return out
}

func checkPaths(t *testing.T, rel, body string) {
	t.Helper()
	specs := openAPIPaths(t)
	skip := false // inside a yaml/json fence: those hold upstream paths and policy, not our API
	for i, l := range strings.Split(body, "\n") {
		if fenceRe.MatchString(l) {
			if skip {
				skip = false
			} else if lang := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(l), "`")); lang != "" {
				skip = lang == "yaml" || lang == "json"
			}
			continue
		}
		if skip {
			continue
		}
		for _, m := range apiPathRe.FindAllStringSubmatch(l, -1) {
			p := strings.TrimRight(m[1], ".,:;)")
			if p == "/v1/" || p == "/b/" {
				continue
			}
			if !pathExists(specs, p) {
				t.Errorf("%s:%d: API path %q is not in api/openapi.yaml", rel, i+1, p)
			}
		}
	}
}

func pathExists(specs [][]string, p string) bool {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for _, sp := range specs {
		if sp[0] == "b" && segs[0] == "b" && len(segs) >= 2 {
			return true // /b/{service}/{path} swallows the rest
		}
		if len(sp) != len(segs) {
			continue
		}
		ok := true
		for i := range sp {
			if strings.HasPrefix(sp[i], "{") {
				continue
			}
			if sp[i] != segs[i] {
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

var linkRe = regexp.MustCompile(`\]\(([^)\s]+)\)`)

func checkLinks(t *testing.T, file, rel, body string) {
	t.Helper()
	for i, l := range strings.Split(body, "\n") {
		for _, m := range linkRe.FindAllStringSubmatch(l, -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			target, anchor, _ := strings.Cut(target, "#")
			dest := file
			if target != "" {
				dest = filepath.Join(filepath.Dir(file), target)
				if _, err := os.Stat(dest); err != nil {
					t.Errorf("%s:%d: broken link %q", rel, i+1, m[1])
					continue
				}
			}
			if anchor == "" || !strings.HasSuffix(dest, ".md") {
				continue
			}
			db, err := os.ReadFile(dest)
			if err != nil {
				continue
			}
			if !hasAnchor(string(db), anchor) {
				t.Errorf("%s:%d: link %q: no heading with that anchor in %s", rel, i+1, m[1], dest)
			}
		}
	}
}

func hasAnchor(md, anchor string) bool {
	inFence := false
	for _, l := range strings.Split(md, "\n") {
		if fenceRe.MatchString(l) {
			inFence = !inFence
			continue
		}
		if inFence || !strings.HasPrefix(l, "#") {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(strings.TrimLeft(l, "#")))
		var b strings.Builder
		for _, r := range h {
			switch {
			case r == ' ' || r == '-':
				b.WriteRune('-')
			case r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
				b.WriteRune(r)
			}
		}
		if b.String() == anchor {
			return true
		}
	}
	return false
}

// privateDenylist returns the operator's private identifiers (tailnet names and
// so on) from $LEAK_DENYLIST or the gitignored .leak-denylist at the repo root,
// one regular expression per line, '#' comments allowed. Nothing private is
// committed here; without a denylist the check is a no-op (see scripts/leak-denylist.sh).
func privateDenylist() []*regexp.Regexp {
	src := os.Getenv("LEAK_DENYLIST")
	if b, err := os.ReadFile("../../.leak-denylist"); err == nil {
		src += "\n" + string(b)
	}
	var out []*regexp.Regexp
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if re, err := regexp.Compile("(?i)" + line); err == nil {
			out = append(out, re)
		}
	}
	return out
}

var ipRe = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)

func checkHygiene(t *testing.T, rel, body string) {
	t.Helper()
	low := strings.ToLower(body)
	if strings.Contains(low, "latch") {
		t.Errorf("%s: contains the word \"latch\"; the product is Tailvault", rel)
	}
	for _, re := range privateDenylist() {
		if re.MatchString(body) {
			t.Errorf("%s: matches an entry of the private denylist (value withheld)", rel)
			break
		}
	}
	if ip := ipRe.FindString(body); ip != "" {
		t.Errorf("%s: contains an IP address %q; use a placeholder", rel, ip)
	}
	for _, bad := range []string{"tskey-", "AGE-SECRET-KEY-1", "BEGIN OPENSSH PRIVATE KEY"} {
		if strings.Contains(body, bad) {
			t.Errorf("%s: contains secret-looking text %q", rel, bad)
		}
	}
}

// The extractor itself must see what it claims to see.
func TestGuideDocsExtractors(t *testing.T) {
	md := "x `tailvault whoami --json` y\n```sh\n$ tailvault run --lease a \\\n  --ttl 5m -- psql -c 'select 1'\nfoo | tailvault audit verify\n```\n"
	got := extractCommands("t.md", md)
	if len(got) != 3 {
		t.Fatalf("got %d commands: %+v", len(got), got)
	}
	if got[1].text != "tailvault run --lease a  --ttl 5m -- psql -c 'select 1'" {
		t.Errorf("continuation not joined: %q", got[1].text)
	}
	if f := shellFields("tailvault migrate --project <project id> --envz prod"); len(f) != 6 || f[4] != "--envz" {
		t.Errorf("shellFields must keep going after <placeholder>: %q", f)
	}
	if f := shellFields("tailvault x -d '{\"a\": 1}' # c"); len(f) != 4 || f[3] != "{\"a\": 1}" {
		t.Errorf("shellFields: %q", f)
	}
	if !pathExists([][]string{{"v1", "approvals", "{id}"}, {"b", "{service}", "{path}"}}, "/v1/approvals/apr_1") {
		t.Error("template match failed")
	}
	if pathExists([][]string{{"v1", "approvals", "{id}"}}, "/v1/nope") {
		t.Error("matched a missing path")
	}
}

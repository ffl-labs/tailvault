// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/importer"
)

// Token-shaped fixtures are assembled at run time so this repository never
// contains a string a secret scanner would flag.
var (
	tGitHub    = "gh" + "p_" + strings.Repeat("aB3dE5gH7j", 3) + "K9mN2q"
	tAnthropic = "sk-" + "ant-api03-" + strings.Repeat("Xy7Qa9Lm3Z", 4)
	tOpenAI    = "sk-" + "proj-" + strings.Repeat("Qw8Er5Ty2U", 4)
	tSlack     = "xo" + "xb-" + "8123456789012-4098765432109-Ab3dE5gH7jK9mN2qRs4TuVwX"
	tStripe    = "sk_" + "live_" + "51Hq8Z2eZvKYlo2C0aBcDeFgHiJk"
	tAWS       = "AKI" + "AZ7Q3XNP2LM5R8TVW"
	tTailscale = "tskey" + "-auth-kBcDeF1CNTRL-" + "Zy8Xw7Vu6Ts5Rq4Pn3Om2Lk1Ji0Hg9Fe"
	tJWT       = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	tPEM       = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + strings.Repeat("b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gt\n", 3) + "-----END " + "OPENSSH PRIVATE KEY-----\n"
	tPassword  = "Zx9$kLq2!vB7mNp4Tr"
	tEntropy   = "h8Fz2Qm9Lw3Xr7Ty"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// seedRepo builds a tree with seeded secrets and decoys; it returns the
// values that must never be printed.
func seedRepo(t *testing.T) (root string, secrets []string) {
	t.Helper()
	root = t.TempDir()
	// --- seeded ---
	write(t, root, "app/.env", "DATABASE_PASSWORD="+tPassword+"\nSTRIPE_SECRET_KEY="+tStripe+"\nLOG_LEVEL=debug\n")
	write(t, root, "ci/deploy.sh", "#!/bin/sh\nexport GH_TOKEN="+tGitHub+"\n")
	write(t, root, "config/settings.py", "ANTHROPIC = \""+tAnthropic+"\"\nOPENAI = '"+tOpenAI+"'\n")
	write(t, root, "infra/prod.tfvars", "db_password = \"tf-Qm4Lw9Zx2Kp7Vn3\"\nregion = \"eu\"\n")
	write(t, root, "keys/id_ed25519", tPEM)
	write(t, root, "k8s/secret.yaml", "apiVersion: v1\nkind: Secret\nmetadata:\n  name: app\ndata:\n  password: "+b64("Kq9Zx2Lm4Vn7Bw3Tp")+"\n")
	write(t, root, "notes.md", "jwt "+tJWT+"\naws "+tAWS+"\nslack "+tSlack+"\nts "+tTailscale+"\n")
	write(t, root, "src/entropy.py", "api_token = \""+tEntropy+"\"\n")
	write(t, root, "svc/config.json", "{\"db\": {\"password\": \"Wq8Er5Ty2Ui9Op1As\"}, \"name\": \"svc\"}\n")
	// --- decoys ---
	write(t, root, ".env.example", "API_KEY=your_api_key_here\nDB_PASSWORD=changeme\nSECRET_TOKEN=<token>\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAUTH_PASSWORD=${AUTH_PASSWORD}\n")
	write(t, root, "docs/readme.md", "Put your key in a PEM file starting with -----BEGIN RSA PRIVATE KEY-----\nand set `password: ${DB_PASSWORD}`.\nsk-ant-... is the prefix, ghp_xxxx too.\n")
	write(t, root, "decoy/low.env", "PASSWORD=aaaaaaaaaaaa\nTOKEN_FILE=/run/secrets/token\nSECRET_KEY_BASE=${SECRET}\nSECRET_NAME=prod-database\nAPI_KEY_ID=1234\n")
	write(t, root, "decoy/code.py", "def f(token: str, password: str):\n    password = request.form['password']\n    secret = os.environ['SECRET_TOKEN']\n")
	write(t, root, "package-lock.json", `{"packages":{"x":{"integrity":"sha512-`+strings.Repeat("Ab3dE5gH7jK9mN2q", 8)+`"}}}`)
	// --- must be skipped ---
	write(t, root, "node_modules/pkg/.env", "API_SECRET="+tPassword+"skipped-node\n")
	write(t, root, ".git/leaked.env", "API_SECRET="+tPassword+"skipped-git\n")
	write(t, root, ".gitignore", "ignored/\n*.log\n!keep.log\n")
	write(t, root, "ignored/.env", "API_SECRET="+tPassword+"skipped-ignored\n")
	write(t, root, "build.log", "API_SECRET="+tPassword+"skipped-log\n")
	write(t, root, "bin.dat", "\x00\x01"+tGitHub)
	write(t, root, "big.txt", "TOKEN="+tGitHub+strings.Repeat("x", 1<<20))
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "outside.env"), []byte("OUTSIDE_SECRET="+tPassword+"skipped-symlink\n"), 0o600)
	os.Symlink(filepath.Join(outside, "outside.env"), filepath.Join(root, "link.env"))
	os.Symlink(outside, filepath.Join(root, "linkdir"))
	secrets = []string{tPassword, tStripe, tGitHub, tAnthropic, tOpenAI, "tf-Qm4Lw9Zx2Kp7Vn3", tPEM[strings.Index(tPEM, "b3Blbn"):][:40], "Kq9Zx2Lm4Vn7Bw3Tp",
		tJWT, tAWS, tSlack, tTailscale, tEntropy, "Wq8Er5Ty2Ui9Op1As"}
	return root, secrets
}

func b64(s string) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var out []byte
	b := []byte(s)
	for i := 0; i < len(b); i += 3 {
		var v uint32
		n := 0
		for j := 0; j < 3; j++ {
			v <<= 8
			if i+j < len(b) {
				v |= uint32(b[i+j])
				n++
			}
		}
		for j := 0; j < 4; j++ {
			if j <= n {
				out = append(out, enc[(v>>(18-6*j))&63])
			} else {
				out = append(out, '=')
			}
		}
	}
	return string(out)
}

func byFile(cs []importer.Candidate) map[string][]string {
	m := map[string][]string{}
	for _, c := range cs {
		m[c.File] = append(m[c.File], c.Detector)
	}
	for _, v := range m {
		sort.Strings(v)
	}
	return m
}

func TestScanFindsSeededAndSkipsDecoys(t *testing.T) {
	root, _ := seedRepo(t)
	res, err := importer.Scan(context.Background(), root, importer.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := byFile(res.Candidates)
	wantFiles := map[string][]string{
		"app/.env":           {"dotenv", "stripe-key"},
		"ci/deploy.sh":       {"github-token"},
		"config/settings.py": {"anthropic-key", "openai-key"},
		"infra/prod.tfvars":  {"tfvars"},
		"keys/id_ed25519":    {"pem-private-key"},
		"k8s/secret.yaml":    {"k8s"},
		"notes.md":           {"aws-access-key-id", "jwt", "slack-token", "tailscale-key"},
		"src/entropy.py":     {"entropy"},
		"svc/config.json":    {"json"},
	}
	for f, dets := range wantFiles {
		if strings.Join(got[f], ",") != strings.Join(dets, ",") {
			t.Errorf("%s: detectors %v, want %v", f, got[f], dets)
		}
	}
	for f := range got {
		if _, ok := wantFiles[f]; !ok {
			t.Errorf("unexpected candidates in %s: %v (decoy flagged)", f, got[f])
		}
	}
	if res.Ignored < 2 || res.Binary != 1 || res.Large != 1 || res.Symlinks < 2 {
		t.Errorf("skip counters %+v", res)
	}
	for _, c := range res.Candidates {
		if c.Masked == "" || !strings.HasPrefix(c.Masked, "****(") || c.Fingerprint == "" || c.Line == 0 || c.Confidence == "" {
			t.Errorf("incomplete candidate %+v", c)
		}
	}
	// a dotenv candidate carries the line of its key
	for _, c := range res.Candidates {
		if c.File == "app/.env" && c.Detector == "dotenv" && (c.Line != 1 || c.Name != "DATABASE_PASSWORD") {
			t.Errorf("dotenv candidate: %+v", c)
		}
	}
	// --no-gitignore additionally reports ignored files
	res2, _ := importer.Scan(context.Background(), root, importer.ScanOptions{NoGitignore: true})
	g2 := byFile(res2.Candidates)
	if len(g2["ignored/.env"]) == 0 || len(g2["build.log"]) == 0 {
		t.Errorf("--no-gitignore: %v", g2)
	}
	if len(g2["node_modules/pkg/.env"]) != 0 || len(g2[".git/leaked.env"]) != 0 {
		t.Errorf("node_modules/.git must always be skipped: %v", g2)
	}
	// min-confidence filters
	hi, _ := importer.Scan(context.Background(), root, importer.ScanOptions{MinConfidence: "high"})
	for _, c := range hi.Candidates {
		if c.Confidence != "high" {
			t.Errorf("min-confidence high returned %s", c.Confidence)
		}
	}
	if _, err := importer.Scan(context.Background(), root, importer.ScanOptions{MinConfidence: "bogus"}); err == nil {
		t.Error("bogus confidence accepted")
	}
}

func TestGitignoreSemantics(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".gitignore", "/rootonly.env\n*.secret\n!keep.secret\nbuild/\n**/gen/*.env\ndocs/**/tmp\n")
	write(t, root, "sub/.gitignore", "local.env\n")
	secret := "Zx9$kLq2!vB7mNp4Tr"
	for _, f := range []string{"rootonly.env", "sub/rootonly.env", "a.secret", "keep.secret", "build/x.env", "sub/build/y.env", "a/gen/z.env", "gen/w.env",
		"sub/local.env", "local.env", "docs/a/b/tmp/x.env", "sub/sub2/local.env"} {
		write(t, root, f, "API_SECRET="+secret+"\n")
	}
	res, _ := importer.Scan(context.Background(), root, importer.ScanOptions{})
	got := byFile(res.Candidates)
	var files []string
	for f := range got {
		files = append(files, f)
	}
	sort.Strings(files)
	want := []string{"keep.secret", "local.env", "sub/rootonly.env"}
	if strings.Join(files, ",") != strings.Join(want, ",") {
		t.Fatalf("scanned %v, want %v", files, want)
	}
}

func TestScanSingleFileAndSymlinkRoot(t *testing.T) {
	root, _ := seedRepo(t)
	res, err := importer.Scan(context.Background(), filepath.Join(root, "app", ".env"), importer.ScanOptions{})
	if err != nil || len(res.Candidates) != 2 {
		t.Fatalf("%v %+v", err, res.Candidates)
	}
	if _, err := importer.Scan(context.Background(), filepath.Join(root, "nope"), importer.ScanOptions{}); err == nil {
		t.Fatal("missing root")
	}
}

// ---- value hygiene ----

func TestCandidateNeverRendersValue(t *testing.T) {
	root, secrets := seedRepo(t)
	res, _ := importer.Scan(context.Background(), root, importer.ScanOptions{})
	var out strings.Builder
	for _, c := range res.Candidates {
		fmt.Fprintf(&out, "%v %+v %#v %s\n", c, c, c, c)
	}
	out.WriteString(mustJSON(t, res))
	for _, s := range secrets {
		if strings.Contains(out.String(), s) {
			t.Fatalf("value leaked through rendering: %.8s…", s)
		}
	}
}

// httpVault serves just enough of the operator API on top of fakeVault.
func httpVault(t *testing.T, v *fakeVault, cookie string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		if c, err := r.Cookie(contract.OperatorCookie); err != nil || c.Value != cookie {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"session_expired","title":"x","status":401,"detail":"no session"}`))
			return false
		}
		return true
	}
	mux.HandleFunc("GET /v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		l, _ := v.List(r.Context(), r.URL.Query().Get("prefix"))
		_ = json.NewEncoder(w).Encode(l)
	})
	mux.HandleFunc("POST /v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		var b struct {
			Path, Value string
			Kind        contract.SecretKind
			Metadata    map[string]any
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		if err := v.Create(r.Context(), importer.CreateRequest{Path: b.Path, Kind: b.Kind, Value: b.Value, Metadata: b.Metadata}); err != nil {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"code":"invalid_request","title":"x","status":400,"detail":"exists"}`))
			return
		}
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("POST /v1/secrets/{id}/versions", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		var b struct{ Value string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		_ = v.Rotate(r.Context(), r.PathValue("id"), b.Value)
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("POST /v1/imports/check", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		var b struct{ Items []importer.CheckItem }
		_ = json.NewDecoder(r.Body).Decode(&b)
		st, _ := v.Check(r.Context(), b.Items)
		var res struct {
			Results []map[string]string `json:"results"`
		}
		for p, s := range st {
			res.Results = append(res.Results, map[string]string{"path": p, "state": s})
		}
		_ = json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("POST /v1/imports/events", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		var b importer.EventBatch
		_ = json.NewDecoder(r.Body).Decode(&b)
		_ = v.Events(r.Context(), b)
		w.WriteHeader(204)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

type cliOut struct {
	stdout, stderr, logs bytes.Buffer
}

func newCLI(t *testing.T, srv *httptest.Server, cookie string, stdin string) (importer.CLI, *cliOut) {
	t.Helper()
	o := &cliOut{}
	// capture every log line the process emits during the test
	log.SetOutput(&o.logs)
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&o.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { log.SetOutput(os.Stderr); slog.SetDefault(prev) })
	env := map[string]string{"TAILVAULT_OPERATOR_COOKIE": cookie, "TAILVAULT_URL": srv.URL, "HOME": t.TempDir(), "XDG_CONFIG_HOME": t.TempDir()}
	return importer.CLI{Stdout: &o.stdout, Stderr: &o.stderr, Stdin: strings.NewReader(stdin), Getenv: func(k string) string { return env[k] }, HTTP: srv.Client()}, o
}

const cookieVal = "cookie-value-123"

func (o *cliOut) all() string {
	return o.stdout.String() + "\n" + o.stderr.String() + "\n" + o.logs.String()
}

func noSecrets(t *testing.T, where string, text string, secrets []string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Errorf("%s contains a secret value (%.6s…)", where, s)
		}
	}
	if strings.Contains(text, cookieVal) {
		t.Errorf("%s contains the operator cookie", where)
	}
}

func TestCanaryScanImportLeaksNothing(t *testing.T) {
	root, secrets := seedRepo(t)
	v := newVault()
	srv := httpVault(t, v, cookieVal)
	c, out := newCLI(t, srv, cookieVal, "")
	// scan only
	if err := c.RunScan(context.Background(), []string{root}); err != nil {
		t.Fatal(err)
	}
	noSecrets(t, "scan output", out.all(), secrets)
	if len(v.secrets) != 0 {
		t.Fatal("scan without --import wrote")
	}
	if !strings.Contains(out.stdout.String(), "app/.env:1") || !strings.Contains(out.stdout.String(), "dotenv") || !strings.Contains(out.stdout.String(), "****(") {
		t.Fatalf("scan output: %s", out.stdout.String())
	}
	// scan --import
	c, out = newCLI(t, srv, cookieVal, "")
	if err := c.RunScan(context.Background(), []string{root, "--import", "--yes", "--prefix", "scan-test"}); err != nil {
		t.Fatalf("%v\n%s", err, out.all())
	}
	noSecrets(t, "import output", out.all(), secrets)
	if len(v.secrets) < 12 {
		t.Fatalf("imported %d: %v", len(v.secrets), keys(v))
	}
	if got := v.value("scan-test/app/.env/DATABASE_PASSWORD"); got != tPassword {
		t.Fatalf("value not stored intact: %q", got)
	}
	// audit batch and metadata never carry values
	blob := mustJSON(t, v.events)
	for _, s := range v.secrets {
		blob += mustJSON(t, s.Metadata)
	}
	noSecrets(t, "audit/metadata", blob, secrets)
	if len(v.events) != 1 || v.events[0].Format != "scan" || len(v.events[0].Items) != len(v.secrets) {
		t.Fatalf("events: %+v", v.events)
	}
	// JSON output too
	c, out = newCLI(t, srv, cookieVal, "")
	c.JSON = true
	if err := c.RunScan(context.Background(), []string{root, "--import", "--yes", "--prefix", "scan-test"}); err != nil {
		t.Fatal(err)
	}
	noSecrets(t, "json output", out.all(), secrets)
	// re-run: all skips
	var rep importer.Report
	if err := json.Unmarshal(bytes.TrimSpace(out.stdout.Bytes()), &rep); err != nil {
		t.Fatalf("%v: %s", err, out.stdout.String())
	}
	for _, it := range rep.Items {
		if it.Action != "skip" {
			t.Errorf("re-run item %+v", it)
		}
	}
}

func TestScanImportPromptAbortsWithoutYes(t *testing.T) {
	root, _ := seedRepo(t)
	v := newVault()
	srv := httpVault(t, v, cookieVal)
	c, _ := newCLI(t, srv, cookieVal, "n\n")
	if err := c.RunScan(context.Background(), []string{root, "--import"}); err == nil {
		t.Fatal("declined prompt must abort")
	}
	if len(v.secrets) != 0 {
		t.Fatal("wrote after declining")
	}
	c, _ = newCLI(t, srv, cookieVal, "y\n")
	if err := c.RunScan(context.Background(), []string{root, "--import", "--min-confidence", "high"}); err != nil {
		t.Fatal(err)
	}
	if len(v.secrets) == 0 {
		t.Fatal("confirmed import wrote nothing")
	}
}

func TestImportNeedsOperatorSession(t *testing.T) {
	v := newVault()
	srv := httpVault(t, v, cookieVal)
	dir := t.TempDir()
	write(t, dir, ".env", "A_TOKEN=Zx9kLq2vB7mNp4Tr\n")
	c, _ := newCLI(t, srv, "", "")
	err := c.RunFile(context.Background(), []string{filepath.Join(dir, ".env")})
	if err == nil || contract.AsProblem(err).Code != contract.CodeNotGranted {
		t.Fatalf("no cookie: %v", err)
	}
	c, _ = newCLI(t, srv, "wrong", "")
	if err := c.RunFile(context.Background(), []string{filepath.Join(dir, ".env")}); err == nil {
		t.Fatal("wrong cookie accepted")
	}
	if len(v.secrets) != 0 {
		t.Fatal("wrote without a valid session")
	}
}

func TestImportFileCLIEndToEnd(t *testing.T) {
	v := newVault()
	srv := httpVault(t, v, cookieVal)
	c, out := newCLI(t, srv, cookieVal, "")
	args := []string{td("dotenv.env"), "--prefix", "import-test"}
	if err := c.RunFile(context.Background(), append(append([]string{}, args...), "--dry-run")); err != nil {
		t.Fatalf("%v\n%s", err, out.all())
	}
	if len(v.secrets) != 0 || !strings.Contains(out.stdout.String(), "would create") {
		t.Fatalf("dry run: %s", out.stdout.String())
	}
	dry := out.stdout.String()
	// flags may follow or precede the path
	c, out = newCLI(t, srv, cookieVal, "")
	if err := c.RunFile(context.Background(), append([]string{"--prefix", "import-test", "--dry-run"}, td("dotenv.env"))); err != nil {
		t.Fatalf("flags first: %v", err)
	}
	if out.stdout.String() != dry {
		t.Fatalf("dry-run diff not stable:\n%s\n%s", dry, out.stdout.String())
	}
	c, out = newCLI(t, srv, cookieVal, "")
	if err := c.RunFile(context.Background(), args); err != nil {
		t.Fatal(err)
	}
	if v.value("import-test/PLAIN") != "simple-value-1" || v.value("import-test/MULTI") != "line one\nline two\nline three" {
		t.Fatalf("%v", keys(v))
	}
	if len(v.events) != 1 || v.events[0].Origin != "import:dotenv:dotenv.env" {
		t.Fatalf("events %+v", v.events)
	}
	for _, s := range v.secrets {
		if s.Metadata["import_origin"] != "import:dotenv:dotenv.env" {
			t.Fatalf("origin metadata %v", s.Metadata)
		}
	}
	// usage errors
	for _, bad := range [][]string{{}, {td("dotenv.env"), "--format", "nope"}, {td("dotenv.env"), "--conflict", "weird"}, {td("dotenv.env"), "stray"}, {"/nonexistent/file"}} {
		c, _ := newCLI(t, srv, cookieVal, "")
		if err := c.RunFile(context.Background(), bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	// values never on stdout/stderr
	noSecrets(t, "file import output", out.all()+dry, []string{"simple-value-1", "exported-value-2", "line one"})
}

// ---- rewrite ----

// backups points --rewrite backups at a fresh directory outside the scanned tree.
func backups(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "bk")
	t.Setenv("TAILVAULT_BACKUP_DIR", d)
	return d
}

func backupFiles(t *testing.T, dir string) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, "*.tailvault-bak*"))
	return m
}

func TestRewriteWritesPlaceholderAndBackup(t *testing.T) {
	bk := backups(t)
	root := t.TempDir()
	orig := "# keep\nAPI_TOKEN=" + tGitHub + "\nDB_PASSWORD=\"" + tPassword + "\"  # note\nLOG=debug\n"
	write(t, root, "svc/.env", orig)
	v := newVault()
	srv := httpVault(t, v, cookieVal)
	c, out := newCLI(t, srv, cookieVal, "")
	if err := c.RunScan(context.Background(), []string{root, "--import", "--yes", "--rewrite", "--prefix", "rw"}); err != nil {
		t.Fatalf("%v\n%s", err, out.all())
	}
	got, _ := os.ReadFile(filepath.Join(root, "svc/.env"))
	want := "# keep\nAPI_TOKEN=" + importer.Placeholder + "\nDB_PASSWORD=\"" + importer.Placeholder + "\"  # note\nLOG=debug\n"
	if string(got) != want {
		t.Fatalf("rewritten file:\n%s\nwant\n%s", got, want)
	}
	bfs := backupFiles(t, bk)
	if len(bfs) != 1 {
		t.Fatalf("backups: %v", bfs)
	}
	bak, err := os.ReadFile(bfs[0])
	if err != nil || string(bak) != orig {
		t.Fatalf("backup: %v %q", err, bak)
	}
	if st, _ := os.Stat(bfs[0]); st.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %v", st.Mode())
	}
	if st, _ := os.Stat(filepath.Join(root, "svc/.env")); st.Mode().Perm() != 0o644 {
		t.Errorf("rewritten file mode %v", st.Mode())
	}
	if !strings.Contains(out.stdout.String(), "tailvault run") || !strings.Contains(out.stdout.String(), "rw/svc/.env/API_TOKEN") {
		t.Fatalf("hint missing: %s", out.stdout.String())
	}
	noSecrets(t, "rewrite output", out.all(), []string{tGitHub, tPassword})
	if v.value("rw/svc/.env/API_TOKEN") != tGitHub {
		t.Fatal("value not imported before rewrite")
	}
	// a second scan finds nothing in the rewritten file and skips the backup
	res, _ := importer.Scan(context.Background(), root, importer.ScanOptions{})
	if len(res.Candidates) != 0 || res.Backups != 0 {
		t.Fatalf("after rewrite: %+v", res)
	}
	// a second run neither re-imports nor clobbers the backup
	c, _ = newCLI(t, srv, cookieVal, "")
	if err := c.RunScan(context.Background(), []string{root, "--import", "--yes", "--rewrite"}); err != nil {
		t.Fatal(err)
	}
	bak2, _ := os.ReadFile(bfs[0])
	if string(bak2) != orig {
		t.Fatal("backup clobbered")
	}
}

func TestRewriteRefusesGitTrackedFileWithoutForce(t *testing.T) {
	bk := backups(t)
	root := t.TempDir()
	write(t, root, "tracked/.env", "API_TOKEN="+tGitHub+"\n")
	write(t, root, "free/.env", "API_TOKEN="+tGitHub+"\n")
	gitInit(t, root, "tracked/.env")
	v := newVault()
	srv := httpVault(t, v, cookieVal)
	c, out := newCLI(t, srv, cookieVal, "")
	err := c.RunScan(context.Background(), []string{root, "--import", "--yes", "--rewrite"})
	if err == nil {
		t.Fatal("rewrite of a tracked file must be reported as not done")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "tracked/.env")); !strings.Contains(string(b), tGitHub) {
		t.Fatal("tracked file was modified")
	}
	if len(backupFiles(t, bk)) != 1 { // only the untracked sibling
		t.Fatal("backup written for a refused file")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "free/.env")); strings.Contains(string(b), tGitHub) {
		t.Fatal("untracked sibling was not rewritten")
	}
	if !strings.Contains(out.stdout.String(), "tracked by git") {
		t.Fatalf("no explanation: %s", out.stdout.String())
	}
	// --force rewrites it
	c, _ = newCLI(t, srv, cookieVal, "")
	if err := c.RunScan(context.Background(), []string{root, "--import", "--yes", "--rewrite", "--force"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "tracked/.env")); strings.Contains(string(b), tGitHub) || !strings.Contains(string(b), importer.Placeholder) {
		t.Fatalf("--force did not rewrite: %s", b)
	}
}

// gitInit writes a minimal v2 .git/index tracking the given paths.
func gitInit(t *testing.T, root string, tracked ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	sort.Strings(tracked)
	var idx bytes.Buffer
	idx.WriteString("DIRC")
	idx.Write([]byte{0, 0, 0, 2})
	idx.Write([]byte{byte(len(tracked) >> 24), byte(len(tracked) >> 16), byte(len(tracked) >> 8), byte(len(tracked))})
	for _, p := range tracked {
		start := idx.Len()
		idx.Write(make([]byte, 60)) // ctime..sha1
		idx.Write([]byte{byte(len(p) >> 8), byte(len(p))})
		idx.WriteString(p)
		pad := (62+len(p)+8)&^7 - (62 + len(p))
		idx.Write(make([]byte, pad))
		_ = start
	}
	idx.Write(make([]byte, 20)) // checksum (not verified)
	if err := os.WriteFile(filepath.Join(root, ".git", "index"), idx.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRewriteRefusesSymlinkSwapAndStaleSpans(t *testing.T) {
	backups(t)
	root := t.TempDir()
	write(t, root, "a/.env", "API_TOKEN="+tGitHub+"\n")
	res, _ := importer.Scan(context.Background(), root, importer.ScanOptions{})
	if len(res.Candidates) != 1 {
		t.Fatalf("%+v", res.Candidates)
	}
	var ts []importer.RewriteTarget
	for _, c := range res.Candidates {
		ts = append(ts, importer.RewriteTarget{C: c, Target: "x"})
	}
	// the file changes after the scan: the span no longer matches
	write(t, root, "a/.env", "API_TOKEN=changed-after-scan-0123456789\n")
	r := importer.Rewrite(root, ts, false)
	if r[0].Replaced != 0 || r[0].Skipped == "" {
		t.Fatalf("stale span rewritten: %+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "a/.env")); !strings.Contains(string(b), "changed-after-scan") {
		t.Fatal("file touched")
	}
	// same-length modification: the length check alone cannot catch this,
	// only comparing the bytes at the span can.
	write(t, root, "a/.env", "API_TOKEN="+tGitHub+"\n")
	res, _ = importer.Scan(context.Background(), root, importer.ScanOptions{})
	ts = []importer.RewriteTarget{{C: res.Candidates[0], Target: "x"}}
	other0 := "API_TOKEN=" + strings.Repeat("Z", len(tGitHub)) + "\n"
	write(t, root, "a/.env", other0)
	if r := importer.Rewrite(root, ts, false); r[0].Replaced != 0 {
		t.Fatalf("same-length modified span rewritten: %+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "a/.env")); string(b) != other0 {
		t.Fatal("file touched after same-length modification")
	}
	// the file is swapped for a symlink to a sensitive target
	write(t, root, "a/.env", "API_TOKEN="+tGitHub+"\n")
	res, _ = importer.Scan(context.Background(), root, importer.ScanOptions{})
	ts = []importer.RewriteTarget{{C: res.Candidates[0], Target: "x"}}
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("API_TOKEN="+tGitHub+"\n"), 0o600)
	os.Remove(filepath.Join(root, "a/.env"))
	os.Symlink(victim, filepath.Join(root, "a/.env"))
	r = importer.Rewrite(root, ts, true)
	if r[0].Replaced != 0 {
		t.Fatalf("followed symlink: %+v", r)
	}
	if b, _ := os.ReadFile(victim); !strings.Contains(string(b), tGitHub) {
		t.Fatal("symlink target modified")
	}
	if _, err := os.Stat(victim + ".tailvault-bak"); err == nil {
		t.Fatal("backup written next to the symlink target")
	}
	// the directory is swapped for a symlink
	os.Remove(filepath.Join(root, "a/.env"))
	os.Remove(filepath.Join(root, "a"))
	other := t.TempDir()
	os.WriteFile(filepath.Join(other, ".env"), []byte("API_TOKEN="+tGitHub+"\n"), 0o600)
	os.Symlink(other, filepath.Join(root, "a"))
	r = importer.Rewrite(root, ts, true)
	if r[0].Replaced != 0 {
		t.Fatalf("followed directory symlink: %+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(other, ".env")); !strings.Contains(string(b), tGitHub) {
		t.Fatal("dir symlink target modified")
	}
}

func TestRewriteSkipsSpanlessFormatsAndBacksUpFirst(t *testing.T) {
	backups(t)
	root := t.TempDir()
	write(t, root, "k8s.yaml", "apiVersion: v1\nkind: Secret\nmetadata:\n  name: a\ndata:\n  password: "+b64("Kq9Zx2Lm4Vn7Bw3Tp")+"\n")
	v := newVault()
	srv := httpVault(t, v, cookieVal)
	c, out := newCLI(t, srv, cookieVal, "")
	err := c.RunScan(context.Background(), []string{root, "--import", "--yes", "--rewrite"})
	if err == nil {
		t.Fatal("a file that cannot be rewritten must be reported")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "k8s.yaml")); !strings.Contains(string(b), b64("Kq9Zx2Lm4Vn7Bw3Tp")) {
		t.Fatal("k8s manifest modified")
	}
	if !strings.Contains(out.stdout.String(), "not rewritten") {
		t.Fatalf("%s", out.stdout.String())
	}
	if len(v.secrets) != 1 {
		t.Fatalf("import must still have happened: %v", keys(v))
	}
}

func TestRewriteFlagValidation(t *testing.T) {
	v := newVault()
	srv := httpVault(t, v, cookieVal)
	dir := t.TempDir()
	for _, args := range [][]string{{dir, "--rewrite"}, {dir, "--force"}, {dir, "--import", "--rewrite", "--dry-run"}, {}} {
		c, _ := newCLI(t, srv, cookieVal, "")
		if err := c.RunScan(context.Background(), args); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestGitIndexParsing(t *testing.T) {
	root := t.TempDir()
	gitInit(t, root, "a/.env", "b.txt", "dir/with space/c")
	for p, want := range map[string]bool{"a/.env": true, "b.txt": true, "dir/with space/c": true, "a/.env2": false, "c": false} {
		write(t, root, p, "x")
		if got := importer.TestingGitTracked(filepath.Join(root, filepath.FromSlash(p))); got != want {
			t.Errorf("tracked(%s) = %v, want %v", p, got, want)
		}
	}
	// garbage index: assume tracked (safe side)
	os.WriteFile(filepath.Join(root, ".git", "index"), []byte("garbage"), 0o644)
	if !importer.TestingGitTracked(filepath.Join(root, "c")) {
		t.Fatal("unreadable index must count as tracked")
	}
	// no repository
	if importer.TestingGitTracked(filepath.Join(t.TempDir(), "x")) {
		t.Fatal("no repo => untracked")
	}
}

// A gitignored .env is the common layout; its backup must not land in the
// work tree where `git add -A` would pick it up.
func TestRewriteBackupIsNotInWorkTree(t *testing.T) {
	bk := backups(t)
	root := t.TempDir()
	write(t, root, ".gitignore", ".env\n")
	write(t, root, ".env", "API_TOKEN="+tGitHub+"\n")
	v := newVault()
	srv := httpVault(t, v, cookieVal)
	c, out := newCLI(t, srv, cookieVal, "")
	if err := c.RunScan(context.Background(), []string{root, "--no-gitignore", "--import", "--yes", "--rewrite"}); err != nil {
		t.Fatalf("%v\n%s", err, out.all())
	}
	filepath.Walk(root, func(p string, _ os.FileInfo, _ error) error {
		if strings.Contains(p, "tailvault-bak") {
			t.Errorf("backup inside the work tree: %s", p)
		}
		return nil
	})
	if len(backupFiles(t, bk)) != 1 {
		t.Fatalf("backup missing from %s", bk)
	}
	if st, _ := os.Stat(bk); st.Mode().Perm() != 0o700 {
		t.Errorf("backup dir mode %v", st.Mode().Perm())
	}
}

func TestRewriteRefusesBackupDirInsideTree(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TAILVAULT_BACKUP_DIR", filepath.Join(root, "bk"))
	write(t, root, ".env", "API_TOKEN="+tGitHub+"\n")
	res, _ := importer.Scan(context.Background(), root, importer.ScanOptions{})
	r := importer.Rewrite(root, []importer.RewriteTarget{{C: res.Candidates[0], Target: "x"}}, false)
	if r[0].Replaced != 0 || r[0].Skipped == "" {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(root, ".env")); !strings.Contains(string(b), tGitHub) {
		t.Fatal("file modified despite refused backup")
	}
}

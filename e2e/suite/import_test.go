// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/importer"
)

// TestImportFileAndScanAgainstRealVault runs `tailvault import file|scan`
// (S27) through the real operator API, store, sealing and audit chain, then
// deletes what it created — the in-process twin of the gated live check.
func TestImportFileAndScanAgainstRealVault(t *testing.T) {
	e := newEnv(t)
	const (
		canary = "tvcanary-import-value-9c41d7e2"
		prefix = "import-test"
	)
	dir := t.TempDir()
	envFile := filepath.Join(dir, ".env")
	if err := os.WriteFile(envFile, []byte("# dummy values\nAPI_TOKEN="+canary+"\nDB_PASSWORD='pw "+canary+"-2'\nREGION=eu-west-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	asJSON := false
	home := t.TempDir()
	envv := map[string]string{"TAILVAULT_URL": baseURL, "TAILVAULT_OPERATOR_COOKIE": "op-fresh", "HOME": home, "XDG_CONFIG_HOME": home}
	cmd := func(f func(*importer.CLI) func(context.Context, []string) error, args ...string) error {
		stdout.Reset()
		stderr.Reset()
		c := importer.CLI{JSON: asJSON, Stdout: &stdout, Stderr: &stderr, Stdin: strings.NewReader(""), Getenv: func(k string) string { return envv[k] },
			HTTP: &http.Client{Transport: transport{e, nodeOperator}}}
		return f(&c)(context.Background(), args)
	}
	file := func(c *importer.CLI) func(context.Context, []string) error { return c.RunFile }
	scan := func(c *importer.CLI) func(context.Context, []string) error { return c.RunScan }

	list := func() []contract.Secret {
		rec := e.op("GET", "/v1/secrets?prefix="+prefix+"/", nil)
		var out []contract.Secret
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
			t.Fatalf("list: %d %s", rec.Code, rec.Body)
		}
		return out
	}
	reveal := func(id string) string {
		rec := e.op("POST", "/v1/secrets/"+id+"/reveal", nil)
		var v struct{ Value string }
		_ = json.Unmarshal(rec.Body.Bytes(), &v)
		return v.Value
	}

	// dry run: nothing is written, nothing is shown
	if err := cmd(file, envFile, "--prefix", prefix, "--dry-run"); err != nil {
		t.Fatalf("dry-run: %v\n%s", err, stderr.String())
	}
	if len(list()) != 0 || strings.Contains(stdout.String()+stderr.String(), canary) || !strings.Contains(stdout.String(), "would create") {
		t.Fatalf("dry-run output: %s", stdout.String())
	}
	// real import
	if err := cmd(file, envFile, "--prefix", prefix); err != nil {
		t.Fatalf("import: %v\n%s", err, stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), canary) {
		t.Fatal("value printed")
	}
	got := map[string]contract.Secret{}
	for _, s := range list() {
		got[s.Path] = s
	}
	if len(got) != 3 || got[prefix+"/DB_PASSWORD"].Kind != contract.SecretPassword || got[prefix+"/API_TOKEN"].Kind != contract.SecretAPIKey {
		t.Fatalf("imported: %+v", got)
	}
	if got[prefix+"/API_TOKEN"].Metadata["import_origin"] != "import:dotenv:.env" {
		t.Fatalf("origin metadata: %v", got[prefix+"/API_TOKEN"].Metadata)
	}
	if v := reveal(got[prefix+"/API_TOKEN"].ID); v != canary {
		t.Fatalf("stored value %q", v)
	}
	// re-run: all skips, nothing new
	asJSON = true
	if err := cmd(file, envFile, "--prefix", prefix); err != nil {
		t.Fatal(err)
	}
	var rep importer.Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("%v: %s", err, stdout.String())
	}
	for _, it := range rep.Items {
		if it.Action != "skip" {
			t.Fatalf("re-run: %+v", it)
		}
	}
	asJSON = false
	// changed value: skip by default, new version on request, then idempotent (server-side compare)
	if err := os.WriteFile(envFile, []byte("API_TOKEN="+canary+"-rotated\nDB_PASSWORD='pw "+canary+"-2'\nREGION=eu-west-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmd(file, envFile, "--prefix", prefix); err != nil {
		t.Fatal(err)
	}
	if v := reveal(got[prefix+"/API_TOKEN"].ID); v != canary {
		t.Fatalf("skip mode overwrote the value: %q", v)
	}
	if err := cmd(file, envFile, "--prefix", prefix, "--conflict", "fail"); err == nil {
		t.Fatal("--conflict fail must refuse")
	}
	if err := cmd(file, envFile, "--prefix", prefix, "--conflict", "new-version"); err != nil {
		t.Fatal(err)
	}
	if v := reveal(got[prefix+"/API_TOKEN"].ID); v != canary+"-rotated" {
		t.Fatalf("new-version value %q", v)
	}
	asJSON = true
	if err := cmd(file, envFile, "--prefix", prefix, "--conflict", "new-version"); err != nil {
		t.Fatal(err)
	}
	rep = importer.Report{}
	_ = json.Unmarshal(stdout.Bytes(), &rep)
	asJSON = false
	if rep.Counts["new-version"] != 0 || rep.Counts["create"] != 0 {
		t.Fatalf("new-version re-run not idempotent: %+v", rep.Counts)
	}
	for _, s := range list() {
		if s.Path == prefix+"/API_TOKEN" && s.CurrentVersion != 2 {
			t.Fatalf("version %d, want 2", s.CurrentVersion)
		}
	}

	// scan --import --rewrite over a directory
	t.Setenv("TAILVAULT_BACKUP_DIR", filepath.Join(t.TempDir(), "bk"))
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "deploy.env"), []byte("SERVICE_TOKEN=scan-"+canary+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmd(scan, repo, "--import", "--yes", "--rewrite", "--prefix", prefix+"/scan"); err != nil {
		t.Fatalf("scan import: %v\n%s\n%s", err, stdout.String(), stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), canary) {
		t.Fatal("scan printed a value")
	}
	b, _ := os.ReadFile(filepath.Join(repo, "deploy.env"))
	if strings.Contains(string(b), canary) || !strings.Contains(string(b), importer.Placeholder) {
		t.Fatalf("rewritten file: %s", b)
	}

	// audit: one summary per import and one event per secret, no value anywhere
	evs, err := e.readAudit()
	if err != nil {
		t.Fatal(err)
	}
	var summary, per, check int
	blob, _ := json.Marshal(evs)
	for _, ev := range evs {
		switch ev.Action {
		case "import.summary":
			summary++
		case "import.secret":
			per++
		case "import.check":
			check++
		}
	}
	if summary < 4 || per < 7 || check < 2 {
		t.Fatalf("audit: summary=%d secret=%d check=%d", summary, per, check)
	}
	if bytes.Contains(blob, []byte(canary)) {
		t.Fatal("canary value in the audit log")
	}

	// cleanup, as the live check does
	for _, s := range list() {
		if rec := e.op("DELETE", "/v1/secrets/"+s.ID, nil); rec.Code != 204 {
			t.Fatalf("delete %s: %d %s", s.Path, rec.Code, rec.Body)
		}
	}
	if n := len(list()); n != 0 {
		t.Fatalf("%d secrets left", n)
	}
}

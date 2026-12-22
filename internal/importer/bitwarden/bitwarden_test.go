// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package bitwarden

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ffl-labs/tailvault/internal/importer"
	"github.com/ffl-labs/tailvault/internal/importer/importtest"
)

const (
	pwPBKDF2 = "correct horse battery staple (pbkdf2)"
	pwArgon  = "correct horse battery staple (argon2id)"
)

func td(name string) string { return filepath.Join("testdata", name) }

func plainBody(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(td("export-plain.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestGenerateFixtures writes the encrypted fixtures (TAILVAULT_GEN_FIXTURES=1);
// see testdata/README.md.
func TestGenerateFixtures(t *testing.T) {
	if os.Getenv("TAILVAULT_GEN_FIXTURES") != "1" {
		t.Skip("set TAILVAULT_GEN_FIXTURES=1 to regenerate testdata/export-enc-*.json")
	}
	var body struct {
		Folders, Items json.RawMessage
	}
	if err := json.Unmarshal(plainBody(t), &body); err != nil {
		t.Fatal(err)
	}
	inner, _ := json.Marshal(map[string]any{"encrypted": false, "folders": body.Folders, "items": body.Items})
	for _, c := range []struct {
		file, pw, salt string
		k              KDF
	}{
		{"export-enc-pbkdf2.json", pwPBKDF2, "c2FsdC1wYmtkZjItZml4dHVyZQ==", KDF{Type: KDFPBKDF2, Iterations: 600000}},
		{"export-enc-argon2id.json", pwArgon, "c2FsdC1hcmdvbjItZml4dHVyZQ==", KDF{Type: KDFArgon2i, Iterations: 3, MemoryMB: 16, Parallelism: 2}},
	} {
		b, err := BuildPasswordProtectedExport(inner, c.pw, c.salt, c.k)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(td(c.file), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func noPW() (string, error) { return "", fmt.Errorf("password must not be requested") }

func itemsOf(t *testing.T, v *vaultJSON, notes bool) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, it := range mapVault(v, notes, "import:bitwarden:t") {
		if it.Skip != "" {
			out[it.Path+"/"+it.Name] = "SKIP:" + it.Skip
			continue
		}
		out[it.Path+"/"+it.Name] = it.Value
	}
	return out
}

func TestUnencryptedMapping(t *testing.T) {
	v, err := ReadExport(td("export-plain.json"), noPW)
	if err != nil {
		t.Fatal(err)
	}
	got := itemsOf(t, v, false)
	want := map[string]string{
		"bitwarden/Infra/Router admin/password":              "PW-CANARY-router-9f3a",
		"bitwarden/Infra/Router admin/totp":                  "otpauth://totp/router?secret=TOTPCANARYJBSWY3DPEHPK3PXP",
		"bitwarden/Infra/Router admin/API Token":             "FIELD-CANARY-token-77c1",
		"bitwarden/Work/Team A/db_prod/password":             "PW-CANARY-db-1b2c",
		"bitwarden/no-folder/Router admin-aaaaaaaa/password": "PW-CANARY-nofolder-5d6e",
		"bitwarden/no-folder/Router admin-bbbbbbbb/password": "PW-CANARY-nofolder-dup-8h9i",
		"bitwarden/no-folder/_../password":                   "PW-CANARY-dotdot-2m3n",
		"bitwarden/no-folder/Visa/item":                      "SKIP:card items are not imported",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %q, want %q\nall: %v", k, got[k], w, keysOf(got))
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected item %s", k)
		}
	}
	// notes only with --notes
	for k := range got {
		if strings.HasSuffix(k, "/notes") {
			t.Errorf("notes imported without --notes: %s", k)
		}
	}
	withNotes := itemsOf(t, v, true)
	n := 0
	for k, val := range withNotes {
		if strings.HasSuffix(k, "/notes") {
			n++
			if !strings.Contains(val, "NOTE-CANARY") {
				t.Errorf("notes value %q", val)
			}
		}
	}
	if n != 2 {
		t.Errorf("with --notes got %d notes, want 2 (secure note + login notes): %v", n, keysOf(withNotes))
	}
}

func keysOf(m map[string]string) []string {
	var o []string
	for k := range m {
		o = append(o, k)
	}
	return o
}

func TestEncryptedExportsMatchUnencrypted(t *testing.T) {
	plain, err := ReadExport(td("export-plain.json"), noPW)
	if err != nil {
		t.Fatal(err)
	}
	want := itemsOf(t, plain, true)
	for file, pw := range map[string]string{"export-enc-pbkdf2.json": pwPBKDF2, "export-enc-argon2id.json": pwArgon} {
		v, err := ReadExport(td(file), func() (string, error) { return pw, nil })
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		got := itemsOf(t, v, true)
		if len(got) != len(want) {
			t.Fatalf("%s: %d items, want %d", file, len(got), len(want))
		}
		for k, w := range want {
			if got[k] != w {
				t.Errorf("%s: %s differs", file, k)
			}
		}
	}
}

func TestWrongPasswordFailsCleanly(t *testing.T) {
	for _, file := range []string{"export-enc-pbkdf2.json", "export-enc-argon2id.json"} {
		_, err := ReadExport(td(file), func() (string, error) { return "wrong", nil })
		if err == nil || !strings.Contains(err.Error(), "wrong export password") {
			t.Fatalf("%s: %v", file, err)
		}
	}
}

func TestTamperingIsDetectedBeforeDecryption(t *testing.T) {
	raw, _ := os.ReadFile(td("export-enc-pbkdf2.json"))
	var env encExport
	_ = json.Unmarshal(raw, &env)
	flip := func(s string, part int) string {
		typ, rest, _ := strings.Cut(s, ".")
		p := strings.Split(rest, "|")
		b, _ := base64.StdEncoding.DecodeString(p[part])
		b[0] ^= 1
		p[part] = base64.StdEncoding.EncodeToString(b)
		return typ + "." + strings.Join(p, "|")
	}
	for part, name := range []string{"iv", "ciphertext", "mac"} {
		e := env
		e.Data = flip(env.Data, part)
		b, _ := json.Marshal(e)
		_, err := ParseExport(b, func() (string, error) { return pwPBKDF2, nil })
		if err == nil || !strings.Contains(err.Error(), "wrong export password") {
			t.Errorf("tampered %s: %v", name, err)
		}
	}
	// A ciphertext whose MAC fails must not reach the cipher: use a length that
	// is not a block multiple only if the MAC passed — here it must fail as malformed
	// before any decryption either way.
	k := Key{Enc: make([]byte, 32), MAC: make([]byte, 32)}
	s, _ := Encrypt([]byte("hello"), k)
	if _, err := Decrypt(s, k); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "0.aa|bb", "2.x|y|z", "3.a|b|c", "2.AAAA|BBBB|CCCC"} {
		if _, err := Decrypt(bad, k); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestHostileKDFParametersAreRejectedBeforeAskingForAPassword(t *testing.T) {
	raw, _ := os.ReadFile(td("export-enc-pbkdf2.json"))
	var env encExport
	_ = json.Unmarshal(raw, &env)
	for name, mod := range map[string]func(*encExport){
		"iterations bomb":   func(e *encExport) { e.KDFIterations = 2_000_000_000 },
		"iterations zero":   func(e *encExport) { e.KDFIterations = 0 },
		"argon memory bomb": func(e *encExport) { e.KDFType, e.KDFIterations, e.KDFMemory, e.KDFParallelism = 1, 3, 1<<20, 4 },
		"argon time bomb":   func(e *encExport) { e.KDFType, e.KDFIterations, e.KDFMemory, e.KDFParallelism = 1, 1<<30, 16, 4 },
		"argon par bomb":    func(e *encExport) { e.KDFType, e.KDFIterations, e.KDFMemory, e.KDFParallelism = 1, 3, 16, 255 },
		"unknown kdf":       func(e *encExport) { e.KDFType = 7 },
	} {
		e := env
		mod(&e)
		b, _ := json.Marshal(e)
		if _, err := ParseExport(b, noPW); err == nil || strings.Contains(err.Error(), "password must not") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNotAnExportAndAccountKeyExport(t *testing.T) {
	for _, in := range []string{`not json`, `{}`, `{"foo":1}`, `[]`} {
		if _, err := ParseExport([]byte(in), noPW); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
	_, err := ParseExport([]byte(`{"encrypted":true,"data":"2.a|b|c"}`), noPW)
	if err == nil || !strings.Contains(err.Error(), "account key") {
		t.Errorf("account-key export: %v", err)
	}
}

// ---- live API against a fake server speaking the Bitwarden wire format ----

type fakeBW struct {
	srv        *httptest.Server
	email      string
	clientID   string
	secret     string
	tokenCalls atomic.Int32
	syncCalls  atomic.Int32
	redirects  atomic.Int32
}

func newFakeBW(t *testing.T, masterPW string, kdf KDF, mutate func(*map[string]any)) *fakeBW {
	t.Helper()
	f := &fakeBW{email: "Tester@Example.com", clientID: "user.1234", secret: "client-secret-CANARY-xyz"}
	mk, err := MasterKey(masterPW, []byte("tester@example.com"), kdf)
	if err != nil {
		t.Fatal(err)
	}
	stretched, _ := Stretch(mk)
	userKey := Key{Enc: sha256Of("uk-enc"), MAC: sha256Of("uk-mac")}
	encUser, _ := Encrypt(userKey.Bytes(), stretched)
	enc := func(s string, k Key) string {
		e, err := Encrypt([]byte(s), k)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	itemKey := Key{Enc: sha256Of("ik-enc"), MAC: sha256Of("ik-mac")}
	encItemKey, _ := Encrypt(itemKey.Bytes(), userKey)
	body := map[string]any{
		"profile": map[string]any{"email": f.email, "key": encUser},
		"folders": []any{map[string]any{"id": "fo1", "name": enc("Prod", userKey)}},
		"ciphers": []any{
			map[string]any{"id": "c1-aaaa", "folderId": "fo1", "type": 1, "name": enc("api server", userKey),
				"login": map[string]any{"username": enc("u", userKey), "password": enc("LIVE-PW-CANARY-1", userKey), "totp": enc("TOTP-CANARY-1", userKey)},
				"fields": []any{map[string]any{"name": enc("token", userKey), "value": enc("LIVE-FIELD-CANARY-2", userKey), "type": 1},
					map[string]any{"name": enc("flag", userKey), "value": nil, "type": 2}}},
			map[string]any{"id": "c2-bbbb", "folderId": nil, "type": 1, "name": enc("with item key", itemKey), "key": encItemKey,
				"login": map[string]any{"password": enc("LIVE-PW-CANARY-3", itemKey)}},
			map[string]any{"id": "c3", "type": 1, "name": enc("trashed", userKey), "deletedDate": "2024-01-01T00:00:00Z",
				"login": map[string]any{"password": enc("TRASH-CANARY", userKey)}},
			map[string]any{"id": "c4", "type": 1, "organizationId": "org-1", "name": "2.org|org|org",
				"login": map[string]any{"password": "2.org|org|org"}},
		},
	}
	if mutate != nil {
		mutate(&body)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /identity/connect/token", func(w http.ResponseWriter, r *http.Request) {
		f.tokenCalls.Add(1)
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("client_id") != f.clientID || r.PostForm.Get("client_secret") != f.secret {
			http.Error(w, `{"error":"invalid_client","detail":"`+r.PostForm.Get("client_secret")+`"}`, 400)
			return
		}
		if len(r.URL.RawQuery) > 0 {
			http.Error(w, "no query", 400)
			return
		}
		kt := kdf.Type
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-123", "Key": encUser, "Kdf": kt, "KdfIterations": kdf.Iterations,
			"KdfMemory": kdf.MemoryMB, "KdfParallelism": kdf.Parallelism,
		})
	})
	mux.HandleFunc("GET /api/sync", func(w http.ResponseWriter, r *http.Request) {
		f.syncCalls.Add(1)
		if r.Header.Get("Authorization") != "Bearer tok-123" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(body)
	})
	mux.HandleFunc("GET /redir/identity/connect/token", func(w http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("POST /redirect/identity/connect/token", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/evil", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/evil", func(w http.ResponseWriter, r *http.Request) { f.redirects.Add(1) })
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func sha256Of(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func TestLiveFetchDecryptsLocally(t *testing.T) {
	kdf := KDF{Type: KDFPBKDF2, Iterations: 5000}
	f := newFakeBW(t, "master-pw", kdf, nil)
	cfg := LiveConfig{Server: f.srv.URL, ClientID: f.clientID, ClientSecret: f.secret, Password: "master-pw", AllowHTTP: true}
	r, err := FetchLive(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	got := itemsOf(t, r.vault, false)
	for k, w := range map[string]string{
		"bitwarden/Prod/api server/password":         "LIVE-PW-CANARY-1",
		"bitwarden/Prod/api server/totp":             "TOTP-CANARY-1",
		"bitwarden/Prod/api server/token":            "LIVE-FIELD-CANARY-2",
		"bitwarden/no-folder/with item key/password": "LIVE-PW-CANARY-3",
	} {
		if got[k] != w {
			t.Errorf("%s: got %v", k, keysOf(got))
		}
	}
	if len(got) != 4 {
		t.Errorf("want 4 items (trash and org excluded), got %v", keysOf(got))
	}
	if r.OrgSkipped != 1 {
		t.Errorf("org skipped = %d", r.OrgSkipped)
	}
}

func TestLiveWrongMasterPasswordAndBadAPIKey(t *testing.T) {
	kdf := KDF{Type: KDFArgon2i, Iterations: 2, MemoryMB: 8, Parallelism: 2}
	f := newFakeBW(t, "master-pw", kdf, nil)
	cfg := LiveConfig{Server: f.srv.URL, ClientID: f.clientID, ClientSecret: f.secret, Password: "nope", AllowHTTP: true}
	if _, err := FetchLive(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "wrong master password") {
		t.Fatalf("wrong master password: %v", err)
	}
	cfg.Password = "master-pw"
	cfg.ClientSecret = "bad-secret-VALUE"
	_, err := FetchLive(context.Background(), cfg)
	if err == nil || strings.Contains(err.Error(), "bad-secret-VALUE") || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("bad api key: %v", err)
	}
	cfg.Server = f.srv.URL
	cfg.AllowHTTP = false
	if _, err := FetchLive(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "plain http") {
		t.Fatalf("http without opt-in: %v", err)
	}
}

func TestLiveDoesNotFollowRedirects(t *testing.T) {
	f := newFakeBW(t, "master-pw", KDF{Type: KDFPBKDF2, Iterations: 5000}, nil)
	cfg := LiveConfig{Server: f.srv.URL + "/redirect", ClientID: f.clientID, ClientSecret: f.secret, Password: "master-pw", AllowHTTP: true}
	if _, err := FetchLive(context.Background(), cfg); err == nil {
		t.Fatal("redirect accepted")
	}
	if f.redirects.Load() != 0 {
		t.Fatal("redirect was followed with the client secret")
	}
}

// ---- command: mapping, idempotent re-run, conflict modes, canary scan ----

func exportPWFile(t *testing.T, pw string) string {
	p := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(p, []byte(pw+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCommandMappingRerunAndConflicts(t *testing.T) {
	h := importtest.NewHarness(t)
	spec := BitwardenSpec()
	out, err := h.Run(spec, pwPBKDF2+"\n", "--file", td("export-enc-pbkdf2.json"), "--prefix", "import-test", "--dry-run")
	if err != nil {
		t.Fatalf("%v\n%s", err, out.All())
	}
	if h.Vault.Count() != 0 || h.Vault.Writes != 0 {
		t.Fatal("dry-run wrote")
	}
	if !strings.Contains(out.Stdout.String(), "import-test/bitwarden/Infra/Router_admin/password") || !strings.Contains(out.Stdout.String(), "would create") {
		t.Fatalf("diff:\n%s", out.All())
	}
	out, err = h.Run(spec, pwPBKDF2+"\n", "--file", td("export-enc-pbkdf2.json"), "--prefix", "import-test")
	if err != nil {
		t.Fatalf("%v\n%s", err, out.All())
	}
	if h.Vault.Value("import-test/bitwarden/Infra/Router_admin/password") != "PW-CANARY-router-9f3a" {
		t.Fatalf("paths: %v", h.Vault.Paths())
	}
	n, w := h.Vault.Count(), h.Vault.Writes
	// idempotent re-run
	out, err = h.Run(spec, pwPBKDF2+"\n", "--file", td("export-enc-pbkdf2.json"), "--prefix", "import-test")
	if err != nil || h.Vault.Writes != w || h.Vault.Count() != n {
		t.Fatalf("rerun wrote: %v\n%s", err, out.All())
	}
	if strings.Contains(out.Stdout.String(), "+ ") {
		t.Fatalf("rerun planned creates:\n%s", out.Stdout.String())
	}
	// a changed value in the vault: skip keeps it, fail refuses, new-version rotates
	p := "import-test/bitwarden/Infra/Router_admin/password"
	h.Vault.Set(p, "changed-in-tailvault")
	_, err = h.Run(spec, pwPBKDF2+"\n", "--file", td("export-enc-pbkdf2.json"), "--prefix", "import-test")
	if err != nil || h.Vault.Value(p) != "changed-in-tailvault" {
		t.Fatalf("skip mode overwrote: %v", err)
	}
	if _, err = h.Run(spec, pwPBKDF2+"\n", "--file", td("export-enc-pbkdf2.json"), "--prefix", "import-test", "--conflict", "fail"); err == nil {
		t.Fatal("--conflict fail did not fail")
	}
	if h.Vault.Value(p) != "changed-in-tailvault" || h.Vault.Writes != w {
		t.Fatal("--conflict fail wrote")
	}
	if _, err = h.Run(spec, pwPBKDF2+"\n", "--file", td("export-enc-pbkdf2.json"), "--prefix", "import-test", "--conflict", "new-version"); err != nil {
		t.Fatal(err)
	}
	if h.Vault.Value(p) != "PW-CANARY-router-9f3a" || h.Vault.Versions(p) != 2 {
		t.Fatalf("new-version: %q v%d", h.Vault.Value(p), h.Vault.Versions(p))
	}
}

func TestCommandWrongPasswordImportsNothingAndLeaksNothing(t *testing.T) {
	h := importtest.NewHarness(t)
	h.Env["TAILVAULT_OPERATOR_COOKIE"] = "" // must fail before the vault is even needed
	out, err := h.Run(BitwardenSpec(), "nope\n", "--file", td("export-enc-pbkdf2.json"))
	if err == nil || !strings.Contains(err.Error(), "wrong export password") {
		t.Fatalf("%v", err)
	}
	if h.Vault.Count() != 0 || h.Vault.Writes != 0 || len(h.Vault.Events_) != 0 {
		t.Fatal("partial import")
	}
	noLeak(t, out.All()+err.Error(), "nope")
}

func noLeak(t *testing.T, text string, canaries ...string) {
	t.Helper()
	for _, c := range canaries {
		if strings.Contains(text, c) {
			t.Errorf("output contains %q", c)
		}
	}
}

var canaries = []string{"PW-CANARY", "FIELD-CANARY", "NOTE-CANARY", "TOTPCANARY", "LIVE-PW-CANARY", "LIVE-FIELD-CANARY", "TOTP-CANARY", pwPBKDF2, pwArgon, "client-secret-CANARY"}

func TestCommandCanaryScan(t *testing.T) {
	h := importtest.NewHarness(t)
	var all strings.Builder
	for _, args := range [][]string{
		{"--dry-run"}, {}, {"--notes"}, {"--json"}, {"--conflict", "fail", "--notes"},
	} {
		if len(args) > 0 && args[0] == "--json" {
			h.JSON = true
		}
		out, err := h.Run(BitwardenSpec(), pwPBKDF2+"\n", append([]string{"--file", td("export-enc-pbkdf2.json")}, args...)...)
		all.WriteString(out.All())
		if err != nil {
			all.WriteString(err.Error())
		}
	}
	// wrong-password and unreadable-file errors
	_, err := h.Run(BitwardenSpec(), "x\n", "--file", td("export-enc-argon2id.json"))
	all.WriteString(err.Error())
	_, err = h.Run(BitwardenSpec(), "", "--file", "/nonexistent/export.json")
	all.WriteString(err.Error())
	all.WriteString(h.Vault.EventText())
	noLeak(t, all.String(), canaries...)
}

func TestCommandLiveEndToEnd(t *testing.T) {
	f := newFakeBW(t, "master-pw", KDF{Type: KDFPBKDF2, Iterations: 5000}, nil)
	h := importtest.NewHarness(t)
	h.Env[EnvClientSecret] = f.secret
	args := []string{"--server", f.srv.URL, "--client-id", f.clientID, "--allow-http", "--prefix", "live"}
	out, err := h.Run(BitwardenSpec(), "master-pw\n", args...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out.All())
	}
	if h.Vault.Value("live/bitwarden/Prod/api_server/password") != "LIVE-PW-CANARY-1" {
		t.Fatalf("%v", h.Vault.Paths())
	}
	n := h.Vault.Writes
	_, err = h.Run(BitwardenSpec(), "master-pw\n", args...)
	if err != nil || h.Vault.Writes != n {
		t.Fatalf("rerun: %v", err)
	}
	// wrong master password: nothing more, secret never printed
	h2 := importtest.NewHarness(t)
	h2.Env[EnvClientSecret] = f.secret
	out, err = h2.Run(BitwardenSpec(), "wrong-master\n", args...)
	if err == nil || h2.Vault.Writes != 0 {
		t.Fatalf("wrong master: %v", err)
	}
	noLeak(t, out.All()+err.Error(), "wrong-master", f.secret, "LIVE-PW")
	// master password via file, never argv
	pf := exportPWFile(t, "master-pw")
	if _, err = h2.Run(BitwardenSpec(), "", append(args, "--password-file", pf)...); err != nil {
		t.Fatal(err)
	}
	// group-readable password file refused
	_ = os.Chmod(pf, 0o640)
	if _, err = h2.Run(BitwardenSpec(), "", append(args, "--password-file", pf)...); err == nil || !strings.Contains(err.Error(), "must not be readable") {
		t.Fatalf("0640 password file: %v", err)
	}
}

var _ = importer.Mask

// bw-cli-plain.json / bw-cli-enc.json were produced by the official `bw` CLI
// (2026.11.1) against a throwaway Vaultwarden; see testdata/README.md.
const bwCLIExportPassword = "live check export password (throwaway)"

func TestRealBitwardenCLIExports(t *testing.T) {
	plain, err := ReadExport(td("bw-cli-plain.json"), noPW)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"bitwarden/Infra/Router admin/password":    "VW-LIVE-PW-router",
		"bitwarden/Infra/Router admin/totp":        "otpauth://totp/router?secret=VWTOTPJBSWY3DPEHPK3PXP",
		"bitwarden/Infra/Router admin/API Token":   "VW-LIVE-FIELD-token",
		"bitwarden/Work/Team A/db_prod/password":   "VW-LIVE-PW-db",
		"bitwarden/no-folder/Loose login/password": "VW-LIVE-PW-loose",
		"bitwarden/Infra/Recovery codes/notes":     "VW-NOTE-codes",
		"bitwarden/Infra/Router admin/notes":       "VW-NOTE-router",
	}
	got := itemsOf(t, plain, true)
	for k, w := range want {
		if got[k] != w {
			t.Errorf("plain %s = %q, want %q", k, got[k], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("plain: %d items, want %d: %v", len(got), len(want), keysOf(got))
	}
	enc, err := ReadExport(td("bw-cli-enc.json"), func() (string, error) { return bwCLIExportPassword, nil })
	if err != nil {
		t.Fatal(err)
	}
	gotEnc := itemsOf(t, enc, true)
	for k, w := range want {
		if gotEnc[k] != w {
			t.Errorf("encrypted %s = %q, want %q", k, gotEnc[k], w)
		}
	}
	if _, err := ReadExport(td("bw-cli-enc.json"), func() (string, error) { return "wrong", nil }); err == nil {
		t.Error("wrong password accepted for the real encrypted export")
	}
}

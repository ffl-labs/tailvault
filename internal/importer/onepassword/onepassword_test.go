// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package onepassword

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/importer/importtest"
)

func td(parts ...string) string { return filepath.Join(append([]string{"testdata"}, parts...)...) }

// writePUX builds a .1pux from export.data JSON plus extra entries.
func writePUX(t testing.TB, dir string, data []byte, extra map[string][]byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("export.attributes")
	_, _ = w.Write([]byte(`{"version":3,"description":"1Password Unencrypted Export","createdAt":1700000000}`))
	w, _ = zw.Create("export.data")
	_, _ = w.Write(data)
	for n, b := range extra {
		w, _ := zw.Create(n)
		_, _ = w.Write(b)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "export.1pux")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func fixturePUX(t testing.TB) string {
	t.Helper()
	data, err := os.ReadFile(td("export.data.json"))
	if err != nil {
		t.Fatal(err)
	}
	return writePUX(t, t.TempDir(), data, nil)
}

func mapped(t *testing.T, o Options, file string) map[string]string {
	t.Helper()
	its, err := Source{Opts: o, File: file, Label: "x"}.Items(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, it := range its {
		v := it.Value
		if it.Skip != "" {
			v = "SKIP:" + it.Skip
		}
		out[it.Path+"/"+it.Name] = v
	}
	return out
}

func TestPUXMapping(t *testing.T) {
	got := mapped(t, Options{}, fixturePUX(t))
	want := map[string]string{
		"1password/Private/Router/password":          "OPW-CANARY-router-1a2b",
		"1password/Private/Router/API key":           "OFIELD-CANARY-apikey-3c4d",
		"1password/Private/Router/API key_2":         "OFIELD-CANARY-apikey2-5e6f",
		"1password/Private/Router/totp":              "otpauth://totp/x?secret=OTOTPCANARYJBSWY3DPEHPK3PXP",
		"1password/Private/db_prod/password":         "OPW-CANARY-pwcat-7g8h",
		"1password/Private/Old thing/item":           "SKIP:item is archived",
		"1password/Shared_Ops/_..-a1dup000/password": "OPW-CANARY-dup-a",
		"1password/Shared_Ops/_..-b2dup000/password": "OPW-CANARY-dup-b",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %q want %q", k, got[k], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d items: %v", len(got), got)
	}
	all := mapped(t, Options{Notes: true, AllFields: true}, fixturePUX(t))
	for _, k := range []string{"1password/Private/Router/notes", "1password/Private/Router/username", "1password/Private/Router/Region", "1password/Private/Secure note/notes"} {
		if _, ok := all[k]; !ok {
			t.Errorf("missing %s with --notes --all-fields: %v", k, all)
		}
	}
	if _, ok := all["1password/Private/Router/Created"]; ok {
		t.Error("date field imported")
	}
}

func TestPUXHostileArchives(t *testing.T) {
	data, _ := os.ReadFile(td("export.data.json"))
	dir := t.TempDir()

	// zip bomb: export.data far above the cap (cap lowered so the test is cheap)
	old := maxDataBytes
	maxDataBytes = 1 << 20
	defer func() { maxDataBytes = old }()
	big := bytes.Repeat([]byte(" "), 4<<20)
	big = append([]byte(`{"accounts":[]}`), big...)
	if _, err := ReadPUX(writePUX(t, dir, big, nil)); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("bomb: %v", err)
	}
	maxDataBytes = old

	// entry-count bomb
	oldN := maxZipEntries
	maxZipEntries = 50
	extra := map[string][]byte{}
	for i := 0; i < 100; i++ {
		extra["files/a"+string(rune('a'+i%26))+string(rune('a'+i/26))] = []byte("x")
	}
	if _, err := ReadPUX(writePUX(t, dir, data, extra)); err == nil || !strings.Contains(err.Error(), "entries") {
		t.Fatalf("entry bomb: %v", err)
	}
	maxZipEntries = oldN

	// attachments and traversal-looking names are never read or extracted
	p := writePUX(t, dir, data, map[string][]byte{"files/../../../../tmp/evil": []byte("x"), "files/big.bin": bytes.Repeat([]byte{0}, 1<<20)})
	if _, err := ReadPUX(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/tmp/evil"); err == nil {
		t.Fatal("zip-slip wrote a file")
	}

	// not a zip / no export.data / bad json / missing file
	bad := filepath.Join(dir, "bad.1pux")
	_ = os.WriteFile(bad, []byte("not a zip"), 0o644)
	for _, f := range []string{bad, filepath.Join(dir, "missing.1pux")} {
		if _, err := ReadPUX(f); err == nil {
			t.Errorf("accepted %s", f)
		}
	}
	if _, err := ReadPUX(writePUX(t, dir, []byte("{nope"), nil)); err == nil {
		t.Error("bad json accepted")
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	_, _ = zw.Create("other")
	_ = zw.Close()
	_ = os.WriteFile(bad, buf.Bytes(), 0o644)
	if _, err := ReadPUX(bad); err == nil || !strings.Contains(err.Error(), "export.data") {
		t.Errorf("no export.data: %v", err)
	}
}

func TestCommandPUXRerunConflictsAndCanary(t *testing.T) {
	h := importtest.NewHarness(t)
	file := fixturePUX(t)
	spec := OnePasswordSpec()
	var all strings.Builder
	out, err := h.Run(spec, "", "--file", file, "--prefix", "t", "--dry-run")
	all.WriteString(out.All())
	if err != nil || h.Vault.Count() != 0 {
		t.Fatalf("dry-run: %v", err)
	}
	out, err = h.Run(spec, "", "--file", file, "--prefix", "t")
	all.WriteString(out.All())
	if err != nil {
		t.Fatal(err)
	}
	p := "t/1password/Private/Router/password"
	if h.Vault.Value(p) != "OPW-CANARY-router-1a2b" {
		t.Fatalf("%v", h.Vault.Paths())
	}
	w := h.Vault.Writes
	out, _ = h.Run(spec, "", "--file", file, "--prefix", "t")
	all.WriteString(out.All())
	if h.Vault.Writes != w {
		t.Fatal("rerun wrote")
	}
	h.Vault.Set(p, "changed")
	if _, err := h.Run(spec, "", "--file", file, "--prefix", "t", "--conflict", "fail"); err == nil || h.Vault.Writes != w {
		t.Fatalf("fail mode: %v", err)
	}
	if _, err := h.Run(spec, "", "--file", file, "--prefix", "t"); err != nil || h.Vault.Value(p) != "changed" {
		t.Fatal("skip mode")
	}
	if _, err := h.Run(spec, "", "--file", file, "--prefix", "t", "--conflict", "new-version"); err != nil || h.Vault.Versions(p) != 2 {
		t.Fatalf("new-version: %v", err)
	}
	h.JSON = true
	out, _ = h.Run(spec, "", "--file", file, "--prefix", "t", "--notes", "--all-fields")
	all.WriteString(out.All())
	_, err = h.Run(spec, "", "--file", "/nonexistent.1pux")
	all.WriteString(err.Error())
	all.WriteString(h.Vault.EventText())
	for _, c := range []string{"CANARY", "OTOTPCANARY"} {
		if strings.Contains(all.String(), c) {
			t.Errorf("output leaks %s", c)
		}
	}
}

// ---- live: fake `op` on PATH ----

func fakeOp(t *testing.T) (log string) {
	t.Helper()
	dir, _ := filepath.Abs(td("op"))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	log = filepath.Join(t.TempDir(), "argv.log")
	t.Setenv("FAKE_OP_LOG", log)
	return log
}

func TestLiveWithFakeOp(t *testing.T) {
	log := fakeOp(t)
	h := importtest.NewHarness(t)
	var all strings.Builder
	out, err := h.Run(OnePasswordSpec(), "", "--live", "--prefix", "live", "--notes")
	all.WriteString(out.All())
	if err != nil {
		t.Fatalf("%v\n%s", err, out.All())
	}
	for p, w := range map[string]string{
		"live/1password/Private/Router/password":            "OPW-CANARY-live-router-9i0j",
		"live/1password/Private/Router/API_key":             "OFIELD-CANARY-live-key-1k2l",
		"live/1password/Private/Router/totp":                "otpauth://totp/x?secret=OLIVETOTPCANARY",
		"live/1password/Private/Router/notes":               "ONOTE-CANARY-live",
		"live/1password/Shared_Ops/Deploy_token/credential": "OFIELD-CANARY-live-deploy-3m4n",
	} {
		if h.Vault.Value(p) != w {
			t.Errorf("%s = %q\n%v", p, h.Vault.Value(p), h.Vault.Paths())
		}
	}
	if h.Vault.Value("live/1password/Private/Router/Region") != "<absent>" {
		t.Error("plain field imported without --all-fields")
	}
	// argv carries only fixed words and validated ids, never a value
	b, _ := os.ReadFile(log)
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.Contains(line, "CANARY") || strings.Contains(line, "otpauth") {
			t.Errorf("argv leak: %s", line)
		}
	}
	if !strings.Contains(string(b), "item get ab12cd34ef56gh78ij90kl12mn --format json --vault=vaultid0000000000000000001") {
		t.Errorf("argv: %s", b)
	}
	// rerun is idempotent
	w := h.Vault.Writes
	out, _ = h.Run(OnePasswordSpec(), "", "--live", "--prefix", "live", "--notes")
	all.WriteString(out.All())
	if h.Vault.Writes != w {
		t.Fatal("rerun wrote")
	}
	all.WriteString(h.Vault.EventText())
	if strings.Contains(all.String(), "CANARY") {
		t.Fatal("canary leaked")
	}
}

func TestLiveOpFailureOutputBoundAndMissingBinary(t *testing.T) {
	fakeOp(t)
	h := importtest.NewHarness(t)
	t.Setenv("FAKE_OP_FAIL", "You are not signed in.")
	_, err := h.Run(OnePasswordSpec(), "", "--live")
	if err == nil || !strings.Contains(err.Error(), "not signed in") || strings.Contains(err.Error(), "second line") {
		t.Fatalf("op failure: %v", err)
	}
	if h.Vault.Writes != 0 {
		t.Fatal("wrote after failure")
	}
	t.Setenv("FAKE_OP_FAIL", "")
	t.Setenv("FAKE_OP_HUGE", "1")
	old := maxLiveBytes
	maxLiveBytes = 1 << 20
	defer func() { maxLiveBytes = old }()
	if _, err := h.Run(OnePasswordSpec(), "", "--live"); err == nil || !strings.Contains(err.Error(), "more output") {
		t.Fatalf("huge output: %v", err)
	}
	t.Setenv("FAKE_OP_HUGE", "")
	t.Setenv("PATH", t.TempDir())
	if _, err := h.Run(OnePasswordSpec(), "", "--live"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("no op: %v", err)
	}
}

func TestLiveRejectsOddItemIDs(t *testing.T) {
	for _, id := range []string{"--help", "a b", "../x", "-x", "", strings.Repeat("a", 65), "a;b"} {
		if idRe.MatchString(id) {
			t.Errorf("id %q accepted", id)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	h := importtest.NewHarness(t)
	for _, args := range [][]string{{}, {"--file", "a", "--live"}, {"--file", "a", "--vault", "v"}, {"stray"}} {
		if _, err := h.Run(OnePasswordSpec(), "", args...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

// writeFakeOp installs a shell `op` on PATH.
func writeFakeOp(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "op"), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

func TestFetchNeverPassesOddIDsToOp(t *testing.T) {
	log := filepath.Join(t.TempDir(), "argv.log")
	t.Setenv("FAKE_OP_LOG", log)
	writeFakeOp(t, `printf '%s\n' "$*" >> "$FAKE_OP_LOG"
case "$1 $2" in
  "item list") echo '[{"id":"--help","title":"x","vault":{"id":"v1","name":"V"}}]' ;;
  *) echo '{}' ;;
esac
`)
	_, err := Live{}.Fetch(context.Background())
	if err == nil {
		t.Fatal("odd id accepted")
	}
	b, _ := os.ReadFile(log)
	if strings.Contains(string(b), "item get") {
		t.Fatalf("op was called with the odd id:\n%s", b)
	}
}

func TestLiveTimeoutKillsDescendantsHoldingStdout(t *testing.T) {
	writeFakeOp(t, "sleep 20 &\nsleep 20\n")
	start := time.Now()
	_, err := Live{Timeout: time.Second}.Fetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > 6*time.Second {
		t.Fatalf("returned after %v", d)
	}
}

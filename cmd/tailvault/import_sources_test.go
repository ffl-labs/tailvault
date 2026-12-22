// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

// The S28 sources are reachable as `tailvault import <source>` and import
// through the real operator API client; values never reach stdout/stderr.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/importer/importtest"
)

func TestImportSourceCommandsEndToEnd(t *testing.T) {
	v := importtest.New()
	srv := v.Server(t)
	t.Setenv("TAILVAULT_URL", srv.URL)
	t.Setenv("TAILVAULT_OPERATOR_COOKIE", importtest.Cookie)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	pw := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pw, []byte("pykeepass fixture password (throwaway)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bwpw := filepath.Join(t.TempDir(), "bwpw")
	if err := os.WriteFile(bwpw, []byte("live check export password (throwaway)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, int) {
		var out, errb bytes.Buffer
		code := Main(args, &out, &errb)
		return out.String() + errb.String(), code
	}
	for name, args := range map[string][]string{
		"keepass":   {"import", "keepass", "--file", "../../internal/importer/keepass/testdata/pykeepass-argon2d-chacha20.kdbx", "--password-file", pw, "--prefix", "k"},
		"bitwarden": {"import", "bitwarden", "--file", "../../internal/importer/bitwarden/testdata/bw-cli-enc.json", "--password-file", bwpw, "--prefix", "b"},
		"1password": {"import", "1password", "--file", "../../internal/importer/onepassword/testdata/missing.1pux", "--prefix", "o"},
	} {
		w0 := v.Writes
		dry, code := run(append(args, "--dry-run")...)
		if name == "1password" {
			if code == 0 {
				t.Errorf("%s: missing file accepted", name)
			}
			continue
		}
		if code != 0 || !strings.Contains(dry, "would create") || v.Writes != w0 {
			t.Fatalf("%s dry-run: exit %d\n%s", name, code, dry)
		}
		out, code := run(args...)
		if code != 0 {
			t.Fatalf("%s: exit %d\n%s", name, code, out)
		}
		if strings.Contains(out, "CANARY") {
			t.Errorf("%s: output leaks a value:\n%s", name, out)
		}
		again, _ := run(args...)
		if strings.Contains(again, "+ ") {
			t.Errorf("%s: re-run planned creates:\n%s", name, again)
		}
	}
	if v.Count() == 0 {
		t.Fatal("nothing imported")
	}
	if got := v.Value("k/keepass/Servers/Router/API_Key"); got != "PYFIELD-CANARY-apikey" {
		t.Errorf("keepass custom protected field: %q", got)
	}
	if got := v.Value("b/bitwarden/Infra/Router_admin/password"); got != "VW-LIVE-PW-router" {
		t.Errorf("bitwarden: %q (%v)", got, v.Paths())
	}
	// wrong password through the real CLI: exit non-zero, nothing more written, password not echoed
	n := v.Writes
	_ = os.WriteFile(pw, []byte("not-the-password-VALUE\n"), 0o600)
	out, code := run("import", "keepass", "--file", "../../internal/importer/keepass/testdata/pykeepass-argon2d-chacha20.kdbx", "--password-file", pw, "--prefix", "k2")
	if code == 0 || v.Writes != n || strings.Contains(out, "not-the-password-VALUE") || !strings.Contains(out, "wrong password") {
		t.Errorf("wrong password: exit %d writes %d\n%s", code, v.Writes-n, out)
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/keyd"
	"github.com/ffl-labs/tailvault/internal/store"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

// CLI end-to-end: backup -> restore (keyd path and kit-only path) -> kit verify.
func TestBackupRestoreCLI(t *testing.T) {
	ctx := context.Background()
	kek := make([]byte, keyd.KEKSize)
	rand.Read(kek)
	id := fakes.NewIdentityResolver()
	id.Set(netip.MustParseAddr("127.0.0.1"), contract.Caller{Kind: contract.CallerServer, NodeID: "n", Tags: []string{contract.TagServer},
		Caps: map[string][]json.RawMessage{contract.CapKeyd: {json.RawMessage(`{"unwrap":true}`)}}})
	srv, err := keyd.New(keyd.Config{KEK: kek, Identity: id, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv)
	defer hs.Close()

	dir := t.TempDir()
	db := filepath.Join(dir, "vault.db")
	st, err := store.Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	kit, err := unseal.New(unseal.Config{KeyService: keyd.NewClient(hs.URL, nil), Store: st, Keyring: crypto.NewKeyring()}).Initialize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	kitFile := filepath.Join(dir, "kit.txt")
	if err := os.WriteFile(kitFile, []byte(kit.Text()), 0o600); err != nil {
		t.Fatal(err)
	}
	bk := filepath.Join(dir, "backups")

	if code, _, errb := run("backup", "--db", db, "--target", "dir:"+bk, "--keyd", hs.URL, "--insecure-keyd"); code != 0 {
		t.Fatalf("backup: %d %s", code, errb)
	}
	// keyd path
	code, out, errb := run("restore", "--json", "--from", "dir:"+bk, "--db", filepath.Join(dir, "r1.db"), "--keyd", hs.URL, "--insecure-keyd")
	if code != 0 || !strings.Contains(out, `"unsealed_via":"keyd"`) || !strings.Contains(out, `"audit_verified":true`) {
		t.Fatalf("restore keyd: %d %s %s", code, out, errb)
	}
	// kit-only, no keyd flag at all
	t.Setenv(contract.EnvKeydURL, "")
	code, out, errb = run("restore", "--json", "--from", "dir:"+bk, "--db", filepath.Join(dir, "r2.db"), "--kit-file", kitFile)
	if code != 0 || !strings.Contains(out, `"unsealed_via":"recovery-kit"`) {
		t.Fatalf("restore kit: %d %s %s", code, out, errb)
	}
	// overwrite refused, missing credentials refused
	if code, _, _ := run("restore", "--from", "dir:"+bk, "--db", filepath.Join(dir, "r2.db"), "--kit-file", kitFile); code == 0 {
		t.Fatal("overwrite allowed")
	}
	if code, _, _ := run("restore", "--from", "dir:"+bk, "--db", filepath.Join(dir, "r3.db")); code == 0 {
		t.Fatal("restore without keyd or kit allowed")
	}
	// kit verify via CLI; wrong kit rejected without echoing it.
	if code, out, _ := run("recovery", "verify", "--db", db, "--kit-file", kitFile); code != 0 || !strings.Contains(out, "valid") {
		t.Fatalf("verify: %d %s", code, out)
	}
	bad, _ := crypto.GenerateRecoveryKit()
	badFile := filepath.Join(dir, "bad.txt")
	os.WriteFile(badFile, []byte(bad.Identity), 0o600)
	var o, e bytes.Buffer
	if c := Main([]string{"recovery", "verify", "--db", db, "--kit-file", badFile}, &o, &e); c == 0 || strings.Contains(o.String()+e.String(), bad.Identity) {
		t.Fatalf("bad kit: %d %s %s", c, o.String(), e.String())
	}
	// The live-mode quarterly drill script against the real snapshot just taken.
	if _, err := exec.LookPath("bash"); err == nil {
		cmd := exec.Command("bash", "../../scripts/restore-drill.sh")
		cmd.Env = append(os.Environ(), "TV_DRILL_TARGET=dir:"+bk, "TV_DRILL_KIT_FILE="+kitFile)
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "drill passed") {
			t.Fatalf("drill script: %v\n%s", err, out)
		}
		// ...and it must FAIL when the kit is wrong.
		cmd = exec.Command("bash", "../../scripts/restore-drill.sh")
		cmd.Env = append(os.Environ(), "TV_DRILL_TARGET=dir:"+bk, "TV_DRILL_KIT_FILE="+badFile)
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("drill passed with a wrong kit:\n%s", out)
		}
	}
}

// Found by the S20 live check: a bare error (no snapshots, keyd unreachable)
// used to print an opaque "error: internal".
func TestRestoreErrorsAreExplained(t *testing.T) {
	dir := t.TempDir()
	code, _, errb := run("restore", "--from", "dir:"+filepath.Join(dir, "empty"), "--db", filepath.Join(dir, "r.db"), "--keyd", "http://127.0.0.1:1", "--insecure-keyd")
	if code == 0 {
		t.Fatal("restore from an empty target must fail")
	}
	if !strings.Contains(errb, "no such file or directory") {
		t.Fatalf("stderr hides the cause: %q", errb)
	}
}

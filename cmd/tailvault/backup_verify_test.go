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

func verifyEnv(stdin string, jsonOut bool) (*env, *bytes.Buffer, *bytes.Buffer) {
	var out, errb bytes.Buffer
	return &env{Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(stdin), Ctx: context.Background(), JSON: jsonOut}, &out, &errb
}

func TestBackupVerifyCLI(t *testing.T) {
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
	bk := filepath.Join(dir, "backups")
	if code, _, errb := run("backup", "--db", db, "--target", "dir:"+bk, "--keyd", hs.URL, "--insecure-keyd"); code != 0 {
		t.Fatalf("backup: %d %s", code, errb)
	}
	snaps, _ := filepath.Glob(filepath.Join(bk, "*"))
	if len(snaps) != 1 {
		t.Fatalf("snapshots: %v", snaps)
	}
	snap := snaps[0]
	filesBefore, _ := filepath.Glob(filepath.Join(dir, "*"))

	// PASS: counts and RESULT line, exit 0, nothing new written.
	e, out, errb := verifyEnv(kit.Text(), false)
	if err := runBackupVerify(e, []string{snap}); err != nil {
		t.Fatalf("verify: %v\n%s%s", err, out, errb)
	}
	for _, want := range []string{"paths: 0", "versions decrypted: 0", "audit events:", "RESULT: PASS"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out.String()+errb.String(), kit.Identity) {
		t.Fatal("kit echoed")
	}
	if after, _ := filepath.Glob(filepath.Join(dir, "*")); len(after) != len(filesBefore) {
		t.Fatalf("verify created files: %v -> %v", filesBefore, after)
	}

	// JSON output.
	e, out, _ = verifyEnv(kit.Identity, true)
	if err := runBackupVerify(e, []string{snap}); err != nil || !strings.Contains(out.String(), `"result":"PASS"`) {
		t.Fatalf("json: %v %s", err, out)
	}

	// FAIL with a wrong kit: RESULT: FAIL, non-zero exit via the real dispatcher.
	bad, _ := crypto.GenerateRecoveryKit()
	e, out, errb = verifyEnv(bad.Identity, false)
	code := dispatch(e, commands(), []string{"backup", "verify", snap}, "tailvault")
	if code != exitVerifyFail || !strings.Contains(out.String(), "RESULT: FAIL: ") || strings.Contains(out.String()+errb.String(), bad.Identity) {
		t.Fatalf("wrong kit: code %d out %q err %q", code, out, errb)
	}

	// FAIL on a corrupted snapshot.
	raw, _ := os.ReadFile(snap)
	raw[len(raw)/2] ^= 0xff
	corrupt := filepath.Join(dir, "corrupt.tvbk")
	os.WriteFile(corrupt, raw, 0o600)
	e, out, _ = verifyEnv(kit.Text(), false)
	if code := dispatch(e, commands(), []string{"backup", "verify", corrupt}, "tailvault"); code == 0 || !strings.Contains(out.String(), "RESULT: FAIL") {
		t.Fatalf("corrupt: code %d %s", code, out)
	}

	// Usage errors: no file, empty kit; the kit is never a flag.
	e, _, _ = verifyEnv(kit.Text(), false)
	if err := runBackupVerify(e, nil); err == nil {
		t.Fatal("missing file accepted")
	}
	e, _, _ = verifyEnv("", false)
	if err := runBackupVerify(e, []string{snap}); err == nil {
		t.Fatal("empty kit accepted")
	}
	e, _, _ = verifyEnv(kit.Text(), false)
	if err := runBackupVerify(e, []string{"--kit", kit.Identity, snap}); err == nil {
		t.Fatal("a kit flag must not exist")
	}
}

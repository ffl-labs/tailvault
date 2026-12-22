// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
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

// rotateVault initialises a vault against an in-process keyd and returns the
// database path, keyd URL and the first kit file.
func rotateVault(t *testing.T) (db, url, kitFile string) {
	t.Helper()
	ctx := context.Background()
	kek := make([]byte, keyd.KEKSize)
	_, _ = rand.Read(kek)
	id := fakes.NewIdentityResolver()
	id.Set(netip.MustParseAddr("127.0.0.1"), contract.Caller{Kind: contract.CallerServer, NodeID: "n", Tags: []string{contract.TagServer},
		Caps: map[string][]json.RawMessage{contract.CapKeyd: {json.RawMessage(`{"unwrap":true}`)}}})
	srv, err := keyd.New(keyd.Config{KEK: kek, Identity: id, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv)
	t.Cleanup(hs.Close)
	dir := t.TempDir()
	db = filepath.Join(dir, "vault.db")
	st, err := store.Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	kit, err := unseal.New(unseal.Config{KeyService: keyd.NewClient(hs.URL, nil), Store: st, Keyring: crypto.NewKeyring()}).Initialize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	kitFile = filepath.Join(dir, "kit.txt")
	if err := os.WriteFile(kitFile, []byte(kit.Text()), 0o600); err != nil {
		t.Fatal(err)
	}
	return db, hs.URL, kitFile
}

func TestRotateMKCLI(t *testing.T) {
	db, url, oldKit := rotateVault(t)
	t.Setenv(contract.EnvKeydURL, "")

	if code, _, errb := run("rotate", "mk"); code == 0 || strings.Contains(errb, "not implemented") {
		t.Fatalf("rotate mk without flags: %d %s", code, errb)
	}
	code, out, errb := run("rotate", "mk", "--json", "--db", db, "--keyd", url, "--insecure-keyd", "--reason", "cli test")
	if code != 0 {
		t.Fatalf("rotate mk: %d %s %s", code, out, errb)
	}
	var res rotateMKOutput
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Identity == "" || res.AuditSeq == 0 || res.OldKeyID == res.NewKeyID {
		t.Fatalf("output %q: %v", out, err)
	}
	newKit := filepath.Join(filepath.Dir(db), "kit2.txt")
	if err := os.WriteFile(newKit, []byte(res.Identity), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run("recovery", "verify", "--db", db, "--kit-file", oldKit); code == 0 {
		t.Fatal("old kit still verifies after rotate mk")
	}
	if code, o, e := run("recovery", "verify", "--db", db, "--kit-file", newKit); code != 0 {
		t.Fatalf("new kit: %d %s %s", code, o, e)
	}
	if code, o, e := run("audit", "verify", "--help"); code != 0 {
		t.Fatalf("%d %s %s", code, o, e)
	}
	// A backup right after the rotation carries the new copies and restores with the new kit.
	bk := filepath.Join(filepath.Dir(db), "bk")
	if code, _, e := run("backup", "--db", db, "--target", "dir:"+bk, "--keyd", url, "--insecure-keyd"); code != 0 {
		t.Fatalf("backup: %d %s", code, e)
	}
	if code, o, e := run("restore", "--json", "--from", "dir:"+bk, "--db", filepath.Join(filepath.Dir(db), "r.db"), "--kit-file", newKit); code != 0 || !strings.Contains(o, `"audit_verified":true`) {
		t.Fatalf("restore with new kit: %d %s %s", code, o, e)
	}
}

func TestRecoveryRegenerateRotatesMK(t *testing.T) {
	db, url, oldKit := rotateVault(t)
	t.Setenv(contract.EnvKeydURL, "")
	code, out, errb := run("recovery", "regenerate", "--json", "--db", db, "--keyd", url, "--insecure-keyd")
	if code != 0 {
		t.Fatalf("regenerate: %d %s %s", code, out, errb)
	}
	var res struct {
		Identity  string `json:"identity"`
		MKRotated bool   `json:"mk_rotated"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || !res.MKRotated || res.Identity == "" {
		t.Fatalf("output %q: %v", out, err)
	}
	// Kit-only regeneration (no keyd) cannot rotate and says so.
	kf := filepath.Join(filepath.Dir(db), "k.txt")
	_ = os.WriteFile(kf, []byte(res.Identity), 0o600)
	code, out, errb = run("recovery", "regenerate", "--db", db, "--kit-file", kf)
	if code != 0 || !strings.Contains(errb, "NOT rotated") {
		t.Fatalf("kit-only regenerate: %d %s %s", code, out, errb)
	}
	_ = oldKit
}

func TestKeydRotateCLI(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "pass")
	if err := os.WriteFile(pf, []byte("correct horse\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(dir, "keyd")
	base := []string{"--kek-backend", "age", "--data", data, "--passphrase-file", pf}
	if code, _, e := run(append([]string{"keyd", "rotate"}, base...)...); code == 0 {
		t.Fatalf("rotate before init succeeded: %s", e)
	}
	if code, _, e := run(append([]string{"keyd", "init"}, base...)...); code != 0 {
		t.Fatalf("init: %s", e)
	}
	kekBefore, _ := os.ReadFile(filepath.Join(data, "kek.age"))
	if code, o, e := run(append([]string{"keyd", "rotate"}, base...)...); code != 0 || !strings.Contains(o, "restart keyd") {
		t.Fatalf("rotate: %d %s %s", code, o, e)
	}
	cur, _ := os.ReadFile(filepath.Join(data, "kek.age"))
	prev, err := os.ReadFile(filepath.Join(data, "kek.age.prev"))
	if err != nil || string(prev) != string(kekBefore) || string(cur) == string(kekBefore) {
		t.Fatalf("expected new current KEK and old one retired (err=%v)", err)
	}
	// A second rotation is refused until the retired KEK is dropped.
	if code, _, e := run(append([]string{"keyd", "rotate"}, base...)...); code == 0 || !strings.Contains(e, "retired KEK already exists") {
		t.Fatalf("second rotate: %d %s", code, e)
	}
	if code, o, e := run(append([]string{"keyd", "rotate", "--drop-retired"}, base...)...); code != 0 {
		t.Fatalf("drop-retired: %d %s %s", code, o, e)
	}
	if _, err := os.Stat(filepath.Join(data, "kek.age.prev")); err == nil {
		t.Fatal("retired KEK still on disk")
	}
	if code, _, e := run(append([]string{"keyd", "rotate"}, base...)...); code != 0 {
		t.Fatalf("rotate after drop: %s", e)
	}
	// --rewrap runs on the vault host and is not combinable with --drop-retired.
	if code, _, _ := run("keyd", "rotate", "--rewrap", "--drop-retired"); code == 0 {
		t.Fatal("--rewrap --drop-retired accepted")
	}
}

func TestKeydRotateRewrapCLI(t *testing.T) {
	db, url, _ := rotateVault(t)
	t.Setenv(contract.EnvKeydURL, "")
	// Same KEK: the re-wrap still works end to end (new blob, same MK).
	if code, o, e := run("keyd", "rotate", "--rewrap", "--db", db, "--keyd", url, "--insecure-keyd"); code != 0 || !strings.Contains(o, "re-wrapped") {
		t.Fatalf("rewrap: %d %s %s", code, o, e)
	}
	if code, _, e := run("keyd", "rotate", "--rewrap", "--db", db); code == 0 {
		t.Fatalf("rewrap without keyd accepted: %s", e)
	}
}

// problemOf decodes the --json error document a failed command printed.
func problemOf(t *testing.T, out, errb string) contract.Problem {
	t.Helper()
	var p contract.Problem
	for _, s := range []string{errb, out} {
		for _, line := range strings.Split(s, "\n") {
			if json.Unmarshal([]byte(strings.TrimSpace(line)), &p) == nil && p.Code != "" {
				return p
			}
		}
	}
	t.Fatalf("no problem document in stdout %q stderr %q", out, errb)
	return p
}

// A running server (any open Store) holds a shared lock; the key-rotation
// commands are refused with a typed, non-retryable conflict and change nothing.
func TestRotationRefusedWhileServerHoldsDatabase(t *testing.T) {
	db, url, kit := rotateVault(t)
	t.Setenv(contract.EnvKeydURL, "")
	srv, err := store.Open(context.Background(), db) // stands in for the server
	if err != nil {
		t.Fatal(err)
	}
	cmds := [][]string{
		{"rotate", "mk", "--json", "--db", db, "--keyd", url, "--insecure-keyd"},
		{"recovery", "regenerate", "--json", "--db", db, "--keyd", url, "--insecure-keyd"},
		{"keyd", "rotate", "--rewrap", "--json", "--db", db, "--keyd", url, "--insecure-keyd"},
	}
	for _, c := range cmds {
		code, out, errb := run(c...)
		p := problemOf(t, out, errb)
		if code != contract.CodeConflict.ExitCode() || p.Code != contract.CodeConflict || p.Retryable {
			t.Fatalf("%v with the server up: exit %d problem %+v", c, code, p)
		}
	}
	if code, _, e := run("recovery", "verify", "--db", db, "--kit-file", kit); code != 0 {
		t.Fatalf("refused commands must change nothing; old kit: %s", e)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if code, o, e := run("rotate", "mk", "--json", "--db", db, "--keyd", url, "--insecure-keyd"); code != 0 {
		t.Fatalf("rotate after the server stopped: %d %s %s", code, o, e)
	}
}

// With --keyd given, regenerate must not fall back to a same-MK re-wrap when
// keyd cannot wrap: it exits non-zero with a typed problem and the old kit
// keeps working (nothing was changed).
func TestRecoveryRegenerateWithDeadKeydFailsClosed(t *testing.T) {
	db, _, kit := rotateVault(t)
	t.Setenv(contract.EnvKeydURL, "")
	code, out, errb := run("recovery", "regenerate", "--json", "--db", db, "--kit-file", kit, "--keyd", "http://127.0.0.1:1", "--insecure-keyd")
	if code == 0 {
		t.Fatalf("regenerate with an unreachable keyd exited 0: %s %s", out, errb)
	}
	p := problemOf(t, out, errb)
	if p.Code == contract.CodeInternal || p.Retryable {
		t.Fatalf("want a typed non-retryable problem, got %+v (exit %d)", p, code)
	}
	if c, _, e := run("recovery", "verify", "--db", db, "--kit-file", kit); c != 0 {
		t.Fatalf("old kit must still verify: %s", e)
	}
}

// A refused KEK rotation is a typed conflict and leaves no .new file.
func TestKeydRotateRefusalIsTypedAndClean(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "pass")
	if err := os.WriteFile(pf, []byte("correct horse\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(dir, "keyd")
	base := []string{"--kek-backend", "age", "--data", data, "--passphrase-file", pf}
	for _, sub := range []string{"init", "rotate"} {
		if code, _, e := run(append([]string{"keyd", sub}, base...)...); code != 0 {
			t.Fatalf("%s: %s", sub, e)
		}
	}
	code, out, errb := run(append([]string{"keyd", "rotate", "--json"}, base...)...)
	p := problemOf(t, out, errb)
	if code != contract.CodeConflict.ExitCode() || p.Code != contract.CodeConflict || p.Retryable {
		t.Fatalf("second rotate: exit %d %+v", code, p)
	}
	ents, _ := os.ReadDir(data)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".new") {
			t.Fatalf("refused rotation left %s behind", e.Name())
		}
	}
}

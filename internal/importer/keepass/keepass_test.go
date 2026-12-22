// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keepass

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/importer/importtest"
)

const testPW = "kdbx test passphrase (not a secret)"

func fixtureDB() genGroup {
	return genGroup{name: "Database", uuid: 1,
		entries: []genEntry{{uuid: 2, fields: []genField{
			{"Title", "Top entry", false}, {"Password", "KPW-CANARY-top", true},
		}}},
		groups: []genGroup{
			{name: "Servers", uuid: 3, entries: []genEntry{
				{uuid: 4,
					fields: []genField{
						{"Title", "Router", false}, {"UserName", "admin", false}, {"URL", "https://r.example", false},
						{"Password", "KPW-CANARY-router", true}, {"Notes", "KNOTE-CANARY-router", false},
						{"API Key", "KFIELD-CANARY-apikey", true}, {"Region", "eu-west-1", false},
						{"otp", "otpauth://totp/x?secret=KTOTPCANARYJBSWY3DPEHPK3PXP", true},
						{"Empty", "", true},
					},
					history: [][]genField{{{"Title", "Router", false}, {"Password", "KPW-CANARY-HISTORY-old", true}}}},
				{uuid: 5, fields: []genField{{"Title", "dup", false}, {"Password", "KPW-CANARY-dup-a", true}}},
				{uuid: 6, fields: []genField{{"Title", "dup", false}, {"Password", "KPW-CANARY-dup-b", true}}},
				{uuid: 7, fields: []genField{{"Title", "..", false}, {"Password", "KPW-CANARY-dotdot", true}}},
			}, groups: []genGroup{{name: "Prod/EU", uuid: 8, entries: []genEntry{
				{uuid: 9, fields: []genField{{"Title", "db", false}, {"Password", "KPW-CANARY-db", true}, {"Password", "KPW-CANARY-db-second", true}}},
			}}}},
			{name: "Recycle Bin", uuid: 10, entries: []genEntry{
				{uuid: 11, fields: []genField{{"Title", "deleted", false}, {"Password", "KPW-CANARY-deleted", true}}},
			}},
		}}
}

func openGen(t *testing.T, o genOpts) (map[string]string, error) {
	t.Helper()
	data := genKDBX(fixtureDB(), o)
	root, err := Open(context.Background(), data, Creds{Password: o.password, HavePassword: !o.noPassword, KeyFile: o.keyFile})
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, it := range (Options{}).items(root, "o") {
		out[it.Path+"/"+it.Name] = it.Value
	}
	return out, nil
}

var wantDefault = map[string]string{
	"keepass/Top entry/password":            "KPW-CANARY-top",
	"keepass/Servers/Router/password":       "KPW-CANARY-router",
	"keepass/Servers/Router/API Key":        "KFIELD-CANARY-apikey",
	"keepass/Servers/Router/otp":            "otpauth://totp/x?secret=KTOTPCANARYJBSWY3DPEHPK3PXP",
	"keepass/Servers/dup-05000000/password": "KPW-CANARY-dup-a",
	"keepass/Servers/dup-06000000/password": "KPW-CANARY-dup-b",
	"keepass/Servers/_../password":          "KPW-CANARY-dotdot",
	"keepass/Servers/Prod_EU/db/password":   "KPW-CANARY-db",
	"keepass/Servers/Prod_EU/db/password_2": "KPW-CANARY-db-second",
}

func TestKDBXCipherKDFMatrix(t *testing.T) {
	cases := map[string]genOpts{
		"aes-aeskdf":       {kdf: "aes", aesRounds: 5000},
		"aes-argon2d-gzip": {kdf: "argon2d", argonMemKB: 256, argonIter: 3, argonPar: 2, gzip: true},
		"chacha-argon2id":  {cipher: uuidChaCha20, kdf: "argon2id", argonMemKB: 128, argonIter: 2, argonPar: 1},
		"chacha-aeskdf-gz": {cipher: uuidChaCha20, kdf: "aes", aesRounds: 1000, gzip: true},
		"salsa20-inner":    {kdf: "aes", aesRounds: 1000, inner: 2},
		"small-blocks":     {kdf: "aes", aesRounds: 1000, blockSize: 100},
		"recycle-bin":      {kdf: "aes", aesRounds: 1000, recycle: 10},
		"keyfile-and-pw":   {kdf: "aes", aesRounds: 1000, keyFile: bytes.Repeat([]byte{7}, 32)},
		"keyfile-only":     {kdf: "aes", aesRounds: 1000, keyFile: []byte("any old file"), noPassword: true},
	}
	for name, o := range cases {
		o.password = testPW
		got, err := openGen(t, o)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		want := map[string]string{}
		for k, v := range wantDefault {
			want[k] = v
		}
		if o.recycle == 0 {
			// without a RecycleBinUUID the "Recycle Bin" group is an ordinary group
			want["keepass/Recycle Bin/deleted/password"] = "KPW-CANARY-deleted"
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s = %q want %q", name, k, got[k], v)
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s: %d items, want %d: %v", name, len(got), len(want), got)
		}
		for k, v := range got {
			if strings.Contains(v, "HISTORY") || strings.Contains(k, "Empty") {
				t.Errorf("%s: history/empty imported: %s", name, k)
			}
		}
	}
}

func TestKDBXNotesAndAllFields(t *testing.T) {
	data := genKDBX(fixtureDB(), genOpts{kdf: "aes", aesRounds: 1000, password: testPW})
	root, err := Open(context.Background(), data, Creds{Password: testPW, HavePassword: true})
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, it := range (Options{Notes: true, AllFields: true}).items(root, "o") {
		m[it.Path+"/"+it.Name] = it.Value
	}
	for k, v := range map[string]string{
		"keepass/Servers/Router/notes":    "KNOTE-CANARY-router",
		"keepass/Servers/Router/username": "admin",
		"keepass/Servers/Router/url":      "https://r.example",
		"keepass/Servers/Router/Region":   "eu-west-1",
	} {
		if m[k] != v {
			t.Errorf("%s = %q", k, m[k])
		}
	}
}

func TestKDBXWrongCredentialsFailBeforeDecryption(t *testing.T) {
	for _, o := range []genOpts{
		{kdf: "aes", aesRounds: 1000}, {kdf: "argon2d", argonMemKB: 64, argonIter: 1, argonPar: 1}, {cipher: uuidChaCha20, kdf: "argon2id", argonMemKB: 64, argonIter: 1, argonPar: 1},
	} {
		o.password = testPW
		data := genKDBX(fixtureDB(), o)
		for _, c := range []Creds{{Password: "wrong", HavePassword: true}, {Password: testPW, HavePassword: true, KeyFile: []byte("extra")}, {KeyFile: []byte("only")}} {
			_, err := Open(context.Background(), data, c)
			if err != ErrWrongCredentials {
				t.Errorf("%+v: %v", o.kdf, err)
			}
		}
	}
}

func TestKDBXTamperingIsDetected(t *testing.T) {
	data := genKDBX(fixtureDB(), genOpts{kdf: "aes", aesRounds: 1000, password: testPW})
	creds := Creds{Password: testPW, HavePassword: true}
	// header byte → checksum
	bad := append([]byte(nil), data...)
	_, hp, _ := parseHeader(data)
	bad[hp-1] ^= 1
	if _, err := Open(context.Background(), bad, creds); err == nil || !strings.Contains(err.Error(), "header") {
		t.Errorf("header flip: %v", err)
	}
	// block header MAC bytes, block data, block size
	_, pos, _ := parseHeader(data)
	for name, off := range map[string]int{"hmac": pos + 64, "size": pos + 64 + 32, "data": pos + 64 + 36 + 5, "last": len(data) - 1} {
		bad := append([]byte(nil), data...)
		bad[off] ^= 1
		_, err := Open(context.Background(), bad, creds)
		if err == nil {
			t.Errorf("%s flip accepted", name)
		}
	}
	// truncations never panic and always fail
	for n := 0; n < len(data); n += 7 {
		if _, err := Open(context.Background(), data[:n], creds); err == nil {
			t.Fatalf("truncated at %d accepted", n)
		}
	}
}

func TestKDBXMACIsCheckedBeforeDecryption(t *testing.T) {
	// A block whose ciphertext length is not a multiple of the AES block size
	// would be rejected as "bad payload length" if it reached the cipher; with a
	// valid structure but a wrong MAC the error must be the authentication one.
	data := genKDBX(fixtureDB(), genOpts{kdf: "aes", aesRounds: 1000, password: testPW})
	_, pos, _ := parseHeader(data)
	bad := append([]byte(nil), data[:pos+64+32]...)
	bad = append(bad, le32(5)...)
	bad = append(bad, 1, 2, 3, 4, 5)
	bad = append(bad, make([]byte, 32)...)
	bad = append(bad, le32(0)...)
	_, err := Open(context.Background(), bad, Creds{Password: testPW, HavePassword: true})
	if err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("got %v", err)
	}
}

func TestKDBXHostileParameters(t *testing.T) {
	creds := Creds{Password: "x", HavePassword: true}
	for name, o := range map[string]genOpts{
		"argon2 memory bomb (8 GiB)":  {kdf: "argon2d", argonMemKB: 8 << 20, argonIter: 1, argonPar: 1, skipKDF: true},
		"argon2 time bomb":            {kdf: "argon2id", argonMemKB: 1 << 20, argonIter: 1 << 19, argonPar: 1, skipKDF: true},
		"argon2 iterations 2^40":      {kdf: "argon2id", argonMemKB: 64, argonIter: 1 << 40, argonPar: 1, skipKDF: true},
		"argon2 thread bomb":          {kdf: "argon2d", argonMemKB: 1 << 20, argonIter: 1, argonPar: 1 << 20, skipKDF: true},
		"argon2 zero threads":         {kdf: "argon2d", argonMemKB: 64, argonIter: 1, argonPar: 0, skipKDF: true},
		"argon2 memory below threads": {kdf: "argon2d", argonMemKB: 8, argonIter: 1, argonPar: 4, skipKDF: true},
		"aes-kdf round bomb":          {kdf: "aes", aesRounds: 1 << 40, skipKDF: true},
		"aes-kdf zero rounds":         {kdf: "aes", aesRounds: 0, skipKDF: true},
	} {
		o.password = "x"
		data := genKDBX(fixtureDB(), o)
		done := make(chan error, 1)
		go func() { _, err := Open(context.Background(), data, creds); done <- err }()
		err := <-done
		if err == nil || err == ErrWrongCredentials {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestKDBXHostilePayloads(t *testing.T) {
	creds := Creds{Password: testPW, HavePassword: true}
	o := genOpts{kdf: "aes", aesRounds: 1000, password: testPW}
	// gzip bomb
	oldP := maxPayloadBytes
	maxPayloadBytes = 1 << 20
	defer func() { maxPayloadBytes = oldP }()
	big := genOpts{kdf: "aes", aesRounds: 1000, password: testPW, gzip: true, rawPayload: append([]byte{0, 0, 0, 0, 0}, bytes.Repeat([]byte(" "), 8<<20)...)}
	if _, err := Open(context.Background(), genKDBX(fixtureDB(), big), creds); err == nil || !strings.Contains(err.Error(), "larger than the importer limit") {
		t.Errorf("gzip bomb: %v", err)
	}
	// declared-too-large ciphertext (not even gzip)
	huge := genOpts{kdf: "aes", aesRounds: 1000, password: testPW, rawPayload: bytes.Repeat([]byte("A"), 3<<20)}
	if _, err := Open(context.Background(), genKDBX(fixtureDB(), huge), creds); err == nil || !strings.Contains(err.Error(), "larger than the importer limit") {
		t.Errorf("huge payload: %v", err)
	}
	maxPayloadBytes = oldP
	// oversized single block
	oldB := maxBlockBytes
	maxBlockBytes = 1000
	if _, err := Open(context.Background(), genKDBX(fixtureDB(), o), creds); err == nil {
		t.Error("block over limit accepted")
	}
	maxBlockBytes = oldB
	// file-size cap
	oldF := maxFileBytes
	maxFileBytes = 100
	if _, err := Open(context.Background(), genKDBX(fixtureDB(), o), creds); err == nil {
		t.Error("file over limit accepted")
	}
	maxFileBytes = oldF
	// XML bombs
	deep := []byte("<KeePassFile>" + strings.Repeat("<a>", 5000))
	if _, err := Open(context.Background(), genKDBX(fixtureDB(), genOpts{kdf: "aes", aesRounds: 1000, password: testPW, xmlOverride: deep}), creds); err == nil || !strings.Contains(err.Error(), "deeply") {
		t.Errorf("deep xml: %v", err)
	}
	oldN := maxXMLNodes
	maxXMLNodes = 100
	wide := []byte("<KeePassFile>" + strings.Repeat("<a/>", 1000) + "</KeePassFile>")
	if _, err := Open(context.Background(), genKDBX(fixtureDB(), genOpts{kdf: "aes", aesRounds: 1000, password: testPW, xmlOverride: wide}), creds); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Errorf("wide xml: %v", err)
	}
	maxXMLNodes = oldN
	// entity expansion is not performed
	ent := []byte(`<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]><KeePassFile>&b;</KeePassFile>`)
	if _, err := Open(context.Background(), genKDBX(fixtureDB(), genOpts{kdf: "aes", aesRounds: 1000, password: testPW, xmlOverride: ent}), creds); err == nil {
		t.Error("entity document accepted")
	}
	// KDBX 3 and non-KDBX
	v3 := genKDBX(fixtureDB(), genOpts{kdf: "aes", aesRounds: 1000, password: testPW, version: 3 << 16})
	if _, err := Open(context.Background(), v3, creds); err == nil || !strings.Contains(err.Error(), "KDBX 3") {
		t.Errorf("kdbx3: %v", err)
	}
	for _, junk := range [][]byte{nil, []byte("hello"), bytes.Repeat([]byte{0xff}, 100)} {
		if _, err := Open(context.Background(), junk, creds); err == nil {
			t.Error("junk accepted")
		}
	}
}

func TestKDBXAESKDFHonoursCancellation(t *testing.T) {
	data := genKDBX(fixtureDB(), genOpts{kdf: "aes", aesRounds: 400_000_000, password: "x", skipKDF: true})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Open(ctx, data, Creds{Password: "x", HavePassword: true}); err == nil || err == ErrWrongCredentials {
		t.Fatalf("cancelled KDF: %v", err)
	}
}

func TestKeyFileFormats(t *testing.T) {
	raw := bytes.Repeat([]byte{9}, 32)
	hexs := []byte("0909090909090909090909090909090909090909090909090909090909090909")
	xmlv1 := []byte(`<?xml version="1.0"?><KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=</Data></Key></KeyFile>`)
	sum := func(b []byte) string { k, _ := parseKeyFile(b); return string(k) }
	if sum(raw) != string(raw) || sum(hexs) != string(raw) || sum(xmlv1) != string(raw) {
		t.Error("raw/hex/xml1 key files do not agree")
	}
	xmlv2 := []byte(`<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="` + hashHex4(raw) + `">09090909 09090909 09090909 09090909 09090909 09090909 09090909 09090909</Data></Key></KeyFile>`)
	if sum(xmlv2) != string(raw) {
		t.Error("xml v2 key file")
	}
	badv2 := bytes.Replace(xmlv2, []byte(hashHex4(raw)), []byte("00000000"), 1)
	if _, err := parseKeyFile(badv2); err == nil {
		t.Error("bad key file hash accepted")
	}
	if k, err := parseKeyFile([]byte("hello")); err != nil || len(k) != 32 {
		t.Error("opaque key file")
	}
	if _, err := parseKeyFile(nil); err == nil {
		t.Error("empty key file")
	}
}

func hashHex4(k []byte) string {
	s := sha256sum(k)
	const hx = "0123456789ABCDEF"
	var b strings.Builder
	for _, c := range s[:4] {
		b.WriteByte(hx[c>>4])
		b.WriteByte(hx[c&15])
	}
	return b.String()
}

// ---- command ----

func writeDB(t *testing.T, o genOpts) string {
	t.Helper()
	o.password = testPW
	p := filepath.Join(t.TempDir(), "test.kdbx")
	if err := os.WriteFile(p, genKDBX(fixtureDB(), o), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCommandRerunConflictsWrongPasswordAndCanary(t *testing.T) {
	file := writeDB(t, genOpts{kdf: "argon2d", argonMemKB: 128, argonIter: 2, argonPar: 2, gzip: true, recycle: 10})
	h := importtest.NewHarness(t)
	spec := KeePassSpec()
	pw := testPW + "\n"
	var all strings.Builder
	out, err := h.Run(spec, pw, "--file", file, "--prefix", "kp", "--dry-run")
	all.WriteString(out.All())
	if err != nil || h.Vault.Count() != 0 || !strings.Contains(out.Stdout.String(), "kp/keepass/Servers/Router/password") {
		t.Fatalf("dry-run: %v\n%s", err, out.All())
	}
	out, err = h.Run(spec, pw, "--file", file, "--prefix", "kp")
	all.WriteString(out.All())
	if err != nil {
		t.Fatal(err)
	}
	p := "kp/keepass/Servers/Router/password"
	if h.Vault.Value(p) != "KPW-CANARY-router" || h.Vault.Count() != 9 {
		t.Fatalf("%d: %v", h.Vault.Count(), h.Vault.Paths())
	}
	w := h.Vault.Writes
	out, _ = h.Run(spec, pw, "--file", file, "--prefix", "kp")
	all.WriteString(out.All())
	if h.Vault.Writes != w {
		t.Fatal("rerun wrote")
	}
	h.Vault.Set(p, "other")
	if _, err := h.Run(spec, pw, "--file", file, "--prefix", "kp", "--conflict", "fail"); err == nil || h.Vault.Writes != w {
		t.Fatalf("fail: %v", err)
	}
	if _, err := h.Run(spec, pw, "--file", file, "--prefix", "kp"); err != nil || h.Vault.Value(p) != "other" {
		t.Fatal("skip")
	}
	if _, err := h.Run(spec, pw, "--file", file, "--prefix", "kp", "--conflict", "new-version"); err != nil || h.Vault.Versions(p) != 2 {
		t.Fatalf("new-version: %v", err)
	}
	// wrong password: clean failure, nothing written, no cookie needed, password not echoed
	h2 := importtest.NewHarness(t)
	h2.Env["TAILVAULT_OPERATOR_COOKIE"] = ""
	out, err = h2.Run(spec, "wrong-pw-VALUE\n", "--file", file)
	if err == nil || !strings.Contains(err.Error(), "wrong password") || h2.Vault.Writes != 0 || len(h2.Vault.Events_) != 0 {
		t.Fatalf("wrong password: %v", err)
	}
	all.WriteString(out.All() + err.Error())
	// password file
	pf := filepath.Join(t.TempDir(), "pw")
	_ = os.WriteFile(pf, []byte(testPW+"\n"), 0o600)
	h.JSON = true
	out, err = h.Run(spec, "", "--file", file, "--prefix", "kp2", "--password-file", pf, "--notes")
	all.WriteString(out.All())
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(pf, 0o644)
	if _, err := h.Run(spec, "", "--file", file, "--password-file", pf); err == nil {
		t.Fatal("0644 password file accepted")
	}
	// key-file-only database
	kf := filepath.Join(t.TempDir(), "k.key")
	_ = os.WriteFile(kf, []byte("key file contents"), 0o644)
	kfDB := writeDB(t, genOpts{kdf: "aes", aesRounds: 1000, keyFile: []byte("key file contents"), noPassword: true})
	if _, err := h.Run(spec, "", "--file", kfDB, "--key-file", kf, "--no-password", "--prefix", "kf"); err != nil {
		t.Fatal(err)
	}
	// not a kdbx: fails before asking for the password
	junk := filepath.Join(t.TempDir(), "junk")
	_ = os.WriteFile(junk, []byte("junk"), 0o644)
	_, err = h.Run(spec, "", "--file", junk)
	if err == nil || !strings.Contains(err.Error(), "not a KDBX") {
		t.Fatalf("junk: %v", err)
	}
	all.WriteString(err.Error())
	all.WriteString(h.Vault.EventText())
	for _, c := range []string{"CANARY", "wrong-pw-VALUE", testPW, "KTOTPCANARY"} {
		if strings.Contains(all.String(), c) {
			t.Errorf("output leaks %q", c)
		}
	}
	for _, args := range [][]string{{}, {"--no-password", "--file", "x"}, {"--file", "x", "--no-password", "--key-file", "k", "--password-file", "p"}} {
		if _, err := h.Run(spec, "", args...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func sha256sum(b []byte) [32]byte { return sha256.Sum256(b) }

// Real databases written by KeePassXC 2.7.10 (see testdata/README.md).
const xcPW = "keepassxc fixture password (throwaway)"

func TestRealKeePassXCDatabases(t *testing.T) {
	keyPW, _ := os.ReadFile(filepath.Join("testdata", "keepassxc-pw-key.keyx"))
	keyOnly, _ := os.ReadFile(filepath.Join("testdata", "keepassxc-key.keyx"))
	for _, c := range []struct {
		file  string
		creds Creds
	}{
		{"keepassxc-pw.kdbx", Creds{Password: xcPW, HavePassword: true}},
		{"keepassxc-pw-key.kdbx", Creds{Password: xcPW, HavePassword: true, KeyFile: keyPW}},
		{"keepassxc-key.kdbx", Creds{KeyFile: keyOnly}},
	} {
		data, err := os.ReadFile(filepath.Join("testdata", c.file))
		if err != nil {
			t.Fatal(err)
		}
		if h, _, err := parseHeader(data); err == nil {
			uid, _ := dictBytes(h.kdf, "$UUID")
			t.Logf("%s: cipher=%x kdf=%x compression=%d", c.file, h.cipher, uid, h.compression)
		}
		root, err := Open(context.Background(), data, c.creds)
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		got := map[string]string{}
		for _, it := range (Options{Notes: true, AllFields: true}).items(root, "o") {
			got[it.Path+"/"+it.Name] = it.Value
		}
		t.Logf("%s: %v", c.file, got)
		for k, w := range map[string]string{
			"keepass/Top entry/password":          "XPW-CANARY-top",
			"keepass/Servers/Router/password":     "XPW-CANARY-router",
			"keepass/Servers/Router/notes":        "XNOTE-CANARY-router",
			"keepass/Servers/Router/username":     "admin",
			"keepass/Servers/Router/Region":       "eu-west-1",
			"keepass/Servers/Router/API Key":      "XFIELD-CANARY-apikey",
			"keepass/Servers/Prod_EU/db/password": "XPW-CANARY-db",
		} {
			if got[k] != w {
				t.Errorf("%s: %s = %q, want %q", c.file, k, got[k], w)
			}
		}
		if _, err := Open(context.Background(), data, Creds{Password: "wrong", HavePassword: true, KeyFile: c.creds.KeyFile}); err != ErrWrongCredentials {
			t.Errorf("%s: wrong password: %v", c.file, err)
		}
	}
}

// Databases written by pykeepass 4.2.0, an implementation independent of both
// KeePassXC and this importer: Argon2d/Argon2id KDFs, AES-256 and ChaCha20
// payloads, protected and unprotected custom fields.
func TestRealPyKeePassDatabases(t *testing.T) {
	for _, f := range []string{"pykeepass-argon2d-aes256.kdbx", "pykeepass-argon2d-chacha20.kdbx", "pykeepass-argon2id-aes256.kdbx"} {
		data, err := os.ReadFile(filepath.Join("testdata", f))
		if err != nil {
			t.Fatal(err)
		}
		h, _, err := parseHeader(data)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		uid, _ := dictBytes(h.kdf, "$UUID")
		t.Logf("%s: cipher=%x kdf=%x", f, h.cipher, uid)
		root, err := Open(context.Background(), data, Creds{Password: "pykeepass fixture password (throwaway)", HavePassword: true})
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		got := map[string]string{}
		for _, it := range (Options{Notes: true}).items(root, "o") {
			got[it.Path+"/"+it.Name] = it.Value
		}
		for k, w := range map[string]string{
			"keepass/Top entry/password":          "PYPW-CANARY-top",
			"keepass/Servers/Router/password":     "PYPW-CANARY-router",
			"keepass/Servers/Router/notes":        "PYNOTE-CANARY-router",
			"keepass/Servers/Router/API Key":      "PYFIELD-CANARY-apikey",
			"keepass/Servers/Prod_EU/db/password": "PYPW-CANARY-db",
		} {
			if got[k] != w {
				t.Errorf("%s: %s = %q, want %q (%v)", f, k, got[k], w, got)
			}
		}
		if _, ok := got["keepass/Servers/Router/Region"]; ok {
			t.Errorf("%s: unprotected custom field imported without --all-fields", f)
		}
		if _, err := Open(context.Background(), data, Creds{Password: "wrong", HavePassword: true}); err != ErrWrongCredentials {
			t.Errorf("%s: wrong password: %v", f, err)
		}
	}
}

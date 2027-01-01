// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package transfer

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

const canary = "TRANSFER-CANARY-value"

func payload() Payload {
	now := time.Now().UTC()
	return Payload{Format: FormatVersion, SourceVersion: "test", TransferID: strings.Repeat("ab", 16), CreatedAt: now, ExpiresAt: now.Add(time.Hour), SourcePrefix: "old/",
		Items: []Item{{Path: "old/a", Kind: contract.SecretAPIKey, Value: canary, Metadata: map[string]any{"owner": "me"}}, {Path: "old/b/c", Kind: contract.SecretGeneric, Value: "v2"}}}
}

func TestRoundTrip(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	file, err := Encrypt(payload(), id.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(file, []byte(canary)) {
		t.Fatal("the file holds a value in clear")
	}
	got, err := Decrypt(file, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 2 || got.Items[0].Value != canary || got.Items[0].Metadata["owner"] != "me" || got.TransferID != payload().TransferID {
		t.Fatalf("round trip: %+v", got)
	}
}

func TestWrongIdentityAndTamperAreOneError(t *testing.T) {
	id, _ := GenerateIdentity()
	other, _ := GenerateIdentity()
	file, _ := Encrypt(payload(), id.Recipient().String())
	if _, err := Decrypt(file, other); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong identity: %v", err)
	}
	for _, at := range []int{30, len(file) / 2, len(file) - 1} {
		b := bytes.Clone(file)
		b[at] ^= 0x80
		if _, err := Decrypt(b, id); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("flip at %d: %v", at, err)
		}
	}
	for _, b := range [][]byte{nil, file[:len(file)/2], append(bytes.Clone(file), 1), []byte("not an age file")} {
		if _, err := Decrypt(b, id); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("damaged file: %v", err)
		}
	}
	if _, err := Decrypt(make([]byte, MaxFileBytes+1), id); !errors.Is(err, ErrDecrypt) {
		t.Fatal("an oversize file was read")
	}
}

func TestVersionAndShape(t *testing.T) {
	id, _ := GenerateIdentity()
	enc := func(mut func(*Payload)) error {
		p := payload()
		mut(&p)
		file, err := Encrypt(p, id.Recipient().String())
		if err != nil {
			t.Fatal(err)
		}
		_, err = Decrypt(file, id)
		return err
	}
	var uv *UnsupportedVersionError
	if err := enc(func(p *Payload) { p.Format = 2 }); !errors.As(err, &uv) || !strings.Contains(err.Error(), "newer than this tailvault supports") {
		t.Fatalf("newer: %v", err)
	}
	if err := enc(func(p *Payload) { p.Format = 0 }); !errors.As(err, &uv) {
		t.Fatalf("zero: %v", err)
	}
	for name, mut := range map[string]func(*Payload){
		"bad id":         func(p *Payload) { p.TransferID = "xyz" },
		"no items":       func(p *Payload) { p.Items = nil },
		"duplicate path": func(p *Payload) { p.Items = append(p.Items, p.Items[0]) },
		"empty value":    func(p *Payload) { p.Items[0].Value = "" },
		"too long":       func(p *Payload) { p.ExpiresAt = p.CreatedAt.Add(73 * time.Hour) },
		"no expiry":      func(p *Payload) { p.ExpiresAt = time.Time{} },
		"big value":      func(p *Payload) { p.Items[0].Value = strings.Repeat("x", MaxValueBytes+1) },
	} {
		if err := enc(mut); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestExpiry(t *testing.T) {
	p := payload()
	if err := p.CheckExpiry(p.CreatedAt); err != nil {
		t.Fatal(err)
	}
	if err := p.CheckExpiry(p.ExpiresAt); !errors.Is(err, ErrExpired) {
		t.Fatalf("at expiry: %v", err)
	}
}

func TestFinalMetadata(t *testing.T) {
	id := strings.Repeat("ab", 16)
	md, err := FinalMetadata(map[string]any{"owner": "me", "source": "spoof", "import_origin": "spoof", "transfer_id": "spoof"}, id, "value-123456")
	if err != nil || md["source"] != "transfer" || md["transfer_id"] != id || md["import_origin"] != "transfer:"+id || md["owner"] != "me" {
		t.Fatalf("%v %+v", err, md)
	}
	many := map[string]any{}
	for i := 0; i < 14; i++ {
		many[string(rune('a'+i))] = 1
	}
	if _, err := FinalMetadata(many, id, "v"); err == nil {
		t.Fatal("14 keys + 3 reserved = 17 was accepted")
	}
	if _, err := FinalMetadata(map[string]any{"k": strings.Repeat("x", 5000)}, id, "v"); err == nil {
		t.Fatal("5 KB metadata accepted")
	}
	if _, err := FinalMetadata(map[string]any{"k": "the secret value here"}, id, "the secret value here"); err == nil || strings.Contains(err.Error(), "secret value here") {
		t.Fatalf("metadata holding the value: %v", err)
	}
}

func TestStripAndPrefix(t *testing.T) {
	if n, ok := Strip("old/a/b", "old/"); !ok || n != "a/b" {
		t.Fatal(n, ok)
	}
	for _, c := range [][2]string{{"old/a", "old"}, {"other/a", "old/"}, {"old/", "old/"}, {"old/a", ""}} {
		if _, ok := Strip(c[0], c[1]); ok {
			t.Fatalf("Strip(%q, %q) accepted", c[0], c[1])
		}
	}
	for p, want := range map[string]bool{"old/": true, "a/b/": true, "old": false, "/old/": false, "a//": false, "a b/": false, "": false, "..//": false} {
		if ValidPrefix(p) != want {
			t.Fatalf("ValidPrefix(%q) != %v", p, want)
		}
	}
	if !Restricted("restricted/x") || Restricted("restrictedx/y") || Restricted("a/restricted/b") {
		t.Fatal("Restricted")
	}
}

func TestParseIdentityAndRecipient(t *testing.T) {
	id, _ := GenerateIdentity()
	if got, err := ParseIdentity([]byte("# comment\n\n" + id.String() + "\n")); err != nil || got.Recipient().String() != id.Recipient().String() {
		t.Fatalf("%v", err)
	}
	if _, err := ParseIdentity([]byte(id.String() + "\n" + id.String())); err == nil {
		t.Fatal("two keys accepted")
	}
	if _, err := ParseIdentity([]byte("# only a comment")); err == nil {
		t.Fatal("no key accepted")
	}
	if _, err := ParseIdentity([]byte("AGE-SECRET-KEY-BROKEN-" + canary)); err == nil || strings.Contains(err.Error(), canary) {
		t.Fatalf("bad key: %v", err)
	}
	if _, err := ParseRecipient("age1notakey"); err == nil {
		t.Fatal("bad recipient accepted")
	}
	if RecipientFingerprint(id.Recipient().String()) == "" || len(RecipientFingerprint("x")) != 16 {
		t.Fatal("fingerprint")
	}
}

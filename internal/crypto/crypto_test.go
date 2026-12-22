// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func unlocked(t testing.TB) (*Keyring, []byte) {
	t.Helper()
	mk, err := GenerateMK()
	if err != nil {
		t.Fatal(err)
	}
	k := NewKeyring()
	if err := k.Unlock(mk); err != nil {
		t.Fatal(err)
	}
	return k, mk
}

var testAAD = contract.SecretAAD("sec_1", 1, contract.SecretKind("api_key"), time.Unix(1700000000, 5))

func TestSealOpenRoundTrip(t *testing.T) {
	k, _ := unlocked(t)
	for _, pt := range [][]byte{nil, {}, []byte("hunter2"), bytes.Repeat([]byte{7}, 1<<16)} {
		e, err := k.Seal(testAAD, pt)
		if err != nil {
			t.Fatal(err)
		}
		if e.Version != 1 || len(e.Nonce) != 12 || e.KeyID == "" {
			t.Fatalf("bad envelope %+v", e)
		}
		got, err := k.Open(testAAD, e)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("roundtrip: %v", err)
		}
	}
}

func TestSealedKeyring(t *testing.T) {
	k := NewKeyring()
	if !k.Sealed() {
		t.Fatal("new keyring must be sealed")
	}
	_, err := k.Seal(nil, []byte("x"))
	if contract.CodeOf(err) != contract.CodeSealed {
		t.Fatalf("seal: %v", err)
	}
	if _, err = k.Open(nil, contract.Envelope{}); contract.CodeOf(err) != contract.CodeSealed {
		t.Fatalf("open: %v", err)
	}
	if _, err = k.Derive("x", 8); contract.CodeOf(err) != contract.CodeSealed {
		t.Fatalf("derive: %v", err)
	}
	k2, _ := unlocked(t)
	e, _ := k2.Seal(nil, []byte("x"))
	k2.Lock()
	if !k2.Sealed() || k2.mk != nil {
		t.Fatal("Lock must seal")
	}
	if _, err = k2.Open(nil, e); contract.CodeOf(err) != contract.CodeSealed {
		t.Fatal("open after lock")
	}
}

func TestUnlockCopiesAndWipes(t *testing.T) {
	mk, _ := GenerateMK()
	k := NewKeyring()
	if err := k.Unlock(mk); err != nil {
		t.Fatal(err)
	}
	e, _ := k.Seal(nil, []byte("x"))
	Zero(mk) // caller zeroing must not affect keyring
	if _, err := k.Open(nil, e); err != nil {
		t.Fatal("keyring aliased caller buffer")
	}
	held := k.mk
	k.Lock()
	if !bytes.Equal(held, make([]byte, KeySize)) {
		t.Fatal("MK not zeroed on Lock")
	}
	if err := k.Unlock(make([]byte, 16)); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestAADMismatchFails(t *testing.T) {
	k, _ := unlocked(t)
	e, _ := k.Seal(testAAD, []byte("secret"))
	other := contract.SecretAAD("sec_2", 1, contract.SecretKind("api_key"), time.Unix(1700000000, 5))
	for _, aad := range [][]byte{other, nil, testAAD[:len(testAAD)-1]} {
		if _, err := k.Open(aad, e); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("want ErrDecrypt, got %v", err)
		}
	}
	// version, kind, created_at each matter
	for _, a := range [][]byte{
		contract.SecretAAD("sec_1", 2, "api_key", time.Unix(1700000000, 5)),
		contract.SecretAAD("sec_1", 1, "password", time.Unix(1700000000, 5)),
		contract.SecretAAD("sec_1", 1, "api_key", time.Unix(1700000000, 6)),
	} {
		if _, err := k.Open(a, e); !errors.Is(err, ErrDecrypt) {
			t.Fatal("aad field not bound")
		}
	}
}

func TestTamperFails(t *testing.T) {
	k, _ := unlocked(t)
	e, _ := k.Seal(testAAD, []byte("secret value"))
	flip := func(b []byte) []byte { c := append([]byte(nil), b...); c[len(c)/2] ^= 1; return c }
	cases := map[string]contract.Envelope{}
	m := e
	m.Ciphertext = flip(e.Ciphertext)
	cases["ct"] = m
	m = e
	m.WrappedDEK = flip(e.WrappedDEK)
	cases["dek"] = m
	m = e
	m.Nonce = flip(e.Nonce)
	cases["nonce"] = m
	m = e
	m.Ciphertext = e.Ciphertext[:len(e.Ciphertext)-1]
	cases["trunc"] = m
	m = e
	m.Version = 2
	cases["version"] = m
	m = e
	m.KeyID = "deadbeefdeadbeef"
	cases["keyid"] = m
	for name, env := range cases {
		if _, err := k.Open(testAAD, env); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%s: want ErrDecrypt, got %v", name, err)
		}
	}
	// DEK swapped between two envelopes must fail
	e2, _ := k.Seal(testAAD, []byte("secret value"))
	m = e
	m.WrappedDEK = e2.WrappedDEK
	if _, err := k.Open(testAAD, m); err == nil {
		t.Error("swapped DEK accepted")
	}
}

func TestWrongMKFails(t *testing.T) {
	k1, _ := unlocked(t)
	k2, _ := unlocked(t)
	e, _ := k1.Seal(testAAD, []byte("x"))
	if _, err := k2.Open(testAAD, e); !errors.Is(err, ErrDecrypt) {
		t.Fatal("opened under wrong MK")
	}
}

func TestFreshDEKAndNonce(t *testing.T) {
	k, _ := unlocked(t)
	a, _ := k.Seal(testAAD, []byte("same"))
	b, _ := k.Seal(testAAD, []byte("same"))
	if bytes.Equal(a.Nonce, b.Nonce) || bytes.Equal(a.WrappedDEK, b.WrappedDEK) || bytes.Equal(a.Ciphertext, b.Ciphertext) {
		t.Fatal("seal must use fresh randomness")
	}
}

func TestDeriveHKDF(t *testing.T) {
	k, mk := unlocked(t)
	a, err := k.Derive(contract.AuditKeyLabel, 32)
	if err != nil || len(a) != 32 {
		t.Fatal(err)
	}
	a2, _ := k.Derive(contract.AuditKeyLabel, 32)
	b, _ := k.Derive("tailvault/other/v1", 32)
	if !bytes.Equal(a, a2) || bytes.Equal(a, b) {
		t.Fatal("derive must be deterministic and label-separated")
	}
	k2 := NewKeyring()
	_ = k2.Unlock(mk)
	if a3, _ := k2.Derive(contract.AuditKeyLabel, 32); !bytes.Equal(a, a3) {
		t.Fatal("same MK must derive same key")
	}
	if bytes.Equal(a, mk) {
		t.Fatal("derived == MK")
	}
	if _, err := k.Derive("", 32); err == nil {
		t.Fatal("empty label")
	}
	if _, err := k.Derive("x", 0); err == nil {
		t.Fatal("zero length")
	}
	if _, err := k.Derive("x", 255*32+1); err == nil {
		t.Fatal("too long")
	}
	if contract.AuditKeyLabel != "tailvault/audit/v1" {
		t.Fatal("label")
	}
}

func TestRecoveryKitUnwrapRestoresMK(t *testing.T) {
	mk, _ := GenerateMK()
	kit, err := GenerateRecoveryKit()
	if err != nil {
		t.Fatal(err)
	}
	w, err := WrapRecovery(mk, kit.Recipient)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(w, mk) {
		t.Fatal("MK in clear")
	}
	for _, in := range []string{kit.Identity, kit.Text(), "  \n" + kit.Identity + "\n"} {
		got, err := UnwrapRecovery(w, in)
		if err != nil || !bytes.Equal(got, mk) {
			t.Fatalf("unwrap: %v", err)
		}
	}
	// restored MK actually opens old envelopes
	k := NewKeyring()
	_ = k.Unlock(mk)
	e, _ := k.Seal(testAAD, []byte("s"))
	rec, _ := UnwrapRecovery(w, kit.Text())
	k2 := NewKeyring()
	_ = k2.Unlock(rec)
	if pt, err := k2.Open(testAAD, e); err != nil || string(pt) != "s" {
		t.Fatal("recovered MK cannot open")
	}
}

func TestRecoveryWrongKitAndTamper(t *testing.T) {
	mk, _ := GenerateMK()
	kit, _ := GenerateRecoveryKit()
	other, _ := GenerateRecoveryKit()
	w, _ := WrapRecovery(mk, kit.Recipient)
	if _, err := UnwrapRecovery(w, other.Identity); err == nil {
		t.Fatal("wrong identity accepted")
	}
	bad := append([]byte(nil), w...)
	bad[len(bad)-3] ^= 1
	if _, err := UnwrapRecovery(bad, kit.Identity); err == nil {
		t.Fatal("tamper accepted")
	}
	if _, err := UnwrapRecovery(w, "garbage"); err == nil {
		t.Fatal("garbage kit")
	}
	if _, err := UnwrapRecovery(w, "AGE-SECRET-KEY-1NOTVALID"); err == nil {
		t.Fatal("invalid kit")
	}
	if _, err := WrapRecovery(mk[:5], kit.Recipient); err == nil {
		t.Fatal("short mk")
	}
	if _, err := WrapRecovery(mk, "age1bogus"); err == nil {
		t.Fatal("bad recipient")
	}
}

func TestRecoveryKitRendering(t *testing.T) {
	kit, _ := GenerateRecoveryKit()
	if !strings.Contains(kit.Text(), kit.Identity) || !strings.HasPrefix(kit.Identity, "AGE-SECRET-KEY-1") {
		t.Fatal("text")
	}
	q, err := kit.QR()
	if err != nil || strings.Count(q, "\n") < 10 {
		t.Fatalf("qr: %v", err)
	}
}

func TestZero(t *testing.T) {
	b := []byte{1, 2, 3}
	Zero(b)
	if !bytes.Equal(b, []byte{0, 0, 0}) {
		t.Fatal()
	}
	Zero(nil)
}

func TestConcurrentUse(t *testing.T) {
	k, mk := unlocked(t)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 100; j++ {
				e, err := k.Seal(testAAD, []byte("x"))
				if err == nil {
					if _, err = k.Open(testAAD, e); err != nil && contract.CodeOf(err) != contract.CodeSealed {
						t.Error(err)
					}
				}
				if j%25 == 0 {
					k.Lock()
					_ = k.Unlock(mk)
				}
			}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
}

// FuzzSealOpen is the "fuzz 10k cases" acceptance test: random plaintext/AAD
// round-trip, AAD mismatch and single-bit tamper detection.
func FuzzSealOpen(f *testing.F) {
	f.Add([]byte("pt"), []byte("aad"), uint16(0))
	f.Add([]byte{}, []byte{}, uint16(5))
	k, _ := unlocked(f)
	f.Fuzz(func(t *testing.T, pt, aad []byte, bit uint16) {
		e, err := k.Seal(aad, pt)
		if err != nil {
			t.Fatal(err)
		}
		got, err := k.Open(aad, e)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("roundtrip: %v", err)
		}
		if _, err := k.Open(append(append([]byte(nil), aad...), 0), e); err == nil {
			t.Fatal("aad mismatch accepted")
		}
		for _, field := range []*[]byte{&e.Ciphertext, &e.WrappedDEK, &e.Nonce} {
			c := append([]byte(nil), *field...)
			c[int(bit)%len(c)] ^= 1 << (bit % 8)
			orig := *field
			*field = c
			if _, err := k.Open(aad, e); err == nil {
				t.Fatal("tamper accepted")
			}
			*field = orig
		}
	})
}

// Test10kRandomCases runs 10,000 random cases deterministically in plain
// `go test` (the native fuzzer only runs seeds without -fuzz).
func Test10kRandomCases(t *testing.T) {
	k, _ := unlocked(t)
	for i := 0; i < 10000; i++ {
		var n [3]byte
		_, _ = rand.Read(n[:])
		pt := make([]byte, int(n[0])%300)
		aad := make([]byte, int(n[1])%64)
		_, _ = rand.Read(pt)
		_, _ = rand.Read(aad)
		e, err := k.Seal(aad, pt)
		if err != nil {
			t.Fatal(err)
		}
		got, err := k.Open(aad, e)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("case %d roundtrip: %v", i, err)
		}
		if _, err := k.Open(append(aad[:len(aad):len(aad)], 1), e); err == nil {
			t.Fatalf("case %d aad mismatch accepted", i)
		}
		c := append([]byte(nil), e.Ciphertext...)
		c[int(n[2])%len(c)] ^= 0x80
		e.Ciphertext = c
		if _, err := k.Open(aad, e); err == nil {
			t.Fatalf("case %d tamper accepted", i)
		}
	}
}

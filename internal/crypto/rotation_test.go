// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package crypto

import (
	"errors"
	"testing"
)

func TestCheckDeriverMatchesMKCheckValue(t *testing.T) {
	mk, _ := GenerateMK()
	other, _ := GenerateMK()
	want, _ := MKCheckValue(mk)
	r := NewKeyring()
	if err := r.Unlock(mk); err != nil {
		t.Fatal(err)
	}
	defer r.Lock()
	if err := CheckDeriver(r, want); err != nil {
		t.Fatalf("same key: %v", err)
	}
	wantOther, _ := MKCheckValue(other)
	if err := CheckDeriver(r, wantOther); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("other key: %v", err)
	}
	if err := CheckDeriver(NewKeyring(), want); err == nil {
		t.Fatal("sealed keyring passed the check")
	}
}

func TestRekeyAllFollowsOnlyMatchingKeyrings(t *testing.T) {
	oldMK, _ := GenerateMK()
	newMK, _ := GenerateMK()
	foreign, _ := GenerateMK()
	a, b, c, sealed := NewKeyring(), NewKeyring(), NewKeyring(), NewKeyring()
	_ = a.Unlock(oldMK)
	_ = b.Unlock(oldMK)
	_ = c.Unlock(foreign)
	oldID, foreignID := a.KeyID(), c.KeyID()
	env, err := a.Seal([]byte("aad"), []byte("pt"))
	if err != nil {
		t.Fatal(err)
	}
	if n := RekeyAll(oldID, newMK); n != 2 {
		t.Fatalf("re-keyed %d, want 2", n)
	}
	if a.KeyID() == oldID || a.KeyID() != b.KeyID() || c.KeyID() != foreignID || !sealed.Sealed() {
		t.Fatal("wrong keyrings re-keyed")
	}
	if _, err := a.Open([]byte("aad"), env); err == nil {
		t.Fatal("envelope sealed under the old MK opened after re-key")
	}
	e2, _ := a.Seal([]byte("aad"), []byte("pt2"))
	if pt, err := b.Open([]byte("aad"), e2); err != nil || string(pt) != "pt2" {
		t.Fatalf("re-keyed keyrings disagree: %v", err)
	}
	// Locking removes a keyring from the registry; a second call finds nothing.
	a.Lock()
	b.Lock()
	if n := RekeyAll(oldID, newMK); n != 0 {
		t.Fatalf("locked keyrings re-keyed: %d", n)
	}
	c.Lock()
}

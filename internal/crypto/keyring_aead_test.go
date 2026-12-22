// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package crypto

import (
	"bytes"
	"testing"
)

// CRYPTO-7: one AEAD per unlock, dropped at Lock.
func TestKeyringCachesAEADPerUnlock(t *testing.T) {
	k := NewKeyring()
	if k.mkAEAD != nil {
		t.Fatal("sealed keyring holds an AEAD")
	}
	mk, _ := GenerateMK()
	if err := k.Unlock(mk); err != nil {
		t.Fatal(err)
	}
	first := k.mkAEAD
	if first == nil {
		t.Fatal("Unlock did not build the AEAD")
	}
	e, err := k.Seal([]byte("aad"), []byte("pt"))
	if err != nil {
		t.Fatal(err)
	}
	if k.mkAEAD != first {
		t.Fatal("Seal rebuilt the AEAD")
	}
	if pt, err := k.Open([]byte("aad"), e); err != nil || !bytes.Equal(pt, []byte("pt")) {
		t.Fatalf("open: %v", err)
	}
	if k.mkAEAD != first {
		t.Fatal("Open rebuilt the AEAD")
	}
	k.Lock()
	if k.mkAEAD != nil || !k.Sealed() || k.MemoryLocked() {
		t.Fatal("Lock must drop the AEAD and the memory-lock flag")
	}
	if _, err := k.Seal(nil, []byte("x")); err == nil {
		t.Fatal("sealed keyring sealed data")
	}
	if err := k.Unlock(mk); err != nil {
		t.Fatal(err)
	}
	if pt, err := k.Open([]byte("aad"), e); err != nil || !bytes.Equal(pt, []byte("pt")) {
		t.Fatalf("envelope must open after re-unlock: %v", err)
	}
}

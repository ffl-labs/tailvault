// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Security-audit regression test (docs/security/findings-crypto-storage.md).
// STORE-3 is fixed (secure_delete=ON). It runs untagged.
package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// STORE-3: DeleteSecret is a plain row DELETE without secure_delete, and MK
// never rotates, so the deleted envelope (ciphertext + MK-wrapped DEK) stays
// in the database file and in every later VACUUM INTO backup source until
// SQLite happens to reuse the page. MK + file = deleted value.
func TestSecurityAudit_STORE3_DeletedSecretEnvelopeRemainsInDBFile(t *testing.T) {
	s, path := openTest(t)
	ctx := context.Background()
	ct := make([]byte, 64)
	_, _ = rand.Read(ct)
	dek := make([]byte, 60)
	_, _ = rand.Read(dek)
	t0 := time.Unix(1700000000, 0).UTC()
	env := contract.Envelope{Version: 1, KeyID: "k", WrappedDEK: dek, Nonce: make([]byte, 12), Ciphertext: ct}
	if err := s.CreateSecret(ctx, contract.Secret{ID: "sec_del", Path: "gone/soon", Kind: contract.SecretAPIKey, CreatedAt: t0},
		contract.SecretVersion{SecretID: "sec_del", Version: 1, Envelope: env, AADHash: []byte("h"), CreatedBy: "op", CreatedAt: t0,
			Status: contract.VersionActive}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSecret(ctx, "sec_del"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSecret(ctx, "sec_del"); err == nil {
		t.Fatal("setup: secret still visible")
	}
	if err := s.Close(); err != nil { // checkpoints WAL into the main file
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, ct) || bytes.Contains(raw, dek) {
		t.Fatalf("STORE-3: deleted secret's ciphertext/wrapped DEK still present in %s (no secure_delete, no MK rotation to crypto-shred)", path)
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package rotate_test

import (
	"context"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/rotate"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// Secrets in the trash are re-sealed by `rotate mk`: after the rotation the old
// key opens nothing the vault keeps, and a restore brings the secret back under
// the new key with its fingerprint recomputed.
func TestRotateMKReSealsTheTrash(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	now := v.clk.Now()

	sec := contract.Secret{ID: "sec_trash", Path: "apps/gone/KEY", Kind: contract.SecretAPIKey, Origin: contract.OriginOperator, CreatedBy: "op_1", CreatedAt: now}
	seal := func(sv contract.SecretVersion, val string) contract.SecretVersion {
		t.Helper()
		env, err := v.ring.Seal(contract.NewVersionAAD(sec, sv), []byte(val))
		if err != nil {
			t.Fatal(err)
		}
		fp, err := secretwrite.FingerprintWith(v.ring, sec.ID, sv.Version, []byte(val))
		if err != nil {
			t.Fatal(err)
		}
		sv.Envelope, sv.Fingerprint = env, fp
		return sv
	}
	v1 := seal(contract.SecretVersion{SecretID: sec.ID, Version: 1, CreatedBy: "op_1", CreatedAt: now, Status: contract.VersionActive, AADVersion: contract.SecretAADVersion2, AADHash: []byte("h")}, "trash-first")
	if err := v.st.CreateSecret(ctx, sec, v1); err != nil {
		t.Fatal(err)
	}
	v2 := seal(contract.SecretVersion{SecretID: sec.ID, Version: 2, CreatedBy: "op_1", CreatedAt: now.Add(1), Status: contract.VersionActive, AADVersion: contract.SecretAADVersion2, AADHash: []byte("h")}, "trash-second")
	if err := v.st.AddSecretVersion(ctx, v2); err != nil {
		t.Fatal(err)
	}
	if err := v.st.TrashSecret(ctx, sec.ID, contract.TrashInfo{At: now}); err != nil {
		t.Fatal(err)
	}
	oldKeyID := v1.Envelope.KeyID
	oldFP := v2.Fingerprint

	res, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk, Reason: "with trash"})
	if err != nil {
		t.Fatalf("rotate mk with a trashed secret: %v", err)
	}
	if res.Versions != 5 { // 3 live legacy versions + 2 trashed
		t.Fatalf("re-sealed %d versions, want 5", res.Versions)
	}

	// A fresh process, unsealed under the new key.
	ring, st, err := unsealVia(t, v.path, v.keyd, "")
	if err != nil {
		t.Fatal(err)
	}
	trashed, err := st.ListTrashedSecretVersions(ctx, sec.ID)
	if err != nil || len(trashed) != 2 {
		t.Fatalf("trashed versions: %d %v", len(trashed), err)
	}
	for _, tv := range trashed {
		if tv.Envelope.KeyID == oldKeyID {
			t.Fatalf("trashed version %d is still sealed under the old key", tv.Version)
		}
	}
	if trashed[1].Fingerprint == oldFP || trashed[1].Fingerprint == "" {
		t.Fatalf("the trashed fingerprint was not recomputed: %q", trashed[1].Fingerprint)
	}
	if err := st.RestoreTrashedSecret(ctx, sec.ID); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetSecret(ctx, sec.ID)
	vs, _ := st.ListSecretVersions(ctx, sec.ID)
	for i, want := range []string{"trash-first", "trash-second"} {
		pt, err := ring.Open(contract.VersionAAD(got, vs[i]), vs[i].Envelope)
		if err != nil || string(pt) != want {
			t.Fatalf("restored version %d after rotate mk: %q %v", vs[i].Version, pt, err)
		}
	}
	assertSecrets(t, st, ring) // the live secrets are rotated as before
}

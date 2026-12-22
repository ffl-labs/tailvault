// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package rotate_test

import (
	"context"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/rotate"
	"github.com/ffl-labs/tailvault/internal/secretmove"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// A moved secret is an ordinary secret afterwards: SEC-9 `rotate mk` opens each
// version under the AAD of its NEW path (the move re-sealed it) and re-seals it,
// and a later move works under the rotated master key.
func TestMovedSecretsSurviveRotateMK(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	now := v.clk.Now()

	// A v2 secret (path-bound AAD) with two versions, next to the legacy v1 ones.
	sec := contract.Secret{ID: "sec_v2", Path: "apps/old/KEY", Kind: contract.SecretAPIKey, Origin: contract.OriginOperator, CreatedBy: "op_1", CreatedAt: now}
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
	v1 := seal(contract.SecretVersion{SecretID: sec.ID, Version: 1, CreatedBy: "op_1", CreatedAt: now, Status: contract.VersionActive, AADVersion: contract.SecretAADVersion2, AADHash: []byte("h")}, "v2-first")
	if err := v.st.CreateSecret(ctx, sec, v1); err != nil {
		t.Fatal(err)
	}
	v2 := seal(contract.SecretVersion{SecretID: sec.ID, Version: 2, CreatedBy: "op_1", CreatedAt: now.Add(1), Status: contract.VersionActive, AADVersion: contract.SecretAADVersion2, AADHash: []byte("h")}, "v2-second")
	if err := v.st.AddSecretVersion(ctx, v2); err != nil {
		t.Fatal(err)
	}

	move := func(from, to string) {
		t.Helper()
		secs, err := v.st.ListSecrets(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		vers := map[string][]contract.SecretVersion{}
		for _, s := range secs {
			if vers[s.ID], err = v.st.ListSecretVersions(ctx, s.ID); err != nil {
				t.Fatal(err)
			}
		}
		pl := secretmove.Build(secretmove.Input{Moves: []secretmove.Move{{From: from, To: to}}, Secrets: secs, Versions: vers,
			Policy: minimalPolicy(t), Now: v.clk.Now()})
		if !pl.OK() {
			t.Fatalf("plan: %+v", pl.Problems)
		}
		if err := v.st.Tx(ctx, func(tx contract.Store) error {
			return secretmove.Apply(ctx, tx, v.ring, pl, secretmove.ApplyOptions{Now: v.clk.Now(), Grace: 7 * 24 * 3600e9, MovedBy: "op_1"})
		}); err != nil {
			t.Fatal(err)
		}
	}
	opens := func(ring contract.Keyring, st contract.Store, path string) {
		t.Helper()
		s, err := st.GetSecretByPath(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		vs, err := st.ListSecretVersions(ctx, s.ID)
		if err != nil || len(vs) != 2 {
			t.Fatalf("versions %d %v", len(vs), err)
		}
		for i, want := range []string{"v2-first", "v2-second"} {
			pt, err := ring.Open(contract.VersionAAD(s, vs[i]), vs[i].Envelope)
			if err != nil || string(pt) != want {
				t.Fatalf("%s v%d: %q %v", path, vs[i].Version, pt, err)
			}
		}
	}

	move("apps/old/KEY", "shared/apps/KEY")
	opens(v.ring, v.st, "shared/apps/KEY")
	if _, err := v.st.GetSecretAlias(ctx, "apps/old/KEY"); err != nil {
		t.Fatalf("alias: %v", err)
	}

	res, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk, Reason: "after move"})
	if err != nil {
		t.Fatalf("rotate mk after a move: %v", err)
	}
	if res.Versions != 5 { // 3 legacy + 2 moved
		t.Fatalf("re-sealed %d versions, want 5", res.Versions)
	}
	// A fresh process: unseal through keyd, open the moved secret under its new path.
	ring, st, err := unsealVia(t, v.path, v.keyd, "")
	if err != nil {
		t.Fatal(err)
	}
	opens(ring, st, "shared/apps/KEY")
	assertSecrets(t, st, ring) // the legacy secrets are untouched
	if a, err := st.GetSecretAlias(ctx, "apps/old/KEY"); err != nil || a.SecretID != "sec_v2" {
		t.Fatalf("alias after rotate mk: %+v %v", a, err)
	}

	// And a move under the rotated key works the same way.
	move2 := func() {
		secs, _ := st.ListSecrets(ctx, "")
		vers := map[string][]contract.SecretVersion{}
		for _, s := range secs {
			vers[s.ID], _ = st.ListSecretVersions(ctx, s.ID)
		}
		pl := secretmove.Build(secretmove.Input{Moves: []secretmove.Move{{From: "shared/apps/KEY", To: "shared/apps2/KEY"}}, Secrets: secs, Versions: vers,
			Policy: minimalPolicy(t), Now: v.clk.Now()})
		if !pl.OK() {
			t.Fatalf("plan: %+v", pl.Problems)
		}
		if err := st.Tx(ctx, func(tx contract.Store) error {
			return secretmove.Apply(ctx, tx, ring, pl, secretmove.ApplyOptions{Now: v.clk.Now(), Grace: 3600e9})
		}); err != nil {
			t.Fatal(err)
		}
	}
	move2()
	opens(ring, st, "shared/apps2/KEY")
}

func minimalPolicy(t *testing.T) contract.Policy {
	t.Helper()
	c, errs := policy.CompileDoc([]byte("version: 1\nprofiles:\n  p:\n    tailnet: { tags: [tag:t] }\n    enrollment: approve\n    services: {}\n"))
	if len(errs) > 0 {
		t.Fatalf("fixture policy: %v", errs)
	}
	return c.Source()
}

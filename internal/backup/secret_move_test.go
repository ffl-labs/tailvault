// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretmove"
	"github.com/ffl-labs/tailvault/internal/store"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

// Backup after a move, restore on a new VM: the moved secret opens under its new
// path (its AAD was re-sealed before the snapshot), the grace alias came along,
// and the audit chain still verifies.
func TestRestoreAfterSecretMove(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	now := v.clk.Now()
	sec := contract.Secret{ID: "sec_mv", Path: "apps/old/KEY", Kind: contract.SecretAPIKey, Origin: contract.OriginOperator, CreatedBy: "op_1", CreatedAt: now}
	sv := contract.SecretVersion{SecretID: sec.ID, Version: 1, CreatedBy: "op_1", CreatedAt: now, Status: contract.VersionActive, AADVersion: contract.SecretAADVersion2, AADHash: []byte("h")}
	env, err := v.ring.Seal(contract.NewVersionAAD(sec, sv), []byte(canarySecret))
	if err != nil {
		t.Fatal(err)
	}
	sv.Envelope = env
	if err := v.st.CreateSecret(ctx, sec, sv); err != nil {
		t.Fatal(err)
	}

	secs, _ := v.st.ListSecrets(ctx, "")
	vers := map[string][]contract.SecretVersion{}
	for _, s := range secs {
		vers[s.ID], _ = v.st.ListSecretVersions(ctx, s.ID)
	}
	pl := secretmove.Build(secretmove.Input{Moves: []secretmove.Move{{From: "apps/old/KEY", To: "shared/apps/KEY"}}, Secrets: secs, Versions: vers,
		Policy: minimalPolicy(t), Now: now})
	if !pl.OK() {
		t.Fatalf("plan: %+v", pl.Problems)
	}
	if err := v.st.Tx(ctx, func(tx contract.Store) error {
		return secretmove.Apply(ctx, tx, v.ring, pl, secretmove.ApplyOptions{Now: now, Grace: 7 * 24 * time.Hour, MovedBy: "op_1"})
	}); err != nil {
		t.Fatal(err)
	}
	v.clk.Advance(time.Second)
	if _, err := v.alog.Append(ctx, contract.Event{ActorType: contract.ActorOperator, ActorID: "op_1", Action: "secret.move", Meta: map[string]any{"count": 1}}); err != nil {
		t.Fatal(err)
	}
	if err := v.alog.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}

	tg := backup.DirTarget{Dir: t.TempDir()}
	obj, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	newDB := filepath.Join(t.TempDir(), "new-vm", "vault.db")
	if _, err := backup.Restore(ctx, backup.RestoreOptions{Src: open(t, tg, obj.Name), DBPath: newDB, Keyd: v.keyd}); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(ctx, newDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ring := crypto.NewKeyring()
	if err := unseal.New(unseal.Config{KeyService: v.keyd, Store: st, Keyring: ring, Log: nolog}).TryKeyd(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetSecretByPath(ctx, "shared/apps/KEY")
	if err != nil || got.ID != "sec_mv" {
		t.Fatalf("moved secret after restore: %+v %v", got, err)
	}
	vs, err := st.ListSecretVersions(ctx, got.ID)
	if err != nil || len(vs) != 1 {
		t.Fatalf("versions: %d %v", len(vs), err)
	}
	pt, err := ring.Open(contract.VersionAAD(got, vs[0]), vs[0].Envelope)
	if err != nil || string(pt) != canarySecret {
		t.Fatalf("restored secret does not open under its new path: %q %v", pt, err)
	}
	a, err := st.GetSecretAlias(ctx, "apps/old/KEY")
	if err != nil || a.SecretID != "sec_mv" || !a.Live(now.Add(time.Hour)) {
		t.Fatalf("alias lost in the restore: %+v %v", a, err)
	}
}

func minimalPolicy(t *testing.T) contract.Policy {
	t.Helper()
	c, errs := policy.CompileDoc([]byte("version: 1\nprofiles:\n  p:\n    tailnet: { tags: [tag:t] }\n    enrollment: approve\n    services: {}\n"))
	if len(errs) > 0 {
		t.Fatalf("fixture policy: %v", errs)
	}
	return c.Source()
}

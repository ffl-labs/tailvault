// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Security-audit regression test (docs/security/findings-crypto-storage.md).
// CRYPTO-5 is fixed: kit regeneration now rotates the MK. The test runs
// untagged. CRYPTO-1 lives in crypto1_test.go.
package backup_test

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/crypto"
)

// CRYPTO-5: regenerating the kit keeps the same MK and `rotate mk` does not
// exist, so a leaked old kit plus ANY older snapshot (30-day retention)
// yields the current MK, which decrypts snapshots taken after the
// regeneration and every live envelope.
func TestSecurityAudit_CRYPTO5_LeakedKitSurvivesRegeneration(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	tg := backup.DirTarget{Dir: t.TempDir()}
	oldObj, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	leaked := v.kit.Identity
	v.clk.Advance(time.Hour)
	if _, err := backup.RegenerateKit(ctx, v.st, v.keyd, ""); err != nil {
		t.Fatal(err)
	}
	v.clk.Advance(time.Hour)
	newObj, err := v.backuper(t, tg).Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Attacker: old snapshot header + leaked kit -> MK.
	hOld, _, err := backup.ReadHeader(open(t, tg, oldObj.Name))
	if err != nil {
		t.Fatal(err)
	}
	mk, err := crypto.UnwrapRecovery(hOld.MKWrappedRecovery, leaked)
	if err != nil {
		t.Fatal(err)
	}
	ring := crypto.NewKeyring()
	_ = ring.Unlock(mk)

	// ...which decrypts the post-regeneration snapshot.
	src := open(t, tg, newObj.Name)
	hNew, raw, err := backup.ReadHeader(src)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := backup.DecryptBody(&out, src, raw, hNew, ring); err == nil && out.Len() > 0 {
		t.Fatalf("CRYPTO-5: kit leaked before regeneration still decrypts a snapshot taken after it (%d plaintext bytes); "+
			"MK never changes (rotate mk unimplemented)", out.Len())
	}
	_, _ = io.Copy(io.Discard, src)
}

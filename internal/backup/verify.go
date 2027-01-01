// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/store"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

// VerifyResult counts what a successful VerifyBackup checked.
type VerifyResult struct {
	SnapshotTime string `json:"snapshot_time"`
	Paths        int    `json:"paths"`
	// Trashed counts the secrets waiting in the trash; their versions are
	// included in Versions.
	Trashed     int   `json:"trashed"`
	Versions    int   `json:"versions"`
	AuditEvents int64 `json:"audit_events"`
	Checkpoints int   `json:"checkpoints"`
}

// VerifyBackup proves a snapshot is restorable using only the recovery kit,
// entirely in memory: nothing is written to disk and keyd is not contacted.
// It authenticates and decrypts the snapshot, loads the database image from
// memory, runs SQLite integrity_check, checks the stored MK copies and mk
// proof, verifies the whole audit chain (signatures and checkpoints) and
// opens every stored secret version with its AAD. The first failure is
// returned; plaintext secret values are discarded, never printed.
func VerifyBackup(ctx context.Context, src io.Reader, kit string) (*VerifyResult, error) {
	if kit == "" {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "verify needs a recovery kit")
	}
	hdr, raw, err := ReadHeader(src)
	if err != nil {
		return nil, err
	}
	mk, _, _, err := recoverMK(ctx, hdr, RestoreOptions{Kit: kit})
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(mk)
	ring := crypto.NewKeyring()
	if err := ring.Unlock(mk); err != nil {
		return nil, err
	}
	defer ring.Lock()

	var img bytes.Buffer
	if err := DecryptBody(&img, src, raw, hdr, ring); err != nil {
		return nil, fmt.Errorf("decrypt snapshot: %w", err)
	}
	st, err := store.OpenMemory(ctx, img.Bytes())
	if err != nil {
		return nil, err
	}
	defer st.Close()
	if err := st.IntegrityCheck(ctx); err != nil {
		return nil, err
	}
	for key, want := range map[string][]byte{SysMKWrappedKeyd: hdr.MKWrappedKeyd, SysMKWrappedRecovery: hdr.MKWrappedRecovery} {
		got, gerr := st.GetSystem(ctx, key)
		if gerr != nil || !bytes.Equal(got, want) {
			return nil, fmt.Errorf("%s in the database does not match the snapshot header", key)
		}
	}
	if err := unseal.VerifyMK(ctx, st, mk, nil); err != nil {
		return nil, err
	}
	if err := audit.New(st, ring, nil, nil).Verify(ctx, 0, 0); err != nil {
		return nil, fmt.Errorf("audit chain verification failed: %w", err)
	}
	res := &VerifyResult{SnapshotTime: hdr.CreatedAt.UTC().Format("2006-01-02T15:04:05Z")}
	if head, err := st.LastAuditEvent(ctx); err == nil {
		res.AuditEvents = head.Seq
	} else if !errors.Is(err, contract.ErrNotFound) {
		return nil, err
	}
	if cps, err := st.ListCheckpoints(ctx, 0, 0); err == nil {
		res.Checkpoints = len(cps)
	}
	secs, err := st.ListSecrets(ctx, "")
	if err != nil {
		return nil, err
	}
	res.Paths = len(secs)
	for _, sec := range secs {
		vs, err := st.ListSecretVersions(ctx, sec.ID)
		if err != nil {
			return nil, err
		}
		if err := openAll(ring, sec, vs, res); err != nil {
			return nil, err
		}
	}
	// Trashed secrets are restorable, so a snapshot whose trash does not open
	// is not a good backup.
	trashed, err := st.ListTrashedSecrets(ctx)
	if err != nil {
		return nil, err
	}
	res.Trashed = len(trashed)
	for _, t := range trashed {
		vs, err := st.ListTrashedSecretVersions(ctx, t.ID)
		if err != nil {
			return nil, err
		}
		if err := openAll(ring, t.Secret, vs, res); err != nil {
			return nil, fmt.Errorf("trashed %w", err)
		}
	}
	return res, nil
}

// openAll opens every version vs of sec with its AAD and counts it in res.
func openAll(ring *crypto.Keyring, sec contract.Secret, vs []contract.SecretVersion, res *VerifyResult) error {
	for _, v := range vs {
		pt, err := ring.Open(contract.VersionAAD(sec, v), v.Envelope)
		if err != nil {
			return fmt.Errorf("secret %s version %d does not decrypt", sec.ID, v.Version)
		}
		crypto.Zero(pt)
		res.Versions++
	}
	return nil
}

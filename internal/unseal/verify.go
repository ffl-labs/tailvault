// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package unseal

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
)

// SysMKCheck is the system-table key holding the master-key check value
// (crypto.MKCheckValue). It lets every path that loads an MK prove the
// candidate is this vault's key before it is used (CRYPTO-1).
const SysMKCheck = "mk_check"

// ReasonKeyMismatch is the seal reason shown when a candidate MK fails the
// key check.
const ReasonKeyMismatch = "unwrapped key does not match this vault"

// ErrKeyMismatch wraps crypto.ErrKeyMismatch for callers of VerifyMK.
var ErrKeyMismatch = crypto.ErrKeyMismatch

// maxBackfillOpens bounds how many envelopes a backfill tries to open.
const maxBackfillOpens = 32

// BackfillStore is the extra store surface VerifyMK needs to prove a
// candidate MK against existing data when mk_check is absent.
type BackfillStore interface {
	ListSecrets(ctx context.Context, pathPrefix string) ([]contract.Secret, error)
	ListSecretVersions(ctx context.Context, secretID string) ([]contract.SecretVersion, error)
	LatestCheckpoint(ctx context.Context) (contract.Checkpoint, error)
}

// TrashBackfillStore is the optional trash side of BackfillStore: envelopes of
// trashed secrets count as data the key can be proven against.
type TrashBackfillStore interface {
	ListTrashedSecrets(ctx context.Context) ([]contract.TrashedSecret, error)
	ListTrashedSecretVersions(ctx context.Context, id string) ([]contract.SecretVersion, error)
}

// VerifyMK is the single gate every MK-loading path calls BEFORE
// Keyring.Unlock (unseal via keyd, break-glass, backup, restore, kit
// regeneration). It returns nil only when mk is this vault's key.
//
//   - mk_check present: constant-time compare (crypto.Keyring.Check).
//   - mk_check absent (vault created before CRYPTO-1): accept mk only if it
//     opens an existing envelope whose KeyID equals mk's KeyID, or verifies the
//     latest audit checkpoint signature; then store mk_check. A vault with no
//     envelopes and no checkpoints has nothing to prove against: mk_check is
//     stored from the candidate and a warning logged.
//
// A candidate that fails is never backfilled. On mismatch the error is
// crypto.ErrKeyMismatch; the caller must zero mk and stay sealed.
func VerifyMK(ctx context.Context, st SystemStore, mk []byte, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	want, err := st.GetSystem(ctx, SysMKCheck)
	if err != nil && !errors.Is(err, contract.ErrNotFound) {
		return fmt.Errorf("unseal: read %s: %w", SysMKCheck, err)
	}
	if err == nil && len(want) > 0 {
		var ring crypto.Keyring // stateless use: Check never loads mk
		return ring.Check(mk, want)
	}
	// Backfill path.
	bs, ok := st.(BackfillStore)
	if !ok {
		return errors.New("unseal: vault has no mk_check and the store cannot verify the key against existing data")
	}
	proof, err := proveAgainstData(ctx, bs, mk)
	if err != nil {
		return err
	}
	if proof == proofNone {
		log.Warn("vault has no envelopes or audit checkpoints; storing mk_check from the unwrapped key without independent proof")
	}
	check, err := crypto.MKCheckValue(mk)
	if err != nil {
		return err
	}
	if err := st.PutSystem(ctx, SysMKCheck, check); err != nil {
		return fmt.Errorf("unseal: store %s: %w", SysMKCheck, err)
	}
	log.Info("mk_check backfilled", "proof", proof.String())
	return nil
}

type proofKind int

const (
	proofNone proofKind = iota
	proofEnvelope
	proofCheckpoint
)

func (p proofKind) String() string {
	return [...]string{"none", "envelope", "audit-checkpoint"}[p]
}

func proveAgainstData(ctx context.Context, bs BackfillStore, mk []byte) (proofKind, error) {
	ring := crypto.NewKeyring()
	if err := ring.Unlock(mk); err != nil {
		return 0, ErrKeyMismatch
	}
	defer ring.Lock()

	sawEnvelope, tries := false, 0
	secrets, err := bs.ListSecrets(ctx, "")
	if err != nil {
		return 0, fmt.Errorf("unseal: list secrets: %w", err)
	}
	type source struct {
		sec      contract.Secret
		versions func() ([]contract.SecretVersion, error)
	}
	var sources []source
	for _, s := range secrets {
		sources = append(sources, source{s, func() ([]contract.SecretVersion, error) { return bs.ListSecretVersions(ctx, s.ID) }})
	}
	// Envelopes in the trash prove the key as well as live ones: a vault whose
	// secrets were all deleted still has its values sealed under the key.
	if ts, ok := bs.(TrashBackfillStore); ok {
		trashed, err := ts.ListTrashedSecrets(ctx)
		if err != nil {
			return 0, fmt.Errorf("unseal: list trash: %w", err)
		}
		for _, t := range trashed {
			sources = append(sources, source{t.Secret, func() ([]contract.SecretVersion, error) { return ts.ListTrashedSecretVersions(ctx, t.ID) }})
		}
	}
scan:
	for _, src := range sources {
		vs, err := src.versions()
		if err != nil {
			return 0, fmt.Errorf("unseal: list versions: %w", err)
		}
		for _, v := range vs {
			sawEnvelope = true
			if v.Envelope.KeyID != ring.KeyID() {
				continue
			}
			aad := contract.VersionAAD(src.sec, v)
			if pt, err := ring.Open(aad, v.Envelope); err == nil {
				crypto.Zero(pt)
				return proofEnvelope, nil
			}
			if tries++; tries >= maxBackfillOpens {
				break scan
			}
		}
	}

	cp, cerr := bs.LatestCheckpoint(ctx)
	switch {
	case cerr == nil:
		seed, err := ring.Derive(contract.AuditKeyLabel, ed25519.SeedSize)
		if err != nil {
			return 0, err
		}
		defer crypto.Zero(seed)
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if audit.VerifyCheckpointSignature(pub, cp) {
			return proofCheckpoint, nil
		}
		return 0, ErrKeyMismatch
	case errors.Is(cerr, contract.ErrNotFound):
		if sawEnvelope {
			return 0, ErrKeyMismatch
		}
		return proofNone, nil
	default:
		return 0, fmt.Errorf("unseal: latest checkpoint: %w", cerr)
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite" // integrity_check on the restored file

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/store"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

// RestoreOptions drives Restore. At least one of Keyd and Kit must be set.
type RestoreOptions struct {
	Src    io.Reader // the encrypted snapshot
	DBPath string    // destination; must not exist
	// Keyd unwraps mk_wrapped_keyd (restore onto a VM that can reach the
	// original keyd). Kit is the recovery kit text (full kit or bare
	// AGE-SECRET-KEY) for the keyd-destroyed path. When both are set keyd is
	// tried first and the kit is the fallback.
	Keyd contract.KeyService
	Kit  string
	// RewrapKeyd, if set, wraps the recovered MK under this (new) keyd and
	// stores the result as mk_wrapped_keyd in the restored database, so the
	// restored vault auto-unseals against the replacement keyd.
	RewrapKeyd contract.KeyService
	// AcceptRollback allows restoring a snapshot that is behind (or
	// diverges from) keyd's witnessed audit head. Without it such a restore
	// is refused with a *RollbackError.
	AcceptRollback bool
	// CurrentDB optionally names the live database being replaced (opened
	// read-only) so the rollback report lists exactly which agents and
	// approvals change.
	CurrentDB string
}

// RestoreResult reports what was recovered.
type RestoreResult struct {
	SnapshotTime  string `json:"snapshot_time"`
	UnsealedVia   string `json:"unsealed_via"` // keyd | recovery-kit
	AuditEvents   int64  `json:"audit_events"`
	Checkpoints   int    `json:"checkpoints"`
	AuditVerified bool   `json:"audit_verified"`
	Rewrapped     bool   `json:"rewrapped_keyd"`
	// Rollback is set when the snapshot was behind the witnessed head and
	// --accept-rollback let it through.
	Rollback *RollbackReport `json:"rollback,omitempty"`
	Warnings []string        `json:"warnings,omitempty"`
}

// Restore decrypts a snapshot into a new database file at opts.DBPath. The
// file is only published (hard-linked into place, never overwriting) after
// the whole snapshot authenticated, SQLite integrity_check passed, the stored
// MK copies match the header and the audit chain verified end to end
// (signatures included, which needs MK — hence an audit failure after a
// successful decrypt means real tampering or corruption, and nothing is
// written).
func Restore(ctx context.Context, o RestoreOptions) (*RestoreResult, error) {
	if o.Src == nil || o.DBPath == "" {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "restore needs a source and --db")
	}
	if o.Keyd == nil && o.Kit == "" {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "restore needs keyd or a recovery kit")
	}
	if _, err := os.Lstat(o.DBPath); err == nil {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "destination "+o.DBPath+" already exists; refusing to overwrite")
	}
	dir := filepath.Dir(o.DBPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}

	hdr, raw, err := ReadHeader(o.Src)
	if err != nil {
		return nil, err
	}
	mk, via, warns, err := recoverMK(ctx, hdr, o)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(mk)
	ring := crypto.NewKeyring()
	if err := ring.Unlock(mk); err != nil {
		return nil, err
	}
	defer ring.Lock()

	tmp := o.DBPath + ".restore-tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("restore: temp file: %w", err)
	}
	cleanup := func() {
		for _, s := range []string{"", "-wal", "-shm", "-journal"} {
			os.Remove(tmp + s)
		}
	}
	defer cleanup()
	derr := DecryptBody(f, o.Src, raw, hdr, ring)
	if cerr := f.Close(); derr == nil {
		derr = cerr
	}
	if derr != nil {
		return nil, derr
	}
	if err := integrityCheck(ctx, tmp); err != nil {
		return nil, err
	}

	st, err := store.Open(ctx, tmp)
	if err != nil {
		return nil, fmt.Errorf("restore: open restored database: %w", err)
	}
	res := &RestoreResult{SnapshotTime: hdr.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"), UnsealedVia: via, Warnings: warns}
	closed := false
	defer func() {
		if !closed {
			st.Close()
		}
	}()
	for key, want := range map[string][]byte{SysMKWrappedKeyd: hdr.MKWrappedKeyd, SysMKWrappedRecovery: hdr.MKWrappedRecovery} {
		got, gerr := st.GetSystem(ctx, key)
		if gerr != nil || !bytes.Equal(got, want) {
			return nil, fmt.Errorf("restore: %s in the database does not match the snapshot header", key)
		}
	}
	// CRYPTO-1: the recovered MK must be this vault's key (mk_check, or proof
	// against existing envelopes/checkpoints for a pre-mk_check snapshot)
	// before audit verification or any rewrap uses it. The body key is derived
	// from MK, so a wrong MK normally already failed to decrypt above.
	if err := unseal.VerifyMK(ctx, st, mk, nil); err != nil {
		return nil, fmt.Errorf("restore: %w", err)
	}
	if err := audit.New(st, ring, nil, nil).Verify(ctx, 0, 0); err != nil {
		return nil, fmt.Errorf("restore: audit chain verification failed: %w", err)
	}
	res.AuditVerified = true
	var rebase *contract.RebaseRecord
	if o.Keyd != nil {
		wl := audit.New(st, ring, o.Keyd, nil)
		rep, ws, err := checkFreshness(ctx, st, wl, o)
		if err != nil {
			return nil, err
		}
		res.Rollback = rep
		res.Warnings = append(res.Warnings, ws...)
		if rep != nil {
			// An accepted rollback needs a defined re-baseline: keyd moves
			// its witnessed head to this snapshot's head on a record signed
			// by the audit key, so the restored vault can keep witnessing
			// and `audit verify` does not alarm on a sanctioned change.
			if rebase, err = wl.BuildRebase(ctx); err != nil {
				return nil, fmt.Errorf("restore: cannot prepare the keyd re-baseline for the accepted rollback: %w", err)
			}
		}
	} else {
		res.Warnings = append(res.Warnings, "no keyd given: snapshot freshness was NOT compared with the witnessed audit head; an older snapshot would restore silently (pass --keyd)")
	}
	if head, err := st.LastAuditEvent(ctx); err == nil {
		res.AuditEvents = head.Seq
	}
	if cps, err := st.ListCheckpoints(ctx, 0, 0); err == nil {
		res.Checkpoints = len(cps)
	}
	if o.RewrapKeyd != nil {
		w, err := o.RewrapKeyd.Wrap(ctx, mk)
		if err != nil {
			return nil, fmt.Errorf("restore: rewrap under new keyd: %w", err)
		}
		if err := st.PutSystem(ctx, SysMKWrappedKeyd, w); err != nil {
			return nil, err
		}
		res.Rewrapped = true
	} else if via == "recovery-kit" {
		res.Warnings = append(res.Warnings, "restored via recovery kit without --rewrap-keyd: mk_wrapped_keyd still points at the old keyd; the server will stay sealed until keyd is replaced and the key re-wrapped, or unsealed with the kit")
	}
	closed = true
	if err := st.Close(); err != nil {
		return nil, err
	}
	// Publish without overwriting.
	if err := os.Link(tmp, o.DBPath); err != nil {
		return nil, fmt.Errorf("restore: publish: %w", err)
	}
	if rebase != nil {
		if err := o.Keyd.RebaseCheckpoint(ctx, *rebase); err != nil {
			// Leave nothing behind that the witness would flag as a fork.
			_ = os.Remove(o.DBPath)
			return nil, fmt.Errorf("restore: keyd refused the re-baseline for the accepted rollback (run restore on the vault node that keyd pins): %w", err)
		}
		res.Warnings = append(res.Warnings, fmt.Sprintf("keyd witnessed head re-baselined from seq %d to seq %d", rebase.PrevSeq, rebase.Seq))
	}
	return res, nil
}

func recoverMK(ctx context.Context, hdr Header, o RestoreOptions) (mk []byte, via string, warns []string, err error) {
	if o.Keyd != nil && len(hdr.MKWrappedKeyd) > 0 {
		mk, kerr := o.Keyd.Unwrap(ctx, hdr.MKWrappedKeyd)
		if kerr == nil {
			return mk, "keyd", nil, nil
		}
		if o.Kit == "" {
			return nil, "", nil, kerr
		}
		warns = append(warns, "keyd unwrap failed ("+string(contract.CodeOf(kerr))+"); fell back to the recovery kit")
	}
	if o.Kit != "" {
		mk, rerr := crypto.UnwrapRecovery(hdr.MKWrappedRecovery, o.Kit)
		if rerr != nil {
			// Never echo the underlying error: it could carry kit material.
			return nil, "", nil, contract.NewProblem(contract.CodeInvalidRequest, "recovery kit rejected")
		}
		return mk, "recovery-kit", warns, nil
	}
	return nil, "", nil, errors.New("restore: snapshot has no keyd-wrapped key")
}

func integrityCheck(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro&_pragma=query_only(1)")
	if err != nil {
		return err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return fmt.Errorf("restore: integrity_check: %w", err)
	}
	defer rows.Close()
	var msgs []string
	for rows.Next() {
		var m string
		if err := rows.Scan(&m); err != nil {
			return err
		}
		msgs = append(msgs, m)
	}
	if len(msgs) != 1 || msgs[0] != "ok" {
		return fmt.Errorf("restore: integrity_check failed: %s", strings.Join(msgs, "; "))
	}
	return nil
}

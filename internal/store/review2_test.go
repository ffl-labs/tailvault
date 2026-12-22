// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Times outside the int64-nanosecond range must be rejected with
// invalid_request by every write path and never stored.
func TestOutOfRangeTimesRejected(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	populate(t, s)
	before := counts(t, s.r)
	for name, bad := range map[string]time.Time{
		"year3000": time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC),
		"year1600": time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC),
	} {
		b := bad
		bp := &b
		ver := contract.SecretVersion{Version: 1, Envelope: contract.Envelope{Version: 1}}
		calls := map[string]func() error{
			"CreateOperator": func() error {
				return s.CreateOperator(ctx, contract.Operator{ID: "x", TailscaleLogin: "x", CreatedAt: b})
			},
			"CreatePasskey": func() error {
				return s.CreatePasskey(ctx, contract.Passkey{ID: "x", OperatorID: "op_1", CredentialID: []byte{9}, LastUsedAt: bp})
			},
			"UpdatePasskeyUse": func() error { return s.UpdatePasskeyUse(ctx, "pk_1", 1, b) },
			"CreateAgent":      func() error { return s.CreateAgent(ctx, contract.Agent{ID: "x", Fingerprint: "x", ExpiresAt: bp}) },
			"TouchAgent":       func() error { return s.TouchAgent(ctx, "agt_1", b) },
			"CreateSession":    func() error { return s.CreateSession(ctx, contract.Session{IDHash: []byte{42}, ExpiresAt: b}) },
			"CreateSessionStepUp": func() error {
				return s.CreateSession(ctx, contract.Session{IDHash: []byte{43}, ExpiresAt: t0, StepUpAt: bp})
			},
			"DeleteExpiredSessions": func() error { _, err := s.DeleteExpiredSessions(ctx, b); return err },
			"CreateSecret": func() error {
				return s.CreateSecret(ctx, contract.Secret{ID: "x", Path: "x", CreatedAt: b}, ver)
			},
			"AddSecretVersion": func() error {
				return s.AddSecretVersion(ctx, contract.SecretVersion{SecretID: "sec_1", Version: 2, CreatedAt: b})
			},
			"PruneSecretVersions": func() error { _, err := s.PruneSecretVersions(ctx, b); return err },
			"UpsertService":       func() error { return s.UpsertService(ctx, contract.ServiceRecord{ID: "x", Name: "x", CreatedAt: b}) },
			"InsertPolicyDoc":     func() error { return s.InsertPolicyDoc(ctx, contract.PolicyDoc{Version: 9, SHA256: "x", AppliedAt: b}) },
			"CreateApproval": func() error {
				return s.CreateApproval(ctx, contract.Approval{ID: "x", ExpiresAt: b})
			},
			"UpdateApproval": func() error {
				return s.UpdateApproval(ctx, contract.Approval{ID: "apr_1", DecidedAt: bp})
			},
			"CreateLease": func() error { return s.CreateLease(ctx, contract.Lease{ID: "x", ExpiresAt: b}) },
			"UpdateLease": func() error { return s.UpdateLease(ctx, contract.Lease{ID: "lse_1", RevokedAt: bp}) },
			"ListLeases":  func() error { _, err := s.ListLeases(ctx, contract.LeaseFilter{ExpiringBefore: b}); return err },
			"AppendAuditEvent": func() error {
				return s.AppendAuditEvent(ctx, contract.Event{Seq: 3, TS: b})
			},
			"ListAuditEvents":  func() error { _, err := s.ListAuditEvents(ctx, contract.AuditFilter{Since: b}); return err },
			"InsertCheckpoint": func() error { return s.InsertCheckpoint(ctx, contract.Checkpoint{Seq: 3, CreatedAt: b}) },
		}
		for cn, fn := range calls {
			err := fn()
			var p *contract.Problem
			if !errors.As(err, &p) || p.Code != contract.CodeInvalidRequest {
				t.Errorf("%s/%s: want invalid_request, got %v", name, cn, err)
			}
		}
	}
	after := counts(t, s.r)
	for tb, n := range before {
		if after[tb] != n {
			t.Errorf("table %s changed %d -> %d despite rejected writes", tb, n, after[tb])
		}
	}
	// Boundary values and zero still work.
	if err := s.CreateSession(ctx, contract.Session{IDHash: []byte{50}, ExpiresAt: time.Date(2262, 1, 1, 0, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatalf("2262 should be accepted: %v", err)
	}
}

// The temp file must exist 0600 before VACUUM writes, an existing temp file is
// never deleted or reused, and a target appearing mid-backup is not overwritten.
func TestBackupTempAndPublishSafety(t *testing.T) {
	ctx := context.Background()
	s, _ := openTest(t)
	populate(t, s)
	dir := t.TempDir()

	// Pre-existing temp file: refuse, leave it alone.
	bp := filepath.Join(dir, "a.db")
	if err := os.WriteFile(bp+".tmp", []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(ctx, bp); err == nil {
		t.Fatal("backup must fail when temp exists")
	}
	if b, err := os.ReadFile(bp + ".tmp"); err != nil || string(b) != "mine" {
		t.Fatalf("pre-existing temp was touched: %q %v", b, err)
	}
	if _, err := os.Stat(bp); !os.IsNotExist(err) {
		t.Fatal("target must not exist")
	}

	// Target appears between VACUUM and publish: not overwritten, tmp cleaned.
	bp2 := filepath.Join(dir, "b.db")
	beforePublish = func() {
		st, err := os.Stat(bp2 + ".tmp")
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("tmp mode while populated: %v %v", st, err)
		}
		_ = os.WriteFile(bp2, []byte("intruder"), 0o600)
	}
	defer func() { beforePublish = nil }()
	if err := s.Backup(ctx, bp2); err == nil {
		t.Fatal("backup must not overwrite a file that appeared mid-backup")
	}
	if b, _ := os.ReadFile(bp2); string(b) != "intruder" {
		t.Fatalf("target overwritten: %q", b)
	}
	if _, err := os.Stat(bp2 + ".tmp"); !os.IsNotExist(err) {
		t.Error("tmp left behind")
	}
}

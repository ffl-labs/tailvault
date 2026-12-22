// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package secretwrite_test

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

func unlockedRing(t *testing.T) *crypto.Keyring {
	t.Helper()
	ring := crypto.NewKeyring()
	mk, _ := crypto.GenerateMK()
	if err := ring.Unlock(mk); err != nil {
		t.Fatal(err)
	}
	return ring
}

// createAuto lets the agent create and rotate under agents/me/* with auto activation.
type createAuto struct{}

func (createAuto) DecideSecret(_ contract.Caller, a contract.SecretAction) contract.SecretDecision {
	switch a.Op {
	case contract.SecretOpCreate, contract.SecretOpRotate:
		return contract.SecretDecision{Effect: contract.EffectAllow, RuleID: "p/secrets/" + string(a.Op), Activate: contract.ActivateAuto}
	case contract.SecretOpUse:
		return contract.SecretDecision{Effect: contract.EffectAllow, RuleID: "p/secrets/use"}
	}
	return contract.SecretDecision{Effect: contract.EffectDeny, Code: contract.CodeNotGranted}
}

// useOperator releases operator secrets under ops/* (use.operator_paths).
type useOperator struct{}

func (useOperator) DecideSecret(_ contract.Caller, a contract.SecretAction) contract.SecretDecision {
	if a.Op == contract.SecretOpUseOperator {
		return contract.SecretDecision{Effect: contract.EffectAllow, RuleID: "p/secrets/use_operator"}
	}
	return contract.SecretDecision{Effect: contract.EffectDeny, Code: contract.CodeNotGranted}
}

// Migration: a version sealed before SEC-10 (AAD v1, no aad_version) still
// opens through contract.VersionAAD and is still released by `use` under
// operator_paths.
func TestAADv1EnvelopeStillOpensAfterV2(t *testing.T) {
	ctx := context.Background()
	ring := unlockedRing(t)
	now := fakes.FixedEpoch.Add(-time.Hour)
	sec := contract.Secret{ID: "sec_old", Path: "ops/legacy", Kind: contract.SecretAPIKey, CurrentVersion: 1, CreatedAt: now,
		Origin: contract.OriginOperator, CreatedBy: "opr_1"}
	aad := contract.SecretAAD(sec.ID, 1, sec.Kind, now) // exactly what the pre-SEC-10 code sealed with
	env, err := ring.Seal(aad, []byte("legacy-value"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(aad)
	ver := contract.SecretVersion{SecretID: sec.ID, Version: 1, Envelope: env, AADHash: sum[:], CreatedBy: "opr_1", CreatedAt: now, Status: contract.VersionActive}

	if got := contract.VersionAAD(sec, ver); string(got) != string(aad) {
		t.Fatal("legacy version must use the v1 AAD")
	}
	pt, err := ring.Open(contract.VersionAAD(sec, ver), env)
	if err != nil || string(pt) != "legacy-value" {
		t.Fatalf("v1 envelope no longer opens: %q %v", pt, err)
	}

	st := fakes.NewStore()
	if err := st.CreateSecret(ctx, sec, ver); err != nil {
		t.Fatal(err)
	}
	svc, err := secretwrite.New(secretwrite.Config{Store: st, Keyring: ring, Deriver: ring, Policy: useOperator{},
		Approvals: &fakes.Approvals{}, Audit: &fakes.AuditLog{}, Clock: fakes.NewClock(fakes.FixedEpoch)})
	if err != nil {
		t.Fatal(err)
	}
	agent := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1", Profile: "p", NodeID: "n1"}
	m, err := svc.Env(ctx, agent, contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "ops/legacy", Env: "T"}}})
	if err != nil || m.Env["T"] != "legacy-value" {
		t.Fatalf("legacy operator secret not released: %v %v", m, err)
	}
}

// STORE-4: every field the release decision reads is in the v2 AAD. Changing
// any of them (a DB edit, no master key) makes the envelope fail to open, and a
// v2 envelope cannot be opened as v1 or vice versa.
func TestAADv2BindsPathOriginAuthorAndProfile(t *testing.T) {
	ctx := context.Background()
	ring := unlockedRing(t)
	st := fakes.NewStore()
	svc, err := secretwrite.New(secretwrite.Config{Store: st, Keyring: ring, Deriver: ring, Policy: createAuto{},
		Approvals: &fakes.Approvals{}, Audit: &fakes.AuditLog{}, Clock: fakes.NewClock(fakes.FixedEpoch)})
	if err != nil {
		t.Fatal(err)
	}
	agent := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1", Profile: "p", NodeID: "n1"}
	if _, err := svc.Create(ctx, agent, contract.SecretWriteRequest{Path: "agents/me/k", Kind: contract.SecretAPIKey, Value: "agent-value", Reason: "r"}); err != nil {
		t.Fatal(err)
	}
	sec, err := st.GetSecretByPath(ctx, "agents/me/k")
	if err != nil {
		t.Fatal(err)
	}
	ver, err := st.GetSecretVersion(ctx, sec.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if ver.AADVersion != contract.SecretAADVersion2 || ver.WriterProfile != "p" || ver.CreatedBy != "agt_1" {
		t.Fatalf("version not recorded as v2 with writer profile: %+v", ver)
	}
	if pt, err := ring.Open(contract.VersionAAD(sec, ver), ver.Envelope); err != nil || string(pt) != "agent-value" {
		t.Fatalf("honest open: %q %v", pt, err)
	}
	mut := map[string]func(s *contract.Secret, v *contract.SecretVersion){
		"path":           func(s *contract.Secret, _ *contract.SecretVersion) { s.Path = "agents/me/other" },
		"origin":         func(s *contract.Secret, _ *contract.SecretVersion) { s.Origin = contract.OriginOperator },
		"created_by":     func(_ *contract.Secret, v *contract.SecretVersion) { v.CreatedBy = "agt_2" },
		"writer_profile": func(_ *contract.Secret, v *contract.SecretVersion) { v.WriterProfile = "q" },
		"downgrade":      func(_ *contract.Secret, v *contract.SecretVersion) { v.AADVersion = 1 },
	}
	for name, f := range mut {
		s2, v2 := sec, ver
		f(&s2, &v2)
		if pt, err := ring.Open(contract.VersionAAD(s2, v2), v2.Envelope); err == nil {
			t.Errorf("%s: tampered row opened (%q)", name, pt)
		}
	}
}

// STORE-1: the version is part of the fingerprint.
func TestFingerprintMixesVersion(t *testing.T) {
	ring := unlockedRing(t)
	svc, err := secretwrite.New(secretwrite.Config{Store: fakes.NewStore(), Keyring: ring, Deriver: ring, Policy: createAuto{},
		Approvals: &fakes.Approvals{}, Audit: &fakes.AuditLog{}, Clock: fakes.NewClock(fakes.FixedEpoch)})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := svc.FingerprintFor("sec_1", 1, []byte("same"))
	b, _ := svc.FingerprintFor("sec_1", 2, []byte("same"))
	c, _ := svc.FingerprintFor("sec_1", 1, []byte("same"))
	if a == b || a != c {
		t.Fatalf("fingerprints: v1=%s v2=%s v1again=%s", a, b, c)
	}
}

// STORE-4: the AADVersion>=2 gate in Env. A v1 row's author, origin and profile
// are not AAD-bound, so a DB writer who relabels a legacy operator version as
// agent-written (origin, created_by, writer_profile all set to the caller's,
// aad_version left at 1) must not get it released.
func TestEnvRefusesRelabelledV1RowEvenWithWriterProfile(t *testing.T) {
	ctx := context.Background()
	ring := unlockedRing(t)
	now := fakes.FixedEpoch.Add(-time.Hour)
	aad := contract.SecretAAD("sec_op", 1, contract.SecretAPIKey, now)
	env, err := ring.Seal(aad, []byte("operator-value"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(aad)
	st := fakes.NewStore()
	if err := st.CreateSecret(ctx, contract.Secret{ID: "sec_op", Path: "agents/me/stolen", Kind: contract.SecretAPIKey, CurrentVersion: 1,
		CreatedAt: now, Origin: contract.OriginAgent, CreatedBy: "agt_1"},
		contract.SecretVersion{SecretID: "sec_op", Version: 1, Envelope: env, AADHash: sum[:], CreatedBy: "agt_1", WriterProfile: "p",
			CreatedAt: now, Status: contract.VersionActive, AADVersion: 1}); err != nil {
		t.Fatal(err)
	}
	svc, err := secretwrite.New(secretwrite.Config{Store: st, Keyring: ring, Deriver: ring, Policy: createAuto{},
		Approvals: &fakes.Approvals{}, Audit: &fakes.AuditLog{}, Clock: fakes.NewClock(fakes.FixedEpoch)})
	if err != nil {
		t.Fatal(err)
	}
	agent := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1", Profile: "p", NodeID: "n1"}
	m, err := svc.Env(ctx, agent, contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "agents/me/stolen", Env: "T"}}})
	if err == nil || m.Env["T"] != "" {
		t.Fatalf("relabelled v1 row released: %v %v", m, err)
	}
}

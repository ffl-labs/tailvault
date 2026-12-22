// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package rotate_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/keyd"
	"github.com/ffl-labs/tailvault/internal/rotate"
	"github.com/ffl-labs/tailvault/internal/store"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

func TestRotateMKReSealsEverything(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	oldKit := v.kit.Identity
	oldWrapped, _ := v.st.GetSystem(ctx, unseal.SysMKWrappedKeyd)
	oldID := v.ring.KeyID()

	res, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk, Reason: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Versions != 3 || res.OldKeyID != oldID || res.NewKeyID == oldID || !res.Witnessed {
		t.Fatalf("result %+v", res)
	}
	// The process-local keyring followed the rotation.
	if v.ring.KeyID() != res.NewKeyID {
		t.Fatalf("in-process keyring not re-keyed: %s", v.ring.KeyID())
	}
	nw, _ := v.st.GetSystem(ctx, unseal.SysMKWrappedKeyd)
	if bytes.Equal(nw, oldWrapped) {
		t.Fatal("keyd copy unchanged")
	}

	// New kit and keyd both unseal; every version opens with its old plaintext.
	ring, st, err := unsealVia(t, v.path, v.keyd, "")
	if err != nil {
		t.Fatal(err)
	}
	assertSecrets(t, st, ring)
	ring2, st2, err := unsealVia(t, v.path, nil, res.Kit.Identity)
	if err != nil {
		t.Fatalf("new kit: %v", err)
	}
	assertSecrets(t, st2, ring2)

	// The old kit is dead against the live database.
	if _, _, err := unsealVia(t, v.path, nil, oldKit); err == nil {
		t.Fatal("old kit still unseals the rotated vault")
	}
	// Audit chain verifies across the key change, signed and unsigned.
	if err := audit.New(st, ring, nil, v.clk).Verify(ctx, 0, 0); err != nil {
		t.Fatalf("audit verify after rotation: %v", err)
	}
	if err := audit.New(st, crypto.NewKeyring(), nil, v.clk).Verify(ctx, 0, 0); err != nil {
		t.Fatalf("sealed audit verify: %v", err)
	}
	evs, err := st.ListAuditEvents(ctx, contract.AuditFilter{Action: audit.ActionMKRotate})
	if err != nil || len(evs) != 1 || evs[0].Seq != res.AuditSeq || evs[0].Meta["reason"] != "test" {
		t.Fatalf("transition event: %+v %v", evs, err)
	}
	// A later checkpoint under the new key and a second rotation still verify.
	al := audit.New(st, ring, nil, v.clk)
	v.clk.Advance(time.Second)
	if _, err := al.Append(ctx, contract.Event{ActorType: contract.ActorAgent, ActorID: "a1", Action: "broker.request"}); err != nil {
		t.Fatal(err)
	}
	if err := al.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := rotate.RotateMK(ctx, rotate.Options{Store: st, Keyd: v.keyd, Clock: v.clk}); err != nil {
		t.Fatal(err)
	}
	ring3, st3, err := unsealVia(t, v.path, v.keyd, "")
	if err != nil {
		t.Fatal(err)
	}
	assertSecrets(t, st3, ring3)
	if err := audit.New(st3, ring3, nil, v.clk).Verify(ctx, 0, 0); err != nil {
		t.Fatalf("audit verify after second rotation: %v", err)
	}
}

// Forged checkpoint signatures are still caught once rotations exist, both
// for a checkpoint under the retired key and one under the new key.
func TestRotateMKAuditStillDetectsBadSignature(t *testing.T) {
	ctx := context.Background()
	for _, which := range []string{"MIN", "MAX"} {
		t.Run(which, func(t *testing.T) {
			v := newVault(t)
			if _, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk}); err != nil {
				t.Fatal(err)
			}
			ring, st, err := unsealVia(t, v.path, v.keyd, "")
			if err != nil {
				t.Fatal(err)
			}
			if cps, _ := st.ListCheckpoints(ctx, 0, 0); len(cps) < 2 {
				t.Fatalf("want a pre- and a post-rotation checkpoint, got %d", len(cps))
			}
			raw, err := sql.Open("sqlite", v.path)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			if _, err := raw.Exec(`UPDATE audit_checkpoints SET signature = zeroblob(64) WHERE seq = (SELECT ` + which + `(seq) FROM audit_checkpoints)`); err != nil {
				t.Fatal(err)
			}
			var ce *contract.ChainError
			if err := audit.New(st, ring, nil, v.clk).Verify(ctx, 0, 0); !errors.As(err, &ce) {
				t.Fatalf("forged %s checkpoint accepted: %v", which, err)
			}
		})
	}
}

func TestRotateMKRefusesUnreadableVersionAndChangesNothing(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	sv, _ := v.st.GetSecretVersion(ctx, "sec_b", 1)
	sv.Envelope.Ciphertext[0] ^= 0xff
	if err := v.st.ReplaceSecretEnvelope(ctx, "sec_b", 1, sv.Envelope, sv.Fingerprint); err != nil {
		t.Fatal(err)
	}
	before, _ := v.st.GetSystem(ctx, unseal.SysMKCheck)
	if _, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk}); err == nil {
		t.Fatal("rotation accepted an unreadable version")
	}
	after, _ := v.st.GetSystem(ctx, unseal.SysMKCheck)
	if !bytes.Equal(before, after) {
		t.Fatal("mk_check changed although rotation aborted")
	}
	if _, _, err := unsealVia(t, v.path, v.keyd, ""); err != nil {
		t.Fatalf("vault no longer unseals: %v", err)
	}
}

type rogueKeyd struct{}

func (rogueKeyd) Wrap(context.Context, []byte) ([]byte, error)   { return []byte("x"), nil }
func (rogueKeyd) Unwrap(context.Context, []byte) ([]byte, error) { return []byte("short"), nil }
func (rogueKeyd) Checkpoint(context.Context, contract.Checkpoint) error {
	return nil
}
func (rogueKeyd) Health(context.Context) error { return nil }
func (rogueKeyd) LatestCheckpoint(context.Context) (contract.Checkpoint, error) {
	return contract.Checkpoint{}, contract.ErrNotFound
}
func (rogueKeyd) RegisterAuditKey(context.Context, []byte) error { return nil }
func (rogueKeyd) RotateAuditKey(context.Context, contract.AuditKeyTransition) error {
	return nil
}
func (rogueKeyd) RebaseCheckpoint(context.Context, contract.RebaseRecord) error { return nil }

func TestRotateMKWithUnusableKeydIsRefusedBeforeAnyWrite(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	// The kit recovers the old MK; the keyd cannot wrap the new one.
	_, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: rogueKeyd{}, Kit: v.kit.Identity, Clock: v.clk})
	if !errors.Is(err, rotate.ErrKeyd) {
		t.Fatalf("err = %v, want ErrKeyd", err)
	}
	ring, st, err := unsealVia(t, v.path, v.keyd, "")
	if err != nil {
		t.Fatal(err)
	}
	assertSecrets(t, st, ring)
}

// Crash injection, in-process: an error at any step behaves like a kill.
func TestRotateMKCrashInjectionInProcess(t *testing.T) {
	steps := []string{rotate.StepRecovered, rotate.StepWrapped, rotate.StepResealed, rotate.StepSystem, rotate.StepAudit, rotate.StepCommitted}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			ctx := context.Background()
			v := newVault(t)
			boom := errors.New("injected crash after " + step)
			_, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk,
				Hooks: rotate.Hooks{AfterStep: func(s string) error {
					if s == step {
						return boom
					}
					return nil
				}}})
			if !errors.Is(err, boom) {
				t.Fatalf("err = %v", err)
			}
			checkConsistent(t, v, step == rotate.StepCommitted, "")
		})
	}
}

// checkConsistent asserts the on-disk vault is entirely old or entirely new.
// For the new state it needs the new kit; committed callers that lost it
// (a killed process) verify through keyd only (kit == "").
func checkConsistent(t *testing.T, v *vault, wantNew bool, newKit string) {
	t.Helper()
	ctx := context.Background()
	ring, st, err := unsealVia(t, v.path, v.keyd, "")
	if err != nil {
		t.Fatalf("keyd unseal after crash: %v", err)
	}
	assertSecrets(t, st, ring)
	if err := audit.New(st, ring, nil, v.clk).Verify(ctx, 0, 0); err != nil {
		t.Fatalf("audit verify after crash: %v", err)
	}
	evs, _ := st.ListAuditEvents(ctx, contract.AuditFilter{Action: audit.ActionMKRotate})
	if wantNew {
		if len(evs) != 1 {
			t.Fatalf("committed rotation has %d transition events", len(evs))
		}
		if _, _, err := unsealVia(t, v.path, nil, v.kit.Identity); err == nil {
			t.Fatal("old kit unseals a committed rotation")
		}
		if newKit != "" {
			if r, s, err := unsealVia(t, v.path, nil, newKit); err != nil {
				t.Fatalf("new kit: %v", err)
			} else {
				assertSecrets(t, s, r)
			}
		}
		return
	}
	if len(evs) != 0 {
		t.Fatalf("aborted rotation left %d transition events", len(evs))
	}
	if r, s, err := unsealVia(t, v.path, nil, v.kit.Identity); err != nil {
		t.Fatalf("old kit after aborted rotation: %v", err)
	} else {
		assertSecrets(t, s, r)
	}
	// An aborted rotation can simply be run again.
	if _, err := rotate.RotateMK(ctx, rotate.Options{Store: st, Keyd: v.keyd, Clock: v.clk}); err != nil {
		t.Fatalf("retry after aborted rotation: %v", err)
	}
	r, s, err := unsealVia(t, v.path, v.keyd, "")
	if err != nil {
		t.Fatal(err)
	}
	assertSecrets(t, s, r)
}

// Crash injection, real process: the child is killed with os.Exit(137) at the
// chosen step (no deferred cleanup, no rollback call), then the database is
// reopened from disk.
func TestRotateMKCrashInjectionKilledProcess(t *testing.T) {
	if os.Getenv("TV_ROTATE_CHILD_STEP") != "" {
		return // the child runs TestRotateChildProcess, not this test
	}
	steps := []string{rotate.StepRecovered, rotate.StepWrapped, rotate.StepResealed, rotate.StepSystem, rotate.StepAudit, rotate.StepCommitted}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			v := newVault(t)
			if err := v.st.Close(); err != nil { // fold the WAL; the child opens the file fresh
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestRotateChildProcess$")
			cmd.Env = append(os.Environ(), "TV_ROTATE_CHILD_STEP="+step, "TV_ROTATE_DB="+v.path, "TV_ROTATE_KEYD="+v.keydURL)
			out, err := cmd.CombinedOutput()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 137 {
				t.Fatalf("child did not die at %s: %v\n%s", step, err, out)
			}
			checkConsistent(t, v, step == rotate.StepCommitted, "")
		})
	}
}

func TestRotateChildProcess(t *testing.T) {
	step := os.Getenv("TV_ROTATE_CHILD_STEP")
	if step == "" {
		t.Skip("helper for TestRotateMKCrashInjectionKilledProcess")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, os.Getenv("TV_ROTATE_DB"))
	if err != nil {
		t.Fatal(err)
	}
	kc := keyd.NewClient(os.Getenv("TV_ROTATE_KEYD"), nil)
	_, _ = rotate.RotateMK(ctx, rotate.Options{Store: st, Keyd: kc, Hooks: rotate.Hooks{AfterStep: func(s string) error {
		if s == step {
			os.Exit(137) // kill -9 equivalent: nothing after this line runs
		}
		return nil
	}}})
	t.Fatalf("rotation finished without reaching step %s", step)
}

func TestRewrapKeydAcrossKEKRotation(t *testing.T) {
	ctx := context.Background()
	v := newVault(t) // wrapped under v.kek
	kek2 := newKEK(t)

	// keyd restarted with the new KEK current and the old one retired.
	_, kc2 := startKeyd(t, kek2, v.kek)
	if _, _, err := unsealVia(t, v.path, kc2, ""); err != nil {
		t.Fatalf("retired KEK must keep the vault unsealing: %v", err)
	}
	// ...but a keyd that only knows the new KEK cannot yet unwrap the stored blob.
	_, kcNewOnly := startKeyd(t, kek2)
	if _, _, err := unsealVia(t, v.path, kcNewOnly, ""); err == nil {
		t.Fatal("blob under the old KEK unwrapped without the retired KEK")
	}
	if err := rotate.RewrapKeyd(ctx, v.st, kc2, "", v.clk); err != nil {
		t.Fatal(err)
	}
	// After the re-wrap the retired KEK is no longer needed.
	ring, st, err := unsealVia(t, v.path, kcNewOnly, "")
	if err != nil {
		t.Fatalf("after re-wrap, new-KEK-only keyd: %v", err)
	}
	assertSecrets(t, st, ring)
	// The old KEK alone is useless now.
	if _, _, err := unsealVia(t, v.path, v.keyd, ""); err == nil {
		t.Fatal("old KEK still unwraps the re-wrapped MK")
	}
	// The kit path and the audit chain are unaffected; the re-wrap is audited.
	if _, _, err := unsealVia(t, v.path, nil, v.kit.Identity); err != nil {
		t.Fatal(err)
	}
	if err := audit.New(st, ring, nil, v.clk).Verify(ctx, 0, 0); err != nil {
		t.Fatal(err)
	}
	evs, _ := st.ListAuditEvents(ctx, contract.AuditFilter{Action: rotate.ActionKEKRewrap})
	if len(evs) != 1 {
		t.Fatalf("kek rewrap events: %d", len(evs))
	}
}

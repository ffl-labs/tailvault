// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

// In the recovery window, a ceremony begun before the first new passkey landed
// cannot finish without a session: the first key closes the window.
func TestRecoveryPendingCeremonyRefusedAfterFirstKey(t *testing.T) {
	forStores(t, func(t *testing.T, st contract.Store) {
		m := newMenv(t, st)
		m.setup()
		m.wantOK(recoverReq(m, aliceAddr, goodKit))
		pending := m.begin("/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "pending"}, nil)
		w, _ := m.register(newSoftKey(t, testRP, testOrigin), aliceAddr, nil)
		m.wantOK(w)
		evil := newSoftKey(t, testRP, testOrigin)
		m.wantCode(m.do("/v1/auth/passkey/register/finish", aliceAddr, map[string]any{"challenge_id": pending.ChallengeID, "credential": evil.create(pending.Options)}, nil), 401, contract.CodeSessionExpired)
		if n := len(mustList(t, st)); n != 1 {
			t.Fatalf("%d passkeys stored, want 1", n)
		}
	})
}

// The second passkey needs a fresh step-up at finish too, not only at begin.
func TestSecondPasskeyFinishNeedsFreshStepUp(t *testing.T) {
	e := newEnv(t)
	k1 := newSoftKey(t, testRP, testOrigin)
	w, uid := e.register(k1, aliceAddr, nil)
	e.wantOK(w)
	_, ck := e.login(k1, uid, aliceAddr)
	// Begin while the step-up is still fresh, finish after it went stale but
	// before the ceremony itself expires.
	e.clk.Advance(contract.StepUpTTL - time.Minute)
	b := e.begin("/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "second"}, ck)
	e.clk.Advance(2 * time.Minute)
	k2 := newSoftKey(t, testRP, testOrigin)
	e.wantCode(e.do("/v1/auth/passkey/register/finish", aliceAddr, map[string]any{"challenge_id": b.ChallengeID, "credential": k2.create(b.Options)}, ck), 401, contract.CodeStepUpRequired)
}

// staleStore makes the pre-transaction reads see an operator with no passkeys
// and no setup marker, as if another finish committed the first passkey after
// the pre-check. Reads inside Tx go to the real store.
type staleStore struct {
	contract.Store
	stale atomic.Bool
}

func (s *staleStore) ListPasskeys(ctx context.Context, opID string) ([]contract.Passkey, error) {
	if s.stale.Load() {
		return nil, nil
	}
	return s.Store.ListPasskeys(ctx, opID)
}

func (s *staleStore) GetSystem(ctx context.Context, key string) ([]byte, error) {
	if s.stale.Load() && strings.HasPrefix(key, "operator_setup_done/") {
		return nil, contract.ErrNotFound
	}
	return s.Store.GetSystem(ctx, key)
}

// Two unauthenticated finishes racing in a recovery window: the gate is
// re-checked inside the transaction, so only the first one is stored.
func TestRegisterFinishRechecksGateInTx(t *testing.T) {
	st := &staleStore{Store: fakes.NewStore()}
	e := newMenv(t, st)
	e.setup()
	e.wantOK(recoverReq(e, aliceAddr, goodKit))
	pending := e.begin("/v1/auth/passkey/register/begin", aliceAddr, map[string]string{"name": "pending"}, nil)
	w, _ := e.register(newSoftKey(t, testRP, testOrigin), aliceAddr, nil)
	e.wantOK(w)
	st.stale.Store(true)
	evil := newSoftKey(t, testRP, testOrigin)
	e.wantCode(e.do("/v1/auth/passkey/register/finish", aliceAddr, map[string]any{"challenge_id": pending.ChallengeID, "credential": evil.create(pending.Options)}, nil), 401, contract.CodeSessionExpired)
	st.stale.Store(false)
	op, err := st.GetOperatorByLogin(context.Background(), "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if pks, _ := st.ListPasskeys(context.Background(), op.ID); len(pks) != 1 {
		t.Fatalf("%d passkeys stored, want 1", len(pks))
	}
}

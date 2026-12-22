// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// RecoveryWindow is how long operator recovery leaves registration open.
const RecoveryWindow = 15 * time.Minute

type regMode int

const (
	// regOpen: registration needs no session (first-run setup, or an open
	// recovery window bound to this login and node).
	regOpen regMode = iota + 1
	// regSession: registration needs an operator session plus fresh step-up.
	regSession
)

// system-table keys (values are tiny; see setupDone / recoveryRecord).
func setupDoneKey(opID string) string { return "operator_setup_done/" + opID }
func recoveryKey(login string) string {
	return "operator_recovery/" + hex.EncodeToString([]byte(login))
}
func (s *Service) now() time.Time { return s.clk.Now() }
func recoveryClosedErr() error {
	return contract.NewProblem(contract.CodeNotGranted, "registration window is closed; use the recovery kit to open a new one")
}

// setupDone reports whether opID completed first-run setup (RequiredPasskeys
// registered at some point). The marker survives passkey removals, so removing
// keys down to one never re-opens unauthenticated registration. Operators
// created before SEC-7 have no marker; for them having >= RequiredPasskeys
// passkeys counts as done (callers check that) and the first removal writes
// the marker.
func (s *Service) setupDone(ctx context.Context, st contract.Store, opID string) bool {
	v, err := st.GetSystem(ctx, setupDoneKey(opID))
	return err == nil && len(v) == 1 && v[0] == 1
}

type recoveryRecord struct {
	NodeID    string `json:"node_id"`
	ExpiresAt int64  `json:"expires_at"`
}

func (s *Service) recoveryRecord(ctx context.Context, st contract.Store, login string) (recoveryRecord, bool) {
	v, err := st.GetSystem(ctx, recoveryKey(login))
	if err != nil || len(v) == 0 {
		return recoveryRecord{}, false
	}
	var rec recoveryRecord
	if json.Unmarshal(v, &rec) != nil {
		// A corrupt record fails closed: treated as an expired window.
		return recoveryRecord{}, true
	}
	return rec, true
}

// regGate decides how a passkey registration for op from node is authorised.
// count is the operator's current number of passkeys.
//
//   - setup done (>= RequiredPasskeys passkeys, or the done marker): a session
//     with fresh step-up is required — nothing but kit-gated recovery changes
//     that;
//   - otherwise, if a recovery record exists for the login the registration is
//     only allowed from the node recorded at recovery time and before the
//     window expires (never afterwards: the operator must run recovery again);
//   - otherwise this is first-run setup and registration is open.
func (s *Service) regGate(ctx context.Context, st contract.Store, op contract.Operator, exists bool, node contract.Caller, count int) (regMode, error) {
	if exists && (count >= RequiredPasskeys || s.setupDone(ctx, st, op.ID)) {
		return regSession, nil
	}
	rec, ok := s.recoveryRecord(ctx, st, normLogin(node.Login))
	if !ok {
		return regOpen, nil
	}
	if rec.NodeID == "" || rec.NodeID != node.NodeID || !s.now().Before(time.Unix(rec.ExpiresAt, 0)) {
		return 0, recoveryClosedErr()
	}
	return regOpen, nil
}

// auditEvent appends e; a failure is logged, never returned (the action has
// already happened).
func (s *Service) auditEvent(ctx context.Context, e contract.Event) {
	if s.cfg.Audit == nil {
		return
	}
	e.TS = s.now().UTC()
	if _, err := s.cfg.Audit.Append(ctx, e); err != nil {
		s.log.Error("human: audit append failed", "action", e.Action, "err", err)
	}
}

func (s *Service) notify(event, nodeID, summary, detail string) {
	if s.cfg.Notify != nil {
		s.cfg.Notify(event, nodeID, summary, detail)
	}
}

// ---- per-peer rate limit (same policy as POST /v1/system/unseal) -----------

const (
	recoveryMax   = 5
	recoveryPeers = 1024
	recoveryEvery = time.Minute
)

type peerLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

// allow records an attempt from peer; false plus a retry delay in seconds when
// the peer is over its limit.
func (l *peerLimiter) allow(peer string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := now.Add(-recoveryEvery)
	prune := func(h []time.Time) []time.Time {
		i := 0
		for i < len(h) && !h[i].After(cut) {
			i++
		}
		return h[i:]
	}
	h := prune(l.hits[peer])
	if len(h) >= recoveryMax {
		l.hits[peer] = h
		return false, int(h[0].Add(recoveryEvery).Sub(now)/time.Second) + 1
	}
	if _, ok := l.hits[peer]; !ok && len(l.hits) >= recoveryPeers {
		for k, v := range l.hits {
			if len(prune(v)) == 0 {
				delete(l.hits, k)
			}
		}
		if len(l.hits) >= recoveryPeers {
			clear(l.hits)
		}
	}
	l.hits[peer] = append(h, now)
	return true, 0
}

func peerHost(remote string) string {
	if h, _, err := net.SplitHostPort(remote); err == nil {
		return h
	}
	return remote
}

func isNotFound(err error) bool { return errors.Is(err, contract.ErrNotFound) }

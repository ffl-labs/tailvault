// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package lease runs the lease lifecycle shared by every LeaseProvider:
// recording, immediate revocation and the expiry reaper.
package lease

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// DefaultInterval is how often the reaper scans for expired leases.
const DefaultInterval = 15 * time.Second

// Manager owns lease state transitions (active -> expired | revoked).
type Manager struct {
	Store    contract.Store
	Audit    contract.AuditLog // optional
	Clock    contract.Clock
	Interval time.Duration
	Log      *slog.Logger

	providers map[string]contract.LeaseProvider
	// locks serialise transitions per lease ID so revoke and reaper never
	// double-process one lease, while a slow backend (a blackholed database)
	// cannot block revoking any other lease.
	lmu   sync.Mutex
	locks map[string]*idLock
}

type idLock struct {
	mu   sync.Mutex
	refs int
}

// lock takes the per-lease lock and returns its release func.
func (m *Manager) lock(id string) func() {
	m.lmu.Lock()
	if m.locks == nil {
		m.locks = map[string]*idLock{}
	}
	l := m.locks[id]
	if l == nil {
		l = &idLock{}
		m.locks[id] = l
	}
	l.refs++
	m.lmu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		m.lmu.Lock()
		if l.refs--; l.refs == 0 {
			delete(m.locks, id)
		}
		m.lmu.Unlock()
	}
}

// NewManager returns a Manager over the given providers (keyed by Kind()).
func NewManager(store contract.Store, clock contract.Clock, audit contract.AuditLog, providers ...contract.LeaseProvider) *Manager {
	m := &Manager{Store: store, Audit: audit, Clock: clock, Interval: DefaultInterval, Log: slog.Default(), providers: map[string]contract.LeaseProvider{}}
	for _, p := range providers {
		m.providers[p.Kind()] = p
	}
	return m
}

// Record persists a freshly issued lease.
func (m *Manager) Record(ctx context.Context, l contract.Lease) error {
	return m.Store.CreateLease(ctx, l)
}

// Revoke revokes lease id now. The backend is revoked first; the row is only
// marked revoked once that succeeds, so a failure (e.g. lease_unavailable) is
// retried by the reaper once the lease expires instead of leaving a live
// credential marked revoked. Revoking an already revoked/expired lease is a
// no-op.
func (m *Manager) Revoke(ctx context.Context, id string, actor contract.Caller) error {
	defer m.lock(id)()
	l, err := m.Store.GetLease(ctx, id)
	if err != nil {
		return err
	}
	// Agents may only revoke their own leases.
	if actor.Kind == contract.CallerAgent && actor.AgentID != l.AgentID {
		return contract.ErrNotFound
	}
	if l.Status != contract.LeaseActive {
		return nil
	}
	return m.finish(ctx, l, contract.LeaseRevoked, actor)
}

// ReapOnce processes every active lease whose expires_at has passed and
// returns how many were finished. Per-lease failures are logged and left
// active for the next pass.
func (m *Manager) ReapOnce(ctx context.Context) (int, error) {
	now := m.Clock.Now()
	ls, err := m.Store.ListLeases(ctx, contract.LeaseFilter{Status: contract.LeaseActive, ExpiringBefore: now})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, l := range ls {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		if err := m.reapOne(ctx, l, now); err != nil {
			m.Log.Warn("lease reap failed; will retry", "lease", l.ID, "kind", string(l.Kind), "code", string(contract.AsProblem(err).Code))
			continue
		}
		n++
	}
	k, err := m.reapOrphaned(ctx, now)
	return n + k, err
}

// agentLive reports whether the agent may still hold leases: it exists, is
// active and its key has not expired.
func (m *Manager) agentLive(ctx context.Context, id string, now time.Time) (bool, error) {
	ag, err := m.Store.GetAgent(ctx, id)
	if errors.Is(err, contract.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if ag.Status != contract.AgentActive {
		return false, nil
	}
	return ag.ExpiresAt == nil || now.Before(*ag.ExpiresAt), nil
}

// reapOrphaned finishes active leases whose agent is no longer active (revoked,
// pending, deleted or key-expired). It covers a RevokeAgent that failed midway
// and agent key expiry.
func (m *Manager) reapOrphaned(ctx context.Context, now time.Time) (int, error) {
	ls, err := m.Store.ListLeases(ctx, contract.LeaseFilter{Status: contract.LeaseActive})
	if err != nil {
		return 0, err
	}
	live := map[string]bool{}
	n := 0
	for _, l := range ls {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		ok, seen := live[l.AgentID]
		if !seen {
			ok, err = m.agentLive(ctx, l.AgentID, now)
			if err != nil {
				m.Log.Warn("lease reaper agent lookup failed", "agent", l.AgentID, "err", err)
				continue
			}
			live[l.AgentID] = ok
		}
		if ok {
			continue
		}
		if err := m.revokeOrphan(ctx, l, now); err != nil {
			m.Log.Warn("orphaned lease reap failed; will retry", "lease", l.ID, "kind", string(l.Kind), "code", string(contract.AsProblem(err).Code))
			continue
		}
		n++
	}
	return n, nil
}

func (m *Manager) revokeOrphan(ctx context.Context, listed contract.Lease, now time.Time) error {
	defer m.lock(listed.ID)()
	l, err := m.Store.GetLease(ctx, listed.ID)
	if err != nil {
		return err
	}
	if l.Status != contract.LeaseActive {
		return nil
	}
	if ok, err := m.agentLive(ctx, l.AgentID, now); err != nil || ok {
		return err
	}
	return m.finish(ctx, l, contract.LeaseRevoked, contract.Caller{})
}

// RevokeAgent revokes every active lease held by agentID. It keeps going past
// individual failures (those leases stay active for the reaper, which also
// finishes leases of non-active agents) and returns the first error.
func (m *Manager) RevokeAgent(ctx context.Context, agentID string, actor contract.Caller) error {
	ls, err := m.Store.ListLeases(ctx, contract.LeaseFilter{AgentID: agentID, Status: contract.LeaseActive})
	if err != nil {
		return err
	}
	var first error
	for _, l := range ls {
		if err := m.Revoke(ctx, l.ID, actor); err != nil {
			m.Log.Warn("agent lease revoke failed; reaper will retry", "lease", l.ID, "agent", agentID, "code", string(contract.AsProblem(err).Code))
			if first == nil {
				first = err
			}
		}
	}
	return first
}

// reapOne finishes one expired lease under its own lock, re-reading it first:
// a concurrent Revoke may have completed it while the scan was in flight.
func (m *Manager) reapOne(ctx context.Context, listed contract.Lease, now time.Time) error {
	defer m.lock(listed.ID)()
	l, err := m.Store.GetLease(ctx, listed.ID)
	if err != nil {
		return err
	}
	if l.Status != contract.LeaseActive || l.ExpiresAt.After(now) {
		return nil
	}
	return m.finish(ctx, l, contract.LeaseExpired, contract.Caller{})
}

// Run reaps on Interval until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	iv := m.Interval
	if iv <= 0 {
		iv = DefaultInterval
	}
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		if _, err := m.ReapOnce(ctx); err != nil && ctx.Err() == nil {
			m.Log.Warn("lease reaper scan failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Manager) finish(ctx context.Context, l contract.Lease, to contract.LeaseStatus, actor contract.Caller) error {
	p, ok := m.providers[string(l.Kind)]
	if !ok {
		return contract.NewProblem(contract.CodeLeaseUnavailable, "no provider for lease kind")
	}
	if err := p.Revoke(ctx, l); err != nil {
		return err
	}
	now := m.Clock.Now().UTC()
	l.Status = to
	if to == contract.LeaseRevoked {
		l.RevokedAt = &now
	}
	if err := m.Store.UpdateLease(ctx, l); err != nil {
		return err
	}
	if m.Audit != nil {
		ev := contract.Event{TS: now, ActorType: contract.ActorSystem, Action: "lease.expire", Target: string(l.Kind) + " " + l.Name,
			Meta: map[string]any{"lease_id": l.ID, "agent_id": l.AgentID}}
		if to == contract.LeaseRevoked {
			ev.Action = "lease.revoke"
			ev.ActorType, ev.ActorID, ev.NodeID = contract.ActorAgent, actor.AgentID, actor.NodeID
			switch actor.Kind {
			case contract.CallerOperator:
				ev.ActorType, ev.ActorID = contract.ActorOperator, actor.OperatorID
			case contract.CallerAgent:
			default: // reaper revoking a non-active agent's lease
				ev.ActorType, ev.ActorID, ev.NodeID = contract.ActorSystem, "", ""
			}
		}
		if _, err := m.Audit.Append(ctx, ev); err != nil {
			m.Log.Warn("lease audit append failed", "lease", l.ID, "err", err)
		}
	}
	return nil
}

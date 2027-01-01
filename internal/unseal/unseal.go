// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package unseal is the vault server's seal state machine (SPEC §3):
//
//	sealed ──keyd unwrap──► unsealed
//	sealed ──recovery kit──► unsealed   (break-glass)
//
// The server always boots sealed. Run keeps asking keyd until it answers; the
// operator can instead paste the recovery kit. Gate refuses every route with
// the `sealed` problem while sealed. Once unsealed the master key lives only
// inside the Keyring; losing keyd afterwards does not re-seal a running
// server (the key is already in memory) but a restart will boot sealed.
package unseal

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

// system-table keys (SPEC §8) holding the two wrapped copies of MK.
const (
	SysMKWrappedKeyd     = "mk_wrapped_keyd"
	SysMKWrappedRecovery = "mk_wrapped_recovery"
)

// SystemStore is the slice of contract.Store this package needs.
type SystemStore interface {
	GetSystem(ctx context.Context, key string) ([]byte, error)
	PutSystem(ctx context.Context, key string, value []byte) error
}

// Reasons shown in status while sealed.
const (
	ReasonBooting         = "starting"
	ReasonKeydUnreachable = "keyd unreachable"
	ReasonNotInitialized  = "not initialized"

	// NodeChangedHint is appended when keyd answers invalid_request to an
	// unwrap. keyd binds the wrapped key to the node that wrapped it, so the
	// usual cause is that the vault rejoined the tailnet as a different node
	// (device deleted, or the tsnet state directory lost or replaced).
	NodeChangedHint = " (the vault may have joined as a different node: keyd wrapped the key for the previous node. Unseal with the recovery kit, then re-wrap it for this node with 'tailvault rewrap-keyd', POST /v1/system/keyd-rewrap)"
)

// Manager owns the seal state.
type Manager struct {
	keyd       contract.KeyService
	store      SystemStore
	ring       contract.Unsealer
	log        *slog.Logger
	audit      Auditor
	version    string
	commit     string
	minWait    time.Duration // tests only: overrides Run's initial backoff
	probeEvery time.Duration // tests only: overrides the 30 s keyd health probe interval
	onUnsealed func()
	backup     interface{ Status() contract.BackupStatus }

	// serialises unlock attempts (keyd retry loop vs break-glass).
	attempt sync.Mutex

	mu          sync.RWMutex
	sealed      bool
	reason      string
	keydHealthy bool
	keydInfo    contract.KeydInfo
	rejected    int64 // rejected break-glass attempts since boot
}

// Config for New.
type Config struct {
	KeyService contract.KeyService
	Store      SystemStore
	Keyring    contract.Unsealer
	Log        *slog.Logger
	Version    string
	Commit     string
	// Audit, when set, receives a system.unseal event after every successful
	// unseal (AUTH-9). The append happens after the keyring is unlocked.
	Audit Auditor
	// OnUnsealed, when set, runs in its own goroutine after every unseal
	// (keyd, recovery kit or init). It must not block the caller's serving.
	OnUnsealed func()
	// Backup, when set, supplies the scheduled-backup outcome for status.
	Backup interface{ Status() contract.BackupStatus }
}

// Auditor is the slice of audit.Log the Manager needs.
type Auditor interface {
	Append(ctx context.Context, e contract.Event) (int64, error)
}

type peerKey struct{}

// WithPeer records the remote address of the caller in ctx for the audit event.
func WithPeer(ctx context.Context, addr string) context.Context {
	return context.WithValue(ctx, peerKey{}, addr)
}

func peerOf(ctx context.Context) string {
	p, _ := ctx.Value(peerKey{}).(string)
	return p
}

// auditUnseal appends the system.unseal event. A failure is logged at error
// level; it never re-seals the vault.
func (m *Manager) auditUnseal(ctx context.Context, method string) {
	if m.audit == nil {
		return
	}
	meta := map[string]any{"method": method}
	if peer := peerOf(ctx); peer != "" {
		meta["peer"] = peer
	}
	e := contract.Event{ActorType: contract.ActorSystem, Action: "system.unseal", Target: method, Decision: "allow", Meta: meta}
	if _, err := m.audit.Append(context.WithoutCancel(ctx), e); err != nil {
		m.log.Error("audit append failed", "action", "system.unseal", "method", method, "err", err)
	}
}

// NoteRejected counts a rejected break-glass attempt (shown in status).
func (m *Manager) NoteRejected() {
	m.mu.Lock()
	m.rejected++
	m.mu.Unlock()
}

// New returns a Manager in the sealed state. It does not touch the keyring
// (callers start with a sealed keyring).
func New(c Config) *Manager {
	m := &Manager{keyd: c.KeyService, store: c.Store, ring: c.Keyring, log: c.Log, audit: c.Audit,
		version: c.Version, commit: c.Commit, onUnsealed: c.OnUnsealed, backup: c.Backup, sealed: true, reason: ReasonBooting}
	if m.log == nil {
		m.log = slog.Default()
	}
	return m
}

// Sealed reports the current state.
func (m *Manager) Sealed() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sealed
}

// Status is the GET /v1/system/status payload. It never blocks on keyd.
func (m *Manager) Status() contract.SystemStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := contract.SystemStatus{Sealed: m.sealed, Version: m.version, Commit: m.commit, KeydHealthy: m.keydHealthy, BreakGlassRejected: m.rejected,
		KeydSeal: m.keydInfo.Seal, KeydMode: m.keydInfo.Mode,
		AuditWitness: contract.AuditWitnessStatus{Healthy: true}}
	if m.sealed {
		st.SealReason = m.reason
	} else if ml, ok := m.ring.(interface{ MemoryLocked() bool }); ok {
		st.MemoryLocked = ml.MemoryLocked()
	}
	if w, ok := m.audit.(interface {
		WitnessStatus() contract.AuditWitnessStatus
	}); ok {
		st.AuditWitness = w.WitnessStatus()
	}
	if p, ok := m.keyd.(interface{ PeerVersion() (string, bool) }); ok {
		if pv, seen := p.PeerVersion(); seen {
			st.KeydVersion = pv
			if msg := keyd.SkewMessage(keyd.CheckSkew(m.version, pv), m.version, pv); msg != "" {
				st.Warnings = append(st.Warnings, msg)
			}
		}
	}
	if m.backup != nil {
		b := m.backup.Status()
		st.Backup = &b
	}
	if !m.sealed {
		if b := st.Backup; b != nil && b.LastError != "" {
			st.Degraded = true
			st.Warnings = append(st.Warnings, "scheduled backup is failing: "+b.LastError)
		}
		if !m.keydHealthy {
			st.Degraded = true
			st.Warnings = append(st.Warnings, "keyd is unreachable; the vault keeps serving but will stay sealed if it restarts")
		}
		if !st.AuditWitness.Healthy {
			// keyd answering /health is not enough: it must also accept the
			// witness calls, or the audit chain is not being witnessed.
			st.KeydHealthy = false
			st.Degraded = true
			st.Warnings = append(st.Warnings, "audit witness is failing: "+st.AuditWitness.LastError)
		}
		if st.AuditWitness.Rollback != "" {
			// Checked once after unseal; serving is not blocked.
			st.Degraded = true
			st.Warnings = append(st.Warnings, "possible database rollback: "+st.AuditWitness.Rollback)
		}
	}
	return st
}

func (m *Manager) setSealed(reason string) {
	m.mu.Lock()
	m.sealed, m.reason = true, reason
	m.mu.Unlock()
}

func (m *Manager) setUnsealed() {
	m.mu.Lock()
	m.sealed, m.reason = false, ""
	m.mu.Unlock()
	if m.onUnsealed != nil {
		go m.onUnsealed()
	}
	if ml, ok := m.ring.(interface{ MemoryLocked() bool }); ok && !ml.MemoryLocked() {
		m.log.Warn("master key is not memory-locked (mlock failed); it may be swapped to disk. Raise RLIMIT_MEMLOCK / add LimitMEMLOCK or disable swap", "memory_locked", false)
	}
}

// infoer is implemented by key services that report seal type and mode
// (keyd.Client). Other KeyService implementations simply have no info.
type infoer interface {
	Info(ctx context.Context) (contract.KeydInfo, error)
}

// probeKeyd refreshes keyd health and, when keyd reports it, seal and mode.
func (m *Manager) probeKeyd(ctx context.Context) {
	if in, ok := m.keyd.(infoer); ok {
		info, err := in.Info(ctx)
		m.mu.Lock()
		m.keydHealthy = err == nil
		if err == nil {
			m.keydInfo = info
		}
		m.mu.Unlock()
		return
	}
	m.setKeyd(m.keyd.Health(ctx) == nil)
}

func (m *Manager) setKeyd(ok bool) {
	m.mu.Lock()
	m.keydHealthy = ok
	m.mu.Unlock()
}

// Initialize performs first-boot setup: generate MK, wrap it under keyd and
// under a fresh recovery identity, persist both, and unlock. The returned kit
// is shown to the operator once and never stored. It fails if the vault is
// already initialized or keyd is unreachable.
func (m *Manager) Initialize(ctx context.Context) (*crypto.RecoveryKit, error) {
	m.attempt.Lock()
	defer m.attempt.Unlock()
	if w, err := m.store.GetSystem(ctx, SysMKWrappedKeyd); err == nil && len(w) > 0 {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "vault is already initialized")
	}
	mk, err := crypto.GenerateMK()
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(mk)
	kit, err := crypto.GenerateRecoveryKit()
	if err != nil {
		return nil, err
	}
	wrappedKeyd, err := m.keyd.Wrap(ctx, mk)
	if err != nil {
		m.setKeyd(false)
		return nil, err
	}
	m.setKeyd(true)
	wrappedRec, err := crypto.WrapRecovery(mk, kit.Recipient)
	if err != nil {
		return nil, err
	}
	check, err := crypto.MKCheckValue(mk)
	if err != nil {
		return nil, err
	}
	// Recovery copy first: a crash between the writes must never leave a
	// vault that looks initialized (keyd copy present) without a recovery copy.
	if err := m.store.PutSystem(ctx, SysMKWrappedRecovery, wrappedRec); err != nil {
		return nil, err
	}
	if err := m.store.PutSystem(ctx, SysMKCheck, check); err != nil {
		return nil, err
	}
	if err := m.store.PutSystem(ctx, SysMKWrappedKeyd, wrappedKeyd); err != nil {
		return nil, err
	}
	if err := m.ring.Unlock(mk); err != nil {
		return nil, err
	}
	m.setUnsealed()
	m.log.Info("vault initialized and unsealed")
	return kit, nil
}

// TryKeyd makes one unseal attempt via keyd. On failure the vault stays
// sealed and the returned error is a *contract.Problem.
func (m *Manager) TryKeyd(ctx context.Context) error {
	m.attempt.Lock()
	defer m.attempt.Unlock()
	if !m.Sealed() {
		return nil
	}
	wrapped, err := m.store.GetSystem(ctx, SysMKWrappedKeyd)
	if err != nil || len(wrapped) == 0 {
		m.setSealed(ReasonNotInitialized)
		return contract.NewProblem(contract.CodeSealed, ReasonNotInitialized)
	}
	mk, err := m.keyd.Unwrap(ctx, wrapped)
	if err != nil {
		m.setKeyd(false)
		reason := ReasonKeydUnreachable
		if contract.CodeOf(err) != contract.CodeSealed {
			reason = "keyd refused unwrap: " + string(contract.CodeOf(err))
			if contract.CodeOf(err) == contract.CodeInvalidRequest {
				reason += NodeChangedHint
			}
		}
		m.setSealed(reason)
		m.log.Warn("unseal attempt", "method", "keyd", "result", "failed", "reason", reason)
		return err
	}
	defer crypto.Zero(mk)
	m.setKeyd(true)
	_ = m.keyd.Health(ctx) // best effort: surfaces version-skew warnings at unseal, not 30s later
	if in, ok := m.keyd.(infoer); ok {
		if info, err := in.Info(ctx); err == nil {
			m.mu.Lock()
			m.keydInfo = info
			m.mu.Unlock()
		}
	}
	if err := m.verify(ctx, "keyd", mk); err != nil {
		return err
	}
	if err := m.ring.Unlock(mk); err != nil {
		m.setSealed("unwrapped key rejected")
		m.log.Warn("unseal attempt", "method", "keyd", "result", "rejected")
		return fmt.Errorf("unseal: %w", err)
	}
	m.setUnsealed()
	m.log.Info("unseal attempt", "method", "keyd", "result", "unsealed")
	m.auditUnseal(ctx, "keyd")
	m.upgradeLegacyWrap(ctx, wrapped, mk)
	return nil
}

// upgradeLegacyWrap re-wraps a v1 (caller-unbound) keyd blob as a v2 blob
// bound to this node (CRYPTO-6). Best effort: the vault is already unsealed,
// and a failure only means the next unseal tries again.
func (m *Manager) upgradeLegacyWrap(ctx context.Context, wrapped, mk []byte) {
	lw, ok := m.keyd.(interface{ IsLegacyWrap([]byte) bool })
	if !ok || !lw.IsLegacyWrap(wrapped) {
		return
	}
	w, err := m.keyd.Wrap(ctx, mk)
	if err == nil {
		err = m.store.PutSystem(ctx, SysMKWrappedKeyd, w)
	}
	if err != nil {
		m.log.Warn("could not upgrade the keyd-wrapped key to the node-bound format", "err", err)
		return
	}
	m.log.Info("re-wrapped the master key under the node-bound keyd format (v2)")
}

// verify gates every candidate MK (CRYPTO-1): on failure the candidate is
// zeroed, the vault stays sealed with a visible reason and a `sealed` problem
// is returned. It runs BEFORE the keyring is unlocked.
func (m *Manager) verify(ctx context.Context, method string, mk []byte) error {
	err := VerifyMK(ctx, m.store, mk, m.log)
	if err == nil {
		return nil
	}
	crypto.Zero(mk)
	if errors.Is(err, ErrKeyMismatch) {
		m.setSealed(ReasonKeyMismatch)
		m.log.Error("unseal attempt", "method", method, "result", "refused", "reason", ReasonKeyMismatch)
		return contract.NewProblem(contract.CodeSealed, ReasonKeyMismatch)
	}
	const reason = "unwrapped key could not be verified"
	m.setSealed(reason)
	m.log.Error("unseal attempt", "method", method, "result", "refused", "reason", reason, "err", err)
	return contract.NewProblem(contract.CodeSealed, reason)
}

// UnsealWithRecovery is the break-glass path: it recovers MK from the stored
// recovery copy using the pasted recovery kit (full kit text or bare
// AGE-SECRET-KEY). Errors never include key material.
func (m *Manager) UnsealWithRecovery(ctx context.Context, kit string) error {
	m.attempt.Lock()
	defer m.attempt.Unlock()
	if !m.Sealed() {
		m.NoteRejected()
		return contract.NewProblem(contract.CodeInvalidRequest, "vault is not sealed")
	}
	wrapped, err := m.store.GetSystem(ctx, SysMKWrappedRecovery)
	if err != nil || len(wrapped) == 0 {
		m.NoteRejected()
		return contract.NewProblem(contract.CodeInvalidRequest, "no recovery copy stored (vault not initialized)")
	}
	mk, err := crypto.UnwrapRecovery(wrapped, kit)
	if err != nil {
		m.NoteRejected()
		m.log.Warn("unseal attempt", "method", "recovery_kit", "result", "rejected", "peer", peerOf(ctx))
		return contract.NewProblem(contract.CodeInvalidRequest, "recovery kit rejected")
	}
	defer crypto.Zero(mk)
	if err := m.verify(ctx, "recovery_kit", mk); err != nil {
		m.NoteRejected()
		return err
	}
	if err := m.ring.Unlock(mk); err != nil {
		m.NoteRejected()
		return contract.NewProblem(contract.CodeInvalidRequest, "recovery kit rejected")
	}
	m.setUnsealed()
	m.log.Warn("unseal attempt", "method", "recovery_kit", "result", "unsealed (break-glass)", "peer", peerOf(ctx))
	m.auditUnseal(ctx, "recovery_kit")
	return nil
}

// VerifyRecoveryKit proves kit is this vault's recovery kit without changing
// any state (SEC-7 operator recovery): it unwraps mk_wrapped_recovery and
// compares the result with the vault's MK check value in constant time
// (VerifyMK). Only an unsealed vault answers; errors never include key
// material.
func (m *Manager) VerifyRecoveryKit(ctx context.Context, kit string) error {
	if m.Sealed() {
		return contract.NewProblem(contract.CodeSealed, "vault is sealed")
	}
	wrapped, err := m.store.GetSystem(ctx, SysMKWrappedRecovery)
	if err != nil || len(wrapped) == 0 {
		return contract.NewProblem(contract.CodeInvalidRequest, "recovery kit rejected")
	}
	mk, err := crypto.UnwrapRecovery(wrapped, kit)
	if err != nil {
		return contract.NewProblem(contract.CodeInvalidRequest, "recovery kit rejected")
	}
	defer crypto.Zero(mk)
	if err := VerifyMK(ctx, m.store, mk, m.log); err != nil {
		return contract.NewProblem(contract.CodeInvalidRequest, "recovery kit rejected")
	}
	return nil
}

// masterKeyHolder is implemented by crypto.Keyring.
type masterKeyHolder interface {
	WithMasterKey(fn func(mk []byte) error) error
}

// RewrapKeyd wraps the in-memory master key through keyd as the vault's
// current node and stores the result as mk_wrapped_keyd, so the next restart
// unseals through keyd by itself. It is the way back after a restore onto a
// different node (or a lost tsnet state), where the vault was unsealed with
// the recovery kit and the stored blob is bound to the previous node.
//
// Order matters: the new blob is unwrapped through keyd again and must yield
// the same key (and match mk_check) BEFORE it replaces the stored one, so a
// keyd that wraps for the wrong identity or returns garbage can never
// overwrite a working blob. The replacement is one atomic row write. No key
// material is logged or returned.
func (m *Manager) RewrapKeyd(ctx context.Context) error {
	m.attempt.Lock()
	defer m.attempt.Unlock()
	if m.Sealed() {
		return contract.NewProblem(contract.CodeSealed, "vault is sealed; unseal it first")
	}
	h, ok := m.ring.(masterKeyHolder)
	if !ok || m.keyd == nil {
		return contract.NewProblem(contract.CodeNotGranted, "re-wrapping the master key is not available")
	}
	var wrapped []byte
	err := h.WithMasterKey(func(mk []byte) error {
		if err := VerifyMK(ctx, m.store, mk, m.log); err != nil {
			return contract.NewProblem(contract.CodeConflict, "the unsealed key no longer matches this database; restart and unseal again")
		}
		w, err := m.keyd.Wrap(ctx, mk)
		if err != nil {
			m.setKeyd(false)
			return err
		}
		back, err := m.keyd.Unwrap(ctx, w)
		if err != nil {
			return fmt.Errorf("keyd could not unwrap the new blob; the stored blob was not changed: %w", err)
		}
		defer crypto.Zero(back)
		if subtle.ConstantTimeCompare(back, mk) != 1 {
			return contract.NewProblem(contract.CodeInternal, "keyd returned a different key for the new blob; the stored blob was not changed")
		}
		wrapped = w
		return nil
	})
	if err != nil {
		m.log.Warn("keyd re-wrap failed; the stored wrapped key is unchanged", "code", string(contract.CodeOf(err)))
		return err
	}
	if err := m.store.PutSystem(ctx, SysMKWrappedKeyd, wrapped); err != nil {
		return err
	}
	m.setKeyd(true)
	m.log.Info("master key re-wrapped through keyd for this node; the next restart unseals through keyd")
	return nil
}

// Seal locks the keyring and returns to sealed (operator action / shutdown).
func (m *Manager) Seal() {
	m.attempt.Lock()
	defer m.attempt.Unlock()
	m.ring.Lock()
	m.setSealed("sealed by operator")
}

// Run drives the boot unseal: it retries keyd with capped exponential backoff
// until unsealed or ctx ends, then keeps keyd_healthy fresh. A rate_limited
// answer from keyd is honoured via its Retry-After.
func (m *Manager) Run(ctx context.Context) {
	minWait, maxWait := 5*time.Second, 60*time.Second
	if m.minWait > 0 {
		minWait, maxWait = m.minWait, m.minWait*4
	}
	wait := minWait
	for m.Sealed() {
		err := m.TryKeyd(ctx)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return
		}
		next := wait
		var p *contract.Problem
		if errors.As(err, &p) && p.RetryAfterS > 0 {
			next = max(next, time.Duration(p.RetryAfterS)*time.Second)
		}
		m.log.Warn("unseal via keyd failed; staying sealed", "reason", m.Status().SealReason, "retry_in", next)
		if !sleep(ctx, next) {
			return
		}
		wait = min(wait*2, maxWait)
	}
	every := 30 * time.Second
	if m.probeEvery > 0 {
		every = m.probeEvery
	}
	// Once unsealed the vault never reseals because keyd is down: the key is
	// already in memory. The probe only keeps keyd_healthy and warnings fresh.
	for sleep(ctx, every) {
		hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		m.probeKeyd(hctx)
		cancel()
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

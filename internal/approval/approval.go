// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package approval

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// EventSecretWritten is Notification.Event for an auto-activated secret write.
const EventSecretWritten = "secret.written"

// EventAccessRequested is Notification.Event for a newly filed agent access
// request. It prompts the operator; deciding still needs a passkey.
const EventAccessRequested = "access.requested"

// accessReasonRunes and accessNameRunes cap the agent-controlled text of an
// access-request notification.
const (
	accessReasonRunes = 80
	accessNameRunes   = 64
)

const (
	// PollAfterS is the poll_after_s hint sent with 202 pending_approval.
	PollAfterS = 3
	// MaxWindow caps a window scope.
	MaxWindow = 24 * time.Hour
	// MaxPendingPerAgent bounds how many pending approvals one agent may hold.
	MaxPendingPerAgent = 25
	// MaxReasonRunes caps the stored agent reason.
	MaxReasonRunes = 500

	defaultPollInterval = time.Second
)

// Notifier is told about new pending approvals. Implementations must be
// safe for concurrent use. Errors are logged by the caller's choice via
// Service.OnNotifyError and never affect the approval.
type Notifier interface {
	Notify(ctx context.Context, n Notification) error
}

// Notification is what notifiers see. It deliberately omits BodyPreview.
type Notification struct {
	// Event is "" for a new pending approval, EventSecretWritten for an
	// auto-activated agent secret write (no decision needed).
	Event      string
	ApprovalID string
	AgentID    string
	AgentName  string // EventAccessRequested only; untrusted plain text
	PathCount  int    // EventAccessRequested only; the paths themselves are never sent
	NodeID     string
	Kind       contract.ApprovalKind
	Summary    string // "GET /repos/x" or "lease pg"
	Service    string
	RuleID     string
	Reason     string
	ExpiresAt  time.Time
	URL        string // inbox link, if Service.BaseURL is set
}

// Service implements contract.Approvals over a contract.Store.
type Service struct {
	Store contract.Store
	Clock contract.Clock    // nil = SystemClock
	Audit contract.AuditLog // optional
	// Notifiers are fired (asynchronously) for each new pending approval.
	Notifiers []Notifier
	// BaseURL, if set, is the UI base used for notification links.
	BaseURL string
	// PollInterval is how often Await re-checks the clock for expiry
	// (decisions wake waiters immediately). Default 1s.
	PollInterval time.Duration
	// OnNotifyError is called when a notifier fails (optional).
	OnNotifyError func(error)

	mu      sync.Mutex
	waiters map[string][]chan struct{}
	wg      sync.WaitGroup
}

var _ contract.Approvals = (*Service)(nil)

func (s *Service) now() time.Time {
	if s.Clock == nil {
		return time.Now()
	}
	return s.Clock.Now()
}

// Flush waits for in-flight notifications (used by tests and shutdown).
func (s *Service) Flush() { s.wg.Wait() }

func newID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "apr_" + hex.EncodeToString(b[:])
}

func clean(r string) string {
	r = strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return c
	}, r)
	r = strings.TrimSpace(r)
	if rs := []rune(r); len(rs) > MaxReasonRunes {
		r = string(rs[:MaxReasonRunes])
	}
	return r
}

// expireLocked applies lazy expiry and persists it. Caller holds s.mu.
func (s *Service) expireLocked(ctx context.Context, a contract.Approval, now time.Time) (contract.Approval, error) {
	if (a.Status == contract.ApprovalPending || a.Status == contract.ApprovalApproved) && !now.Before(a.ExpiresAt) {
		wasPending := a.Status == contract.ApprovalPending
		a.Status = contract.ApprovalExpired
		if err := s.Store.UpdateApproval(ctx, a); err != nil {
			return a, err
		}
		if wasPending {
			s.wakeLocked(a.ID)
			s.audit(ctx, contract.Event{ActorType: contract.ActorSystem, Action: "approval.expire", Target: a.Action.String(), RuleID: a.RuleID,
				Meta: map[string]any{"approval_id": a.ID}})
		}
	}
	return a, nil
}

func (s *Service) wakeLocked(id string) {
	for _, ch := range s.waiters[id] {
		close(ch)
	}
	delete(s.waiters, id)
}

func (s *Service) audit(ctx context.Context, e contract.Event) {
	if s.Audit == nil {
		return
	}
	_, _ = s.Audit.Append(context.WithoutCancel(ctx), e)
}

// Request implements contract.Approvals. An identical pending request from
// the same agent (same action and rule) returns the existing approval, so a
// caller that retries does not spam the operator.
func (s *Service) Request(ctx context.Context, c contract.Caller, a contract.Action, ruleID, reason string) (contract.Approval, error) {
	if c.Kind != contract.CallerAgent || c.AgentID == "" {
		return contract.Approval{}, contract.NewProblem(contract.CodeNotGranted, "agent required")
	}
	kind := contract.ApprovalHTTP
	switch a.Kind {
	case contract.ActionHTTP:
	case contract.ActionLease, contract.ActionReveal:
		kind = contract.ApprovalLease
	case contract.ActionSecret:
		kind = contract.ApprovalSecret
	default:
		return contract.Approval{}, contract.NewProblem(contract.CodeInvalidRequest, "unsupported action kind")
	}
	reason = clean(reason)
	s.mu.Lock()
	now := s.now()
	pend, err := s.Store.ListApprovals(ctx, contract.ApprovalFilter{Status: contract.ApprovalPending, AgentID: c.AgentID})
	if err != nil {
		s.mu.Unlock()
		return contract.Approval{}, err
	}
	live := 0
	for _, p := range pend {
		p, err = s.expireLocked(ctx, p, now)
		if err != nil {
			s.mu.Unlock()
			return contract.Approval{}, err
		}
		if p.Status != contract.ApprovalPending {
			continue
		}
		if p.Action == a && p.RuleID == ruleID {
			s.mu.Unlock()
			return p, nil
		}
		live++
	}
	if live >= MaxPendingPerAgent {
		s.mu.Unlock()
		p := contract.NewProblem(contract.CodeRateLimited, "too many pending approvals")
		p.RetryAfterS = 30
		return contract.Approval{}, p
	}
	ap := contract.Approval{
		ID: newID(), AgentID: c.AgentID, NodeID: c.NodeID, Kind: kind, Action: a, RuleID: ruleID, Reason: reason,
		Status: contract.ApprovalPending, CreatedAt: now, ExpiresAt: now.Add(contract.ApprovalTTL),
	}
	if err := s.Store.CreateApproval(ctx, ap); err != nil {
		s.mu.Unlock()
		return contract.Approval{}, err
	}
	s.mu.Unlock()
	s.audit(ctx, contract.Event{ActorType: contract.ActorAgent, ActorID: c.AgentID, NodeID: c.NodeID, Action: "approval.request",
		Target: a.String(), Decision: string(contract.EffectNeedsApproval), RuleID: ruleID, Meta: map[string]any{"approval_id": ap.ID, "reason": reason}})
	s.notify(ap)
	return ap, nil
}

// AnnounceSecurity tells the notifiers about an operator security event
// (SEC-7: passkey removed, sign-out-everywhere, break-glass recovery). event
// is the audit action name ("operator.recovery"); the Ntfy title and Webhook
// event field both carry it.
func (s *Service) AnnounceSecurity(event, nodeID, summary, detail string) {
	if len(s.Notifiers) == 0 {
		return
	}
	n := Notification{Event: event, NodeID: nodeID, Summary: summary, Reason: clean(detail)}
	if s.BaseURL != "" {
		n.URL = strings.TrimRight(s.BaseURL, "/") + "/audit"
	}
	s.fire(n)
}

// Announce tells the notifiers about something that needs no decision (an
// auto-activated agent secret write, S26). It never touches the approval
// store; the notification has no approval id.
func (s *Service) Announce(c contract.Caller, summary, reason string) {
	if len(s.Notifiers) == 0 {
		return
	}
	n := Notification{Event: EventSecretWritten, AgentID: c.AgentID, NodeID: c.NodeID, Kind: contract.ApprovalSecret,
		Summary: summary, Reason: clean(reason)}
	if s.BaseURL != "" {
		n.URL = strings.TrimRight(s.BaseURL, "/") + "/secrets"
	}
	s.fire(n)
}

// AnnounceAccessRequest tells the notifiers that an agent filed a new access
// request. It carries the agent, node, number of paths, expiry and a link to
// the Approvals screen; never the paths. The agent name and reason are
// agent-controlled: control characters are stripped and the reason is cut to
// 80 characters. It is asynchronous and cannot affect the request.
func (s *Service) AnnounceAccessRequest(agentID, agentName, nodeID string, paths int, expires time.Time, reason string) {
	if len(s.Notifiers) == 0 {
		return
	}
	n := Notification{Event: EventAccessRequested, AgentID: agentID, AgentName: cut(clean(agentName), accessNameRunes), NodeID: nodeID,
		PathCount: paths, Reason: cut(clean(reason), accessReasonRunes), ExpiresAt: expires}
	if s.BaseURL != "" {
		base := strings.TrimSuffix(strings.TrimRight(s.BaseURL, "/"), "/approvals")
		n.URL = base + "/approvals"
	}
	s.fire(n)
}

// cut shortens r to at most n runes.
func cut(r string, n int) string {
	if rs := []rune(r); len(rs) > n {
		return strings.TrimSpace(string(rs[:n]))
	}
	return r
}

func (s *Service) notify(ap contract.Approval) {
	if len(s.Notifiers) == 0 {
		return
	}
	n := Notification{ApprovalID: ap.ID, AgentID: ap.AgentID, NodeID: ap.NodeID, Kind: ap.Kind, Summary: ap.Action.String(),
		Service: ap.Action.Service, RuleID: ap.RuleID, Reason: ap.Reason, ExpiresAt: ap.ExpiresAt}
	if s.BaseURL != "" {
		n.URL = strings.TrimRight(s.BaseURL, "/") + "/approvals?id=" + ap.ID
	}
	s.fire(n)
}

func (s *Service) fire(n Notification) {
	for _, nt := range s.Notifiers {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), notifyDeadline)
			defer cancel()
			if err := nt.Notify(ctx, n); err != nil && s.OnNotifyError != nil {
				s.OnNotifyError(err)
			}
		}()
	}
}

// Await implements contract.Approvals.
func (s *Service) Await(ctx context.Context, id string) (contract.Approval, error) {
	poll := s.PollInterval
	if poll <= 0 {
		poll = defaultPollInterval
	}
	for {
		s.mu.Lock()
		a, err := s.Store.GetApproval(ctx, id)
		if err == nil {
			a, err = s.expireLocked(ctx, a, s.now())
		}
		if err != nil {
			s.mu.Unlock()
			return contract.Approval{}, err
		}
		if a.Status != contract.ApprovalPending {
			s.mu.Unlock()
			return a, nil
		}
		ch := make(chan struct{})
		if s.waiters == nil {
			s.waiters = map[string][]chan struct{}{}
		}
		s.waiters[id] = append(s.waiters[id], ch)
		s.mu.Unlock()
		t := time.NewTimer(poll)
		select {
		case <-ch:
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			s.unregister(id, ch)
			return contract.Approval{}, ctx.Err()
		}
		t.Stop()
		s.unregister(id, ch)
	}
}

// unregister removes ch from the waiters of id (no-op if a wake already
// dropped it) so polling callers cannot grow the map.
func (s *Service) unregister(id string, ch chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ws := s.waiters[id]
	for i, w := range ws {
		if w == ch {
			ws = append(ws[:i], ws[i+1:]...)
			break
		}
	}
	if len(ws) == 0 {
		delete(s.waiters, id)
	} else {
		s.waiters[id] = ws
	}
}

// Decide implements contract.Approvals.
func (s *Service) Decide(ctx context.Context, id string, op contract.Caller, d contract.Verdict, scope contract.Scope) error {
	if op.Kind != contract.CallerOperator || op.OperatorID == "" {
		return contract.NewProblem(contract.CodeNotGranted, "operator required")
	}
	now := s.now()
	if su := time.Unix(op.StepUpAt, 0); op.StepUpAt <= 0 || su.After(now) || now.Sub(su) > contract.StepUpTTL {
		return contract.NewProblem(contract.CodeStepUpRequired, "fresh passkey assertion required")
	}
	if d != contract.VerdictApprove && d != contract.VerdictDeny {
		return contract.NewProblem(contract.CodeInvalidRequest, "verdict must be approve or deny")
	}
	if d == contract.VerdictApprove {
		switch scope.Mode {
		case contract.ScopeOnce:
			scope.Duration = 0
		case contract.ScopeWindow:
			if scope.Duration.D() <= 0 || scope.Duration.D() > MaxWindow {
				return contract.NewProblem(contract.CodeInvalidRequest, "window duration must be >0 and at most 24h")
			}
		default:
			return contract.NewProblem(contract.CodeInvalidRequest, "scope mode must be once or window")
		}
	} else {
		scope = contract.Scope{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.Store.GetApproval(ctx, id)
	if err != nil {
		return err
	}
	if d == contract.VerdictApprove && a.Kind == contract.ApprovalSecret {
		// A secret activation approves exactly one version, never a window.
		scope = contract.Scope{Mode: contract.ScopeOnce}
	}
	if d == contract.VerdictApprove && scope.Mode == contract.ScopeWindow && a.RuleID == "" {
		return contract.NewProblem(contract.CodeInvalidRequest, "window scope needs a policy rule")
	}
	if a, err = s.expireLocked(ctx, a, now); err != nil {
		return err
	}
	if a.Status != contract.ApprovalPending {
		return contract.ErrConflict
	}
	a.DecidedBy, a.DecidedAt, a.Scope = op.OperatorID, &now, scope
	if d == contract.VerdictApprove {
		a.Status = contract.ApprovalApproved
		if scope.Mode == contract.ScopeWindow {
			a.ExpiresAt = now.Add(scope.Duration.D())
		} else {
			a.ExpiresAt = now.Add(contract.ApprovalTTL) // time left to use a once approval
		}
	} else {
		a.Status = contract.ApprovalDenied
	}
	if err := s.Store.UpdateApproval(ctx, a); err != nil {
		return err
	}
	s.wakeLocked(id)
	s.audit(ctx, contract.Event{ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID, Action: "approval.decide",
		Target: a.Action.String(), Decision: string(d), RuleID: a.RuleID,
		Meta: map[string]any{"approval_id": id, "agent_id": a.AgentID, "scope": string(scope.Mode), "scope_s": int64(scope.Duration.D() / time.Second)}})
	return nil
}

// Withdraw cancels a still-pending approval on the system's behalf (no
// operator verdict): it becomes expired with no decider, so it can never
// count as approved. Anything not pending is left as is.
func (s *Service) Withdraw(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.Store.GetApproval(ctx, id)
	if err != nil {
		return err
	}
	if a.Status != contract.ApprovalPending {
		return nil
	}
	a.Status = contract.ApprovalExpired
	if err := s.Store.UpdateApproval(ctx, a); err != nil {
		return err
	}
	s.wakeLocked(id)
	s.audit(ctx, contract.Event{ActorType: contract.ActorSystem, Action: "approval.withdraw", Target: a.Action.String(), RuleID: a.RuleID,
		Meta: map[string]any{"approval_id": a.ID}})
	return nil
}

// Get implements contract.Approvals (applies lazy expiry).
func (s *Service) Get(ctx context.Context, id string) (contract.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.Store.GetApproval(ctx, id)
	if err != nil {
		return contract.Approval{}, err
	}
	return s.expireLocked(ctx, a, s.now())
}

// List implements contract.Approvals. Expiry is applied before filtering, so
// a status filter is honoured against the current state.
func (s *Service) List(ctx context.Context, f contract.ApprovalFilter) ([]contract.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	// Sweep stale pending/approved rows so filters see current state.
	for _, st := range []contract.ApprovalStatus{contract.ApprovalPending, contract.ApprovalApproved} {
		if f.Status != "" && f.Status != st && f.Status != contract.ApprovalExpired {
			continue
		}
		rows, err := s.Store.ListApprovals(ctx, contract.ApprovalFilter{Status: st, AgentID: f.AgentID})
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if _, err := s.expireLocked(ctx, r, now); err != nil {
				return nil, err
			}
		}
	}
	return s.Store.ListApprovals(ctx, f)
}

// Consume implements contract.Approvals.
func (s *Service) Consume(ctx context.Context, c contract.Caller, a contract.Action, ruleID string) (contract.Approval, bool, error) {
	if c.AgentID == "" {
		return contract.Approval{}, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	rows, err := s.Store.ListApprovals(ctx, contract.ApprovalFilter{Status: contract.ApprovalApproved, AgentID: c.AgentID})
	if err != nil {
		return contract.Approval{}, false, err
	}
	// Store returns newest first; oldest-first gives once approvals to the
	// request that has waited longest.
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		if r, err = s.expireLocked(ctx, r, now); err != nil {
			return contract.Approval{}, false, err
		}
		if r.Status != contract.ApprovalApproved || r.AgentID != c.AgentID || r.RuleID != ruleID {
			continue
		}
		switch r.Scope.Mode {
		case contract.ScopeOnce:
			if r.Action != a {
				continue
			}
			r.Status = contract.ApprovalConsumed
			if err := s.Store.UpdateApproval(ctx, r); err != nil {
				return contract.Approval{}, false, err
			}
		case contract.ScopeWindow:
			if ruleID == "" || r.Action.Kind != a.Kind || r.Action.Service != a.Service {
				continue
			}
		default:
			continue
		}
		return r, true, nil
	}
	return contract.Approval{}, false, nil
}

// PendingBody is the 202 body for a blocked caller.
func PendingBody(a contract.Approval) contract.PendingApproval {
	return contract.PendingApproval{Status: "pending_approval", ApprovalID: a.ID, PollAfterS: PollAfterS}
}

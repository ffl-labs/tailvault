// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package enrollment

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// JoinBroker mints the sealed, single-use tailnet join key for an approved
// path-B request (ADR §6.4). It is optional: without one, path B answers
// join_unavailable and the operator uses the existing manual auth-key flow.
type JoinBroker interface {
	Available() bool
	Claim(ctx context.Context, rec contract.EnrollmentRecord) (contract.EnrollmentJoin, error)
}

// Config wires the Service. Store, Policy, Audit and RequireStepUp are required.
type Config struct {
	Store  contract.Store
	Policy PolicyHost
	Audit  contract.AuditLog
	Clock  contract.Clock
	// EnrollTag is the one tag whose grant carries only {"enroll": true}.
	EnrollTag string
	// Operators lists the tailnet logins whose own devices may file path-B requests.
	Operators func() []string
	// RequireStepUp is the passkey freshness check (api: Operators.RequireStepUp).
	RequireStepUp func(contract.Caller) error
	TTL           time.Duration
	// VaultURL fills <vault-url> in the fixed agent messages.
	VaultURL string
	Join     JoinBroker
	// Notify announces a new request (ntfy/webhook); optional.
	Notify func(event, nodeID, summary, detail string)
	Log    *slog.Logger
}

// Service implements contract.Enrollments.
type Service struct {
	cfg Config

	mu       sync.Mutex // serialises creates so the caps and uniqueness checks are atomic
	denyMu   sync.Mutex
	lastDeny map[string]time.Time
	pollMu   sync.Mutex
	lastPoll map[string]time.Time
	claimMu  sync.Mutex // guards claiming: one mint at a time per request (ADR §6.4, m10)
	claiming map[string]bool
}

var _ contract.Enrollments = (*Service)(nil)

// New validates cfg and returns the service.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Policy == nil || cfg.Audit == nil || cfg.RequireStepUp == nil {
		return nil, errors.New("enrollment: Store, Policy, Audit and RequireStepUp are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = contract.SystemClock{}
	}
	if cfg.EnrollTag == "" {
		cfg.EnrollTag = contract.DefaultTagEnroll
	}
	if err := contract.ValidateTag(cfg.EnrollTag); err != nil {
		return nil, errors.New("enrollment: enrollment tag: " + err.Error())
	}
	if cfg.TTL <= 0 {
		cfg.TTL = contract.EnrollTTL
	}
	cfg.TTL = min(max(cfg.TTL, contract.EnrollTTLMin), contract.EnrollTTLMax)
	if cfg.Operators == nil {
		cfg.Operators = func() []string { return nil }
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Service{cfg: cfg, lastDeny: map[string]time.Time{}, lastPoll: map[string]time.Time{}}, nil
}

// Tag is the configured enrollment tag.
func (s *Service) Tag() string { return s.cfg.EnrollTag }

// ---- helpers ----

type callerPath int

const (
	pathNone callerPath = iota
	pathA               // node already carries the enrollment tag and the enroll grant
	pathB               // an operator's own untagged device; the host will create its agent node
)

func (s *Service) isOperatorLogin(login string) bool {
	login = strings.ToLower(strings.TrimSpace(login))
	return login != "" && slices.ContainsFunc(s.cfg.Operators(), func(o string) bool { return strings.ToLower(strings.TrimSpace(o)) == login })
}

// classify is the caller matrix of ADR §3.1. The identity comes from WhoIs,
// never from a header or the body.
func (s *Service) classify(c contract.Caller) callerPath {
	if c.Tagged() {
		if c.HasTag(s.cfg.EnrollTag) && c.MayEnroll() {
			return pathA
		}
		return pathNone
	}
	if s.isOperatorLogin(c.Login) {
		return pathB
	}
	return pathNone
}

func (s *Service) vars(rec contract.EnrollmentRecord) contract.EnrollVars {
	return contract.EnrollVars{ID: rec.ID, VaultURL: s.cfg.VaultURL, Expires: rec.ExpiresAt}
}

func (s *Service) notGranted() error {
	return contract.EnrollProblem(contract.CodeNotGranted, contract.EnrollSitAny, contract.EnrollVars{})
}

func (s *Service) now() time.Time { return s.cfg.Clock.Now().UTC() }

func (s *Service) audit(ctx context.Context, e contract.Event) error {
	e.TS = s.now()
	_, err := s.cfg.Audit.Append(ctx, e)
	return err
}

func (s *Service) auditBest(ctx context.Context, e contract.Event) {
	if err := s.audit(ctx, e); err != nil {
		s.cfg.Log.Error("enrollment: audit append failed", "action", e.Action, "err", err)
	}
}

func auditUnavailable() error {
	return contract.NewProblem(contract.CodeInternal, "audit log unavailable; nothing was changed")
}

// auditDeny records a refusal, coalesced to one event per (key, code) per
// minute so a flood cannot flood the chain (m5).
func (s *Service) auditDeny(ctx context.Context, e contract.Event, key string, code contract.ErrorCode) {
	k := key + "|" + string(code) + "|" + e.Action
	now := s.now()
	s.denyMu.Lock()
	if last, ok := s.lastDeny[k]; ok && now.Sub(last) < time.Minute {
		s.denyMu.Unlock()
		return
	}
	if len(s.lastDeny) > 4096 {
		clear(s.lastDeny)
	}
	s.lastDeny[k] = now
	s.denyMu.Unlock()
	e.Decision = "deny"
	if e.Meta == nil {
		e.Meta = map[string]any{}
	}
	e.Meta["code"] = string(code)
	s.auditBest(ctx, e)
}

func requireOperator(op contract.Caller) error {
	if op.Kind != contract.CallerOperator || op.OperatorID == "" {
		return contract.NewProblem(contract.CodeNotGranted, "operator required")
	}
	return nil
}

func newRequestID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("enrollment: entropy unavailable: " + err.Error())
	}
	return "enr_" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])
}

func newAgentID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("enrollment: entropy unavailable: " + err.Error())
	}
	return "agt_" + hex.EncodeToString(b[:])
}

func (s *Service) view(rec contract.EnrollmentRecord) contract.Enrollment {
	e := contract.Enrollment{ID: rec.ID, Status: rec.Status, ExpiresAt: rec.ExpiresAt, Fingerprint: rec.Fingerprint,
		AgentID: rec.AgentID, JoinRequired: rec.JoinRequired, JoinAvailable: s.cfg.Join != nil && s.cfg.Join.Available(),
		Reason: rec.RejectReason}
	if rec.Status == contract.EnrollPending {
		e.PollAfterS = contract.EnrollPollAfterS
	}
	return e
}

// ---- request validation ----

var nameRe = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// plainText accepts printable text only: no control or format (bidi) runes.
func plainText(v string, maxRunes int) bool {
	if !utf8.ValidString(v) || utf8.RuneCountInString(v) > maxRunes {
		return false
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func validateRequest(req contract.EnrollmentRequest) error {
	switch {
	case !nameRe.MatchString(req.Name):
		return invalid("name must match [a-z0-9-]{1,64}")
	case !plainText(req.Host, 128):
		return invalid("host must be plain text of at most 128 characters")
	case !plainText(req.Reason, 280):
		return invalid("reason must be plain text of at most 280 characters")
	case len(req.PublicKey) != ed25519.PublicKeySize:
		return invalid("public_key must be a raw 32-byte Ed25519 key")
	case len(req.Signature) != ed25519.SignatureSize:
		return invalid("signature must be an Ed25519 signature")
	}
	a := req.Access
	if !validAccessName(a.Name) || len(a.Name) > 64 {
		return invalid("access.name is required (at most 64 characters)")
	}
	switch a.Kind {
	case contract.AccessProfile, contract.AccessSameAs:
		if a.Params != nil {
			return invalid("access.params applies only to templates")
		}
	case contract.AccessTemplate:
		if a.Params != nil && (len(a.Params.Services) > 32 || len(a.Params.Leases) > 32 || len(a.Params.Namespace) > 128) {
			return invalid("access.params is too large")
		}
	default:
		return invalid("access.kind must be profile, same_as or template")
	}
	if j := req.Join; j != nil && (len(j.Recipient) > 200 || (j.Recipient != "" && !strings.HasPrefix(j.Recipient, "age1"))) {
		return invalid("join.recipient must be an age X25519 recipient")
	}
	return nil
}

func skewOK(now time.Time, ts int64) bool {
	n, m := now.Unix(), int64(contract.SignatureMaxSkew/time.Second)
	return ts >= n-m && ts <= n+m
}

func sameContent(rec contract.EnrollmentRecord, req contract.EnrollmentRequest) bool {
	a, b := rec.Access, req.Access
	pa, pb := a.Params, b.Params
	if (pa == nil) != (pb == nil) || (pa != nil && (pa.Namespace != pb.Namespace || !slices.Equal(pa.Services, pb.Services) || !slices.Equal(pa.Leases, pb.Leases))) {
		return false
	}
	return rec.Name == req.Name && rec.Host == req.Host && rec.Reason == req.Reason && a.Kind == b.Kind && a.Name == b.Name
}

// ---- create ----

// Create files a request (ADR §3.1, §3.2). Order of checks (m1): caller matrix,
// body schema, signature, and only then any lookup by key, signature or id.
func (s *Service) Create(ctx context.Context, c contract.Caller, authority string, req contract.EnrollmentRequest) (contract.Enrollment, bool, error) {
	nodeEv := contract.Event{ActorType: contract.ActorNode, NodeID: c.NodeID, Action: "enrollment.request",
		Meta: map[string]any{"node_name": c.NodeName, "login": c.Login, "tags": c.Tags}}
	path := s.classify(c)
	if path == pathNone {
		s.auditDeny(ctx, nodeEv, c.NodeID, contract.CodeNotGranted)
		return contract.Enrollment{}, false, s.notGranted()
	}
	if err := validateRequest(req); err != nil {
		return contract.Enrollment{}, false, err
	}
	// Path B hands the minted join key back sealed to this recipient; without one the request could
	// only fail at claim time, after the operator already approved it.
	if path == pathB && (req.Join == nil || req.Join.Recipient == "") {
		return contract.Enrollment{}, false, contract.NewProblem(contract.CodeInvalidRequest, "join.recipient is required from a host that is not yet on the tailnet")
	}
	now := s.now()
	if !skewOK(now, req.TS) {
		s.auditDeny(ctx, nodeEv, c.NodeID, contract.CodeBadSignature)
		return contract.Enrollment{}, false, contract.Problemf(contract.CodeBadSignature, "enrollment timestamp outside ±%s", contract.SignatureMaxSkew)
	}
	pub := ed25519.PublicKey(slices.Clone(req.PublicKey))
	if !ed25519.Verify(pub, contract.EnrollRequestSigningString(authority, req), req.Signature) {
		s.auditDeny(ctx, nodeEv, c.NodeID, contract.CodeBadSignature)
		return contract.Enrollment{}, false, contract.NewProblem(contract.CodeBadSignature, "enrollment signature invalid")
	}
	fp := contract.KeyFingerprint(pub)
	nodeEv.Meta["fp"] = fp

	if path == pathB && (s.cfg.Join == nil || !s.cfg.Join.Available()) {
		s.auditDeny(ctx, nodeEv, c.NodeID, contract.CodeJoinUnavailable)
		return contract.Enrollment{}, false, contract.EnrollProblem(contract.CodeJoinUnavailable, contract.EnrollSitAny, contract.EnrollVars{})
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	deny := func(code contract.ErrorCode, err error) (contract.Enrollment, bool, error) {
		s.auditDeny(ctx, nodeEv, c.NodeID, code)
		return contract.Enrollment{}, false, err
	}

	// A signature value is accepted once (m3): the same body again returns the
	// existing request while it is pending from the same node, else conflict.
	same, err := s.cfg.Store.ListEnrollments(ctx, contract.EnrollmentFilter{SigHash: contract.SignatureHash(req.Signature), Limit: 1})
	if err != nil {
		return contract.Enrollment{}, false, asProblem(err)
	}
	if len(same) > 0 {
		if prev := same[0]; prev.Status == contract.EnrollPending && now.Before(prev.ExpiresAt) && prev.Requester.NodeID == c.NodeID {
			return s.view(prev), false, nil
		}
		return deny(contract.CodeConflict, contract.NewProblem(contract.CodeConflict, "this request was already filed; create a new one with `tailvault enroll`"))
	}
	// The key is known: refused outright for a revoked agent, conflict otherwise.
	if ag, err := s.cfg.Store.GetAgentByFingerprint(ctx, fp); err == nil {
		if ag.Status == contract.AgentRevoked {
			// The signature verified above, so the caller holds this revoked key; naming the next step
			// reveals nothing to anyone else. The refusal itself is unchanged.
			return deny(contract.CodeNotGranted, contract.EnrollProblem(contract.CodeNotGranted, contract.EnrollSitRevoked,
				contract.EnrollVars{VaultURL: s.cfg.VaultURL}))
		}
		return deny(contract.CodeConflict, contract.NewProblem(contract.CodeConflict, "this key is already enrolled"))
	} else if !errors.Is(err, contract.ErrNotFound) {
		return contract.Enrollment{}, false, asProblem(err)
	}
	all, err := s.cfg.Store.ListEnrollments(ctx, contract.EnrollmentFilter{Status: contract.EnrollPending})
	if err != nil {
		return contract.Enrollment{}, false, asProblem(err)
	}
	var live []contract.EnrollmentRecord
	for _, r := range all {
		if now.Before(r.ExpiresAt) {
			live = append(live, r)
		}
	}
	// Idempotent retry: same node, same key, same content (a fresh timestamp and signature are fine).
	for _, r := range live {
		if r.Fingerprint != fp {
			continue
		}
		if r.Requester.NodeID == c.NodeID && sameContent(r, req) {
			return s.view(r), false, nil
		}
		return deny(contract.CodeConflict, contract.NewProblem(contract.CodeConflict, "a different request for this key is already pending"))
	}
	// One node, one enrollment agent (M2): a node with any agent row, in any status, cannot knock again.
	if path == pathA {
		ags, err := s.cfg.Store.ListAgents(ctx, contract.AgentFilter{NodeID: c.NodeID})
		if err != nil {
			return contract.Enrollment{}, false, asProblem(err)
		}
		if len(ags) > 0 {
			return deny(contract.CodeNotGranted, s.notGranted())
		}
	}
	// Agent names are unique among pending requests and non-revoked agents (m6).
	if s.nameTaken(ctx, req.Name, live) {
		return deny(contract.CodeConflict, contract.NewProblem(contract.CodeConflict, "an agent or pending request already uses this name; choose another --name"))
	}
	// Caps (T20).
	recent, err := s.cfg.Store.ListEnrollments(ctx, contract.EnrollmentFilter{NodeID: c.NodeID, CreatedFrom: now.Add(-time.Hour)})
	if err != nil {
		return contract.Enrollment{}, false, asProblem(err)
	}
	perNode, limit := 0, contract.EnrollMaxPendingTaggedNode
	if path == pathB {
		limit = contract.EnrollMaxPendingOperatorNode
	}
	for _, r := range live {
		if r.Requester.NodeID == c.NodeID {
			perNode++
		}
	}
	if len(recent) >= contract.EnrollMaxPerNodeHour || perNode >= limit || len(live) >= contract.EnrollMaxPendingGlobal {
		p := contract.NewProblem(contract.CodeRateLimited, "too many enrollment requests; wait and retry")
		p.RetryAfterS = 60
		return deny(contract.CodeRateLimited, p)
	}

	rec := contract.EnrollmentRecord{
		ID: newRequestID(), Status: contract.EnrollPending,
		Requester: contract.EnrollmentRequester{NodeID: c.NodeID, NodeName: c.NodeName, Login: c.Login, Tags: slices.Clone(c.Tags), Addr: c.Addr.String()},
		Name:      req.Name, Host: req.Host, Reason: req.Reason, Access: req.Access, PublicKey: slices.Clone(req.PublicKey),
		Fingerprint: fp, SigHash: contract.SignatureHash(req.Signature), JoinRequired: path == pathB,
		CreatedAt: now, ExpiresAt: now.Add(s.cfg.TTL), UpdatedAt: now,
	}
	if path == pathB && req.Join != nil {
		rec.JoinRecip = req.Join.Recipient // kept only on path B (m4)
	}
	// profile_unknown and friends are answered only to callers allowed to file requests (T13).
	st, err := s.cfg.Policy.State(ctx)
	if err != nil {
		return contract.Enrollment{}, false, asProblem(err)
	}
	pl, _, err := s.plan(ctx, rec, st, contract.EnrollmentPreviewOptions{})
	if err != nil {
		return deny(contract.CodeOf(err), asProblem(err))
	}
	if err := s.audit(ctx, contract.Event{ActorType: contract.ActorNode, NodeID: c.NodeID, Action: "enrollment.request", Target: rec.ID, Decision: "pending",
		Meta: map[string]any{"request_id": rec.ID, "node_name": c.NodeName, "login": c.Login, "tags": c.Tags, "fp": fp,
			"access_kind": req.Access.Kind, "access_name": req.Access.Name, "plan_digest": pl.PlanDigest, "host": req.Host, "path": pathName(path)}}); err != nil {
		return contract.Enrollment{}, false, auditUnavailable()
	}
	if err := s.cfg.Store.CreateEnrollment(ctx, rec); err != nil {
		if errors.Is(err, contract.ErrConflict) {
			return contract.Enrollment{}, false, contract.NewProblem(contract.CodeConflict, "this request was already filed")
		}
		return contract.Enrollment{}, false, asProblem(err)
	}
	if s.cfg.Notify != nil {
		s.cfg.Notify("enrollment.requested", c.NodeID, "Agent enrollment request "+rec.ID, "from "+nodeLabel(c)+": "+truncate(req.Reason, 120))
	}
	return s.view(rec), true, nil
}

func pathName(p callerPath) string {
	if p == pathB {
		return "private_node"
	}
	return "tagged"
}

func nodeLabel(c contract.Caller) string {
	if c.NodeName != "" {
		return c.NodeName
	}
	return c.NodeID
}

func truncate(v string, n int) string {
	r := []rune(v)
	if len(r) <= n {
		return v
	}
	return string(r[:n]) + "…"
}

func (s *Service) nameTaken(ctx context.Context, name string, livePending []contract.EnrollmentRecord) bool {
	for _, r := range livePending {
		if r.Name == name {
			return true
		}
	}
	ags, err := s.cfg.Store.ListAgents(ctx, contract.AgentFilter{})
	if err != nil {
		return true // fail closed
	}
	return slices.ContainsFunc(ags, func(a contract.Agent) bool { return a.Status != contract.AgentRevoked && a.Name == name })
}

// ---- poll and join (requester only) ----

func notFound() error {
	return contract.NewProblem(contract.CodeNotFound, "enrollment request not found")
}

// requesterRecord authenticates a poll or join: the caller must be in the
// matrix, the id must exist, the WhoIs node must be the requester, and the
// header must carry a valid proof by the enrolled key. Every failure after the
// matrix is the same not_found (M3), so ids cannot be probed.
func (s *Service) requesterRecord(ctx context.Context, c contract.Caller, authority, id, method, path, proof string) (contract.EnrollmentRecord, error) {
	if s.classify(c) == pathNone {
		return contract.EnrollmentRecord{}, s.notGranted()
	}
	rec, err := s.cfg.Store.GetEnrollment(ctx, id)
	if err != nil {
		if errors.Is(err, contract.ErrNotFound) {
			return contract.EnrollmentRecord{}, notFound()
		}
		return contract.EnrollmentRecord{}, asProblem(err)
	}
	if rec.Requester.NodeID != c.NodeID || !s.proofOK(rec, authority, method, path, proof) {
		return contract.EnrollmentRecord{}, notFound()
	}
	return rec, nil
}

func (s *Service) proofOK(rec contract.EnrollmentRecord, authority, method, path, header string) bool {
	rest, ok := strings.CutPrefix(header, "v1 ")
	if !ok {
		return false
	}
	var ts int64
	var sig []byte
	var haveTS, haveSig bool
	for part := range strings.SplitSeq(rest, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return false
		}
		switch k {
		case "ts":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return false
			}
			ts, haveTS = n, true
		case "sig":
			b, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return false
			}
			sig, haveSig = b, true
		}
	}
	if !haveTS || !haveSig || !skewOK(s.now(), ts) || len(rec.PublicKey) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(rec.PublicKey), contract.EnrollProofSigningString(authority, rec.ID, method, path, ts), sig)
}

// Get is the requester's poll. It never returns the plan.
func (s *Service) Get(ctx context.Context, c contract.Caller, authority, id, method, path, proof string) (contract.Enrollment, error) {
	rec, err := s.requesterRecord(ctx, c, authority, id, method, path, proof)
	if err != nil {
		return contract.Enrollment{}, err
	}
	now := s.now()
	s.pollMu.Lock()
	if last, ok := s.lastPoll[id]; ok && now.Sub(last) < 2*time.Second {
		s.pollMu.Unlock()
		p := contract.NewProblem(contract.CodeRateLimited, "poll no more than once every 2 seconds")
		p.RetryAfterS = 2
		return contract.Enrollment{}, p
	}
	if len(s.lastPoll) > 4096 {
		clear(s.lastPoll)
	}
	s.lastPoll[id] = now
	s.pollMu.Unlock()
	rec = s.expireIfDue(ctx, rec)
	return s.view(rec), nil
}

// ClaimJoin mints the sealed join key once, after approval (path B).
func (s *Service) ClaimJoin(ctx context.Context, c contract.Caller, authority, id, method, path, proof string) (contract.EnrollmentJoin, error) {
	rec, err := s.requesterRecord(ctx, c, authority, id, method, path, proof)
	if err != nil {
		return contract.EnrollmentJoin{}, err
	}
	rec = s.expireIfDue(ctx, rec)
	if !rec.JoinRequired {
		return contract.EnrollmentJoin{}, contract.NewProblem(contract.CodeConflict, "this request needs no join key")
	}
	if s.cfg.Join == nil || !s.cfg.Join.Available() {
		return contract.EnrollmentJoin{}, contract.EnrollProblem(contract.CodeJoinUnavailable, contract.EnrollSitAny, s.vars(rec))
	}
	switch rec.Status {
	case contract.EnrollPending:
		return contract.EnrollmentJoin{}, contract.EnrollProblem(contract.CodeEnrollmentPending, contract.EnrollSitPending, s.vars(rec))
	case contract.EnrollRejected:
		return contract.EnrollmentJoin{}, contract.EnrollProblem(contract.CodeApprovalDenied, contract.EnrollSitRejected, s.vars(rec))
	case contract.EnrollExpired:
		return contract.EnrollmentJoin{}, contract.EnrollProblem(contract.CodeNotEnrolled, contract.EnrollSitExpired, s.vars(rec))
	}
	if rec.JoinClaimedAt != nil {
		return contract.EnrollmentJoin{}, contract.NewProblem(contract.CodeConflict, "the join key was already claimed")
	}
	// One mint at a time per request; the record is read again under the claim, so a claim that
	// finished meanwhile is seen. join_claimed_at is set only after the sealed key is ready.
	s.claimMu.Lock()
	if s.claiming == nil {
		s.claiming = map[string]bool{}
	}
	if s.claiming[rec.ID] {
		s.claimMu.Unlock()
		return contract.EnrollmentJoin{}, contract.NewProblem(contract.CodeConflict, "the join key is already being claimed")
	}
	s.claiming[rec.ID] = true
	s.claimMu.Unlock()
	defer func() { s.claimMu.Lock(); delete(s.claiming, rec.ID); s.claimMu.Unlock() }()
	cur, err := s.cfg.Store.GetEnrollment(ctx, rec.ID)
	if err != nil {
		return contract.EnrollmentJoin{}, contract.NewProblem(contract.CodeConflict, "the join key was already claimed")
	}
	if cur.JoinClaimedAt != nil || cur.Status != contract.EnrollApproved {
		return contract.EnrollmentJoin{}, contract.NewProblem(contract.CodeConflict, "the join key was already claimed")
	}
	rec = cur
	// The join key is only for an agent that can still bind: active, unbound and inside the window
	// (ADR §3.6). Otherwise a revoked or reaped agent's requester could mint a fresh tagged node.
	ag, err := s.cfg.Store.GetAgent(ctx, rec.AgentID)
	if err != nil || ag.Status != contract.AgentActive {
		return contract.EnrollmentJoin{}, contract.EnrollProblem(contract.CodeNotEnrolled, contract.EnrollSitExpired, s.vars(rec))
	}
	if ag.NodeID != "" {
		return contract.EnrollmentJoin{}, contract.NewProblem(contract.CodeConflict, "the agent is already bound to a node")
	}
	if ag.BindUntil == nil || !s.now().Before(*ag.BindUntil) {
		return contract.EnrollmentJoin{}, contract.EnrollProblem(contract.CodeNotEnrolled, contract.EnrollSitExpired, s.vars(rec))
	}
	j, err := s.cfg.Join.Claim(ctx, rec)
	if err != nil {
		return contract.EnrollmentJoin{}, asProblem(err)
	}
	now := s.now()
	rec.JoinClaimedAt, rec.UpdatedAt = &now, now
	// Compare-and-set on the status only; a concurrent second claim is stopped by JoinClaimedAt above
	// and by the broker's own once-per-request rule.
	if err := s.cfg.Store.UpdateEnrollment(ctx, rec, contract.EnrollApproved); err != nil {
		return contract.EnrollmentJoin{}, contract.NewProblem(contract.CodeConflict, "the join key was already claimed")
	}
	return j, nil
}

// expireIfDue persists the expired state of a pending request past its TTL and
// returns the current record.
func (s *Service) expireIfDue(ctx context.Context, rec contract.EnrollmentRecord) contract.EnrollmentRecord {
	if rec.Status != contract.EnrollPending || s.now().Before(rec.ExpiresAt) {
		return rec
	}
	next := rec
	next.Status, next.UpdatedAt = contract.EnrollExpired, s.now()
	if err := s.cfg.Store.UpdateEnrollment(ctx, next, contract.EnrollPending); err != nil {
		if cur, gerr := s.cfg.Store.GetEnrollment(ctx, rec.ID); gerr == nil {
			return cur // lost the race to a decision
		}
		return rec
	}
	s.auditBest(ctx, contract.Event{ActorType: contract.ActorSystem, Action: "enrollment.expire", Target: rec.ID, Decision: "expire",
		Meta: map[string]any{"request_id": rec.ID}})
	return next
}

// ---- operator side ----

func (s *Service) loadPending(ctx context.Context, id string) (contract.EnrollmentRecord, error) {
	rec, err := s.cfg.Store.GetEnrollment(ctx, id)
	if err != nil {
		if errors.Is(err, contract.ErrNotFound) {
			return rec, notFound()
		}
		return rec, asProblem(err)
	}
	rec = s.expireIfDue(ctx, rec)
	if rec.Status != contract.EnrollPending {
		return rec, contract.Problemf(contract.CodeConflict, "request is %s, not pending; reload", rec.Status)
	}
	return rec, nil
}

// List returns the requests with their server-computed plans (pending ones are
// planned against the current policy).
func (s *Service) List(ctx context.Context, op contract.Caller, status contract.EnrollmentStatus) ([]contract.EnrollmentAdminView, error) {
	if err := requireOperator(op); err != nil {
		return nil, err
	}
	if status != "" && !status.Valid() {
		return nil, invalid("unknown enrollment status")
	}
	recs, err := s.cfg.Store.ListEnrollments(ctx, contract.EnrollmentFilter{Status: status})
	if err != nil {
		return nil, asProblem(err)
	}
	st, serr := s.cfg.Policy.State(ctx)
	out := make([]contract.EnrollmentAdminView, 0, len(recs))
	for i := range recs {
		recs[i] = s.expireIfDue(ctx, recs[i])
	}
	for _, rec := range recs {
		if status != "" && rec.Status != status {
			continue
		}
		v := contract.EnrollmentAdminView{
			Enrollment: s.view(rec), Requester: rec.Requester, Declared: contract.EnrollmentDeclared{Name: rec.Name, Host: rec.Host, Reason: rec.Reason},
			Access: rec.Access, Path: "tagged", CreatedAt: rec.CreatedAt, DecidedBy: rec.DecidedBy, DecidedAt: rec.DecidedAt,
			AppliedVer: rec.AppliedVersion, Warnings: s.warnings(rec, recs),
		}
		if rec.JoinRequired {
			v.Path = "private_node"
		}
		if rec.Status == contract.EnrollPending {
			if serr != nil {
				v.PlanError = "policy unavailable"
			} else if pl, _, perr := s.plan(ctx, rec, st, contract.EnrollmentPreviewOptions{}); perr != nil {
				v.PlanError = planErrText(perr)
			} else {
				v.Plan = &pl
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func planErrText(err error) string {
	p := asProblem(err).(*contract.Problem)
	if p.Detail != "" {
		return string(p.Code) + ": " + p.Detail
	}
	return string(p.Code)
}

// Warning chips shown beside unverified fields (ADR §4.3, M2).
const (
	WarnHostMismatch = "host_mismatch"   // declared host differs from the WhoIs node name
	WarnLookAlike    = "look_alike"      // another pending request declares the same name or host
	WarnManyFromUser = "many_from_login" // the same login filed more than one request
)

func (s *Service) warnings(rec contract.EnrollmentRecord, all []contract.EnrollmentRecord) []string {
	w := []string{}
	if rec.Requester.NodeName != "" && !strings.EqualFold(rec.Host, rec.Requester.NodeName) &&
		!strings.EqualFold(strings.SplitN(rec.Requester.NodeName, ".", 2)[0], rec.Host) {
		w = append(w, WarnHostMismatch)
	}
	if rec.Status != contract.EnrollPending {
		return w
	}
	var like, byLogin bool
	for _, o := range all {
		if o.ID == rec.ID || o.Status != contract.EnrollPending {
			continue
		}
		if o.Name == rec.Name || (o.Host != "" && strings.EqualFold(o.Host, rec.Host)) {
			like = true
		}
		if rec.Requester.Login != "" && o.Requester.Login == rec.Requester.Login {
			byLogin = true
		}
	}
	if like {
		w = append(w, WarnLookAlike)
	}
	if byLogin {
		w = append(w, WarnManyFromUser)
	}
	return w
}

// Preview computes the plan for the chosen options. It changes no state.
func (s *Service) Preview(ctx context.Context, op contract.Caller, id string, o contract.EnrollmentPreviewOptions) (contract.EnrollmentPlan, error) {
	if err := requireOperator(op); err != nil {
		return contract.EnrollmentPlan{}, err
	}
	rec, err := s.loadPending(ctx, id)
	if err != nil {
		return contract.EnrollmentPlan{}, err
	}
	st, err := s.cfg.Policy.State(ctx)
	if err != nil {
		return contract.EnrollmentPlan{}, asProblem(err)
	}
	pl, _, err := s.plan(ctx, rec, st, o)
	if err != nil {
		return contract.EnrollmentPlan{}, asProblem(err)
	}
	return pl, nil
}

// Reject narrows only (the request just dies), so it needs no step-up.
func (s *Service) Reject(ctx context.Context, op contract.Caller, id, reason string) (contract.Enrollment, error) {
	if err := requireOperator(op); err != nil {
		return contract.Enrollment{}, err
	}
	if !plainText(reason, 280) {
		return contract.Enrollment{}, invalid("reason must be plain text of at most 280 characters")
	}
	rec, err := s.loadPending(ctx, id)
	if err != nil {
		return contract.Enrollment{}, err
	}
	now := s.now()
	rec.Status, rec.DecidedBy, rec.DecidedAt, rec.RejectReason, rec.UpdatedAt = contract.EnrollRejected, op.OperatorID, &now, reason, now
	if err := s.cfg.Store.UpdateEnrollment(ctx, rec, contract.EnrollPending); err != nil {
		if errors.Is(err, contract.ErrConflict) || errors.Is(err, contract.ErrNotFound) {
			return contract.Enrollment{}, contract.NewProblem(contract.CodeConflict, "request was decided or expired meanwhile; reload")
		}
		return contract.Enrollment{}, asProblem(err)
	}
	s.auditBest(ctx, contract.Event{ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID, Action: "enrollment.reject",
		Target: rec.ID, Decision: "deny", Meta: map[string]any{"request_id": rec.ID, "fp": rec.Fingerprint, "reason_present": reason != ""}})
	return s.view(rec), nil
}

// Approve applies the plan the operator saw (ADR §3.5). It follows the policy
// apply discipline: lock, recheck the digest against the current policy, audit
// first and fail closed, one store transaction, then the engine load.
func (s *Service) Approve(ctx context.Context, op contract.Caller, id string, a contract.EnrollmentApproval) (contract.Enrollment, error) {
	if err := requireOperator(op); err != nil {
		return contract.Enrollment{}, err
	}
	denyEv := contract.Event{ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID, Action: "enrollment.approve", Target: id,
		Meta: map[string]any{"request_id": id}}
	if err := s.cfg.RequireStepUp(op); err != nil {
		s.auditDeny(ctx, denyEv, op.OperatorID, contract.CodeOf(err))
		return contract.Enrollment{}, err
	}
	fail := func(err error) (contract.Enrollment, error) {
		code := contract.CodeOf(err)
		s.auditDeny(ctx, denyEv, op.OperatorID+"|"+id, code)
		return contract.Enrollment{}, asProblem(err)
	}

	unlock := s.cfg.Policy.Lock()
	defer unlock()

	rec, err := s.loadPending(ctx, id)
	if err != nil {
		return fail(err)
	}
	st, err := s.cfg.Policy.State(ctx)
	if err != nil {
		return fail(err)
	}
	opts := contract.EnrollmentPreviewOptions{Mode: a.Mode, ExcludeServices: a.ExcludeServices, AccessOverride: a.AccessOverride}
	pl, r, err := s.plan(ctx, rec, st, opts)
	if err != nil {
		return fail(err)
	}
	// TOCTOU guard: the operator approves a digest, and exactly that is applied.
	if pl.PlanDigest != a.PlanDigest || st.Version != a.PolicyVersion || st.SHA256 != a.PolicySHA256 {
		return fail(contract.NewProblem(contract.CodeConflict, "the plan changed since it was shown (policy or options); reload it and review it again"))
	}
	if ags, aerr := s.cfg.Store.ListAgents(ctx, contract.AgentFilter{}); aerr != nil {
		return fail(aerr)
	} else if slices.ContainsFunc(ags, func(x contract.Agent) bool { return x.Status != contract.AgentRevoked && x.Name == rec.Name }) {
		return fail(contract.NewProblem(contract.CodeConflict, "an agent with this name exists now; reject this request"))
	}

	create := r.action == contract.ActionCreateProfile
	nextVersion, nextSHA := st.Version, st.SHA256
	if create {
		sum := sha256.Sum256(r.nextDoc)
		nextVersion, nextSHA = st.Version+1, hex.EncodeToString(sum[:])
	}
	stepAge := 0
	if op.StepUpAt != 0 {
		stepAge = int(s.now().Unix() - op.StepUpAt)
	}
	meta := map[string]any{"request_id": rec.ID, "fp": rec.Fingerprint, "plan_digest": pl.PlanDigest, "action": r.action, "profile": r.profile,
		"policy_version_before": st.Version, "policy_sha256_before": st.SHA256, "policy_version_after": nextVersion, "policy_sha256_after": nextSHA,
		"mode": r.mode, "exclude_services": pl.ExcludeServices, "widens": pl.Widens, "step_up_age_s": stepAge,
		"requested": rec.Access.Kind + ":" + rec.Access.Name, "approving": r.eff.Kind + ":" + r.eff.Name, "operator_override": r.override != nil}
	// Audit first, fail closed (the audit chain is a separate module, not part of the store transaction).
	if err := s.audit(ctx, contract.Event{ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
		Action: "enrollment.approve", Target: rec.ID, Decision: "allow", Meta: meta}); err != nil {
		return contract.Enrollment{}, auditUnavailable()
	}
	if create {
		if err := s.audit(ctx, contract.Event{ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
			Action: "policy.apply", Target: "policy v" + strconv.Itoa(nextVersion), Decision: "allow",
			Meta: map[string]any{"sha256": nextSHA, "via": "enrollment " + rec.ID, "widened": 1}}); err != nil {
			return contract.Enrollment{}, auditUnavailable()
		}
	}

	var agent contract.Agent
	now := s.now()
	txErr := s.cfg.Store.Tx(ctx, func(tx contract.Store) error {
		if !s.now().Before(rec.ExpiresAt) {
			return contract.NewProblem(contract.CodeConflict, "request expired; reload")
		}
		if create {
			if err := tx.InsertPolicyDoc(ctx, contract.PolicyDoc{Version: nextVersion, YAML: r.nextDoc, SHA256: nextSHA,
				AppliedBy: op.OperatorID, AppliedAt: now}); err != nil {
				return err
			}
			if err := s.cfg.Policy.SyncProfiles(ctx, tx, r.nextDoc, nextVersion); err != nil {
				return err
			}
		}
		prof, err := tx.GetProfileByName(ctx, r.profile)
		if errors.Is(err, contract.ErrNotFound) {
			prof = contract.Profile{ID: newProfileID(), Name: r.profile, PolicyVersion: nextVersion}
			err = tx.UpsertProfile(ctx, prof)
		}
		if err != nil {
			return err
		}
		agent = contract.Agent{ID: newAgentID(), ProfileID: prof.ID, Profile: r.profile, Name: rec.Name, NodeName: rec.Requester.NodeName,
			PubKeyEd25519: slices.Clone(rec.PublicKey), Fingerprint: rec.Fingerprint, Status: contract.AgentActive, EnrolledBy: op.OperatorID,
			Origin: contract.AgentOriginEnrollment, CreatedAt: now}
		if r.agentTTL > 0 {
			exp := now.Add(r.agentTTL) // template bound (ci: 24h); the agent must be re-approved after it
			agent.ExpiresAt = &exp
		}
		if rec.JoinRequired {
			// Path B: the host creates its own node; it binds on its first signed session within the window.
			bu := now.Add(contract.EnrollBindWindow)
			agent.Tags, agent.BindUntil = []string{s.cfg.EnrollTag}, &bu
		} else {
			agent.NodeID, agent.Tags = rec.Requester.NodeID, slices.Clone(rec.Requester.Tags)
		}
		if err := tx.CreateAgent(ctx, agent); err != nil {
			return err
		}
		done := rec
		done.Status, done.DecidedBy, done.DecidedAt, done.UpdatedAt = contract.EnrollApproved, op.OperatorID, &now, now
		done.AgentID, done.Mode, done.ExcludeSvcs = agent.ID, r.mode, pl.ExcludeServices
		eff := r.eff
		done.Effective = &eff
		done.AppliedDigest, done.AppliedVersion, done.AppliedSHA256, done.StepUpAgeS = pl.PlanDigest, nextVersion, nextSHA, stepAge
		rec = done
		return tx.UpdateEnrollment(ctx, done, contract.EnrollPending)
	})
	if txErr != nil {
		err := txErr
		if errors.Is(txErr, contract.ErrConflict) || errors.Is(txErr, contract.ErrNotFound) {
			err = contract.NewProblem(contract.CodeConflict, "policy, agents or the request changed concurrently; reload and review again")
		}
		// The approval was audited as allow; record that it did not happen.
		s.auditBest(ctx, contract.Event{ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID, Action: "enrollment.approve",
			Target: id, Decision: "deny", Meta: map[string]any{"request_id": id, "code": string(contract.CodeOf(asProblem(err))), "after_audit": true}})
		return contract.Enrollment{}, asProblem(err)
	}
	if create {
		if err := s.cfg.Policy.Load(ctx, r.nextDoc); err != nil {
			s.cfg.Log.Error("enrollment: policy stored but not activated", "version", nextVersion, "err", err)
			return contract.Enrollment{}, contract.NewProblem(contract.CodeInternal, "policy stored but could not be activated")
		}
	}
	s.auditBest(ctx, contract.Event{ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID, Action: "agent.approve",
		Target: agent.ID, Decision: "allow", Meta: map[string]any{"via": "enrollment " + rec.ID, "profile": r.profile}})
	return s.view(rec), nil
}

func newProfileID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("enrollment: entropy unavailable: " + err.Error())
	}
	return "prf_" + hex.EncodeToString(b[:])
}

// ---- reaper ----

// Sweep expires pending requests past their TTL, revokes enrollment agents
// that never bound inside the bind window, and deletes dead rows after the
// retention period.
func (s *Service) Sweep(ctx context.Context) {
	now := s.now()
	if pend, err := s.cfg.Store.ListEnrollments(ctx, contract.EnrollmentFilter{Status: contract.EnrollPending}); err == nil {
		for _, r := range pend {
			s.expireIfDue(ctx, r)
		}
	}
	if ags, err := s.cfg.Store.ListAgents(ctx, contract.AgentFilter{}); err == nil {
		for _, ag := range ags {
			if ag.Origin != contract.AgentOriginEnrollment || ag.NodeID != "" || ag.BindUntil == nil || now.Before(*ag.BindUntil) || ag.Status == contract.AgentRevoked {
				continue
			}
			err := s.cfg.Store.Tx(ctx, func(tx contract.Store) error {
				if err := tx.UpdateAgentStatus(ctx, ag.ID, contract.AgentRevoked, "system"); err != nil {
					return err
				}
				_, err := tx.DeleteSessionsForPrincipal(ctx, ag.ID)
				return err
			})
			if err != nil {
				s.cfg.Log.Warn("enrollment: bind-expiry revoke failed", "agent", ag.ID, "err", err)
				continue
			}
			s.auditBest(ctx, contract.Event{ActorType: contract.ActorSystem, Action: "agent.bind_expire", Target: ag.ID, Decision: "deny",
				Meta: map[string]any{"agent_id": ag.ID}})
		}
	}
	if _, err := s.cfg.Store.DeleteEnrollmentsBefore(ctx, now.Add(-contract.EnrollRetention)); err != nil {
		s.cfg.Log.Warn("enrollment: retention sweep failed", "err", err)
	}
}

// Run sweeps every tick until ctx ends.
func (s *Service) Run(ctx context.Context, tick time.Duration) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Sweep(ctx)
		}
	}
}

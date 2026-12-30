// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package human implements operator (human) authentication for Tailvault
// (SPEC §4 "Humans", slice S6): WebAuthn passkeys with discoverable
// credentials (one required, two recommended), an operator-node check via
// Tailscale WhoIs, a __Host- session cookie (12h idle / 24h absolute) and
// passkey step-up (fresh assertion within contract.StepUpTTL).
//
// Setup window (SPEC TOFU init): until an operator login has completed setup
// (RequiredPasskeys registered), any device owned by that login (and listed in
// operators) may register passkeys without authenticating. Afterwards
// registering needs a session plus fresh step-up. The only way to re-open
// registration once setup is done is the kit-gated operator recovery
// (recovery.go), which opens a 15-minute window bound to one login and node.
//
// Agent authentication lives in the parent package (S5); this package never
// touches agent sessions.
package human

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/identity"
)

const (
	// RequiredPasskeys is how many passkeys an operator must register before
	// login is possible. One is enough, so nobody needs a hardware key to
	// start. The first passkey also closes unauthenticated registration: a
	// second one is added from a signed-in session.
	RequiredPasskeys = 1
	// RecommendedPasskeys is how many the console urges an operator to keep, on
	// separate authenticators, so losing one does not mean using the kit.
	RecommendedPasskeys = 2
	// IdleTimeout and AbsoluteTimeout bound an operator session.
	IdleTimeout     = 12 * time.Hour
	AbsoluteTimeout = 24 * time.Hour
	// ChallengeTTL is how long a begun ceremony stays valid.
	ChallengeTTL = 5 * time.Minute

	// maxChallenges is the global backstop on pending ceremonies. The real
	// limits are per node and per login (below): a node that exceeds its
	// quota evicts its own oldest ceremony and never affects other nodes.
	maxChallenges = 1024
	// maxChallengesPerNode and maxChallengesPerLogin bound the live ceremonies
	// one node, respectively one operator login (across its nodes), may hold.
	maxChallengesPerNode  = 8
	maxChallengesPerLogin = 32
	// idleRefreshEvery limits how often a sliding idle expiry is rewritten.
	idleRefreshEvery = 5 * time.Minute
)

// Config configures a Service.
type Config struct {
	Store    contract.Store
	Identity contract.IdentityResolver
	// Operators returns the Tailscale logins allowed to use the console
	// (config `operators`). It is consulted on every request, so removing a
	// login revokes access immediately.
	Operators func() []string
	// RPID is the WebAuthn relying-party ID (the MagicDNS host name) and
	// Origins the allowed browser origins (https://<host>).
	RPID           string
	RPName         string
	Origins        []string
	Clock          contract.Clock
	CookieInsecure bool // tests only: omit Secure (the __Host- prefix still forbids it in browsers)

	// SEC-7 (all optional). Audit receives operator.passkey.* /
	// operator.recovery events; Notify fans security events out to ntfy /
	// webhook (approval.Service.AnnounceSecurity); VerifyKit proves a pasted
	// recovery kit against the vault's MK (unseal.Manager.VerifyRecoveryKit) —
	// without it POST /v1/system/operator-recovery is refused.
	Audit     contract.AuditLog
	Notify    func(event, nodeID, summary, detail string)
	VerifyKit func(ctx context.Context, kit string) error
	Log       *slog.Logger
}

// Service is the operator authenticator. It implements contract.Authenticator.
type Service struct {
	cfg Config
	wa  *webauthn.WebAuthn
	clk contract.Clock
	log *slog.Logger

	mu      sync.Mutex
	chal    map[string]*challenge
	chalSeq uint64

	recLim peerLimiter // POST /v1/system/operator-recovery attempts per peer
	setLim peerLimiter // setup-code attempts per peer
}

type challengeKind int

const (
	kindRegister challengeKind = iota + 1
	kindLogin
	kindStepUp
)

type challenge struct {
	kind   challengeKind
	sd     webauthn.SessionData
	nodeID string
	login  string // lower-cased operator login
	opID   string
	name   string // passkey display name (register)
	// setupHash is the hash of the setup code presented at begin (first-run
	// registration only); finish re-checks it against the stored hash.
	setupHash []byte
	sessKey   string // session id hash (step-up)
	exp       time.Time
	seq       uint64 // insertion order, for oldest-first eviction
}

// New builds a Service.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Identity == nil || cfg.Operators == nil {
		return nil, errors.New("human: Store, Identity and Operators are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = contract.SystemClock{}
	}
	if cfg.RPName == "" {
		cfg.RPName = "Tailvault"
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPName,
		RPOrigins:     cfg.Origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: ChallengeTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: ChallengeTTL},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("human: webauthn config: %w", err)
	}
	lg := cfg.Log
	if lg == nil {
		lg = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Service{cfg: cfg, wa: wa, clk: cfg.Clock, log: lg, chal: map[string]*challenge{},
		recLim: peerLimiter{hits: map[string][]time.Time{}},
		setLim: peerLimiter{hits: map[string][]time.Time{}}}, nil
}

// ---- operator node check ---------------------------------------------------

func remoteAddr(r *http.Request) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		host, port, serr := net.SplitHostPort(r.RemoteAddr)
		if serr != nil {
			return netip.AddrPort{}, contract.Problemf(contract.CodeNotGranted, "unusable remote address")
		}
		a, aerr := netip.ParseAddr(host)
		if aerr != nil {
			return netip.AddrPort{}, contract.Problemf(contract.CodeNotGranted, "unusable remote address")
		}
		_ = port
		return netip.AddrPortFrom(a, 0), nil
	}
	return ap, nil
}

// operatorNode resolves the request's node and requires it to be a user-owned
// node whose owner login is in the operators config. Everything else is
// refused with not_granted — a tagged node or a non-operator user never gets
// as far as a passkey prompt.
func (s *Service) operatorNode(r *http.Request) (contract.Caller, error) {
	ap, err := remoteAddr(r)
	if err != nil {
		return contract.Caller{}, err
	}
	c, err := s.cfg.Identity.Resolve(r.Context(), ap)
	if err != nil {
		var p *contract.Problem
		if errors.As(err, &p) {
			return contract.Caller{}, err
		}
		return contract.Caller{}, contract.NewProblem(contract.CodeNotGranted, "peer is not a tailnet node")
	}
	if !identity.IsOperatorNode(c, s.cfg.Operators()) {
		return contract.Caller{}, contract.NewProblem(contract.CodeNotGranted, "this node is not an operator node")
	}
	return c, nil
}

// ---- challenges ------------------------------------------------------------

func randToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (s *Service) putChallenge(ch *challenge) (string, error) {
	id, err := randToken()
	if err != nil {
		return "", contract.NewProblem(contract.CodeInternal, "")
	}
	now := s.clk.Now()
	ch.exp = now.Add(ChallengeTTL)
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.chal {
		if !v.exp.After(now) {
			delete(s.chal, k)
		}
	}
	// Per-node and per-login quotas: evict the caller's own oldest ceremony
	// rather than refusing everyone (AUTH-5).
	s.evictOldest(func(v *challenge) bool { return v.nodeID == ch.nodeID }, maxChallengesPerNode)
	if ch.login != "" {
		s.evictOldest(func(v *challenge) bool { return v.login == ch.login }, maxChallengesPerLogin)
	}
	if len(s.chal) >= maxChallenges {
		return "", contract.NewProblem(contract.CodeRateLimited, "too many pending ceremonies")
	}
	s.chalSeq++
	ch.seq = s.chalSeq
	s.chal[id] = ch
	return id, nil
}

// evictOldest deletes the oldest matching ceremonies until fewer than limit
// match, making room for one more. Caller holds s.mu.
func (s *Service) evictOldest(match func(*challenge) bool, limit int) {
	for {
		n := 0
		var oldestID string
		var oldest *challenge
		for k, v := range s.chal {
			if !match(v) {
				continue
			}
			n++
			if oldest == nil || v.seq < oldest.seq {
				oldestID, oldest = k, v
			}
		}
		if n < limit {
			return
		}
		delete(s.chal, oldestID)
	}
}

// takeChallenge removes and returns the challenge: every ceremony is single
// use, whether it succeeds or fails.
func (s *Service) takeChallenge(id string, kind challengeKind) (*challenge, error) {
	s.mu.Lock()
	ch, ok := s.chal[id]
	delete(s.chal, id)
	s.mu.Unlock()
	if !ok || ch.kind != kind || !ch.exp.After(s.clk.Now()) {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "unknown or expired challenge")
	}
	return ch, nil
}

func hashToken(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

func normLogin(l string) string { return strings.ToLower(strings.TrimSpace(l)) }

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package api is the Tailvault REST layer (SPEC §7, §12, slice S14): it wires
// every module into one http.Handler and implements the /v1/* handlers,
// RFC 9457 problem+json errors with stable codes and next_action, /llms.txt
// and /openapi.json.
//
// Authentication is per route class:
//
//   - public: tailnet reachability only (enroll, session, status, discovery);
//   - agent: contract.Authenticator for agents (session token + Ed25519
//     request signature, S5);
//   - operator: passkey cookie (S6); sensitive operations additionally need a
//     fresh step-up, checked here AND inside the module that owns the action;
//   - either: whoami/services/approvals accept both and scope the answer to
//     the caller kind.
//
// Every error leaves through an enriching writer (problems.go) so modules that
// write their own problems (broker, human authn, unseal) also get next_action.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
	"github.com/ffl-labs/tailvault/internal/identity"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
	"github.com/ffl-labs/tailvault/internal/ui"
	"github.com/ffl-labs/tailvault/internal/updatecheck"
)

// AgentService is the S5 surface the API needs (satisfied by *authn.AgentAuth).
type AgentService interface {
	contract.Authenticator
	Enroll(ctx context.Context, remote netip.AddrPort, req contract.EnrollRequest) (contract.EnrollResponse, error)
	CreateSession(ctx context.Context, remote netip.AddrPort, req contract.SessionRequest) (contract.SessionResponse, error)
	Approve(ctx context.Context, op contract.Caller, agentID string) error
	Revoke(ctx context.Context, op contract.Caller, agentID string) error
}

// OperatorAuth is the S6 surface the API needs (satisfied by *human.Service).
type OperatorAuth interface {
	contract.Authenticator
	RequireStepUp(c contract.Caller) error
}

// LeaseManager is the lease lifecycle (satisfied by *lease.Manager).
type LeaseManager interface {
	Record(ctx context.Context, l contract.Lease) error
	Revoke(ctx context.Context, id string, actor contract.Caller) error
	// RevokeAgent revokes every active lease of an agent (agent revocation).
	RevokeAgent(ctx context.Context, agentID string, actor contract.Caller) error
}

// Config wires the API. Every field except those marked optional is required.
type Config struct {
	// AllowNonTailnet disables the source-address check that refuses any
	// request whose RemoteAddr is not a tailnet address (INPUT-4). TESTS ONLY:
	// production wiring never sets it, and `tailvault server` exposes it only
	// as the explicit --allow-non-tailnet flag.
	AllowNonTailnet bool

	Store     contract.Store
	Agents    AgentService
	Operators OperatorAuth
	Identity  contract.IdentityResolver // used to hint the enroll command in not_enrolled
	Policy    contract.PolicyEngine
	Approvals contract.Approvals
	Audit     contract.AuditLog
	Keyring   contract.Keyring
	Leases    LeaseManager
	Providers []contract.LeaseProvider // one per lease mode
	Broker    http.Handler             // /b/{service}/... (S8)
	Clock     contract.Clock           // optional, system clock

	// PasskeyRoutes serves the operator auth routes (human.Service.Handler()).
	// Optional only in tests of other routes.
	PasskeyRoutes http.Handler
	// PasskeyPatterns are the mux patterns PasskeyRoutes serves
	// (human.Route* constants).
	PasskeyPatterns []string
	// System mounts GET /v1/system/status and POST /v1/system/unseal
	// (unseal.Manager.Register). Optional.
	System interface{ Register(*http.ServeMux) }
	// Rewrap serves POST /v1/system/keyd-rewrap. Optional.
	Rewrap KeydRewrapper
	// Gate wraps the whole mux, refusing every route while sealed
	// (unseal.Manager.Gate). Optional.
	Gate func(http.Handler) http.Handler
	// MCP serves /mcp (S15). Optional until S15 lands.
	MCP http.Handler

	// Port and BrokerPort are the listen ports (zero = default); BrokerOff is
	// set when the plain-HTTP broker is disabled. Reported to the console so
	// its grant snippet matches the deployment.
	Port, BrokerPort int
	BrokerOff        bool

	// BaseURL is the externally visible origin, e.g.
	// https://tailvault.tailnet.ts.net:8443 (no trailing slash). Used for
	// services[].base_url.
	BaseURL string
	Version string
	Log     *slog.Logger

	// MoveGrace is the default grace period of `secret move` aliases (0 = 7 days).
	MoveGrace time.Duration
	// TrashRetention is how long a deleted secret waits in the trash before the
	// reaper destroys it. Zero turns the trash off: a delete destroys at once,
	// and the reaper empties what is left.
	TrashRetention time.Duration
	// Enroll turns on one-request agent enrollment (/v1/enrollments). Optional.
	Enroll *EnrollOptions

	// OnAccessRequest is called after a new access request is stored (not for a
	// repeat of a pending one). It must not block on delivery; failures never
	// affect the request. Optional. paths is the number of requested paths; the
	// paths themselves are not passed.
	OnAccessRequest func(agentID, agentName, nodeID string, paths int, expires time.Time, reason string)

	// OnSecurityEvent tells the operator's notifiers about an operator action that
	// releases secrets in bulk (a folder export): event is the audit action, summary
	// and detail carry counts and a folder, never a value. It must not block on
	// delivery and cannot affect the request. Optional.
	OnSecurityEvent func(event, nodeID, summary, detail string)

	// Updates serves the Settings update check (/v1/system/updates). Optional;
	// nil answers 404. KeydVersion reports the version keyd last announced.
	Updates     *updatecheck.Checker
	KeydVersion func() string

	// DownloadDir holds the prebuilt CLI binaries and SHA256SUMS served at
	// /download/{name}. Optional; empty serves nothing (404).
	DownloadDir string
}

// Server is the assembled API.
type Server struct {
	cfg       Config
	providers map[string]contract.LeaseProvider
	clock     contract.Clock
	agentAuth contract.Authenticator
	log       *slog.Logger
	policyMu  sync.Mutex // serialises policy applies so the engine matches the stored latest
	// moveHook is a test seam: it runs after each secret of a move batch is
	// moved, inside the transaction (secretmove.ApplyOptions.AfterEach).
	moveHook func(i int) error
	// secrets handles agent secret writes (S26); nil when cfg.Policy cannot
	// decide secret rules (then the routes refuse with not_granted).
	secrets *secretwrite.Service
	// enroll is the one-request enrollment service (nil when disabled); enrollAPI is
	// the same value behind the contract interface the handlers use.
	enrollImpl *enrollment.Service
	enrollAPI  contract.Enrollments
	// acc is the filing-side state of agent access requests (access_requests.go).
	acc accessReqState
}

// Secrets returns the agent secret-write service (nil when disabled).
func (s *Server) Secrets() *secretwrite.Service { return s.secrets }

// New validates cfg and returns a Server.
func New(cfg Config) (*Server, error) {
	switch {
	case cfg.Store == nil, cfg.Agents == nil, cfg.Operators == nil, cfg.Policy == nil,
		cfg.Approvals == nil, cfg.Audit == nil, cfg.Keyring == nil, cfg.Leases == nil:
		return nil, errors.New("api: Store, Agents, Operators, Policy, Approvals, Audit, Keyring and Leases are required")
	}
	s := &Server{cfg: cfg, providers: map[string]contract.LeaseProvider{}, clock: cfg.Clock, log: cfg.Log}
	if s.clock == nil {
		s.clock = contract.SystemClock{}
	}
	if s.log == nil {
		s.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	for _, p := range cfg.Providers {
		s.providers[p.Kind()] = p
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	s.cfg = cfg
	s.agentAuth = WithEnrollmentHints(cfg.Agents, cfg.Store, cfg.Identity)
	if eo := cfg.Enroll; eo != nil {
		svc, err := enrollment.New(enrollment.Config{Store: cfg.Store, Policy: policyHost{s}, Audit: cfg.Audit, Clock: s.clock,
			EnrollTag: eo.Tag, Operators: eo.Operators, RequireStepUp: cfg.Operators.RequireStepUp, TTL: eo.TTL,
			VaultURL: cfg.BaseURL, Join: eo.Join, Notify: eo.Notify, Log: s.log})
		if err != nil {
			return nil, err
		}
		s.enrollImpl, s.enrollAPI = svc, svc
	}
	if sp, ok := cfg.Policy.(contract.SecretPolicy); ok {
		if kd, ok := cfg.Keyring.(contract.KeyDeriver); ok {
			ann, _ := cfg.Approvals.(secretwrite.Announcer)
			sw, err := secretwrite.New(secretwrite.Config{Store: cfg.Store, Keyring: cfg.Keyring, Deriver: kd, Policy: sp,
				Approvals: cfg.Approvals, Audit: cfg.Audit, Clock: s.clock, Announcer: ann, Log: s.log})
			if err != nil {
				return nil, err
			}
			s.secrets = sw
		}
	}
	return s, nil
}

// Handler returns the full HTTP surface (HTTPS listener).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.routes(mux)
	var h http.Handler = mux
	if s.cfg.Gate != nil {
		h = s.cfg.Gate(h)
	}
	return s.Wrap(h)
}

// BrokerHandler returns the plain-HTTP surface: only /b/, still gated while
// sealed and with the same error enrichment.
func (s *Server) BrokerHandler() http.Handler {
	mux := http.NewServeMux()
	if s.cfg.Broker != nil {
		mux.Handle("/b/", s.cfg.Broker)
	}
	mux.HandleFunc("/", s.notFound)
	var h http.Handler = mux
	if s.cfg.Gate != nil {
		h = s.cfg.Gate(h)
	}
	return s.Wrap(h)
}

// Wrap adds panic recovery, hardening headers and problem enrichment.
func (s *Server) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ew := &enrichWriter{ResponseWriter: w, s: s, r: r}
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler { //nolint:errorlint // sentinel panic value
					panic(rec)
				}
				s.log.Error("api: panic", "path", r.URL.Path, "panic", rec)
				if !ew.wrote {
					contract.WriteProblem(ew, contract.NewProblem(contract.CodeInternal, ""))
				}
			}
			ew.finish()
		}()
		h := ew.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			h.Set("Cache-Control", "no-store")
		}
		// INPUT-4: refuse before routing (and before the seal gate, the
		// break-glass unseal endpoint and the discovery/UI routes) anything
		// that does not come from a tailnet address.
		if !s.cfg.AllowNonTailnet && !tailnetSource(r.RemoteAddr) {
			contract.WriteProblem(ew, contract.NewProblem(contract.CodeNotGranted, "source address is not a tailnet address"))
			return
		}
		next.ServeHTTP(ew, r)
	})
}

func (s *Server) routes(mux *http.ServeMux) {
	// discovery (no auth)
	mux.HandleFunc("GET /llms.txt", s.getLLMS)
	mux.HandleFunc("GET /openapi.json", s.getOpenAPI)
	mux.HandleFunc("GET /download/{name}", s.getDownload)
	if s.cfg.System != nil {
		s.cfg.System.Register(mux)
	}

	// agent auth bootstrap (tailnet identity only)
	mux.HandleFunc("POST /v1/enroll", s.enroll)
	mux.HandleFunc("POST /v1/auth/session", s.createSession)
	// one-request enrollment: the filing and polling routes authenticate by
	// tailnet identity (+ key proof); the operator routes by passkey session.
	mux.HandleFunc("POST /v1/enrollments", s.createEnrollment)
	mux.HandleFunc("GET /v1/enrollments", s.listEnrollments)
	mux.HandleFunc("GET /v1/enrollments/{id}", s.getEnrollment)
	mux.HandleFunc("POST /v1/enrollments/{id}/join", s.claimEnrollmentJoin)
	mux.HandleFunc("GET /v1/enrollments/{id}/plan", s.previewEnrollmentPlan)
	mux.HandleFunc("POST /v1/enrollments/{id}/approve", s.approveEnrollment)
	mux.HandleFunc("POST /v1/enrollments/{id}/reject", s.rejectEnrollment)
	mux.HandleFunc("GET /v1/enrollment-join-credential", s.getJoinCredential)
	mux.HandleFunc("PUT /v1/enrollment-join-credential", s.putJoinCredential)
	mux.HandleFunc("DELETE /v1/enrollment-join-credential", s.deleteJoinCredential)
	if s.cfg.PasskeyRoutes != nil {
		for _, p := range s.cfg.PasskeyPatterns {
			mux.Handle(p, s.cfg.PasskeyRoutes)
		}
	}

	// agent or operator
	mux.HandleFunc("POST /v1/agent/access-requests", s.createAccessRequest)
	mux.HandleFunc("GET /v1/agent/access-requests/{id}", s.getAgentAccessRequest)
	mux.HandleFunc("GET /v1/whoami", s.whoami)
	mux.HandleFunc("GET /v1/services", s.listServices)
	mux.HandleFunc("GET /v1/approvals", s.listApprovals)
	mux.HandleFunc("GET /v1/approvals/{id}", s.getApproval)
	mux.HandleFunc("GET /v1/leases", s.listLeases)
	mux.HandleFunc("DELETE /v1/leases/{id}", s.revokeLease)

	// agent only
	mux.HandleFunc("GET /v1/agent/secrets", s.agentListSecrets)
	mux.HandleFunc("POST /v1/agent/secrets", s.agentCreateSecret)
	mux.HandleFunc("POST /v1/agent/secrets/{rest...}", s.agentSecretByPath)
	mux.HandleFunc("POST /v1/agent/secret-env", s.agentSecretEnv)
	mux.HandleFunc("POST /v1/approvals", s.requestApproval)
	mux.HandleFunc("POST /v1/leases", s.createLease)

	// operator only
	mux.HandleFunc("POST /v1/approvals/{id}/decide", s.decideApproval)
	mux.HandleFunc("GET /v1/agents", s.listAgents)
	mux.HandleFunc("POST /v1/agents/{id}/approve", s.approveAgent)
	mux.HandleFunc("POST /v1/agents/{id}/revoke", s.revokeAgent)
	mux.HandleFunc("GET /v1/policy", s.getPolicy)
	mux.HandleFunc("PUT /v1/policy", s.putPolicy)
	mux.HandleFunc("POST /v1/policy/diff", s.diffPolicy)
	mux.HandleFunc("POST /v1/policy/cleanup", s.policyCleanup)
	mux.HandleFunc("GET /v1/policy/link-targets", s.getLinkTargets)
	mux.HandleFunc("GET /v1/policy/profiles", s.listPolicyProfiles)
	mux.HandleFunc("POST /v1/policy/profiles", s.createPolicyProfile)
	mux.HandleFunc("GET /v1/policy/profiles/{name}", s.getPolicyProfile)
	mux.HandleFunc("PUT /v1/policy/profiles/{name}", s.updatePolicyProfile)
	mux.HandleFunc("DELETE /v1/policy/profiles/{name}", s.deletePolicyProfile)
	mux.HandleFunc("GET /v1/policy/services", s.listPolicyServices)
	mux.HandleFunc("POST /v1/policy/services", s.createPolicyService)
	mux.HandleFunc("GET /v1/policy/services/{name}", s.getPolicyService)
	mux.HandleFunc("PUT /v1/policy/services/{name}", s.updatePolicyService)
	mux.HandleFunc("DELETE /v1/policy/services/{name}", s.deletePolicyService)
	mux.HandleFunc("GET /v1/access/secret", s.getAccessSecret)
	mux.HandleFunc("GET /v1/access/agent/{id}", s.getAccessAgent)
	mux.HandleFunc("GET /v1/access/protected", s.getAccessProtected)
	mux.HandleFunc("POST /v1/access/changes/preview", s.previewAccessChange)
	mux.HandleFunc("POST /v1/access/changes/apply", s.applyAccessChange)
	mux.HandleFunc("GET /v1/access/requests", s.listAccessRequests)
	mux.HandleFunc("GET /v1/access/requests/{id}", s.getAccessRequest)
	mux.HandleFunc("GET /v1/access/requests/{id}/plan", s.previewAccessRequest)
	mux.HandleFunc("POST /v1/access/requests/{id}/approve", s.approveAccessRequest)
	mux.HandleFunc("POST /v1/access/requests/{id}/reject", s.rejectAccessRequest)
	mux.HandleFunc("GET /v1/audit", s.listAudit)
	mux.HandleFunc("POST /v1/audit/verify", s.verifyAudit)
	mux.HandleFunc("GET /v1/secrets", s.listSecrets)
	mux.HandleFunc("POST /v1/secrets", s.createSecret)
	mux.HandleFunc("POST /v1/secrets/move", s.moveSecrets)
	mux.HandleFunc("POST /v1/secrets/delete", s.bulkDeleteSecrets)
	mux.HandleFunc("POST /v1/secrets/export", s.exportSecrets)
	mux.HandleFunc("POST /v1/secrets/import-batch", s.importBatch)
	mux.HandleFunc("POST /v1/system/keyd-rewrap", s.keydRewrap)
	mux.HandleFunc("GET /v1/system/updates", s.getUpdates)
	mux.HandleFunc("PUT /v1/system/updates", s.putUpdates)
	mux.HandleFunc("POST /v1/system/updates/check", s.checkUpdatesNow)
	mux.HandleFunc("GET /v1/secrets/aliases", s.listSecretAliases)
	mux.HandleFunc("GET /v1/secrets/use", s.listSecretUse)
	mux.HandleFunc("GET /v1/secrets/trash", s.listTrash)
	mux.HandleFunc("POST /v1/secrets/trash/restore", s.restoreTrash)
	mux.HandleFunc("POST /v1/secrets/trash/destroy", s.destroyTrash)
	mux.HandleFunc("GET /v1/secrets/{id}", s.getSecret)
	mux.HandleFunc("DELETE /v1/secrets/{id}", s.deleteSecret)
	mux.HandleFunc("POST /v1/secrets/{id}/versions", s.rotateSecret)
	mux.HandleFunc("GET /v1/secrets/{id}/versions", s.listSecretVersions)
	mux.HandleFunc("POST /v1/secrets/{id}/rollback", s.rollbackSecret)
	mux.HandleFunc("POST /v1/secrets/{id}/reveal", s.revealSecret)
	mux.HandleFunc("POST /v1/imports/check", s.checkImport)
	mux.HandleFunc("POST /v1/imports/events", s.recordImport)
	mux.HandleFunc("PUT /v1/services/{name}", s.putService)
	mux.HandleFunc("DELETE /v1/services/{name}", s.deleteService)

	// broker, mcp, ui
	if s.cfg.Broker != nil {
		mux.Handle("/b/", s.cfg.Broker)
	}
	if s.cfg.MCP != nil {
		mux.Handle("/mcp", s.cfg.MCP)
	}
	ui.Mount(mux)
	mux.HandleFunc("/", s.notFound)
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	fail(w, contract.NewProblem(contract.CodeNotFound, "no such route: "+r.Method+" "+safePath(r)))
}

func safePath(r *http.Request) string {
	p := r.URL.Path
	if len(p) > 200 {
		p = p[:200]
	}
	return strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return -1
		}
		return c
	}, p)
}

// ---- authentication helpers ----

// tailnetSource reports whether a RemoteAddr is a Tailscale address
// (100.64.0.0/10 or fd7a:115c:a1e0::/48).
func tailnetSource(remote string) bool {
	ap, err := netip.ParseAddrPort(remote)
	return err == nil && identity.IsTailnetAddr(ap.Addr())
}

func remoteAddr(r *http.Request) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.AddrPort{}, contract.NewProblem(contract.CodeNotGranted, "source address is not a tailnet address")
	}
	return ap, nil
}

// agent authenticates an agent request (and refuses any other caller kind).
func (s *Server) agent(r *http.Request) (contract.Caller, error) {
	c, err := s.agentAuth.Authenticate(r)
	if err != nil {
		return c, err
	}
	if c.Kind != contract.CallerAgent || c.AgentID == "" {
		return c, contract.NewProblem(contract.CodeNotGranted, "this endpoint needs an enrolled agent")
	}
	return c, nil
}

// operator authenticates a console request. State-changing requests must be
// same-origin (the cookie is SameSite=Strict, this is defence in depth).
func (s *Server) operator(r *http.Request) (contract.Caller, error) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if err := sameOrigin(r); err != nil {
			return contract.Caller{}, err
		}
	}
	if r.Header.Get("Authorization") != "" {
		if _, cerr := r.Cookie(contract.OperatorCookie); cerr != nil {
			return contract.Caller{}, contract.NewProblem(contract.CodeNotGranted, "this endpoint needs an operator session")
		}
	}
	c, err := s.cfg.Operators.Authenticate(r)
	if err != nil {
		return c, err
	}
	if c.Kind != contract.CallerOperator || c.OperatorID == "" {
		return c, contract.NewProblem(contract.CodeNotGranted, "this endpoint needs an operator session")
	}
	return c, nil
}

// stepUp is operator() plus a fresh passkey assertion.
func (s *Server) stepUp(r *http.Request) (contract.Caller, error) {
	c, err := s.operator(r)
	if err != nil {
		return c, err
	}
	if err := s.cfg.Operators.RequireStepUp(c); err != nil {
		return c, err
	}
	return c, nil
}

// either authenticates an agent when the request carries an Authorization
// header (or no cookie), an operator when it carries only the session cookie.
func (s *Server) either(r *http.Request) (contract.Caller, error) {
	if r.Header.Get("Authorization") == "" {
		if _, err := r.Cookie(contract.OperatorCookie); err == nil {
			return s.operator(r)
		}
	}
	return s.agent(r)
}

func sameOrigin(r *http.Request) error {
	if v := r.Header.Get("Sec-Fetch-Site"); v == "cross-site" {
		return contract.NewProblem(contract.CodeNotGranted, "cross-site request refused")
	}
	if o := r.Header.Get("Origin"); o != "" && o != "null" {
		u, err := url.Parse(o)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return contract.NewProblem(contract.CodeNotGranted, "cross-origin request refused")
		}
	} else if o == "null" {
		return contract.NewProblem(contract.CodeNotGranted, "cross-origin request refused")
	}
	return nil
}

// ---- JSON helpers ----

const maxJSONBody = 1 << 20

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	return decodeJSONMax(w, r, v, maxJSONBody)
}

// decodeJSONMax is decodeJSON with its own body limit, for the one endpoint
// (import-batch) that legitimately carries more than 1 MiB.
func decodeJSONMax(w http.ResponseWriter, r *http.Request, v any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return contract.NewProblem(contract.CodeInvalidRequest, "request body too large")
		}
		return contract.NewProblem(contract.CodeInvalidRequest, "malformed JSON body: "+jsonErrText(err))
	}
	if dec.More() {
		return contract.NewProblem(contract.CodeInvalidRequest, "trailing data after JSON body")
	}
	return nil
}

// jsonErrText keeps decoder messages that name fields/types, never body bytes.
func jsonErrText(err error) string {
	var ute *json.UnmarshalTypeError
	if errors.As(err, &ute) {
		return "field " + ute.Field + " has the wrong type"
	}
	if strings.HasPrefix(err.Error(), "json: unknown field") {
		return err.Error()
	}
	return "invalid JSON"
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// storeErr maps a store error to a problem (not_found for missing rows).
func storeErr(err error, what string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, contract.ErrNotFound):
		return contract.NewProblem(contract.CodeNotFound, what+" not found")
	case errors.Is(err, contract.ErrConflict):
		return contract.NewProblem(contract.CodeInvalidRequest, what+" conflicts with existing state")
	}
	var p *contract.Problem
	if errors.As(err, &p) {
		return p
	}
	return contract.NewProblem(contract.CodeInternal, "")
}

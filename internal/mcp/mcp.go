// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package mcp is the Tailvault MCP server (SPEC §7, slice S15): /mcp over
// Streamable HTTP with the same caller authentication as the REST API.
//
// Design:
//
//   - Every HTTP request to /mcp is authenticated with the agent Authenticator
//     (session token + Ed25519 request signature, S5) and served by a fresh,
//     stateless MCP server whose tools are closed over that request's Caller.
//     There is no MCP session id to steal and no ambient identity: a tool call
//     can only ever act as the agent that signed the POST carrying it.
//   - http_request goes through the real broker (policy, approvals, credential
//     injection, redaction, audit): it never contacts an upstream itself.
//   - Everything else (whoami, services, approvals, leases) is dispatched to
//     the REST API handler in process (Config.API), so MCP and REST cannot
//     disagree about policy. That handler is an api.Server built with
//     ContextAgents, which trusts the Caller placed in the request context
//     here and nowhere else.
//   - No tool output carries a credential: lease tools build their output from
//     typed metadata fields only, and the broker redacts injected secrets from
//     upstream responses before http_request sees them.
package mcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// MaxBody is the largest http_request response body returned to the model.
const MaxBody = 64 * 1024

// maxRequestBody bounds the request body an agent may send through the tool.
const maxRequestBody = 1 << 20

// Broker is the part of the S8 broker MCP needs (satisfied by *broker.Broker).
type Broker interface {
	ServeAuthenticated(w http.ResponseWriter, r *http.Request, caller contract.Caller)
}

// Config wires the MCP handler. Every field except Log and Version is required.
type Config struct {
	// Auth authenticates the /mcp request itself (the agent authenticator).
	Auth contract.Authenticator
	// Policy supplies the summary embedded in tool descriptions.
	Policy contract.PolicyEngine
	// Broker serves http_request.
	Broker Broker
	// API is an in-process REST handler built with ContextAgents; it serves
	// whoami, services, approvals and leases for the already-authenticated
	// caller. It is never exposed on a listener.
	API http.Handler

	Version string
	Log     *slog.Logger
}

// ContextAgents wraps the real agent service for the in-process API handler:
// Authenticate returns the Caller that mcp.Handler put in the request context
// and fails closed when there is none. Everything else is delegated.
func ContextAgents(base api.AgentService) api.AgentService { return ctxAgents{base} }

type ctxAgents struct{ api.AgentService }

func (ctxAgents) Authenticate(r *http.Request) (contract.Caller, error) {
	c, ok := contract.CallerFrom(r.Context())
	if !ok || c.Kind != contract.CallerAgent || c.AgentID == "" {
		return contract.Caller{}, contract.NewProblem(contract.CodeNotGranted, "no authenticated agent")
	}
	return c, nil
}

// Handler is the /mcp http.Handler.
type Handler struct {
	cfg  Config
	http http.Handler
}

// New validates cfg and returns the handler to mount at /mcp.
func New(cfg Config) (*Handler, error) {
	if cfg.Auth == nil || cfg.Policy == nil || cfg.Broker == nil || cfg.API == nil {
		return nil, errors.New("mcp: Auth, Policy, Broker and API are required")
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	h := &Handler{cfg: cfg}
	h.http = mcp.NewStreamableHTTPHandler(h.serverFor, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	return h, nil
}

type authedKey struct{}

// ServeHTTP authenticates the request, then hands it to the SDK.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeNotGranted, "cross-site request refused"))
		return
	}
	if _, err := netip.ParseAddrPort(r.RemoteAddr); err != nil {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeNotGranted, "source address is not a tailnet address"))
		return
	}
	c, err := h.cfg.Auth.Authenticate(r)
	if err == nil && (c.Kind != contract.CallerAgent || c.AgentID == "") {
		err = contract.NewProblem(contract.CodeNotGranted, "MCP needs an enrolled agent")
	}
	if err != nil {
		contract.WriteProblem(w, err)
		return
	}
	// The caller rides in the request context only; whatever the client put
	// in headers is not consulted again.
	h.http.ServeHTTP(w, r.WithContext(context.WithValue(contract.WithCaller(r.Context(), c), authedKey{}, true)))
}

// serverFor builds the per-request server. A request that did not pass
// ServeHTTP (no caller in context) gets no server at all.
func (h *Handler) serverFor(r *http.Request) *mcp.Server {
	c, ok := contract.CallerFrom(r.Context())
	if !ok || r.Context().Value(authedKey{}) == nil {
		return nil
	}
	s := &session{h: h, caller: c}
	srv := mcp.NewServer(&mcp.Implementation{Name: "tailvault", Title: "Tailvault", Version: h.cfg.Version}, &mcp.ServerOptions{
		Instructions: "Tailvault brokers credentials: you never see secret values. Use http_request to call a service " +
			"(Tailvault injects the credential), request_approval when policy asks for a human, and create_lease for " +
			"database/SSH access via `tailvault run`. Start with whoami.",
		Logger: h.cfg.Log,
	})
	s.register(srv, summarize(h.cfg.Policy.Current(), c))
	return srv
}

// ---- policy summary ----

type summary struct{ services, leases string }

func summarize(pol contract.Policy, c contract.Caller) summary {
	prof, ok := pol.Profiles[c.Profile]
	if !ok {
		return summary{"Your profile grants no services.", "Your profile grants no leases."}
	}
	var sb strings.Builder
	names := sortedKeys(prof.Services)
	if len(names) == 0 {
		sb.WriteString("Your profile grants no services.")
	}
	for _, n := range names {
		r := prof.Services[n]
		var allow, appr []string
		for _, rl := range r.Allow {
			allow = append(allow, rl.Strings()...)
		}
		for _, rl := range r.Approve {
			appr = append(appr, rl.Strings()...)
		}
		fmt.Fprintf(&sb, "Service %q: allowed [%s]", n, strings.Join(allow, ", "))
		if len(appr) > 0 {
			fmt.Fprintf(&sb, "; needs human approval [%s]", strings.Join(appr, ", "))
		}
		if !r.Rate.IsZero() {
			fmt.Fprintf(&sb, "; rate %s", r.Rate)
		}
		sb.WriteString(". ")
	}
	var lb strings.Builder
	lnames := sortedKeys(prof.Leases)
	if len(lnames) == 0 {
		lb.WriteString("Your profile grants no leases.")
	}
	for _, n := range lnames {
		l := prof.Leases[n]
		fmt.Fprintf(&lb, "Lease %q: mode %s, ttl %s", n, l.Mode, l.TTL.D())
		if l.Approve {
			lb.WriteString(", needs human approval")
		}
		lb.WriteString(". ")
	}
	return summary{strings.TrimSpace(sb.String()), strings.TrimSpace(lb.String())}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

var serviceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func hasCtl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

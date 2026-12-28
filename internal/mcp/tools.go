// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// session holds one authenticated request's identity; tools close over it.
type session struct {
	h      *Handler
	caller contract.Caller
}

func (s *session) register(srv *mcp.Server, sum summary) {
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolp(false)}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "whoami",
		Description: "Show who you are to Tailvault and everything you may do: your profile, the services you can call (with allowed and approval-needed operations), the leases you can request and the secret folders you may write or use (secrets). Call this first. Secret values are never shown.",
		Annotations: ro,
	}, s.whoami)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_services",
		Description: "List the services you can call through http_request, with their allowed operations. Policy for your profile: " + sum.services,
		Annotations: ro,
	}, s.listServices)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "describe_service",
		Description: "Describe one service: base URL, allowed operations, operations that need human approval, rate limit and example http_request calls. Policy for your profile: " + sum.services,
		Annotations: ro,
	}, s.describeService)
	mcp.AddTool(srv, &mcp.Tool{
		Name: "http_request",
		Description: "Call a service through the Tailvault broker. Tailvault injects the credential; you never send or see it. " +
			"Only operations your policy allows are forwarded; anything else returns an error with the allowed list. " +
			"Operations that need approval return status 202 with an approval_id: wait for a human, then poll check_approval and retry. " +
			"The response body is redacted and truncated to 64 KB (truncated=true). Policy for your profile: " + sum.services,
		Annotations: &mcp.ToolAnnotations{DestructiveHint: boolp(true), OpenWorldHint: boolp(true)},
	}, s.httpRequest)
	mcp.AddTool(srv, &mcp.Tool{
		Name: "request_approval",
		Description: "Ask a human operator to approve an action you cannot do on your own: either service+method+path, or a lease. " +
			"Always give a clear reason. Returns an approval_id; poll check_approval. " +
			"Not needed when policy already allows the action. Policy for your profile: " + sum.services + " " + sum.leases,
		Annotations: &mcp.ToolAnnotations{DestructiveHint: boolp(false), OpenWorldHint: boolp(false)},
	}, s.requestApproval)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "check_approval",
		Description: "Check the status of an approval you requested (pending, approved, denied, expired, consumed). Once approved, repeat the original http_request or create_lease call.",
		Annotations: ro,
	}, s.checkApproval)
	mcp.AddTool(srv, &mcp.Tool{
		Name: "create_lease",
		Description: "Create a short-lived credential lease (database role, SSH certificate, ...). Returns lease METADATA and a `tailvault run` command line; " +
			"the credential value is never returned over MCP. Run the printed command in a shell to use it. Leases available to you: " + sum.leases,
		Annotations: &mcp.ToolAnnotations{DestructiveHint: boolp(false), OpenWorldHint: boolp(false)},
	}, s.createLease)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "revoke_lease",
		Description: "Revoke one of your own leases now, before it expires.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: boolp(true), IdempotentHint: true, OpenWorldHint: boolp(false)},
	}, s.revokeLease)
	s.registerSecretTools(srv)
}

func boolp(b bool) *bool { return &b }

// ---- results ----

func textJSON(v any) []mcp.Content {
	b, _ := json.MarshalIndent(v, "", "  ")
	return []mcp.Content{&mcp.TextContent{Text: string(b)}}
}

func okResult(v any) (*mcp.CallToolResult, any, error) {
	return &mcp.CallToolResult{Content: textJSON(v), StructuredContent: v}, nil, nil
}

// failResult reports a tool-level error. Problems are RFC 9457 documents with
// stable codes and are safe to show (they never contain secrets).
func failResult(err error) (*mcp.CallToolResult, any, error) {
	p := contract.AsProblem(err)
	if p.NextAction != nil && p.NextAction.Call != "" {
		p.NextAction = mcpNextAction(p)
	}
	return &mcp.CallToolResult{IsError: true, Content: textJSON(p), StructuredContent: p}, nil, nil
}

func mcpNextAction(p *contract.Problem) *contract.NextAction {
	na := *p.NextAction
	switch {
	case strings.Contains(na.Call, "/v1/approvals"):
		na.Call = "MCP tool request_approval"
	case strings.Contains(na.Call, "/v1/auth/session"), strings.Contains(na.Call, "/v1/enroll"):
		// unchanged: these are CLI/REST bootstrap steps
	}
	return &na
}

// ---- in-process API dispatch ----

type bufWriter struct {
	h    http.Header
	code int
	buf  bytes.Buffer
}

func (w *bufWriter) Header() http.Header { return w.h }
func (w *bufWriter) WriteHeader(c int) {
	if w.code == 0 {
		w.code = c
	}
}
func (w *bufWriter) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	if w.buf.Len() > 4<<20 { // JSON API replies are small; bound regardless
		return len(p), nil
	}
	return w.buf.Write(p)
}

// callAPI runs one REST request in process as the session's caller. Non-2xx
// replies become *contract.Problem errors.
func (s *session) callAPI(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var rd *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, contract.NewProblem(contract.CodeInvalidRequest, "bad arguments")
		}
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	// Only the Caller crosses over: no Authorization or cookie headers exist
	// on this request, so the REST layer cannot be tricked into another path.
	req, err := http.NewRequestWithContext(contract.WithCaller(ctx, s.caller), method, path, rd)
	if err != nil {
		return 0, nil, contract.NewProblem(contract.CodeInvalidRequest, "bad arguments")
	}
	req.RemoteAddr = s.caller.Addr.String() + ":0"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	w := &bufWriter{h: http.Header{}}
	s.h.cfg.API.ServeHTTP(w, req)
	if w.code >= 400 {
		var p contract.Problem
		if json.Unmarshal(w.buf.Bytes(), &p) != nil || p.Code == "" {
			return w.code, nil, contract.NewProblem(contract.CodeInternal, "")
		}
		return w.code, nil, &p
	}
	return w.code, w.buf.Bytes(), nil
}

func decodeAs[T any](b []byte) (T, error) {
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		return v, contract.NewProblem(contract.CodeInternal, "")
	}
	return v, nil
}

// ---- discovery tools ----

type none struct{}

func (s *session) whoami(ctx context.Context, _ *mcp.CallToolRequest, _ none) (*mcp.CallToolResult, any, error) {
	_, b, err := s.callAPI(ctx, http.MethodGet, "/v1/whoami", nil)
	if err != nil {
		return failResult(err)
	}
	w, err := decodeAs[contract.WhoAmI](b)
	if err != nil {
		return failResult(err)
	}
	return okResult(w)
}

func (s *session) services(ctx context.Context) ([]contract.ServiceCapability, error) {
	_, b, err := s.callAPI(ctx, http.MethodGet, "/v1/services", nil)
	if err != nil {
		return nil, err
	}
	return decodeAs[[]contract.ServiceCapability](b)
}

func (s *session) listServices(ctx context.Context, _ *mcp.CallToolRequest, _ none) (*mcp.CallToolResult, any, error) {
	svcs, err := s.services(ctx)
	if err != nil {
		return failResult(err)
	}
	return okResult(map[string]any{"services": svcs})
}

type describeIn struct {
	Service string `json:"service" jsonschema:"service name from list_services"`
}

type exampleCall struct {
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments"`
}

func (s *session) describeService(ctx context.Context, _ *mcp.CallToolRequest, in describeIn) (*mcp.CallToolResult, any, error) {
	svcs, err := s.services(ctx)
	if err != nil {
		return failResult(err)
	}
	for _, sv := range svcs {
		if sv.Name != in.Service {
			continue
		}
		out := map[string]any{"service": sv, "examples": examples(sv)}
		return okResult(out)
	}
	p := contract.NewProblem(contract.CodeServiceUnknown, "no such service in your profile")
	p.Service = in.Service
	return failResult(p)
}

// examples turns the first few allowed operations into runnable calls.
func examples(sv contract.ServiceCapability) []exampleCall {
	var out []exampleCall
	for _, op := range sv.Allowed {
		m, p, ok := strings.Cut(op, " ")
		if !ok {
			continue
		}
		// concrete-ify globs
		p = strings.ReplaceAll(strings.ReplaceAll(p, "**", "example"), "*", "example")
		out = append(out, exampleCall{Tool: "http_request", Arguments: map[string]any{
			"service": sv.Name, "method": m, "path": p, "reason": "<why you need this>",
		}})
		if len(out) == 3 {
			break
		}
	}
	return out
}

// ---- http_request ----

type httpIn struct {
	Service string            `json:"service" jsonschema:"service name from list_services"`
	Method  string            `json:"method" jsonschema:"HTTP method, e.g. GET"`
	Path    string            `json:"path" jsonschema:"path on the service, starting with /"`
	Query   map[string]string `json:"query,omitempty" jsonschema:"query string parameters"`
	Headers map[string]string `json:"headers,omitempty" jsonschema:"extra request headers; credentials and hop-by-hop headers are stripped"`
	Body    string            `json:"body,omitempty" jsonschema:"request body (UTF-8 text, max 1 MiB)"`
	Reason  string            `json:"reason,omitempty" jsonschema:"why you are making this call; audited and shown to approvers"`
}

type httpOut struct {
	Status       int               `json:"status"`
	Headers      map[string]string `json:"headers"`
	Body         string            `json:"body"`
	BodyEncoding string            `json:"body_encoding,omitempty"` // "base64" for non-UTF-8 bodies
	Truncated    bool              `json:"truncated"`
	BodyBytes    int               `json:"body_bytes"`
	ApprovalID   string            `json:"approval_id,omitempty"`
	PollAfterS   int               `json:"poll_after_s,omitempty"`
}

// capWriter keeps at most limit body bytes and counts the rest.
type capWriter struct {
	h     http.Header
	code  int
	buf   bytes.Buffer
	limit int
	total int
}

func (w *capWriter) Header() http.Header { return w.h }
func (w *capWriter) WriteHeader(c int) {
	if w.code == 0 {
		w.code = c
	}
}
func (w *capWriter) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	w.total += len(p)
	if room := w.limit - w.buf.Len(); room > 0 {
		w.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}
func (w *capWriter) Flush() {}

var validMethods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true}

func (s *session) httpRequest(ctx context.Context, _ *mcp.CallToolRequest, in httpIn) (*mcp.CallToolResult, any, error) {
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	switch {
	case !serviceName.MatchString(in.Service):
		return failResult(contract.NewProblem(contract.CodeInvalidRequest, "service is not a valid service name"))
	case !validMethods[method]:
		return failResult(contract.NewProblem(contract.CodeInvalidRequest, "unknown HTTP method"))
	case !strings.HasPrefix(in.Path, "/") || strings.HasPrefix(in.Path, "//") || len(in.Path) > 2048 || hasCtl(in.Path) || strings.ContainsAny(in.Path, "?#"):
		return failResult(contract.NewProblem(contract.CodeInvalidRequest, "path must start with / and contain no ?, # or control characters; use the query argument"))
	case len(in.Body) > maxRequestBody:
		return failResult(contract.NewProblem(contract.CodeInvalidRequest, "body too large (max 1 MiB)"))
	}
	q := url.Values{}
	for k, v := range in.Query {
		q.Set(k, v)
	}
	target := "/b/" + in.Service + in.Path
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(in.Body))
	if err != nil {
		return failResult(contract.NewProblem(contract.CodeInvalidRequest, "path is not a valid URL path"))
	}
	for k, v := range in.Headers {
		if hasCtl(k) || hasCtl(v) || strings.ContainsAny(k, " :") || k == "" {
			return failResult(contract.NewProblem(contract.CodeInvalidRequest, "invalid header"))
		}
		if _, dup := req.Header[http.CanonicalHeaderKey(k)]; dup {
			return failResult(contract.NewProblem(contract.CodeInvalidRequest, "header given twice: "+http.CanonicalHeaderKey(k)))
		}
		req.Header.Set(k, v) // the broker strips credential / hop-by-hop headers
	}
	req.Header.Del(contract.HeaderReason)
	if r := strings.TrimSpace(in.Reason); r != "" && !hasCtl(r) {
		req.Header.Set(contract.HeaderReason, r)
	}
	req.RemoteAddr = s.caller.Addr.String() + ":0"

	w := &capWriter{h: http.Header{}, limit: MaxBody}
	s.h.cfg.Broker.ServeAuthenticated(w, req, s.caller)
	if w.code == 0 {
		w.code = http.StatusOK
	}

	ct := w.h.Get("Content-Type")
	body := w.buf.Bytes()
	// Refusals from the broker are problem+json (stable codes, no secrets):
	// surface them as tool errors so the model sees the machine-readable code.
	if strings.HasPrefix(ct, contract.ProblemContentType) && w.code >= 400 && w.total <= MaxBody {
		var p contract.Problem
		if json.Unmarshal(body, &p) == nil && p.Code != "" {
			return failResult(&p)
		}
	}
	out := httpOut{Status: w.code, Headers: safeHeaders(w.h), Truncated: w.total > MaxBody, BodyBytes: w.total}
	if w.code == http.StatusAccepted {
		var pa contract.PendingApproval
		if json.Unmarshal(body, &pa) == nil && pa.Status == "pending_approval" {
			out.ApprovalID, out.PollAfterS = pa.ApprovalID, pa.PollAfterS
		}
	}
	if utf8.Valid(body) {
		out.Body = string(body)
	} else if out.Truncated {
		out.Body = string(bytes.ToValidUTF8(body, []byte("\uFFFD")))
	} else {
		out.Body, out.BodyEncoding = base64.StdEncoding.EncodeToString(body), "base64"
	}
	return okResult(out)
}

// safeHeaders drops headers that carry session state to the model.
func safeHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		switch http.CanonicalHeaderKey(k) {
		case "Set-Cookie", "Set-Cookie2", "Authorization", "Proxy-Authenticate", "Www-Authenticate":
			continue
		}
		if len(v) > 0 {
			out[k] = strings.Join(v, ", ")
		}
	}
	return out
}

// ---- approvals ----

type requestApprovalIn struct {
	Service string `json:"service,omitempty" jsonschema:"service for an HTTP approval"`
	Method  string `json:"method,omitempty" jsonschema:"HTTP method for an HTTP approval"`
	Path    string `json:"path,omitempty" jsonschema:"path for an HTTP approval"`
	Lease   string `json:"lease,omitempty" jsonschema:"lease name, instead of service+method+path"`
	Reason  string `json:"reason" jsonschema:"why a human should approve this; shown to the approver"`
}

func (s *session) requestApproval(ctx context.Context, _ *mcp.CallToolRequest, in requestApprovalIn) (*mcp.CallToolResult, any, error) {
	code, b, err := s.callAPI(ctx, http.MethodPost, "/v1/approvals", contract.ApprovalRequest{
		Service: in.Service, Method: in.Method, Path: in.Path, Lease: in.Lease, Reason: in.Reason,
	})
	if err != nil {
		return failResult(err)
	}
	pa, err := decodeAs[contract.PendingApproval](b)
	if err != nil {
		return failResult(err)
	}
	return okResult(map[string]any{"status": pa.Status, "approval_id": pa.ApprovalID, "poll_after_s": pa.PollAfterS, "http_status": code})
}

type checkApprovalIn struct {
	ApprovalID string `json:"approval_id" jsonschema:"id returned by request_approval or a 202 response"`
}

type approvalOut struct {
	ID        string                  `json:"id"`
	Kind      contract.ApprovalKind   `json:"kind"`
	Status    contract.ApprovalStatus `json:"status"`
	Action    contract.Action         `json:"action"`
	Reason    string                  `json:"reason,omitempty"`
	Scope     contract.Scope          `json:"scope"`
	CreatedAt string                  `json:"created_at"`
	ExpiresAt string                  `json:"expires_at"`
	DecidedAt string                  `json:"decided_at,omitempty"`
	Hint      string                  `json:"hint"`
}

func (s *session) checkApproval(ctx context.Context, _ *mcp.CallToolRequest, in checkApprovalIn) (*mcp.CallToolResult, any, error) {
	if !serviceName.MatchString(in.ApprovalID) {
		return failResult(contract.NewProblem(contract.CodeInvalidRequest, "approval_id is malformed"))
	}
	// The REST handler hides other agents' approvals as not_found.
	_, b, err := s.callAPI(ctx, http.MethodGet, "/v1/approvals/"+url.PathEscape(in.ApprovalID), nil)
	if err != nil {
		return failResult(err)
	}
	ap, err := decodeAs[contract.Approval](b)
	if err != nil {
		return failResult(err)
	}
	out := approvalOut{ID: ap.ID, Kind: ap.Kind, Status: ap.Status, Action: ap.Action, Reason: ap.Reason, Scope: ap.Scope,
		CreatedAt: ap.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"), ExpiresAt: ap.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z")}
	if ap.DecidedAt != nil {
		out.DecidedAt = ap.DecidedAt.UTC().Format("2006-01-02T15:04:05Z")
	}
	switch ap.Status {
	case contract.ApprovalPending:
		out.Hint = "still waiting for a human; check again in a few seconds"
	case contract.ApprovalApproved:
		out.Hint = "approved: repeat the original http_request or create_lease call now"
	case contract.ApprovalDenied:
		out.Hint = "denied by the operator: do not retry without changing the request"
	default:
		out.Hint = "no longer usable: request a new approval if you still need it"
	}
	return okResult(out)
}

// ---- leases ----

type createLeaseIn struct {
	Lease     string `json:"lease" jsonschema:"lease name from whoami"`
	TTL       string `json:"ttl,omitempty" jsonschema:"requested lifetime as a Go duration, e.g. 15m; capped by policy"`
	PublicKey string `json:"public_key,omitempty" jsonschema:"ssh_cert leases: your public key in authorized_keys format"`
	Reason    string `json:"reason,omitempty" jsonschema:"why you need it; audited and shown to approvers"`
}

// leaseOut is built field by field: nothing from the REST reply is passed
// through wholesale, so a Material (which the API only includes for
// deliver=material, never requested here) could not leak.
type leaseOut struct {
	Status      string `json:"status"` // "issued" | "pending_approval"
	LeaseID     string `json:"lease_id,omitempty"`
	Name        string `json:"name,omitempty"`
	Kind        string `json:"kind,omitempty"`
	Target      string `json:"target,omitempty"`
	ExternalRef string `json:"external_ref,omitempty"`
	IssuedAt    string `json:"issued_at,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	Command     string `json:"command,omitempty"`
	Note        string `json:"note"`
	ApprovalID  string `json:"approval_id,omitempty"`
	PollAfterS  int    `json:"poll_after_s,omitempty"`
}

func (s *session) createLease(ctx context.Context, _ *mcp.CallToolRequest, in createLeaseIn) (*mcp.CallToolResult, any, error) {
	req := map[string]any{"lease": in.Lease, "deliver": "metadata"}
	if in.TTL != "" {
		req["ttl"] = in.TTL
	}
	if in.PublicKey != "" {
		req["public_key"] = in.PublicKey
	}
	if in.Reason != "" {
		req["reason"] = in.Reason
	}
	code, b, err := s.callAPI(ctx, http.MethodPost, "/v1/leases", req)
	if err != nil {
		return failResult(err)
	}
	if code == http.StatusAccepted {
		pa, err := decodeAs[contract.PendingApproval](b)
		if err != nil {
			return failResult(err)
		}
		return okResult(leaseOut{Status: "pending_approval", ApprovalID: pa.ApprovalID, PollAfterS: pa.PollAfterS,
			Note: "a human must approve this lease; poll check_approval, then call create_lease again"})
	}
	lr, err := decodeAs[struct {
		Lease contract.Lease `json:"lease"`
	}](b)
	if err != nil {
		return failResult(err)
	}
	l := lr.Lease
	return okResult(leaseOut{
		Status: "issued", LeaseID: l.ID, Name: l.Name, Kind: string(l.Kind), Target: l.Target, ExternalRef: l.ExternalRef,
		IssuedAt: l.IssuedAt.UTC().Format("2006-01-02T15:04:05Z"), ExpiresAt: l.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"),
		Command: "tailvault run --lease " + l.Name + " -- <command>",
		Note:    "The credential value is not returned over MCP. Run the command in a shell: it injects the credential into the child process only.",
	})
}

type revokeLeaseIn struct {
	LeaseID string `json:"lease_id" jsonschema:"id of one of your leases"`
}

func (s *session) revokeLease(ctx context.Context, _ *mcp.CallToolRequest, in revokeLeaseIn) (*mcp.CallToolResult, any, error) {
	if !serviceName.MatchString(in.LeaseID) {
		return failResult(contract.NewProblem(contract.CodeInvalidRequest, "lease_id is malformed"))
	}
	if _, _, err := s.callAPI(ctx, http.MethodDelete, "/v1/leases/"+url.PathEscape(in.LeaseID), nil); err != nil {
		return failResult(err)
	}
	return okResult(map[string]any{"status": "revoked", "lease_id": in.LeaseID})
}

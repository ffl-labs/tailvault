// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
)

// ErrorCode is the closed set of machine-readable error codes (SPEC §7).
// Every error returned over HTTP, MCP or as a CLI exit status maps to exactly
// one of these. Do not invent codes at call sites; add them here.
type ErrorCode string

const (
	CodeNotGranted        ErrorCode = "not_granted"        // node lacks tailvault.local/cap/agent
	CodeNotEnrolled       ErrorCode = "not_enrolled"       // no enrolled key for this node/profile
	CodeEnrollmentPending ErrorCode = "enrollment_pending" // enrolled, awaiting operator approval
	CodeSessionExpired    ErrorCode = "session_expired"    // token missing/unknown/expired
	CodeBadSignature      ErrorCode = "bad_signature"      // Tailvault-Signature invalid/skewed/replayed
	CodeServiceUnknown    ErrorCode = "service_unknown"
	CodeMethodNotAllowed  ErrorCode = "method_not_allowed"
	CodePathNotAllowed    ErrorCode = "path_not_allowed"
	CodeRateLimited       ErrorCode = "rate_limited" // carries retry_after_s
	CodePendingApproval   ErrorCode = "pending_approval"
	CodeApprovalDenied    ErrorCode = "approval_denied"
	CodeUpstreamBlocked   ErrorCode = "upstream_blocked" // egress guard refused destination
	CodeUpstreamError     ErrorCode = "upstream_error"   // upstream unreachable / timed out
	CodeSealed            ErrorCode = "sealed"
	CodeLeaseUnavailable  ErrorCode = "lease_unavailable"

	// S0 additions (operator/transport paths the spec's set does not cover).
	CodeInvalidRequest ErrorCode = "invalid_request"  // malformed body/params, policy validation failure
	CodeNotFound       ErrorCode = "not_found"        // unknown resource id on /v1/*
	CodeStepUpRequired ErrorCode = "step_up_required" // operator needs a fresh passkey assertion
	CodeInternal       ErrorCode = "internal"

	// S26 addition: a create on a path that already holds a secret (never an overwrite).
	CodeConflict ErrorCode = "conflict"

	// The database schema is newer than this binary knows (downgrade refused at startup).
	CodeSchemaTooNew ErrorCode = "schema_too_new"
	// ONBOARD-1 addition: an agent endpoint was called from an untagged
	// (user-owned) node. Agents run on tagged nodes; an operator's own device
	// is not one. next_action points at the bootstrap section of /llms.txt.
	CodeNotAgentNode ErrorCode = "not_agent_node"

	// One-request enrollment additions (ADR §3.9). Pending, rejected and
	// expired requests reuse enrollment_pending, approval_denied and
	// not_enrolled with fixed messages (EnrollProblem).
	CodeProfileUnknown  ErrorCode = "profile_unknown"  // access names no existing profile or built-in template
	CodeJoinUnavailable ErrorCode = "join_unavailable" // vault has no tailnet join credential for untagged hosts

	// Policy UX C6: a policy-document write carried no If-Match / If-None-Match
	// precondition (HTTP 428). A stale precondition stays `conflict`.
	CodePreconditionRequired ErrorCode = "precondition_required"
)

type codeInfo struct {
	status    int
	title     string
	retryable bool
	exit      int
}

// codeTable is the single source of truth for status, title and CLI exit code.
// Exit codes: 0 ok, 1 generic/usage failure, 10.. per code (stable, never reuse).
var codeTable = map[ErrorCode]codeInfo{
	CodeNotGranted:           {http.StatusForbidden, "Not granted", false, 10},
	CodeNotEnrolled:          {http.StatusForbidden, "Not enrolled", false, 11},
	CodeEnrollmentPending:    {http.StatusForbidden, "Enrollment pending", true, 12},
	CodeSessionExpired:       {http.StatusUnauthorized, "Session expired", true, 13},
	CodeBadSignature:         {http.StatusUnauthorized, "Bad signature", false, 14},
	CodeServiceUnknown:       {http.StatusNotFound, "Service unknown", false, 15},
	CodeMethodNotAllowed:     {http.StatusForbidden, "Method not allowed", false, 16},
	CodePathNotAllowed:       {http.StatusForbidden, "Path not allowed", false, 17},
	CodeRateLimited:          {http.StatusTooManyRequests, "Rate limited", true, 18},
	CodePendingApproval:      {http.StatusAccepted, "Pending approval", true, 19},
	CodeApprovalDenied:       {http.StatusForbidden, "Approval denied", false, 20},
	CodeUpstreamBlocked:      {http.StatusForbidden, "Upstream blocked", false, 21},
	CodeUpstreamError:        {http.StatusBadGateway, "Upstream error", true, 22},
	CodeSealed:               {http.StatusServiceUnavailable, "Vault sealed", true, 23},
	CodeLeaseUnavailable:     {http.StatusServiceUnavailable, "Lease unavailable", true, 24},
	CodeInvalidRequest:       {http.StatusBadRequest, "Invalid request", false, 25},
	CodeNotFound:             {http.StatusNotFound, "Not found", false, 26},
	CodeStepUpRequired:       {http.StatusUnauthorized, "Step-up required", true, 27},
	CodeInternal:             {http.StatusInternalServerError, "Internal error", true, 28},
	CodeConflict:             {http.StatusConflict, "Conflict", false, 29},
	CodeSchemaTooNew:         {http.StatusServiceUnavailable, "Database schema too new", false, 30},
	CodeNotAgentNode:         {http.StatusForbidden, "Not an agent node", false, 31},
	CodeProfileUnknown:       {http.StatusNotFound, "Profile unknown", false, 32},
	CodeJoinUnavailable:      {http.StatusServiceUnavailable, "Join unavailable", false, 33},
	CodePreconditionRequired: {http.StatusPreconditionRequired, "Precondition required", false, 34},
}

// ErrorCodes returns every code in a stable order.
func ErrorCodes() []ErrorCode {
	return []ErrorCode{
		CodeNotGranted, CodeNotEnrolled, CodeEnrollmentPending, CodeSessionExpired,
		CodeBadSignature, CodeServiceUnknown, CodeMethodNotAllowed, CodePathNotAllowed,
		CodeRateLimited, CodePendingApproval, CodeApprovalDenied, CodeUpstreamBlocked,
		CodeUpstreamError, CodeSealed, CodeLeaseUnavailable,
		CodeInvalidRequest, CodeNotFound, CodeStepUpRequired, CodeInternal, CodeConflict,
		CodeSchemaTooNew,
		CodeNotAgentNode,
		CodeProfileUnknown, CodeJoinUnavailable,
		CodePreconditionRequired,
	}
}

// Valid reports whether c is in the closed set.
func (c ErrorCode) Valid() bool { _, ok := codeTable[c]; return ok }

// HTTPStatus is the status used for problem responses with this code.
func (c ErrorCode) HTTPStatus() int { return c.info().status }

// Title is the human title for the problem document.
func (c ErrorCode) Title() string { return c.info().title }

// Retryable reports whether the same call may succeed later unchanged.
func (c ErrorCode) Retryable() bool { return c.info().retryable }

// ExitCode is the CLI process exit status for this code.
func (c ErrorCode) ExitCode() int { return c.info().exit }

// TypeURI is the RFC 9457 "type" member.
func (c ErrorCode) TypeURI() string { return ErrorTypeBase + string(c) }

func (c ErrorCode) info() codeInfo {
	if i, ok := codeTable[c]; ok {
		return i
	}
	return codeTable[CodeInternal]
}

// CodeForExit maps a CLI exit status back to its code (ok=false if none).
func CodeForExit(exit int) (ErrorCode, bool) {
	for c, i := range codeTable {
		if i.exit == exit {
			return c, true
		}
	}
	return "", false
}

// NextAction tells an agent exactly what to do next (SPEC §7).
type NextAction struct {
	Kind    string `json:"kind"`              // e.g. request_approval, poll_approval, enroll, retry, refresh_session
	Call    string `json:"call,omitempty"`    // "POST /v1/approvals"
	Body    any    `json:"body,omitempty"`    // JSON body for Call
	Command string `json:"command,omitempty"` // shell command, e.g. "tailvault enroll --profile x"
	Message string `json:"message,omitempty"` // instruction when no call or command fits
}

// Problem is an RFC 9457 application/problem+json document with Tailvault's
// stable machine fields. It implements error so it can flow through Go code
// unchanged and be rendered at the edge with WriteProblem.
type Problem struct {
	Type     string `json:"type"`
	Title    string `json:"title"`
	Status   int    `json:"status"`
	Detail   string `json:"detail,omitempty"`
	Instance string `json:"instance,omitempty"`

	Code        ErrorCode   `json:"code"`
	Service     string      `json:"service,omitempty"`
	Method      string      `json:"method,omitempty"`
	Path        string      `json:"path,omitempty"`
	Allowed     []string    `json:"allowed,omitempty"` // "GET /repos/acme/**"
	NextAction  *NextAction `json:"next_action,omitempty"`
	Retryable   bool        `json:"retryable"`
	RetryAfterS int         `json:"retry_after_s,omitempty"`
	ApprovalID  string      `json:"approval_id,omitempty"`
	PollAfterS  int         `json:"poll_after_s,omitempty"`
	AuditID     string      `json:"audit_id,omitempty"`

	// Errors carries field-level details for invalid_request.
	Errors []ValidationError `json:"errors,omitempty"`
	// Fields is the same information keyed by field name ({field: message}) so
	// a form can attach each message to its input. Keys are dotted paths
	// relative to the submitted object ("tailnet.tags[0]", "services.github");
	// "_" holds problems that belong to no single input. Set by the structured
	// policy API.
	Fields map[string]string `json:"fields,omitempty"`
	// Dependents lists what still references a resource that cannot be
	// deleted (code conflict).
	Dependents []Dependent `json:"dependents,omitempty"`
}

// Dependent is one thing that references a resource.
type Dependent struct {
	Kind string `json:"kind"` // profile | agent | service | lease
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ProblemContentType is the RFC 9457 media type.
const ProblemContentType = "application/problem+json"

// NewProblem builds a Problem for code with defaults from the code table.
func NewProblem(code ErrorCode, detail string) *Problem {
	if !code.Valid() {
		code = CodeInternal
	}
	return &Problem{
		Type:      code.TypeURI(),
		Title:     code.Title(),
		Status:    code.HTTPStatus(),
		Detail:    detail,
		Code:      code,
		Retryable: code.Retryable(),
	}
}

// Problemf is NewProblem with fmt formatting.
func Problemf(code ErrorCode, format string, args ...any) *Problem {
	return NewProblem(code, fmt.Sprintf(format, args...))
}

func (p *Problem) Error() string {
	if p.Detail != "" {
		return string(p.Code) + ": " + p.Detail
	}
	return string(p.Code)
}

// Is makes errors.Is(err, NewProblem(code, "")) match on code.
func (p *Problem) Is(target error) bool {
	t, ok := target.(*Problem)
	return ok && t.Code == p.Code
}

// AsProblem extracts a *Problem from err. Non-problem errors become
// CodeInternal without leaking err's text (it may contain secrets).
func AsProblem(err error) *Problem {
	if err == nil {
		return nil
	}
	var p *Problem
	if errors.As(err, &p) {
		return p
	}
	return NewProblem(CodeInternal, "")
}

// CodeOf returns the error code of err ("" for nil).
func CodeOf(err error) ErrorCode {
	if err == nil {
		return ""
	}
	return AsProblem(err).Code
}

// WriteProblem renders err as application/problem+json, setting Retry-After
// for rate_limited and pending_approval.
func WriteProblem(w http.ResponseWriter, err error) {
	p := AsProblem(err)
	h := w.Header()
	h.Set("Content-Type", ProblemContentType)
	h.Set("Cache-Control", "no-store")
	if p.RetryAfterS > 0 {
		h.Set("Retry-After", strconv.Itoa(p.RetryAfterS))
	} else if p.PollAfterS > 0 {
		h.Set("Retry-After", strconv.Itoa(p.PollAfterS))
	}
	if p.AuditID != "" {
		h.Set(HeaderAuditID, p.AuditID)
	}
	status := p.Status
	if status == 0 {
		status = p.Code.HTTPStatus()
	}
	if p.Code == CodePendingApproval {
		// 202 has a single wire shape, see PendingApproval.
		h.Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(PendingApproval{Status: string(CodePendingApproval), ApprovalID: p.ApprovalID, PollAfterS: p.PollAfterS})
		return
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(p)
}

// ValidationError is one field-level problem (policy documents, request bodies).
type ValidationError struct {
	Path    string `json:"path"`           // JSON pointer or YAML path, e.g. "/profiles/x/services/github/rate"
	Line    int    `json:"line,omitempty"` // 1-based source line when known
	Message string `json:"message"`
}

func (v ValidationError) Error() string {
	if v.Line > 0 {
		return fmt.Sprintf("%s (line %d): %s", v.Path, v.Line, v.Message)
	}
	return v.Path + ": " + v.Message
}

// Sentinel errors for Store implementations. Callers map them to problems.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict") // unique constraint / version race
)

// NotAgentNodeDetail is the detail of not_agent_node: the fixed enrollment
// message (ADR §8). The CLI prints the detail line, not the whole next_action,
// so it is self-contained: one next step, and what not to do.
const NotAgentNodeDetail = "This node is not a tagged agent node. Run `tailvault enroll <vault-url>` on the host that will run the agent; " +
	"it creates its own agent node. Do not tag this machine, edit the tailnet policy, or ask for an auth key."

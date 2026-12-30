// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// NextActionKinds is the closed set of next_action.kind values this server
// emits. The OpenAPI NextAction schema lists exactly these.
var NextActionKinds = []string{
	"enroll", "bootstrap", "retry", "refresh_session", "request_approval", "poll_approval",
	"list_services", "step_up", "contact_operator", "rotate", "create", "stop",
}

// nextActionApplicable records, for every error code, whether the server
// always attaches a next_action. Codes where there is genuinely nothing an
// agent can do (a malformed body, an unknown id, an egress refusal) are false.
// A test asserts this table covers contract.ErrorCodes() and that every true
// entry really produces a next_action.
var nextActionApplicable = map[contract.ErrorCode]bool{
	contract.CodeNotGranted:           true,
	contract.CodeNotEnrolled:          true,
	contract.CodeEnrollmentPending:    true,
	contract.CodeSessionExpired:       true,
	contract.CodeBadSignature:         true,
	contract.CodeServiceUnknown:       true,
	contract.CodeMethodNotAllowed:     true,
	contract.CodePathNotAllowed:       true,
	contract.CodeRateLimited:          true,
	contract.CodePendingApproval:      true, // 202 body carries approval_id + poll_after_s instead
	contract.CodeApprovalDenied:       true,
	contract.CodeUpstreamBlocked:      false,
	contract.CodeUpstreamError:        true,
	contract.CodeSealed:               true,
	contract.CodeLeaseUnavailable:     true,
	contract.CodeInvalidRequest:       false,
	contract.CodeNotFound:             false,
	contract.CodeStepUpRequired:       true,
	contract.CodeInternal:             true,
	contract.CodeNotAgentNode:         true,
	contract.CodeProfileUnknown:       true,
	contract.CodeJoinUnavailable:      true,
	contract.CodePreconditionRequired: true,
	contract.CodeConflict:             false, // attached by the secret-write handlers when there is something to do
	contract.CodeSchemaTooNew:         false, // startup-only; never reaches a request path
}

// NextActionApplies reports whether code always carries a next_action.
func NextActionApplies(code contract.ErrorCode) bool { return nextActionApplicable[code] }

// DefaultNextAction is the next_action for p when the producer set none.
// profile is the caller's granted profile name for not_enrolled ("" when
// unknown or ambiguous). It returns nil when no action applies.
func DefaultNextAction(p *contract.Problem, profile string) *contract.NextAction {
	switch p.Code {
	case contract.CodeNotGranted:
		return fixedAction(p.Code, contract.EnrollSitAny)
	case contract.CodeNotAgentNode:
		return NotAgentNodeAction()
	case contract.CodeProfileUnknown, contract.CodeJoinUnavailable:
		return fixedAction(p.Code, contract.EnrollSitAny)
	case contract.CodeNotEnrolled:
		if profile == "" {
			// No granted profile is known: send a new agent to the one-request flow.
			return &contract.NextAction{Kind: "enroll", Command: "tailvault enroll <vault-url> --template builder-namespace-only --reason \"...\""}
		}
		// A node already tagged and granted keeps the deliberate legacy hint.
		return &contract.NextAction{Kind: "enroll", Command: "tailvault enroll --profile " + profile}
	case contract.CodeEnrollmentPending:
		return &contract.NextAction{Kind: "retry", Command: "tailvault whoami --json"}
	case contract.CodeSessionExpired, contract.CodeBadSignature:
		return &contract.NextAction{Kind: "refresh_session", Call: "POST /v1/auth/session", Command: "tailvault whoami --json"}
	case contract.CodeServiceUnknown:
		return &contract.NextAction{Kind: "list_services", Call: "GET /v1/services", Command: "tailvault services --json"}
	case contract.CodeMethodNotAllowed, contract.CodePathNotAllowed:
		body := map[string]string{"reason": "<why>"}
		if p.Service != "" {
			body["service"] = p.Service
		}
		if p.Method != "" {
			body["method"] = p.Method
		}
		if p.Path != "" {
			body["path"] = p.Path
		}
		return &contract.NextAction{Kind: "request_approval", Call: "POST /v1/approvals", Body: body}
	case contract.CodePreconditionRequired:
		return &contract.NextAction{Kind: "retry", Call: "GET /v1/policy", Message: "GET /v1/policy and send its ETag as If-Match (If-None-Match: * for the first policy)"}
	case contract.CodeApprovalDenied:
		return &contract.NextAction{Kind: "contact_operator"}
	case contract.CodePendingApproval:
		if p.ApprovalID != "" {
			return &contract.NextAction{Kind: "poll_approval", Call: "GET /v1/approvals/" + p.ApprovalID}
		}
		return &contract.NextAction{Kind: "poll_approval", Call: "GET /v1/approvals"}
	case contract.CodeRateLimited, contract.CodeUpstreamError, contract.CodeSealed,
		contract.CodeLeaseUnavailable, contract.CodeInternal:
		return &contract.NextAction{Kind: "retry"}
	case contract.CodeStepUpRequired:
		return &contract.NextAction{Kind: "step_up", Call: "POST /v1/auth/passkey/stepup/begin"}
	}
	return nil
}

// NotAgentNodeAction is the next_action for not_agent_node: the fixed
// enrollment message (ADR §8). It never suggests changing this machine's
// tailnet identity, minting a key or asking the operator for one.
func NotAgentNodeAction() *contract.NextAction {
	return fixedAction(contract.CodeNotAgentNode, contract.EnrollSitAny)
}

// fixedAction is the next_action of a code with a fixed enrollment message.
func fixedAction(code contract.ErrorCode, sit contract.EnrollSituation) *contract.NextAction {
	return contract.EnrollProblem(code, sit, contract.EnrollVars{}).NextAction
}

// fail renders err as problem+json (through the enriching writer, so
// next_action defaults are applied in one place).
func fail(w http.ResponseWriter, err error) { contract.WriteProblem(w, err) }

// enrichWriter buffers application/problem+json responses so every error that
// leaves the server, whichever module produced it, gets the stable machine
// fields (next_action). Non-problem responses stream through untouched
// (SSE keeps working: Flush and Unwrap are forwarded).
type enrichWriter struct {
	http.ResponseWriter
	s         *Server
	r         *http.Request
	wrote     bool
	buffering bool
	status    int
	buf       bytes.Buffer
}

const maxProblemBuf = 1 << 20

func (w *enrichWriter) WriteHeader(code int) {
	if w.wrote {
		return
	}
	w.wrote = true
	w.status = code
	if strings.HasPrefix(w.Header().Get("Content-Type"), contract.ProblemContentType) {
		w.buffering = true
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

// Write relays the handler's own bytes. The reflected-XSS finding on this line
// is a false positive: every response is served with nosniff (see ServeHTTP)
// and problem bodies are JSON (application/problem+json), never HTML.
func (w *enrichWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	if w.buffering {
		if w.buf.Len()+len(b) > maxProblemBuf {
			return 0, fmt.Errorf("api: problem body too large")
		}
		return w.buf.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

func (w *enrichWriter) Flush() {
	if w.buffering {
		return
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *enrichWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// finish emits a buffered problem document, enriched.
func (w *enrichWriter) finish() {
	if !w.buffering {
		return
	}
	w.buffering = false
	out := w.buf.Bytes()
	var p contract.Problem
	if err := json.Unmarshal(out, &p); err == nil && p.Code.Valid() {
		if p.NextAction == nil {
			p.NextAction = DefaultNextAction(&p, w.s.profileHint(w.r, &p))
		}
		if b, err := json.Marshal(&p); err == nil {
			out = append(b, '\n')
		}
	}
	w.ResponseWriter.WriteHeader(w.status)
	_, _ = w.ResponseWriter.Write(out)
}

// profileHint finds the profile a not_enrolled caller should enroll with:
// the single profile its node is granted, else "".
func (s *Server) profileHint(r *http.Request, p *contract.Problem) string {
	if p.Code != contract.CodeNotEnrolled || s.cfg.Identity == nil {
		return ""
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	c, err := s.cfg.Identity.Resolve(r.Context(), ap)
	if err != nil {
		return ""
	}
	prof := c.GrantedProfiles()
	slices.Sort(prof)
	if len(prof) == 1 {
		return prof[0]
	}
	return ""
}

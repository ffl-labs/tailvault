// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
)

// EnrollOptions turns on one-request agent enrollment (docs/design/
// agent-enrollment-one-request.md). The service is built by New because it
// shares the policy-apply mutex with the policy writers.
type EnrollOptions struct {
	// Tag is the enrollment tag (default contract.DefaultTagEnroll).
	Tag string
	// Operators lists the logins whose own devices may file path-B requests.
	Operators func() []string
	// TTL is the request lifetime (default contract.EnrollTTL).
	TTL time.Duration
	// Join mints the sealed tailnet join key for path B; nil means join_unavailable.
	Join enrollment.JoinBroker
	// JoinAdmin sets, rotates or clears the Tailscale join credential (operator, step-up).
	JoinAdmin JoinAdmin
	// Notify announces new requests (ntfy/webhook); optional.
	Notify func(event, nodeID, summary, detail string)
}

// policyHost adapts the server's policy writer to enrollment.PolicyHost, so
// approval takes the same lock and goes through the same version-unique insert
// as `PUT /v1/policy`.
type policyHost struct{ s *Server }

func (h policyHost) Lock() func() {
	h.s.policyMu.Lock()
	return h.s.policyMu.Unlock
}

func (h policyHost) State(ctx context.Context) (enrollment.PolicyState, error) {
	st, err := h.s.loadPolicyState(ctx)
	if err != nil {
		return enrollment.PolicyState{}, err
	}
	return enrollment.PolicyState{Exists: st.exists, Version: st.doc.Version, SHA256: st.doc.SHA256, Policy: st.pol}, nil
}

func (h policyHost) Marshal(p contract.Policy) ([]byte, error) { return marshalPolicy(p) }

func (h policyHost) SyncProfiles(ctx context.Context, tx contract.Store, doc []byte, version int) error {
	return h.s.syncProfilesCtx(ctx, tx, doc, version)
}

func (h policyHost) Load(ctx context.Context, doc []byte) error {
	_, err := h.s.cfg.Policy.Load(ctx, doc)
	return err
}

// Enrollments returns the enrollment service (nil when not enabled).
func (s *Server) Enrollments() *enrollment.Service { return s.enrollImpl }

func (s *Server) enrollSvc() (contract.Enrollments, error) {
	if s.enrollAPI == nil {
		return nil, contract.NewProblem(contract.CodeNotFound, "agent enrollment requests are not enabled on this vault")
	}
	return s.enrollAPI, nil
}

// vaultAuthority is the host[:port] clients sign into their requests.
func (s *Server) vaultAuthority(r *http.Request) string {
	if u, err := url.Parse(s.cfg.BaseURL); err == nil && u.Host != "" {
		return u.Host
	}
	return r.Host
}

// enrollCaller resolves the tailnet identity behind r (WhoIs on the real
// source address). A caller that cannot be resolved is not_granted.
func (s *Server) enrollCaller(r *http.Request) (contract.Caller, error) {
	ap, err := remoteAddr(r)
	if err != nil {
		return contract.Caller{}, err
	}
	if s.cfg.Identity == nil {
		return contract.Caller{}, contract.NewProblem(contract.CodeNotGranted, "node identity is unavailable")
	}
	c, err := s.cfg.Identity.Resolve(r.Context(), netip.AddrPort(ap))
	if err != nil {
		if p := contract.AsProblem(err); p != nil && p.Code != contract.CodeInternal {
			return contract.Caller{}, p
		}
		return contract.Caller{}, contract.EnrollProblem(contract.CodeNotGranted, contract.EnrollSitAny, contract.EnrollVars{})
	}
	return c, nil
}

func (s *Server) createEnrollment(w http.ResponseWriter, r *http.Request) {
	svc, err := s.enrollSvc()
	if err != nil {
		fail(w, err)
		return
	}
	c, err := s.enrollCaller(r)
	if err != nil {
		fail(w, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, contract.EnrollMaxBody)
	var req contract.EnrollmentRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	out, created, err := svc.Create(r.Context(), c, s.vaultAuthority(r), req)
	if err != nil {
		fail(w, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, out)
}

func (s *Server) getEnrollment(w http.ResponseWriter, r *http.Request) {
	svc, err := s.enrollSvc()
	if err != nil {
		fail(w, err)
		return
	}
	c, err := s.enrollCaller(r)
	if err != nil {
		fail(w, err)
		return
	}
	out, err := svc.Get(r.Context(), c, s.vaultAuthority(r), r.PathValue("id"), r.Method, r.URL.Path, r.Header.Get(contract.HeaderEnrollProof))
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) claimEnrollmentJoin(w http.ResponseWriter, r *http.Request) {
	svc, err := s.enrollSvc()
	if err != nil {
		fail(w, err)
		return
	}
	c, err := s.enrollCaller(r)
	if err != nil {
		fail(w, err)
		return
	}
	out, err := svc.ClaimJoin(r.Context(), c, s.vaultAuthority(r), r.PathValue("id"), r.Method, r.URL.Path, r.Header.Get(contract.HeaderEnrollProof))
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) listEnrollments(w http.ResponseWriter, r *http.Request) {
	svc, err := s.enrollSvc()
	if err != nil {
		fail(w, err)
		return
	}
	op, err := s.operator(r)
	if err != nil {
		fail(w, err)
		return
	}
	out, err := svc.List(r.Context(), op, contract.EnrollmentStatus(r.URL.Query().Get("status")))
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// previewOptions parses the approval options of a preview request.
func previewOptions(q url.Values) (contract.EnrollmentPreviewOptions, error) {
	o := contract.EnrollmentPreviewOptions{Mode: q.Get("mode"), ExcludeServices: q["exclude"]}
	kind, name := q.Get("access_kind"), q.Get("access_name")
	if kind == "" && name == "" {
		if len(q["param"]) > 0 {
			return o, contract.NewProblem(contract.CodeInvalidRequest, "param needs access_kind and access_name")
		}
		return o, nil
	}
	acc := contract.EnrollmentAccess{Kind: kind, Name: name}
	if len(q["param"]) > 0 {
		acc.Params = &contract.EnrollmentParams{}
		for _, kv := range q["param"] {
			k, v, ok := strings.Cut(kv, ":")
			if !ok || v == "" {
				return o, contract.NewProblem(contract.CodeInvalidRequest, "param must be key:value")
			}
			switch k {
			case "namespace":
				acc.Params.Namespace = v
			case "services":
				acc.Params.Services = append(acc.Params.Services, v)
			case "leases":
				acc.Params.Leases = append(acc.Params.Leases, v)
			default:
				return o, contract.NewProblem(contract.CodeInvalidRequest, "param key must be namespace, services or leases")
			}
		}
	}
	o.AccessOverride = &acc
	return o, nil
}

func (s *Server) previewEnrollmentPlan(w http.ResponseWriter, r *http.Request) {
	svc, err := s.enrollSvc()
	if err != nil {
		fail(w, err)
		return
	}
	op, err := s.operator(r)
	if err != nil {
		fail(w, err)
		return
	}
	opts, err := previewOptions(r.URL.Query())
	if err != nil {
		fail(w, err)
		return
	}
	out, err := svc.Preview(r.Context(), op, r.PathValue("id"), opts)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) approveEnrollment(w http.ResponseWriter, r *http.Request) {
	svc, err := s.enrollSvc()
	if err != nil {
		fail(w, err)
		return
	}
	// Step-up is checked here and again inside the service.
	op, err := s.stepUp(r)
	if err != nil {
		fail(w, err)
		return
	}
	var body contract.EnrollmentApproval
	if err := decodeJSON(w, r, &body); err != nil {
		fail(w, err)
		return
	}
	out, err := svc.Approve(r.Context(), op, r.PathValue("id"), body)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) rejectEnrollment(w http.ResponseWriter, r *http.Request) {
	svc, err := s.enrollSvc()
	if err != nil {
		fail(w, err)
		return
	}
	op, err := s.operator(r)
	if err != nil {
		fail(w, err)
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) { // an empty body is a rejection without a reason
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "malformed JSON body"))
		return
	}
	if dec.More() {
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "trailing data after JSON body"))
		return
	}
	out, err := svc.Reject(r.Context(), op, r.PathValue("id"), body.Reason)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

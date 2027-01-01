// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// ---- agents ----

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	var f contract.AgentFilter
	if st := r.URL.Query().Get("status"); st != "" {
		f.Status = contract.AgentStatus(st)
		switch f.Status {
		case contract.AgentPending, contract.AgentActive, contract.AgentRevoked:
		default:
			fail(w, contract.NewProblem(contract.CodeInvalidRequest, "unknown agent status"))
			return
		}
	}
	out, err := s.cfg.Store.ListAgents(r.Context(), f)
	if err != nil {
		fail(w, storeErr(err, "agent"))
		return
	}
	if out == nil {
		out = []contract.Agent{}
	}
	for i := range out {
		out[i].PubKeyEd25519 = nil // the fingerprint identifies the key; no need to ship it
		if out[i].Tags == nil {
			out[i].Tags = []string{}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) approveAgent(w http.ResponseWriter, r *http.Request) {
	// Step-up is checked here and again inside AgentAuth.Approve.
	op, err := s.stepUp(r)
	if err != nil {
		fail(w, err)
		return
	}
	if err := s.cfg.Agents.Approve(r.Context(), op, r.PathValue("id")); err != nil {
		fail(w, mapApprovalErr(err))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) revokeAgent(w http.ResponseWriter, r *http.Request) {
	op, err := s.operator(r)
	if err != nil {
		fail(w, err)
		return
	}
	if err := s.cfg.Agents.Revoke(r.Context(), op, r.PathValue("id")); err != nil {
		fail(w, mapApprovalErr(err))
		return
	}
	// Revoking an agent is a kill switch: drop its live leases too. Detached
	// from the request so a client disconnect cannot leave a role alive; any
	// failure leaves the lease for the reaper (the agent is no longer active).
	rctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), agentRevokeLeaseTimeout)
	defer cancel()
	if err := s.cfg.Leases.RevokeAgent(rctx, r.PathValue("id"), op); err != nil {
		s.log.Warn("api: agent revoked; some leases not yet revoked, reaper will retry", "agent", r.PathValue("id"), "err", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

// agentRevokeLeaseTimeout bounds provider calls made when revoking an agent.
const agentRevokeLeaseTimeout = 30 * time.Second

// ---- policy ----

// PolicyApplyResult is the PUT /v1/policy response.
type PolicyApplyResult struct {
	Version int             `json:"version"`
	SHA256  string          `json:"sha256"`
	DryRun  bool            `json:"dry_run,omitempty"`
	Changes []policy.Change `json:"changes"`
	// Warnings are non-fatal findings (e.g. a secret reference with no secret).
	Warnings []policy.Warning `json:"warnings"`
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	expand, err := parseExpand(r)
	if err != nil {
		fail(w, err)
		return
	}
	d, err := s.cfg.Store.LatestPolicyDoc(r.Context())
	if err != nil {
		fail(w, storeErr(err, "policy"))
		return
	}
	body := d.YAML
	if expand {
		// The same policy with every secret set inlined into the profiles that use
		// it: still schema 1, and valid for a binary that predates sets (the
		// downgrade escape hatch, docs/policy-schema.md). Comments and layout are
		// not kept; the meaning is. The ETag stays the stored document's, so it
		// still names the revision this was derived from.
		if body, err = s.expandedPolicyYAML(r.Context(), d); err != nil {
			fail(w, err)
			return
		}
		w.Header().Set("X-Tailvault-Policy-Expanded", "1")
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("X-Tailvault-Policy-Version", strconv.Itoa(d.Version))
	w.Header().Set("ETag", `"`+d.SHA256+`"`)
	_, _ = w.Write(body)
}

func readPolicyBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, policy.MaxDocBytes)
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "policy document too large or unreadable")
	}
	if len(b) == 0 {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "empty policy document")
	}
	return b, nil
}

func invalidPolicy(errs []contract.ValidationError) error {
	p := contract.NewProblem(contract.CodeInvalidRequest, "policy document is invalid")
	p.Errors = errs
	return p
}

// diffAgainstActive diffs doc against the active policy and collects warnings
// for secret references that do not exist in the store. Warnings never fail the
// call: policy can be staged before its secrets exist. If the store cannot be
// queried the warnings are omitted (and logged) rather than guessed.
func (s *Server) diffAgainstActive(ctx context.Context, doc []byte) ([]policy.Change, []policy.Warning, error) {
	// The engine's policy as written, so a removed entry can name the set it
	// came from; policy.Diff expands both sides itself.
	if e, ok := s.cfg.Policy.(*policy.Engine); ok {
		return s.diffAgainst(ctx, doc, e.Source())
	}
	return s.diffAgainst(ctx, doc, s.cfg.Policy.Current())
}

// diffAgainst diffs doc against base, which the caller chose.
func (s *Server) diffAgainst(ctx context.Context, doc []byte, base contract.Policy) ([]policy.Change, []policy.Warning, error) {
	c, errs := policy.CompileDoc(doc)
	if len(errs) > 0 {
		return nil, nil, invalidPolicy(errs)
	}
	// next is the candidate as written (sets intact): policy.Diff expands it and
	// names sets in "via"; the warning checks below expand it themselves.
	next := c.Source()
	warns, werr := policy.MissingSecrets(next, func(path string) (bool, error) {
		if _, err := s.cfg.Store.GetSecretByPath(ctx, path); err != nil {
			if errors.Is(err, contract.ErrNotFound) {
				return false, nil
			}
			return false, err
		}
		return true, nil
	})
	if werr != nil {
		s.log.Warn("api: policy secret-reference check skipped", "err", werr)
		warns = nil
	}
	warns = append(policy.UseOverlaps(next), warns...) // AUTH-6: needs no store
	warns = append(policy.UnusedSets(next), warns...)
	return policy.Diff(base, next), warns, nil
}

func nonNilWarnings(w []policy.Warning) []policy.Warning {
	if w == nil {
		return []policy.Warning{}
	}
	return w
}

func (s *Server) diffPolicy(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	doc, err := readPolicyBody(w, r)
	if err != nil {
		fail(w, err)
		return
	}
	// Diff against the stored document that produces the ETag, not the engine:
	// applies commit to the store before the engine loads, so the engine can lag
	// the store. The ETag then always names the document the diff compared
	// against (an empty policy when none is stored); if the policy moves after
	// this read, an apply with the ETag is refused (409).
	st, err := s.loadPolicyState(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	ch, warns, err := s.diffAgainst(r.Context(), doc, st.pol)
	if err != nil {
		fail(w, err)
		return
	}
	sum := sha256.Sum256(doc)
	if st.exists {
		w.Header().Set("ETag", `"`+st.doc.SHA256+`"`)
		w.Header().Set("X-Tailvault-Policy-Version", strconv.Itoa(st.doc.Version))
	}
	writeJSON(w, http.StatusOK, PolicyApplyResult{SHA256: hex.EncodeToString(sum[:]), DryRun: true, Changes: nonNilChanges(ch), Warnings: nonNilWarnings(warns)})
}

func nonNilChanges(c []policy.Change) []policy.Change {
	if c == nil {
		return []policy.Change{}
	}
	return c
}

func (s *Server) putPolicy(w http.ResponseWriter, r *http.Request) {
	dry := r.URL.Query().Get("dry_run")
	dryRun := false
	switch dry {
	case "", "false", "0":
	case "true", "1":
		dryRun = true
	default:
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "dry_run must be true or false"))
		return
	}
	var (
		op  contract.Caller
		err error
	)
	if dryRun {
		op, err = s.operator(r)
	} else {
		op, err = s.stepUp(r) // changing policy needs a fresh passkey assertion
	}
	if err != nil {
		fail(w, err)
		return
	}
	doc, err := readPolicyBody(w, r)
	if err != nil {
		fail(w, err)
		return
	}
	if !dryRun {
		// version read -> audit -> Tx -> Load must not interleave with
		// another apply, or the engine can end up on an older version.
		s.policyMu.Lock()
		defer s.policyMu.Unlock()
	}
	// A real write must carry exactly one precondition (If-Match with the ETag
	// of GET /v1/policy, If-None-Match: * for the first policy, or If-Match: *
	// to overwrite on purpose); a document built from a stale read must not
	// silently revert a newer change. Checked under policyMu, so a concurrent
	// apply cannot slip between the check and the write. dry_run stores nothing
	// and needs none, but a precondition it does carry is still checked.
	unconditional := false
	if !dryRun || hasPrecondition(r) {
		st, err := s.loadPolicyState(r.Context())
		if err != nil {
			fail(w, err)
			return
		}
		if unconditional, err = checkWritePrecondition(r, st, true); err != nil {
			fail(w, err)
			return
		}
	}
	res, err := s.applyPolicyDoc(r, op, doc, dryRun, unconditional)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// applyPolicyDoc validates doc, diffs it against the active policy and, unless
// dryRun, stores and activates it. Callers applying for real must hold
// s.policyMu (version read -> audit -> Tx -> Load must not interleave).
//
// unconditional records that the write was authorised by If-Match: * rather
// than by the ETag of a document the caller read; it is audited.
//
// txSteps run inside the same transaction as the document write, after the
// profile sync (split_profile re-points the agent row there). A step that
// returns a *contract.Problem keeps its code; the whole transaction is then
// rolled back, document included.
func (s *Server) applyPolicyDoc(r *http.Request, op contract.Caller, doc []byte, dryRun, unconditional bool, txSteps ...func(tx contract.Store) error) (PolicyApplyResult, error) {
	changes, warns, err := s.diffAgainstActive(r.Context(), doc)
	if err != nil {
		return PolicyApplyResult{}, err
	}
	sum := sha256.Sum256(doc)
	res := PolicyApplyResult{SHA256: hex.EncodeToString(sum[:]), DryRun: dryRun, Changes: nonNilChanges(changes), Warnings: nonNilWarnings(warns)}
	for _, wn := range warns {
		msg := "api: policy references a missing secret"
		if wn.Kind == policy.WarnUseOverlap {
			msg = "api: policy lets a profile use paths another profile can write (use_overlap)"
		}
		s.log.Warn(msg, "kind", wn.Kind, "service", wn.Service, "profile", wn.Profile, "lease", wn.Lease, "secret_path", wn.Secret, "dry_run", dryRun)
	}
	latest, err := s.cfg.Store.LatestPolicyDoc(r.Context())
	next := 1
	switch {
	case err == nil:
		next = latest.Version + 1
	case !errors.Is(err, contract.ErrNotFound):
		return PolicyApplyResult{}, storeErr(err, "policy")
	}
	res.Version = next
	if dryRun {
		return res, nil
	}

	// Audit first and fail closed: no log, no policy change.
	meta := map[string]any{"sha256": res.SHA256, "changes": len(changes), "warnings": len(warns), "widened": countDir(changes, policy.Widened)}
	if unconditional {
		meta["unconditional"] = true
	}
	if _, err := s.cfg.Audit.Append(r.Context(), contract.Event{
		TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
		Action: "policy.apply", Target: "policy v" + strconv.Itoa(next), Decision: "allow",
		Meta: meta,
	}); err != nil {
		return PolicyApplyResult{}, contract.NewProblem(contract.CodeInternal, "audit log unavailable; policy not changed")
	}
	now := s.clock.Now().UTC()
	err = s.cfg.Store.Tx(r.Context(), func(tx contract.Store) error {
		if err := tx.InsertPolicyDoc(r.Context(), contract.PolicyDoc{
			Version: next, YAML: doc, SHA256: res.SHA256, AppliedBy: op.OperatorID, AppliedAt: now,
		}); err != nil {
			return err
		}
		if err := s.syncProfiles(r, tx, doc, next); err != nil {
			return err
		}
		for _, step := range txSteps {
			if err := step(tx); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, contract.ErrConflict) {
			return PolicyApplyResult{}, contract.NewProblem(contract.CodeInvalidRequest, "policy changed concurrently; fetch the active policy and retry")
		}
		return PolicyApplyResult{}, storeErr(err, "policy")
	}
	if _, err := s.cfg.Policy.Load(r.Context(), doc); err != nil {
		// Validated above, so this is unexpected; the stored version is
		// inactive until the next boot loads it, so say so.
		s.log.Error("api: policy stored but not activated", "version", next, "err", err)
		return PolicyApplyResult{}, contract.NewProblem(contract.CodeInternal, "policy stored but could not be activated")
	}
	return res, nil
}

func countDir(ch []policy.Change, d policy.Direction) int {
	n := 0
	for _, c := range ch {
		if c.Direction == d {
			n++
		}
	}
	return n
}

// syncProfiles materialises the document's profiles (SPEC §8).
func (s *Server) syncProfiles(r *http.Request, tx contract.Store, doc []byte, version int) error {
	return s.syncProfilesCtx(r.Context(), tx, doc, version)
}

func (s *Server) syncProfilesCtx(ctx context.Context, tx contract.Store, doc []byte, version int) error {
	c, errs := policy.CompileDoc(doc)
	if len(errs) > 0 {
		return invalidPolicy(errs)
	}
	for name := range c.Policy().Profiles {
		id := ""
		if p, err := tx.GetProfileByName(ctx, name); err == nil {
			id = p.ID
		} else if !errors.Is(err, contract.ErrNotFound) {
			return err
		}
		if id == "" {
			id = newID("prf")
		}
		if err := tx.UpsertProfile(ctx, contract.Profile{ID: id, Name: name, PolicyVersion: version}); err != nil {
			return err
		}
	}
	return nil
}

// ---- audit ----

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := q.Get("format")
	var (
		op  contract.Caller
		err error
	)
	switch format {
	case "", "json":
		op, err = s.operator(r)
	case "jsonl":
		op, err = s.stepUp(r) // export needs a fresh passkey assertion (SPEC §4)
	default:
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "format must be json or jsonl"))
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	var from int64
	limit := 100
	if v := q.Get("from"); v != "" {
		from, err = strconv.ParseInt(v, 10, 64)
		if err != nil || from < 0 {
			fail(w, contract.NewProblem(contract.CodeInvalidRequest, "from must be a non-negative integer"))
			return
		}
	}
	if v := q.Get("limit"); v != "" {
		limit, err = strconv.Atoi(v)
		if err != nil || limit < 1 || limit > 1000 {
			fail(w, contract.NewProblem(contract.CodeInvalidRequest, "limit must be 1..1000"))
			return
		}
	}
	evs, err := s.cfg.Audit.Read(r.Context(), from, limit)
	if err != nil {
		fail(w, storeErr(err, "audit"))
		return
	}
	if evs == nil {
		evs = []contract.Event{}
	}
	if format == "jsonl" {
		if _, err := s.cfg.Audit.Append(r.Context(), contract.Event{
			TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
			Action: "audit.export", Target: "audit", Decision: "allow", Meta: map[string]any{"from": from, "count": len(evs)},
		}); err != nil {
			fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable"))
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		enc := json.NewEncoder(w)
		for _, e := range evs {
			if enc.Encode(e) != nil {
				return
			}
		}
		return
	}
	writeJSON(w, http.StatusOK, evs)
}

// VerifyResult is the POST /v1/audit/verify response.
type VerifyResult struct {
	OK       bool   `json:"ok"`
	HeadSeq  int64  `json:"head_seq"`
	BrokenAt int64  `json:"broken_at,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

func (s *Server) verifyAudit(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	res := VerifyResult{OK: true}
	if last, err := s.cfg.Store.LastAuditEvent(r.Context()); err == nil {
		res.HeadSeq = last.Seq
	} else if !errors.Is(err, contract.ErrNotFound) {
		fail(w, storeErr(err, "audit"))
		return
	}
	if err := s.cfg.Audit.Verify(r.Context(), 0, 0); err != nil {
		var ce *contract.ChainError
		if !errors.As(err, &ce) {
			fail(w, storeErr(err, "audit"))
			return
		}
		res.OK, res.BrokenAt, res.Reason = false, ce.Seq, ce.Reason
	}
	writeJSON(w, http.StatusOK, res)
}

// ---- secrets ----

// SecretCreate is POST /v1/secrets.
type SecretCreate struct {
	Path     string              `json:"path"`
	Kind     contract.SecretKind `json:"kind"`
	Value    string              `json:"value"`
	Metadata map[string]any      `json:"metadata,omitempty"`
}

// SecretRotate is POST /v1/secrets/{id}/versions.
type SecretRotate struct {
	Value string `json:"value"`
}

// SecretValue is POST /v1/secrets/{id}/reveal.
type SecretValue struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Value   string `json:"value"`
}

const maxSecretBytes = 64 << 10

func newID(prefix string) string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("api: entropy unavailable: " + err.Error())
	}
	return prefix + "_" + hex.EncodeToString(b[:])
}

func validSecretPath(p string) bool {
	if p == "" || len(p) > 200 || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || strings.Contains(p, "//") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for _, c := range seg {
			ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
			if !ok {
				return false
			}
		}
	}
	return true
}

// fingerprint is the keyed fingerprint of an operator-written value ("" when
// the secrets service is unavailable).
func (s *Server) fingerprint(secretID string, version int, value []byte) string {
	if s.secrets == nil {
		return ""
	}
	fp, err := s.secrets.FingerprintFor(secretID, version, value)
	if err != nil {
		return ""
	}
	return fp
}

func validKind(k contract.SecretKind) bool {
	switch k {
	case contract.SecretAPIKey, contract.SecretPassword, contract.SecretDBAdmin, contract.SecretSSHCA, contract.SecretGeneric:
		return true
	}
	return false
}

func (s *Server) listSecrets(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	secs, err := s.cfg.Store.ListSecrets(r.Context(), r.URL.Query().Get("prefix"))
	if err != nil {
		fail(w, storeErr(err, "secret"))
		return
	}
	out := make([]SecretSummary, 0, len(secs))
	for _, sec := range secs {
		if s.secrets != nil {
			s.secrets.ReconcileSecret(r.Context(), sec)
			if cur, err := s.cfg.Store.GetSecret(r.Context(), sec.ID); err == nil {
				sec = cur
			} else {
				continue // deleted by reconciliation (a denied, never-activated create)
			}
		}
		vs, err := s.cfg.Store.ListSecretVersions(r.Context(), sec.ID)
		if err != nil {
			fail(w, storeErr(err, "secret"))
			return
		}
		out = append(out, summarize(sec, vs))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getSecret(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	sec, err := s.cfg.Store.GetSecret(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, storeErr(err, "secret"))
		return
	}
	writeJSON(w, http.StatusOK, sec)
}

func (s *Server) createSecret(w http.ResponseWriter, r *http.Request) {
	op, err := s.operator(r)
	if err != nil {
		fail(w, err)
		return
	}
	var req SecretCreate
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	var errs []contract.ValidationError
	if !validSecretPath(req.Path) {
		errs = append(errs, contract.ValidationError{Path: "/path", Message: "must be slash-separated segments of [A-Za-z0-9._-], no empty or dot segments"})
	}
	if !validKind(req.Kind) {
		errs = append(errs, contract.ValidationError{Path: "/kind", Message: "must be api_key, password, db_admin, ssh_ca or generic"})
	}
	if req.Value == "" || len(req.Value) > maxSecretBytes {
		errs = append(errs, contract.ValidationError{Path: "/value", Message: fmt.Sprintf("must be 1..%d bytes", maxSecretBytes)})
	}
	if len(errs) > 0 {
		p := contract.NewProblem(contract.CodeInvalidRequest, "invalid secret")
		p.Errors = errs
		fail(w, p)
		return
	}
	// AUTH-7: creating the credential a service or lease will use is as
	// sensitive as rotating it, so it needs a fresh passkey.
	if s.createNeedsStepUp(req.Path, req.Kind) {
		if err := s.cfg.Operators.RequireStepUp(op); err != nil {
			fail(w, err)
			return
		}
	}
	now := s.clock.Now().UTC()
	if a, err := s.cfg.Store.GetSecretAlias(r.Context(), req.Path); err == nil && a.Live(now) {
		fail(w, contract.NewProblem(contract.CodeConflict, "that path is the grace alias of a moved secret; create it after the alias expires"))
		return
	}
	sec, ver, err := s.newOperatorSecret(op, now, req.Path, req.Kind, req.Metadata, req.Value, contract.OriginOperator)
	if err != nil {
		fail(w, err) // sealed → sealed problem; anything else → internal
		return
	}
	id := sec.ID
	if err := s.cfg.Store.Tx(r.Context(), func(tx contract.Store) error {
		if a, aerr := tx.GetSecretAlias(r.Context(), req.Path); aerr == nil && a.Live(now) {
			return contract.NewProblem(contract.CodeConflict, "that path is the grace alias of a moved secret; create it after the alias expires")
		}
		return tx.CreateSecret(r.Context(), sec, ver)
	}); err != nil {
		var pr *contract.Problem
		if errors.As(err, &pr) {
			fail(w, pr)
			return
		}
		if errors.Is(err, contract.ErrConflict) {
			fail(w, contract.NewProblem(contract.CodeInvalidRequest, "a secret already exists at that path; rotate it instead"))
			return
		}
		fail(w, storeErr(err, "secret"))
		return
	}
	s.auditOp(r, op, "secret.create", "secret "+req.Path, map[string]any{"secret_id": id, "kind": string(req.Kind)})
	sec.CurrentVersion = 1
	// A warning, not a refusal: an operator may want an agent to rotate this secret.
	var warnings []string
	if detail := policy.OperatorLanding(s.cfg.Policy.Current(), req.Path); detail != "" {
		warnings = []string{detail}
	}
	writeJSON(w, http.StatusCreated, struct {
		contract.Secret
		Warnings []string `json:"warnings,omitempty"`
	}{sec, warnings})
}

// newOperatorSecret builds an operator-written secret and seals its first
// version (SecretAADv2). The plaintext copy is wiped before it returns.
func (s *Server) newOperatorSecret(op contract.Caller, now time.Time, path string, kind contract.SecretKind, md map[string]any, value string, origin contract.SecretOrigin) (contract.Secret, contract.SecretVersion, error) {
	id := newID("sec")
	sec := contract.Secret{ID: id, Path: path, Kind: kind, CurrentVersion: 1, CreatedAt: now, Metadata: md,
		Origin: origin, CreatedBy: op.OperatorID}
	ver := contract.SecretVersion{SecretID: id, Version: 1, CreatedBy: op.OperatorID, CreatedAt: now, Status: contract.VersionActive, AADVersion: contract.SecretAADVersion2}
	aad := contract.NewVersionAAD(sec, ver)
	pt := []byte(value)
	env, err := s.cfg.Keyring.Seal(aad, pt)
	fp := s.fingerprint(id, 1, pt)
	zeroBytes(pt)
	if err != nil {
		return sec, ver, err
	}
	sum := sha256.Sum256(aad)
	ver.Envelope, ver.AADHash, ver.Fingerprint = env, sum[:], fp
	return sec, ver, nil
}

// createNeedsStepUp reports whether creating a secret at path with this kind
// needs a fresh passkey (AUTH-7): the kinds that mint credentials (db_admin,
// ssh_ca), and any path a service injects or a lease provisions from.
func (s *Server) createNeedsStepUp(path string, kind contract.SecretKind) bool {
	if kind == contract.SecretDBAdmin || kind == contract.SecretSSHCA {
		return true
	}
	pol := s.cfg.Policy.Current()
	for _, svc := range pol.Services {
		if svc.Secret == path {
			return true
		}
	}
	for _, prof := range pol.Profiles {
		for _, l := range prof.Leases {
			if l.Secret == path {
				return true
			}
		}
	}
	return false
}

func (s *Server) rotateSecret(w http.ResponseWriter, r *http.Request) {
	op, err := s.stepUp(r)
	if err != nil {
		fail(w, err)
		return
	}
	var req SecretRotate
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	if req.Value == "" || len(req.Value) > maxSecretBytes {
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, fmt.Sprintf("value must be 1..%d bytes", maxSecretBytes)))
		return
	}
	// Seal against the secret as read INSIDE the transaction that inserts the
	// version: the AAD binds the path, and a concurrent secret move changes it.
	var sec contract.Secret
	var next int
	now := s.clock.Now().UTC()
	err = s.cfg.Store.Tx(r.Context(), func(tx contract.Store) error {
		var err error
		if sec, err = tx.GetSecret(r.Context(), r.PathValue("id")); err != nil {
			return err
		}
		vs, err := tx.ListSecretVersions(r.Context(), sec.ID)
		if err != nil {
			return err
		}
		next = 1
		for _, v := range vs {
			next = max(next, v.Version+1)
			if v.Status == contract.VersionPending {
				return contract.NewProblem(contract.CodeInvalidRequest, "an agent write is pending activation (approval "+v.ApprovalID+"); approve or deny it first")
			}
		}
		nv := contract.SecretVersion{SecretID: sec.ID, Version: next, CreatedBy: op.OperatorID, CreatedAt: now, Status: contract.VersionActive, AADVersion: contract.SecretAADVersion2}
		aad := contract.NewVersionAAD(sec, nv)
		pt := []byte(req.Value)
		env, err := s.cfg.Keyring.Seal(aad, pt)
		fp := s.fingerprint(sec.ID, next, pt)
		zeroBytes(pt)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(aad)
		nv.Envelope, nv.AADHash, nv.Fingerprint = env, sum[:], fp
		return tx.AddSecretVersion(r.Context(), nv)
	})
	if err != nil {
		var pr *contract.Problem
		switch {
		case errors.As(err, &pr):
			fail(w, pr)
		case errors.Is(err, contract.ErrConflict):
			fail(w, contract.NewProblem(contract.CodeInvalidRequest, "secret was rotated concurrently; retry"))
		default:
			fail(w, storeErr(err, "secret"))
		}
		return
	}
	s.auditOp(r, op, "secret.rotate", "secret "+sec.Path, map[string]any{"secret_id": sec.ID, "version": next})
	sec.CurrentVersion, sec.RotatedAt = next, &now
	writeJSON(w, http.StatusOK, sec)
}

// revealSecret returns the plaintext to an operator with a fresh step-up. The
// audit event is written first; if it cannot be written the value is not read.
func (s *Server) revealSecret(w http.ResponseWriter, r *http.Request) {
	op, err := s.stepUp(r)
	if err != nil {
		fail(w, err)
		return
	}
	sec, err := s.cfg.Store.GetSecret(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, storeErr(err, "secret"))
		return
	}
	if _, err := s.cfg.Audit.Append(r.Context(), contract.Event{
		TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
		Action: "secret.reveal", Target: "secret " + sec.Path, Decision: "allow", Meta: map[string]any{"secret_id": sec.ID, "version": sec.CurrentVersion},
	}); err != nil {
		fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; secret not revealed"))
		return
	}
	v, err := s.cfg.Store.GetSecretVersion(r.Context(), sec.ID, sec.CurrentVersion)
	if err != nil {
		fail(w, storeErr(err, "secret version"))
		return
	}
	pt, err := s.cfg.Keyring.Open(contract.VersionAAD(sec, v), v.Envelope)
	if err != nil {
		if p := contract.AsProblem(err); p.Code == contract.CodeSealed {
			fail(w, p)
			return
		}
		fail(w, contract.NewProblem(contract.CodeInternal, "secret could not be opened"))
		return
	}
	defer zeroBytes(pt)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, SecretValue{ID: sec.ID, Version: v.Version, Value: string(pt)})
}

func (s *Server) deleteSecret(w http.ResponseWriter, r *http.Request) {
	op, err := s.stepUp(r)
	if err != nil {
		fail(w, err)
		return
	}
	sec, err := s.cfg.Store.GetSecret(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, storeErr(err, "secret"))
		return
	}
	user, err := s.secretInUse(r, sec.Path)
	if err != nil {
		fail(w, err)
		return
	}
	if user != "" {
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, "secret is referenced by "+user+"; remove the reference first"))
		return
	}
	// The same plan as the batch route, for one secret: the policy entries that
	// name it go with it when the caller sends the policy ETag (If-Match).
	// version read -> plan -> audit -> Tx -> Load must not interleave with another apply.
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	st, err := s.loadPolicyState(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	req := SecretBulkDeleteRequest{IDs: []string{sec.ID}, Destroy: r.URL.Query().Get("destroy") == "true"}
	pl, err := s.planDelete(r.Context(), s.cfg.Store, st, req, false)
	if err != nil {
		fail(w, err)
		return
	}
	if !pl.res.OK {
		fail(w, contract.NewProblem(contract.CodeConflict, "delete refused: "+pl.res.Problems[0].Detail+"; nothing was deleted"))
		return
	}
	// Audit first, fail closed: no log, no delete. A delete that then fails is
	// recorded as secret.delete.failed.
	applied, err := s.applyDelete(r, op, st, req, pl, false)
	if err != nil {
		fail(w, err)
		return
	}
	if applied != nil {
		s.setMutationHeaders(w, *applied)
	}
	w.WriteHeader(http.StatusNoContent)
}

// auditDeletes appends one secret.delete event per secret before anything is
// deleted. If one cannot be written the earlier ones are marked failed and an
// error is returned, so nothing is deleted without a complete audit trail.
func (s *Server) auditDeletes(r *http.Request, op contract.Caller, items []BulkDeleteItem, bulk bool, extra func(BulkDeleteItem) map[string]any) ([]contract.Event, error) {
	evs := make([]contract.Event, 0, len(items))
	for _, it := range items {
		meta := map[string]any{"secret_id": it.ID}
		if extra != nil {
			for k, v := range extra(it) {
				meta[k] = v
			}
		}
		if bulk {
			meta["bulk"], meta["batch_size"] = true, len(items)
		}
		ev := contract.Event{TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
			Action: "secret.delete", Target: "secret " + it.Path, Decision: "allow", Meta: meta}
		if _, err := s.cfg.Audit.Append(r.Context(), ev); err != nil {
			s.auditDeleteFailed(r, evs, err)
			return nil, contract.NewProblem(contract.CodeInternal, "audit log unavailable; nothing was deleted")
		}
		evs = append(evs, ev)
	}
	return evs, nil
}

// auditDeleteFailed records that the deletes announced by evs did not happen
// (best effort: the delete already failed, there is nothing left to protect).
func (s *Server) auditDeleteFailed(r *http.Request, evs []contract.Event, cause error) {
	for _, ev := range evs {
		meta := map[string]any{"code": string(contract.CodeOf(cause)), "deleted": false}
		for k, v := range ev.Meta {
			meta[k] = v
		}
		ev.Action, ev.Decision, ev.TS, ev.Meta = "secret.delete.failed", "error", s.clock.Now().UTC(), meta
		if _, err := s.cfg.Audit.Append(context.WithoutCancel(r.Context()), ev); err != nil {
			s.log.Error("api: audit append failed", "action", ev.Action, "err", err)
		}
	}
}

// secretInUse names what still references path (the active policy's services
// and leases, stored services), or "".
func (s *Server) secretInUse(r *http.Request, path string) (string, error) {
	return s.secretInUseIn(r.Context(), s.cfg.Store, s.cfg.Policy.Current(), path)
}

// secretInUseIn is secretInUse against a given store (a transaction) and policy.
func (s *Server) secretInUseIn(ctx context.Context, store contract.Store, pol contract.Policy, path string) (string, error) {
	for name, svc := range pol.Services {
		if svc.Secret == path {
			return "policy service " + name, nil
		}
	}
	for pn, prof := range pol.Profiles {
		for ln, l := range prof.Leases {
			if l.Secret == path {
				return "lease " + ln + " of profile " + pn, nil
			}
		}
	}
	recs, err := store.ListServices(ctx)
	if err != nil {
		return "", storeErr(err, "service")
	}
	for _, rec := range recs {
		if rec.Spec.Secret == path {
			return "service " + rec.Name, nil
		}
	}
	return "", nil
}

// ---- stored services ----

// ServiceInput is PUT /v1/services/{name}: the stored service definition.
type ServiceInput struct {
	Upstream  string              `json:"upstream"`
	Hosts     []string            `json:"hosts,omitempty"`
	Inject    contract.InjectSpec `json:"inject"`
	Secret    string              `json:"secret"`
	Internal  bool                `json:"internal,omitempty"`
	LogBodies bool                `json:"log_bodies,omitempty"`
}

func validServiceName(n string) bool {
	if n == "" || len(n) > 63 {
		return false
	}
	for i, c := range n {
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || (c == '-' || c == '_') && i > 0
		if !ok {
			return false
		}
	}
	return true
}

func (s *Server) putService(w http.ResponseWriter, r *http.Request) {
	op, err := s.stepUp(r) // routes a stored credential to a host: treated like a policy change
	if err != nil {
		fail(w, err)
		return
	}
	name := r.PathValue("name")
	var in ServiceInput
	if err := decodeJSON(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	var errs []contract.ValidationError
	bad := func(path, msg string) { errs = append(errs, contract.ValidationError{Path: path, Message: msg}) }
	if !validServiceName(name) {
		bad("/name", "must be lower-case letters, digits, - or _ (max 63)")
	}
	if _, ok := s.cfg.Policy.Current().Services[name]; ok {
		bad("/name", "defined in the policy document; edit the policy instead")
	}
	if in.Upstream == "" {
		bad("/upstream", "required")
	}
	if (in.Inject.Header == "") == (in.Inject.Query == "") {
		bad("/inject", "set exactly one of header or query")
	}
	if !strings.Contains(in.Inject.Format, contract.SecretPlaceholder) {
		bad("/inject/format", "must contain "+contract.SecretPlaceholder)
	}
	if in.Secret == "" {
		bad("/secret", "required")
	} else if _, err := s.cfg.Store.GetSecretByPath(r.Context(), in.Secret); err != nil {
		bad("/secret", "no secret exists at that path")
	}
	spec := contract.ServiceSpec{Name: name, Upstream: in.Upstream, Hosts: slices.Clone(in.Hosts), Inject: in.Inject, Secret: in.Secret, Internal: in.Internal, LogBodies: in.LogBodies}
	if len(errs) == 0 {
		// Same validation the policy compiler applies to service definitions.
		doc := contract.Policy{Version: 1, Profiles: map[string]contract.ProfileSpec{}, Services: map[string]contract.ServiceSpec{name: spec}}
		if _, verrs := policy.Compile(doc); len(verrs) > 0 {
			errs = append(errs, verrs...)
		}
	}
	if len(errs) > 0 {
		p := contract.NewProblem(contract.CodeInvalidRequest, "invalid service")
		p.Errors = errs
		fail(w, p)
		return
	}
	id := ""
	var created time.Time
	old, oldErr := s.cfg.Store.GetServiceByName(r.Context(), name)
	if oldErr == nil {
		id, created = old.ID, old.CreatedAt
	} else if !errors.Is(oldErr, contract.ErrNotFound) {
		fail(w, storeErr(oldErr, "service"))
		return
	}
	if id == "" {
		id, created = newID("svc"), s.clock.Now().UTC()
	}
	sec, _ := s.cfg.Store.GetSecretByPath(r.Context(), in.Secret)
	meta := map[string]any{"upstream": in.Upstream, "secret": in.Secret, "secret_id": sec.ID, "secret_path": in.Secret}
	changesSecret := oldErr != nil || old.SecretID != sec.ID || old.Spec.Secret != in.Secret
	if oldErr == nil && changesSecret {
		meta["previous_secret_id"], meta["previous_secret_path"] = old.SecretID, old.Spec.Secret
	}
	// Which secret a service names is what keeps that secret out of the idle
	// list, so a change of secret is audited first and refused if that fails.
	if changesSecret {
		if err := s.auditOpStrict(r, op, "service.upsert", "service "+name, meta); err != nil {
			fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; service not changed"))
			return
		}
	}
	if err := s.cfg.Store.UpsertService(r.Context(), contract.ServiceRecord{ID: id, Name: name, Spec: spec, SecretID: sec.ID, CreatedAt: created}); err != nil {
		fail(w, storeErr(err, "service"))
		return
	}
	if !changesSecret {
		s.auditOp(r, op, "service.upsert", "service "+name, meta)
	}
	writeJSON(w, http.StatusOK, spec)
}

func (s *Server) deleteService(w http.ResponseWriter, r *http.Request) {
	op, err := s.stepUp(r)
	if err != nil {
		fail(w, err)
		return
	}
	name := r.PathValue("name")
	old, err := s.cfg.Store.GetServiceByName(r.Context(), name)
	if err != nil {
		fail(w, storeErr(err, "service"))
		return
	}
	// The removal names the secret the service read, which keeps that secret
	// out of the idle list: audit first, and refuse the delete if that fails.
	meta := map[string]any{"secret_id": old.SecretID, "secret_path": old.Spec.Secret}
	if err := s.auditOpStrict(r, op, "service.delete", "service "+name, meta); err != nil {
		fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; service not deleted"))
		return
	}
	if err := s.cfg.Store.DeleteService(r.Context(), name); err != nil {
		fail(w, storeErr(err, "service"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// auditOp records an operator action. It is best effort for low-risk
// mutations whose effect is already committed; reveal, policy apply and
// export audit first and fail closed instead.
func (s *Server) auditOp(r *http.Request, op contract.Caller, action, target string, meta map[string]any) {
	if err := s.auditOpStrict(r, op, action, target, meta); err != nil {
		s.log.Error("api: audit append failed", "action", action, "err", err)
	}
}

// auditOpStrict records an operator action and returns the append error, for
// callers that must not go ahead without the record.
func (s *Server) auditOpStrict(r *http.Request, op contract.Caller, action, target string, meta map[string]any) error {
	_, err := s.cfg.Audit.Append(r.Context(), contract.Event{
		TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
		Action: action, Target: target, Decision: "allow", Meta: meta,
	})
	return err
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

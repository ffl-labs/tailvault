// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretmove"
)

// Secret move (docs/design/secret-move.md). POST /v1/secrets/move renames a batch
// of secrets and rewrites the policy that names them in ONE transaction:
//
//   - dry_run=true (operator session; no step-up) returns the plan: every
//     old -> new path, the collisions and other problems, the policy diff and a
//     plan_digest. It writes nothing.
//   - dry_run=false needs a fresh passkey assertion (one for the whole batch),
//     If-Match with the policy ETag (409 when the policy changed, 428 when it is
//     missing) and the plan_digest of the preview. The batch is planned again under
//     policyMu; any difference from the preview is a 409 and nothing changes.
//
// The secret id, every version, rotation state and audit history stay. Versions
// sealed under SecretAADv2 bind the path, so each is re-sealed in the same
// transaction (secretmove.Apply). The old paths keep working for the grace
// period (secret_aliases) and every use of one is audited with the caller.

// SecretMoveRequest is the POST /v1/secrets/move body.
type SecretMoveRequest struct {
	Moves []secretmove.Move `json:"moves"`
	// GraceDays is how long the old paths keep working (0..90; absent = the
	// server default, 7 days). 0 keeps no alias: the old path is gone at once.
	GraceDays *int `json:"grace_days,omitempty"`
	// PlanDigest is the digest of the dry run being applied (required unless dry_run).
	PlanDigest string `json:"plan_digest,omitempty"`
}

// SecretMoveResult is the response of both the preview and the apply.
type SecretMoveResult struct {
	DryRun bool `json:"dry_run"`
	// OK is false when the batch has problems; a dry run still answers 200 and lists
	// them, an apply answers 409 and changes nothing.
	OK         bool                 `json:"ok"`
	Moves      []secretmove.Item    `json:"moves"`
	Problems   []secretmove.Problem `json:"problems"`
	Collisions []secretmove.Problem `json:"collisions"`
	// PolicySHA256 is the ETag of the policy the plan was made against (the
	// If-Match of the apply); PolicyVersion is the version the apply writes (or wrote).
	PolicySHA256  string `json:"policy_sha256"`
	PolicyVersion int    `json:"policy_version"`
	NewPolicySHA  string `json:"new_policy_sha256,omitempty"`
	PlanDigest    string `json:"plan_digest,omitempty"`
	GraceDays     int    `json:"grace_days"`
	// AliasExpiresAt is when the old paths stop working (absent without grace).
	AliasExpiresAt *time.Time `json:"alias_expires_at,omitempty"`
	// Changes and DiffText are the semantic policy diff; PolicyEdits the same
	// rewrite entry by entry.
	Changes     []policy.Change   `json:"changes"`
	DiffText    string            `json:"diff_text"`
	PolicyEdits []secretmove.Edit `json:"policy_edits"`
	Warnings    []policy.Warning  `json:"warnings"`
	// AccessUnchanged is true when every profile reaches exactly the secrets it
	// reached before, at the same tier (proved, not assumed). ProfilesChecked are
	// the profiles it was proved for.
	AccessUnchanged bool     `json:"access_unchanged"`
	ProfilesChecked []string `json:"profiles_checked"`
}

// SecretAliasRow is one entry of GET /v1/secrets/aliases.
type SecretAliasRow struct {
	OldPath   string    `json:"old_path"`
	NewPath   string    `json:"new_path"`
	SecretID  string    `json:"secret_id"`
	MovedBy   string    `json:"moved_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Live      bool      `json:"live"`
}

func (s *Server) moveGrace() time.Duration {
	if s.cfg.MoveGrace > 0 {
		return s.cfg.MoveGrace
	}
	return secretmove.DefaultGrace
}

func (s *Server) listSecretAliases(w http.ResponseWriter, r *http.Request) {
	if _, err := s.operator(r); err != nil {
		fail(w, err)
		return
	}
	as, err := s.cfg.Store.ListSecretAliases(r.Context())
	if err != nil {
		fail(w, storeErr(err, "secret alias"))
		return
	}
	now := s.clock.Now()
	out := make([]SecretAliasRow, 0, len(as))
	for _, a := range as {
		sec, err := s.cfg.Store.GetSecret(r.Context(), a.SecretID)
		if err != nil {
			continue
		}
		out = append(out, SecretAliasRow{OldPath: a.OldPath, NewPath: sec.Path, SecretID: a.SecretID, MovedBy: a.MovedBy,
			CreatedAt: a.CreatedAt, ExpiresAt: a.ExpiresAt, Live: a.Live(now)})
	}
	writeJSON(w, http.StatusOK, out)
}

// moveInput reads everything secretmove.Build needs from the store.
func (s *Server) moveInput(ctx context.Context, moves []secretmove.Move, st policyState) (secretmove.Input, error) {
	return s.moveInputFrom(ctx, s.cfg.Store, moves, st)
}

// moveInputFrom reads from store, which is the transaction when the apply
// plans again inside it.
func (s *Server) moveInputFrom(ctx context.Context, store contract.Store, moves []secretmove.Move, st policyState) (secretmove.Input, error) {
	var in secretmove.Input
	secs, err := store.ListSecrets(ctx, "")
	if err != nil {
		return in, storeErr(err, "secret")
	}
	vers := make(map[string][]contract.SecretVersion, len(secs))
	for _, sec := range secs {
		vs, err := store.ListSecretVersions(ctx, sec.ID)
		if err != nil {
			return in, storeErr(err, "secret version")
		}
		vers[sec.ID] = vs
	}
	aliases, err := store.ListSecretAliases(ctx)
	if err != nil {
		return in, storeErr(err, "secret alias")
	}
	prot, err := policy.LoadProtectedPaths(ctx, store)
	if err != nil {
		s.log.Error("api: protected_paths unreadable", "err", err)
		return in, contract.NewProblem(contract.CodeInternal, "the protected-paths list could not be read; nothing was changed")
	}
	svcs, err := store.ListServices(ctx)
	if err != nil {
		return in, storeErr(err, "service")
	}
	return secretmove.Input{Moves: moves, Secrets: secs, Versions: vers, Aliases: aliases, Policy: st.pol, Protected: prot,
		Services: svcs, Now: s.clock.Now().UTC()}, nil
}

func moveProblem(pl *secretmove.Plan) *contract.Problem {
	p := contract.Problemf(contract.CodeConflict, "the move cannot be applied (%d problem(s)); nothing was changed", len(pl.Problems))
	for _, pr := range pl.Problems {
		path := pr.From
		if path == "" {
			path = pr.To
		}
		p.Errors = append(p.Errors, contract.ValidationError{Path: path, Message: pr.Code + ": " + pr.Detail})
	}
	return p
}

func (s *Server) moveSecrets(w http.ResponseWriter, r *http.Request) {
	dryRun, err := parseDryRun(r)
	if err != nil {
		fail(w, err)
		return
	}
	var op contract.Caller
	if dryRun {
		op, err = s.operator(r)
	} else {
		op, err = s.stepUp(r) // one passkey assertion covers the whole batch
	}
	if err != nil {
		fail(w, err)
		return
	}
	var req SecretMoveRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	if len(req.Moves) == 0 {
		fail(w, badField("moves", "give at least one {from, to} pair"))
		return
	}
	grace := s.moveGrace()
	if req.GraceDays != nil {
		if *req.GraceDays < 0 || time.Duration(*req.GraceDays)*24*time.Hour > secretmove.MaxGrace {
			fail(w, badField("grace_days", "grace_days must be between 0 and 90"))
			return
		}
		grace = time.Duration(*req.GraceDays) * 24 * time.Hour
	}
	if !dryRun {
		if len(req.PlanDigest) != 64 {
			fail(w, badField("plan_digest", "plan_digest is required: preview the move first (dry_run=true) and send its plan_digest"))
			return
		}
		// version read -> plan -> audit -> Tx -> Load must not interleave with another apply.
		s.policyMu.Lock()
		defer s.policyMu.Unlock()
	}
	st, err := s.loadPolicyState(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	if !st.exists {
		fail(w, contract.NewProblem(contract.CodeConflict, "no policy exists; a move rewrites the policy, so apply one first"))
		return
	}
	if !dryRun || hasPrecondition(r) {
		if _, err := checkWritePrecondition(r, st, false); err != nil {
			fail(w, err)
			return
		}
	}
	in, err := s.moveInput(r.Context(), req.Moves, st)
	if err != nil {
		fail(w, err)
		return
	}
	pl := secretmove.Build(in)
	res := SecretMoveResult{DryRun: dryRun, OK: pl.OK(), Moves: pl.Items, Problems: pl.Problems, Collisions: []secretmove.Problem{},
		PolicySHA256: st.doc.SHA256, PolicyVersion: st.doc.Version + 1, GraceDays: int(grace / (24 * time.Hour)),
		Changes: []policy.Change{}, Warnings: []policy.Warning{}, PolicyEdits: pl.Edits, ProfilesChecked: pl.Profiles}
	if res.ProfilesChecked == nil {
		res.ProfilesChecked = []string{}
	}
	for _, p := range pl.Problems {
		switch p.Code {
		case secretmove.CodeExists, secretmove.CodeAliasConflict, secretmove.CodeDuplicate:
			res.Collisions = append(res.Collisions, p)
		}
	}
	var doc []byte
	if pl.OK() {
		if doc, err = marshalPolicy(pl.Policy); err != nil {
			s.log.Error("api: marshal policy", "err", err)
			fail(w, contract.NewProblem(contract.CodeInternal, "could not serialise policy"))
			return
		}
		changes, warns, err := s.diffAgainst(r.Context(), doc, st.pol)
		if err != nil {
			fail(w, err)
			return
		}
		res.Changes, res.DiffText = nonNilChanges(changes), policy.FormatDiff(changes)
		res.Warnings = nonNilWarnings(dropMovedMissing(warns, pl))
		res.AccessUnchanged = true
		res.NewPolicySHA = shaHex(doc)
		res.PlanDigest = secretmove.Digest(pl, st.doc.SHA256, grace, doc)
		if grace > 0 {
			t := in.Now.Add(grace)
			res.AliasExpiresAt = &t
		}
	}
	w.Header().Set("ETag", `"`+st.doc.SHA256+`"`)
	if dryRun {
		if pl.OK() {
			if err := secretmove.Preflight(r.Context(), s.cfg.Store, s.cfg.Keyring, pl); err != nil {
				fail(w, err)
				return
			}
		}
		writeJSON(w, http.StatusOK, res)
		return
	}
	if !pl.OK() {
		fail(w, moveProblem(pl))
		return
	}
	if res.PlanDigest != req.PlanDigest {
		fail(w, contract.NewProblem(contract.CodeConflict, "the plan is stale: the secrets, the policy or the request changed since the preview; preview again"))
		return
	}

	// Audit first, fail closed: no log, no change. applyPolicyDoc audits policy.apply itself.
	moves := make([]map[string]string, len(pl.Items))
	for i, it := range pl.Items {
		moves[i] = map[string]string{"secret_id": it.SecretID, "from": it.From, "to": it.To}
	}
	meta := map[string]any{"count": len(pl.Items), "grace_days": res.GraceDays, "plan_digest": res.PlanDigest[:16],
		"policy_version": res.PolicyVersion, "from_policy_version": st.doc.Version, "moves": moves}
	ev := contract.Event{TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
		Action: "secret.move", Target: "secrets x" + itoa(len(pl.Items)), Decision: "allow", Meta: meta}
	if _, err := s.cfg.Audit.Append(r.Context(), ev); err != nil {
		fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; nothing was moved"))
		return
	}
	step := func(tx contract.Store) error {
		// Plan AGAIN from reads made inside this transaction: a secret created,
		// rotated or removed, a protected-list or service edit between the
		// preview and now must not slip through unverified. Anything that
		// differs from what the operator previewed aborts (and rolls back).
		in2, err := s.moveInputFrom(r.Context(), tx, req.Moves, st)
		if err != nil {
			return err
		}
		in2.Now = in.Now
		pl2 := secretmove.Build(in2)
		if !pl2.OK() {
			return moveProblem(pl2)
		}
		doc2, err := marshalPolicy(pl2.Policy)
		if err != nil {
			return contract.NewProblem(contract.CodeInternal, "could not serialise policy")
		}
		if secretmove.Digest(pl2, st.doc.SHA256, grace, doc2) != res.PlanDigest {
			return contract.NewProblem(contract.CodeConflict, "the secrets, services or protected paths changed since the preview; preview again")
		}
		return secretmove.Apply(r.Context(), tx, s.cfg.Keyring, pl2, secretmove.ApplyOptions{
			Now: in.Now, Grace: grace, MovedBy: op.OperatorID, AfterEach: s.moveHook})
	}
	applied, err := s.applyPolicyDoc(r, op, doc, false, false, step)
	if err != nil {
		// Nothing changed (one transaction). Say so in the log, best effort.
		ev.Action, ev.Decision, ev.TS = "secret.move.failed", "error", s.clock.Now().UTC()
		ev.Meta = map[string]any{"count": len(pl.Items), "plan_digest": res.PlanDigest[:16], "code": string(contract.CodeOf(err)), "changed": false}
		if _, aerr := s.cfg.Audit.Append(context.WithoutCancel(r.Context()), ev); aerr != nil {
			s.log.Error("api: audit append failed", "action", "secret.move.failed", "err", aerr)
		}
		fail(w, err)
		return
	}
	res.PolicyVersion, res.NewPolicySHA = applied.Version, applied.SHA256
	res.Changes, res.Warnings = nonNilChanges(applied.Changes), nonNilWarnings(dropMovedMissing(applied.Warnings, pl))
	res.DiffText = policy.FormatDiff(applied.Changes)
	s.setMutationHeaders(w, applied)
	writeJSON(w, http.StatusOK, res)
}

// dropMovedMissing removes the secret_missing warnings for the new paths: the
// diff is computed before the transaction moves the secrets there.
func dropMovedMissing(ws []policy.Warning, pl *secretmove.Plan) []policy.Warning {
	to := map[string]bool{}
	for _, it := range pl.Items {
		to[it.To] = true
	}
	return slices.DeleteFunc(slices.Clone(ws), func(w policy.Warning) bool { return w.Kind == policy.WarnSecretMissing && to[w.Secret] })
}

func itoa(n int) string { return strconv.Itoa(n) }

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

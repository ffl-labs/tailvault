// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretdelete"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// ---- restore ----
//
// A restore puts the secret back and, for each policy entry that went with it
// and that the operator ticks, puts that entry back too, in the same
// transaction and policy version. Nothing is re-added unticked. Ticked entries
// go through the same guardrails as any other grant: the policy ETag
// (If-Match), the plan_digest, the reach check and the acknowledgements.

// TrashRestoreRequest is the POST /v1/secrets/trash/restore body.
type TrashRestoreRequest struct {
	TrashSelect
	// PlanDigest is the digest of the preview; the apply needs it. It covers
	// the ticks, so changing a tick means previewing again.
	PlanDigest string `json:"plan_digest,omitempty"`
	// Regrant are the removed policy entries (from the preview) to put back
	// with the restore. Off unless listed.
	Regrant []secretdelete.Ref `json:"regrant,omitempty"`
	// Acknowledge and ConfirmCount answer the flags the preview raised, as for
	// any access change.
	Acknowledge  []string `json:"acknowledge,omitempty"`
	ConfirmCount *int     `json:"confirm_count,omitempty"`
}

func (q TrashRestoreRequest) check() error { return q.TrashSelect.check() }

// TrashRestoreItem is one secret a restore brings back.
type TrashRestoreItem struct {
	ID        string    `json:"id"`
	Path      string    `json:"path"`
	Kind      string    `json:"kind"`
	Origin    string    `json:"origin"`
	DeletedAt time.Time `json:"deleted_at"`
	Versions  int       `json:"versions"`
	// Profiles can use the secret as soon as it is back (policy entries that
	// still cover its path). Warnings are plain-words sentences; none blocks.
	Profiles []string `json:"profiles"`
	Warnings []string `json:"warnings"`
	// RemovedEntries are the policy entries that went with the secret. Each is
	// offered for a tick (Selected) unless Unavailable says why it is not.
	RemovedEntries []RemovedEntry `json:"removed_entries"`
}

// RestoreRegrant is the policy side of a restore with ticked entries.
type RestoreRegrant struct {
	Selected      int             `json:"selected"`
	PolicyVersion int             `json:"policy_version"`
	NewPolicySHA  string          `json:"new_policy_sha256,omitempty"`
	Changes       []policy.Change `json:"changes"`
	DiffText      string          `json:"diff_text,omitempty"`
	DropsComments bool            `json:"drops_comments"`
	// Reach is what the ticked entries let profiles obtain, over every secret
	// that would exist after the restore.
	Reach AccessPlanReach `json:"reach"`
	// Flags need the acknowledgements named in the apply (protected_immediate,
	// wide_reach, with confirm_count equal to reach.total_newly_usable).
	Flags           []string `json:"flags"`
	ConfirmRequired bool     `json:"confirm_required"`
	Profiles        []string `json:"profiles"`
}

// TrashRestoreResult is the restore plan (dry run) or outcome.
type TrashRestoreResult struct {
	DryRun     bool                `json:"dry_run"`
	OK         bool                `json:"ok"`
	Secrets    []TrashRestoreItem  `json:"secrets"`
	Problems   []BulkDeleteProblem `json:"problems"`
	PlanDigest string              `json:"plan_digest,omitempty"`
	Notes      []string            `json:"notes"`
	// PolicySHA256 is the ETag of the policy the plan was made against: the
	// If-Match of an apply that re-grants entries.
	PolicySHA256 string `json:"policy_sha256,omitempty"`
	// Regrant is set when at least one entry is ticked.
	Regrant *RestoreRegrant `json:"regrant,omitempty"`
	// Restored lists, after an apply, the secrets that are live again (a
	// secret whose activation had lapsed can be settled away on restore).
	Restored []string `json:"restored,omitempty"`
}

// restorePlan is a restore plan with what the apply needs besides the result.
type restorePlan struct {
	res        TrashRestoreResult
	doc        []byte // the edited policy document; nil when no entry is ticked
	reachCount int
}

// refOf is the identity of a removed entry.
func (e RemovedEntry) ref() secretdelete.Ref {
	return secretdelete.Ref{List: e.List, Entry: e.Entry, Profile: e.Profile, Set: e.Set}
}

// regrantLabel names a ticked entry in an audit event: "profile P list entry".
func regrantLabel(e RemovedEntry) string {
	who := "profile " + e.Profile
	if e.Set != "" {
		who = "set " + e.Set
	}
	return who + " " + e.List + " " + e.Entry
}

// refList returns the list ref names in pol and whether it exists. The slice
// aliases pol; callers that edit it must have cloned the policy first.
func refList(pol *contract.Policy, ref secretdelete.Ref) (*[]string, string) {
	if ref.Set != "" {
		set, ok := pol.SecretSets[ref.Set]
		if !ok {
			return nil, "secret set " + ref.Set + " no longer exists"
		}
		var p *[]string
		switch ref.List {
		case secretdelete.SetOperator:
			p = &set.OperatorPaths
		case secretdelete.SetApproveOperator:
			p = &set.ApproveOperatorPaths
		default:
			return nil, "unknown list " + ref.List
		}
		return p, ""
	}
	spec, ok := pol.Profiles[ref.Profile]
	if !ok {
		return nil, "profile " + ref.Profile + " no longer exists"
	}
	var p *[]string
	switch ref.List {
	case secretdelete.ListUseOperator:
		p = &spec.Secrets.Use.OperatorPaths
	case secretdelete.ListUseApproveOperator:
		p = &spec.Secrets.Use.ApproveOperatorPaths
	case secretdelete.ListUse:
		p = &spec.Secrets.Use.Paths
	case secretdelete.ListRotate:
		p = &spec.Secrets.Rotate.Paths
	case secretdelete.ListCreate:
		p = &spec.Secrets.Create.Paths
	default:
		return nil, "unknown list " + ref.List
	}
	return p, ""
}

// entryUnavailable says why a removed entry cannot be put back, or "".
func entryUnavailable(st policyState, e RemovedEntry) string {
	if !st.exists {
		return "no policy is loaded"
	}
	if e.Entry == "" || strings.Split(e.Entry, "/")[0] == "restricted" {
		return "restricted/ is never granted to an agent"
	}
	pol := st.pol
	p, why := refList(&pol, e.ref())
	if p == nil {
		return why
	}
	if slices.Contains(*p, e.Entry) {
		return "the policy already has this entry"
	}
	return ""
}

// regrantPolicy returns st.pol with the entries of refs added, as a deep
// enough copy that st.pol is not touched.
func regrantPolicy(pol contract.Policy, refs []secretdelete.Ref) contract.Policy {
	next := pol
	next.Profiles = make(map[string]contract.ProfileSpec, len(pol.Profiles))
	for n, spec := range pol.Profiles {
		spec.Secrets = cloneSecretRules(spec.Secrets)
		next.Profiles[n] = spec
	}
	if pol.SecretSets != nil {
		next.SecretSets = make(map[string]contract.SecretSet, len(pol.SecretSets))
		for n, set := range pol.SecretSets {
			set.OperatorPaths = slices.Clone(set.OperatorPaths)
			set.ApproveOperatorPaths = slices.Clone(set.ApproveOperatorPaths)
			next.SecretSets[n] = set
		}
	}
	for _, ref := range refs {
		// The copies above are maps of values: edit a value and store it back.
		if ref.Set != "" {
			set := next.SecretSets[ref.Set]
			l := &set.OperatorPaths
			if ref.List == secretdelete.SetApproveOperator {
				l = &set.ApproveOperatorPaths
			}
			*l = append(*l, ref.Entry)
			slices.Sort(*l)
			*l = slices.Compact(*l)
			next.SecretSets[ref.Set] = set
			continue
		}
		spec := next.Profiles[ref.Profile]
		rules := &spec.Secrets
		var p *[]string
		switch ref.List {
		case secretdelete.ListUseOperator:
			p = &rules.Use.OperatorPaths
		case secretdelete.ListUseApproveOperator:
			p = &rules.Use.ApproveOperatorPaths
		case secretdelete.ListUse:
			p = &rules.Use.Paths
		case secretdelete.ListRotate:
			p = &rules.Rotate.Paths
		case secretdelete.ListCreate:
			p = &rules.Create.Paths
		}
		*p = append(*p, ref.Entry)
		slices.Sort(*p)
		*p = slices.Compact(*p)
		next.Profiles[ref.Profile] = spec
	}
	return next
}

// planRestore resolves the selection and checks it against store and the
// current policy. It reads the policy outside store; pass the transaction as
// store when planning again at apply time.
func (s *Server) planRestore(ctx context.Context, store contract.Store, st policyState, req TrashRestoreRequest, inTx bool) (restorePlan, error) {
	res := TrashRestoreResult{Secrets: []TrashRestoreItem{}, Problems: []BulkDeleteProblem{}, Notes: []string{}}
	out := restorePlan{res: res}
	fail := func(err error) (restorePlan, error) { return out, err }
	picked, probs, err := resolveTrash(ctx, store, req.TrashSelect, false)
	if err != nil {
		return fail(err)
	}
	res.Problems = append(res.Problems, probs...)
	if len(picked) == 0 && len(res.Problems) == 0 {
		return fail(badField("ids", "select at least one trashed secret"))
	}
	snap, err := s.accessSnapshot(ctx, false)
	if err != nil {
		return fail(err)
	}
	if st.exists {
		res.PolicySHA256 = st.doc.SHA256
	}
	now := s.clock.Now().UTC()
	ticked := map[secretdelete.Ref]bool{}
	for _, r := range req.Regrant {
		ticked[r] = true
	}
	offered := map[secretdelete.Ref]bool{}
	paths := map[string]string{}
	var restoredMetas []secretwrite.SecretMeta
	for _, t := range picked {
		if other, dup := paths[t.Path]; dup && other != t.ID {
			res.Problems = append(res.Problems, BulkDeleteProblem{ID: t.ID, Path: t.Path, Code: string(contract.CodeConflict),
				Detail: "two trashed copies of this path are selected; restore one of them"})
			continue
		}
		paths[t.Path] = t.ID
		if _, err := store.GetSecretByPath(ctx, t.Path); err == nil {
			res.Problems = append(res.Problems, BulkDeleteProblem{ID: t.ID, Path: t.Path, Code: string(contract.CodeConflict),
				Detail: "a secret already exists at this path; a restore never overwrites. Move or delete the live secret first"})
			continue
		} else if !isNotFound(err) {
			return fail(storeErr(err, "secret"))
		}
		// The old path of a moved secret keeps answering for the grace period;
		// a secret put there would be served to callers of the moved one.
		if a, err := store.GetSecretAlias(ctx, t.Path); err == nil && a.Live(now) {
			res.Problems = append(res.Problems, BulkDeleteProblem{ID: t.ID, Path: t.Path, Code: string(contract.CodeConflict),
				Detail: "this path is the grace alias of a moved secret; restore it after the alias expires"})
			continue
		} else if err != nil && !isNotFound(err) {
			return fail(storeErr(err, "secret"))
		}
		vs, err := store.ListTrashedSecretVersions(ctx, t.ID)
		if err != nil {
			return fail(storeErr(err, "trash"))
		}
		var cur contract.SecretVersion
		pending := false
		for _, v := range vs {
			if v.Version == t.CurrentVersion && t.Usable() {
				cur = v
			}
			if v.Status == contract.VersionPending {
				pending = true
			}
		}
		origin := string(t.Origin)
		if origin == "" {
			origin = string(contract.OriginOperator)
		}
		it := TrashRestoreItem{ID: t.ID, Path: t.Path, Kind: string(t.Kind), Origin: origin, DeletedAt: t.DeletedAt, Versions: len(vs),
			Profiles: []string{}, Warnings: []string{}, RemovedEntries: parseRemoved(t.RemovedEntries)}
		meta := secretwrite.MetaOf(t.Secret, cur)
		for _, name := range slices.Sorted(mapKeysOf(snap.pol.Profiles)) {
			if len(policy.Reach(snap.sp, profileCaller(name, ""), []secretwrite.SecretMeta{meta})) > 0 {
				it.Profiles = append(it.Profiles, name)
			}
		}
		for _, p := range it.Profiles {
			it.Warnings = append(it.Warnings, "profile "+p+" can use it as soon as it is back")
		}
		// An operator-owned secret put back into a folder an agent can write to
		// could be replaced by that agent: the same check as create and import.
		if t.Origin != contract.OriginAgent {
			if detail := policy.OperatorLanding(snap.pol, t.Path); detail != "" {
				it.Warnings = append(it.Warnings, detail)
			}
		}
		if pending {
			it.Warnings = append(it.Warnings, "it has a version waiting for approval; the approval is checked again on restore, and a version whose approval lapsed is rejected")
		}
		if t.CurrentVersion == 0 {
			it.Warnings = append(it.Warnings, "it never had an active version; if its approval has lapsed, restoring removes it again")
		}
		avail := 0
		for i := range it.RemovedEntries {
			e := &it.RemovedEntries[i]
			e.Unavailable = entryUnavailable(st, *e)
			if e.Unavailable == "" {
				avail++
				offered[e.ref()] = true
				e.Selected = ticked[e.ref()]
			}
		}
		if n := len(it.RemovedEntries); n > 0 {
			it.Warnings = append(it.Warnings, itoa(n)+" policy entries were removed with it ("+itoa(avail)+" can be put back); they stay removed unless ticked")
		}
		// The secret exists after the restore whatever state its version is in:
		// assess the entries against it as usable.
		meta.Usable = true
		restoredMetas = append(restoredMetas, meta)
		res.Secrets = append(res.Secrets, it)
	}
	if len(res.Secrets) > maxTrashBatch {
		return fail(badField("ids", "at most 1000 secrets per batch"))
	}
	// A tick must name an entry this preview offers.
	for _, r := range req.Regrant {
		if !offered[r] {
			res.Problems = append(res.Problems, BulkDeleteProblem{Path: r.Entry, Code: secretdelete.CodeUnknownEntry,
				Detail: "the entry " + r.Entry + " is not offered for this restore, or cannot be put back; preview again"})
		}
	}
	res.Notes = append(res.Notes, "Policy entries that still cover a path apply to the restored secret as they would to a new one there.")
	out.res = res
	if len(res.Problems) == 0 && len(ticked) > 0 {
		if err := s.planRegrant(ctx, store, st, snap, req, restoredMetas, &out, inTx); err != nil {
			return fail(err)
		}
	}
	out.res.OK = len(out.res.Problems) == 0
	if out.res.OK {
		out.res.PlanDigest = restoreDigest(out, snap.src, st.doc.SHA256)
	}
	return out, nil
}

// planRegrant computes the policy edit for the ticked entries and what it
// changes, against every secret that would exist after the restore.
func (s *Server) planRegrant(ctx context.Context, store contract.Store, st policyState, snap *accessSnapshot, req TrashRestoreRequest, restored []secretwrite.SecretMeta, out *restorePlan, inTx bool) error {
	refs := slices.Clone(req.Regrant)
	slices.SortFunc(refs, func(a, b secretdelete.Ref) int {
		for _, c := range []int{strings.Compare(a.Profile, b.Profile), strings.Compare(a.Set, b.Set), strings.Compare(a.List, b.List), strings.Compare(a.Entry, b.Entry)} {
			if c != 0 {
				return c
			}
		}
		return 0
	})
	refs = slices.Compact(refs)
	next := regrantPolicy(st.pol, refs)
	doc, err := marshalPolicy(next)
	if err != nil {
		s.log.Error("api: marshal policy", "err", err)
		return contract.NewProblem(contract.CodeInternal, "could not serialise policy")
	}
	after, errs := policy.CompileDoc(doc)
	if len(errs) > 0 {
		return invalidPolicy(errs)
	}
	before, errs := policy.CompileDoc(st.doc.YAML)
	if len(errs) > 0 {
		s.log.Error("api: stored policy does not compile", "version", st.doc.Version)
		return contract.NewProblem(contract.CodeInternal, "stored policy could not be read")
	}
	secs, err := store.ListSecrets(ctx, "")
	if err != nil {
		return storeErr(err, "secret")
	}
	metas := make([]secretwrite.SecretMeta, 0, len(secs)+len(restored))
	for _, sec := range secs {
		var cur contract.SecretVersion
		if sec.Usable() {
			if cur, err = store.GetSecretVersion(ctx, sec.ID, sec.CurrentVersion); err != nil {
				return storeErr(err, "secret version")
			}
		}
		metas = append(metas, secretwrite.MetaOf(sec, cur))
	}
	metas = append(metas, restored...)
	names := map[string]bool{}
	for n := range st.pol.Profiles {
		names[n] = true
	}
	var delta policy.ReachDelta
	var touched []string
	for _, name := range slices.Sorted(mapKeysOf(names)) {
		d := policy.ReachDiff(before, after, profileCaller(name, ""), metas)
		if len(d.NewlyUsable)+len(d.TierChanged)+len(d.NoLongerUsable) > 0 {
			touched = append(touched, name)
		}
		delta.NewlyUsable = append(delta.NewlyUsable, d.NewlyUsable...)
		delta.NoLongerUsable = append(delta.NoLongerUsable, d.NoLongerUsable...)
		delta.TierChanged = append(delta.TierChanged, d.TierChanged...)
	}
	for _, r := range delta.NewlyUsable {
		if strings.HasPrefix(r.Path, "restricted/") {
			out.res.Problems = append(out.res.Problems, BulkDeleteProblem{Path: r.Path, Code: string(contract.CodeConflict),
				Detail: "the ticked entries would reach restricted/, which is never granted to an agent; untick them"})
		}
	}
	// A ticked entry must not bring access back with less approval than it
	// had: the entries that were removed together are judged as a whole.
	gaps, err := approvalGaps(st, refs, after, out.res.Secrets, restored)
	if err != nil {
		return err
	}
	out.res.Problems = append(out.res.Problems, gaps...)
	// The policy after the ticks can make a rotate rule cover a restored
	// operator secret; the check against the policy before the ticks misses it.
	for i := range out.res.Secrets {
		it := &out.res.Secrets[i]
		if it.Origin == string(contract.OriginAgent) {
			continue
		}
		if detail := policy.OperatorLanding(next, it.Path); detail != "" && !slices.Contains(it.Warnings, detail) {
			it.Warnings = append(it.Warnings, detail)
		}
	}
	prot := policy.NewProtected(st.pol, after.Policy(), snap.stored)
	as := policy.Assess(delta, prot)
	flags := []string{}
	for _, f := range as.Flags {
		flags = append(flags, string(f))
	}
	rg := &RestoreRegrant{Selected: len(refs), PolicyVersion: st.doc.Version + 1, NewPolicySHA: shaHex(doc),
		DropsComments: yamlHasComments(st.doc.YAML), Reach: planReach(delta, as.Warn), Flags: flags,
		ConfirmRequired: as.ConfirmRequired, Profiles: nonNilStrings(touched), Changes: []policy.Change{}}
	// The semantic diff reads the store outside the transaction; the plan
	// inside it is compared by digest, which does not depend on the diff.
	if !inTx {
		changes, _, err := s.diffAgainst(ctx, doc, st.pol)
		if err != nil {
			return err
		}
		rg.Changes, rg.DiffText = nonNilChanges(changes), policy.FormatDiff(changes)
	}
	if rg.DropsComments {
		out.res.Notes = append(out.res.Notes, "The policy is re-written as a whole, so the comments in the stored YAML are dropped.")
	}
	out.res.Regrant, out.doc, out.reachCount = rg, doc, as.NewlyUsable
	return nil
}

// approvalGaps refuses a tick that would let a profile use a restored secret
// with no approval while the entries removed with it also put the use behind
// an approval that is not ticked. It compares effective tiers: the policy after
// the ticks against the policy with every removable entry put back, so an
// approve entry in a secret set and an immediate entry on the profile (or the
// reverse) are covered. Ticking only the approve entry stays allowed.
func approvalGaps(st policyState, ticked []secretdelete.Ref, after *policy.Compiled, items []TrashRestoreItem, restored []secretwrite.SecretMeta) ([]BulkDeleteProblem, error) {
	var all []secretdelete.Ref
	pol := st.pol
	for _, it := range items {
		for _, e := range it.RemovedEntries {
			if p, _ := refList(&pol, e.ref()); p != nil && e.Entry != "" && strings.Split(e.Entry, "/")[0] != "restricted" {
				all = append(all, e.ref())
			}
		}
	}
	full, errs := policy.Compile(regrantPolicy(st.pol, all))
	if len(errs) > 0 {
		return nil, invalidPolicy(errs)
	}
	var probs []BulkDeleteProblem
	for _, name := range slices.Sorted(mapKeysOf(st.pol.Profiles)) {
		caller := profileCaller(name, "")
		for i, m := range restored {
			ra := policy.Reach(after, caller, []secretwrite.SecretMeta{m})
			rf := policy.Reach(full, caller, []secretwrite.SecretMeta{m})
			if len(ra) == 0 || ra[0].Tier != secretwrite.TierImmediate {
				continue
			}
			// What applied at delete time comes from the record, not from the
			// current policy: the set may be gone or no longer used.
			var names []string
			unticked := false
			for _, e := range items[i].RemovedEntries {
				if e.List != secretdelete.ListUseApproveOperator && e.List != secretdelete.SetApproveOperator {
					continue
				}
				if !slices.Contains(e.Profiles, name) && !(len(e.Profiles) == 0 && e.Profile == name) {
					continue
				}
				names = append(names, e.List+" "+e.Entry)
				unticked = unticked || (e.Unavailable == "" && !slices.Contains(ticked, e.ref()))
			}
			if len(names) == 0 {
				continue
			}
			// Tick-to-fix is offered only when putting every entry back
			// really restores the approval for this profile.
			offered := unticked && len(rf) > 0 && rf[0].Tier == secretwrite.TierAsk
			detail := "profile " + name + " would use " + m.Path + " with no approval, but it needed one before the delete (removed entry " + strings.Join(names, ", ") + ")"
			if offered {
				detail += "; tick the approval entry too"
			} else {
				detail += "; ticking the approval entry would not bring the approval back for this profile, so untick the entry that allows immediate use and grant access from the access page"
			}
			probs = append(probs, BulkDeleteProblem{Path: m.Path, Code: string(contract.CodeConflict), Detail: detail})
		}
	}
	return probs, nil
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func isNotFound(err error) bool {
	return errors.Is(err, contract.ErrNotFound) || contract.CodeOf(err) == contract.CodeNotFound
}

// restoreDigest binds the apply to what the operator saw: the secrets with
// their ticks and warnings, who can use them, the exact policy document the
// ticks write and the policy it is based on.
func restoreDigest(p restorePlan, pol contract.Policy, baseSHA string) string {
	h := sha256.New()
	b, _ := json.Marshal(struct {
		S    []TrashRestoreItem
		P    contract.Policy
		Base string
		Doc  []byte
	}{p.res.Secrets, pol, baseSHA, p.doc})
	h.Write([]byte("tailvault.trash.restore.v2\x00"))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Server) restoreTrash(w http.ResponseWriter, r *http.Request) {
	dryRun, err := parseDryRun(r)
	if err != nil {
		fail(w, err)
		return
	}
	var op contract.Caller
	if dryRun {
		op, err = s.operator(r)
	} else {
		op, err = s.stepUp(r)
	}
	if err != nil {
		fail(w, err)
		return
	}
	var req TrashRestoreRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	if err := req.check(); err != nil {
		fail(w, err)
		return
	}
	if !dryRun {
		if len(req.PlanDigest) != 64 {
			fail(w, badField("plan_digest", "plan_digest is required: preview the restore first (dry_run=true) and send its plan_digest"))
			return
		}
		// A policy apply must not slip in between the plan and the write.
		s.policyMu.Lock()
		defer s.policyMu.Unlock()
	}
	st, err := s.loadPolicyState(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	if dryRun && st.exists && hasPrecondition(r) {
		if _, err := checkWritePrecondition(r, st, false); err != nil {
			fail(w, err)
			return
		}
	}
	pl, err := s.planRestore(r.Context(), s.cfg.Store, st, req, false)
	if err != nil {
		fail(w, err)
		return
	}
	res := pl.res
	res.DryRun = dryRun
	if st.exists {
		w.Header().Set("ETag", `"`+st.doc.SHA256+`"`)
	}
	if dryRun {
		writeJSON(w, http.StatusOK, res)
		return
	}
	if !res.OK {
		fail(w, contract.NewProblem(contract.CodeConflict, "restore refused: "+res.Problems[0].Detail+"; nothing was restored"))
		return
	}
	if pl.doc != nil {
		if _, err := checkWritePrecondition(r, st, false); err != nil {
			fail(w, err)
			return
		}
	}
	if subtle.ConstantTimeCompare([]byte(res.PlanDigest), []byte(req.PlanDigest)) != 1 {
		fail(w, contract.NewProblem(contract.CodeConflict, "the plan is stale: the trash, the secrets or the policy changed since the preview; preview again"))
		return
	}
	// The ticked entries widen access like any grant: the same acknowledgements.
	raised := []string{}
	if res.Regrant != nil {
		raised = res.Regrant.Flags
	}
	if err := enforceAcknowledge(AccessIntent{Acknowledge: req.Acknowledge, ConfirmCount: req.ConfirmCount},
		&resolved{plan: AccessChangePlan{Flags: raised}, reachCount: pl.reachCount}); err != nil {
		fail(w, err)
		return
	}
	// Audit first, fail closed: no log, no restore.
	evs := make([]contract.Event, 0, len(res.Secrets))
	for _, it := range res.Secrets {
		regranted := []string{}
		for _, e := range it.RemovedEntries {
			if e.Selected {
				regranted = append(regranted, regrantLabel(e))
			}
		}
		ev := contract.Event{TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
			Action: "secret.restore", Target: "secret " + it.Path, Decision: "allow",
			Meta: map[string]any{"secret_id": it.ID, "versions": it.Versions, "profiles": it.Profiles, "warnings": len(it.Warnings), "entries_regranted": len(regranted)}}
		if len(regranted) > 0 {
			ev.Meta["policy_entries"] = regranted
			ev.Meta["from_policy_version"], ev.Meta["policy_version"] = st.doc.Version, res.Regrant.PolicyVersion
			ev.Meta["acknowledged"], ev.Meta["flags"] = slices.Sorted(slices.Values(req.Acknowledge)), res.Regrant.Flags
		}
		if len(res.Secrets) > 1 {
			ev.Meta["bulk"], ev.Meta["batch_size"] = true, len(res.Secrets)
		}
		if _, err := s.cfg.Audit.Append(r.Context(), ev); err != nil {
			s.auditFailed(r, evs, "secret.restore.failed", err)
			fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; nothing was restored"))
			return
		}
		evs = append(evs, ev)
	}
	step := func(tx contract.Store) error {
		// Plan AGAIN from reads made inside this transaction: a secret created
		// at a path, or a change to the trash, since the preview must not slip by.
		p2, err := s.planRestore(r.Context(), tx, st, req, true)
		if err != nil {
			return err
		}
		if !p2.res.OK {
			return contract.NewProblem(contract.CodeConflict, "the restore can no longer be applied ("+p2.res.Problems[0].Detail+"); nothing was restored")
		}
		if p2.res.PlanDigest != res.PlanDigest {
			return contract.NewProblem(contract.CodeConflict, "the trash, the secrets or the policy changed since the preview; preview again")
		}
		for _, it := range p2.res.Secrets {
			if err := tx.RestoreTrashedSecret(r.Context(), it.ID); err != nil {
				return err
			}
		}
		return nil
	}
	if pl.doc != nil {
		applied, err := s.applyPolicyDoc(r, op, pl.doc, false, false, step)
		if err != nil {
			s.auditFailed(r, evs, "secret.restore.failed", err)
			fail(w, err)
			return
		}
		res.Regrant.PolicyVersion, res.Regrant.NewPolicySHA = applied.Version, applied.SHA256
		res.Regrant.Changes, res.Regrant.DiffText = nonNilChanges(applied.Changes), policy.FormatDiff(applied.Changes)
		s.setMutationHeaders(w, applied)
	} else if err := s.cfg.Store.Tx(r.Context(), step); err != nil {
		s.auditFailed(r, evs, "secret.restore.failed", err)
		fail(w, storeErr(err, "secret"))
		return
	}
	// The secret is live again. Settle a pending version from its approval now
	// (an expired or missing approval is rejected) instead of leaving it to the
	// next list or sweep. Activation only ever follows an operator's approval.
	res.Restored = []string{}
	for _, it := range res.Secrets {
		sec, err := s.cfg.Store.GetSecret(r.Context(), it.ID)
		if err != nil {
			continue
		}
		if s.secrets != nil {
			s.secrets.ReconcileSecret(r.Context(), sec)
			if _, err := s.cfg.Store.GetSecret(r.Context(), it.ID); err != nil {
				continue // settled away: it never had an active version
			}
		}
		res.Restored = append(res.Restored, it.Path)
	}
	writeJSON(w, http.StatusOK, res)
}

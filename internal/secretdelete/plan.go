// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package secretdelete plans the policy side of deleting secrets: which
// path-grant entries name only the deleted secrets and go with them, which
// wildcard entries are left covering nothing (offered, never removed unasked),
// and proof that the edit narrows access and widens nothing.
//
// It is pure: no store, no keys, no values. The API layer reads the inputs,
// applies the result in one transaction with the delete and plans again inside
// that transaction.
//
// The filter is an exact match on purpose. It does not reuse the move
// rewriter: a deleted secret has no new path to point an entry at.
package secretdelete

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// List names of the path lists a delete edits.
const (
	ListUseOperator        = "use.operator_paths"
	ListUseApproveOperator = "use.approve_operator_paths"
	ListUse                = "use.paths"
	ListRotate             = "rotate.paths"
	ListCreate             = "create.paths"
	// Lists of a secret set have no prefix.
	SetOperator        = "operator_paths"
	SetApproveOperator = "approve_operator_paths"
)

// Problem codes.
const (
	CodePolicyInvalid = "policy_invalid"
	CodeAccessChange  = "access_change"
	CodeUnknownEntry  = "unknown_entry"
)

// Ref identifies one entry of one list of one profile or set.
type Ref struct {
	List    string `json:"list"`
	Entry   string `json:"entry"`
	Profile string `json:"profile,omitempty"`
	Set     string `json:"set,omitempty"`
}

// Entry is one policy entry a delete removes or offers to remove. It carries
// everything needed to show it again later (list, entry, tier, profile or set).
type Entry struct {
	List    string `json:"list"`
	Entry   string `json:"entry"`
	Tier    string `json:"tier"` // immediate | approve | auto
	Profile string `json:"profile,omitempty"`
	Set     string `json:"set,omitempty"`
	// Profiles are the profiles a set entry affects (the profiles that use the set).
	Profiles []string `json:"profiles,omitempty"`
	// Paths are the deleted secrets this entry named or covered.
	Paths []string `json:"paths"`
	// Seen (clean-up only) is true when the path appears as a secret in the audit history.
	Seen bool `json:"seen,omitempty"`
	// Selected is true for an offered entry that is ticked.
	Selected bool `json:"selected,omitempty"`
}

// Ref returns the identity of e.
func (e Entry) Ref() Ref { return Ref{List: e.List, Entry: e.Entry, Profile: e.Profile, Set: e.Set} }

// Problem is a reason the batch cannot be applied.
type Problem struct {
	Path   string `json:"path,omitempty"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// Options are the operator's choices.
type Options struct {
	// KeepCreate leaves create.paths alone (create governs new writes).
	KeepCreate bool `json:"keep_create,omitempty"`
	// ClearEmpty are wildcard entries, from Plan.Empty, that are removed too.
	ClearEmpty []Ref `json:"clear_empty,omitempty"`
}

// Input is everything Build reads.
type Input struct {
	Policy  contract.Policy // the stored document as parsed (secret sets not expanded)
	Secrets []secretwrite.SecretMeta
	Deleted []string // paths being deleted
	Options Options
}

// Plan is the policy edit that goes with a delete.
type Plan struct {
	Removed []Entry `json:"removed"`
	Empty   []Entry `json:"empty"`
	// Kept are literal entries that stay although their secret is deleted: an
	// approval entry that still holds back a wildcard grant of the same
	// folder. Removing it would let a secret created at that path later be
	// used without approval.
	Kept []Entry `json:"kept"`
	// Cleared names the create or rotate blocks whose activate setting was
	// cleared because their last path went ("profile P create").
	Cleared  []string  `json:"activate_cleared"`
	Problems []Problem `json:"problems"`
	// Policy is the edited document; Changed is false when nothing in it moved.
	Policy  contract.Policy `json:"-"`
	Changed bool            `json:"-"`
}

// OK reports whether the batch can be applied.
func (p *Plan) OK() bool { return len(p.Problems) == 0 }

type listDef struct {
	name string
	get  func(*contract.SecretRules) *[]string
	tier func(contract.SecretRules) string
}

func activateOf(w contract.SecretWrite) string {
	if w.Activate == "" {
		return contract.ActivateApprove
	}
	return w.Activate
}

var profileLists = []listDef{
	{ListUseOperator, func(r *contract.SecretRules) *[]string { return &r.Use.OperatorPaths }, func(contract.SecretRules) string { return "immediate" }},
	{ListUseApproveOperator, func(r *contract.SecretRules) *[]string { return &r.Use.ApproveOperatorPaths }, func(contract.SecretRules) string { return "approve" }},
	{ListUse, func(r *contract.SecretRules) *[]string { return &r.Use.Paths }, func(contract.SecretRules) string { return "immediate" }},
	{ListRotate, func(r *contract.SecretRules) *[]string { return &r.Rotate.Paths }, func(r contract.SecretRules) string { return activateOf(r.Rotate) }},
	{ListCreate, func(r *contract.SecretRules) *[]string { return &r.Create.Paths }, func(r contract.SecretRules) string { return activateOf(r.Create) }},
}

func isWild(e string) bool { return strings.Contains(e, "*") }

// Build plans the edit. It never returns an error: every refusal is a Problem.
func Build(in Input) *Plan {
	pl := &Plan{Removed: []Entry{}, Empty: []Entry{}, Kept: []Entry{}, Cleared: []string{}, Problems: []Problem{}, Policy: in.Policy}
	deleted := map[string]bool{}
	for _, p := range in.Deleted {
		deleted[p] = true
	}
	var remaining []string
	for _, m := range in.Secrets {
		if !deleted[m.Path] {
			remaining = append(remaining, m.Path)
		}
	}
	ticked := map[Ref]bool{}
	for _, r := range in.Options.ClearEmpty {
		ticked[r] = true
	}

	usersOf := setUsers(in.Policy)
	guards := newGuard(in.Policy)
	// filter returns the entries that stay. Literal entries equal to a deleted
	// path are removed. A wildcard entry that named a deleted secret and now
	// covers none is offered, and removed only when ticked.
	filter := func(ref Ref, tier string, entries []string, profiles []string, offer bool) []string {
		if len(entries) == 0 {
			return entries
		}
		out := make([]string, 0, len(entries))
		for _, e := range entries {
			ref.Entry = e
			switch {
			case !isWild(e) && deleted[e] && guards(ref, e, profiles):
				pl.Kept = append(pl.Kept, Entry{List: ref.List, Entry: e, Tier: tier, Profile: ref.Profile, Set: ref.Set, Profiles: profiles, Paths: []string{e}})
				out = append(out, e)
			case !isWild(e) && deleted[e]:
				pl.Removed = append(pl.Removed, Entry{List: ref.List, Entry: e, Tier: tier, Profile: ref.Profile, Set: ref.Set, Profiles: profiles, Paths: []string{e}})
			case isWild(e) && offer:
				g, err := policy.CompileGlob("/" + e)
				if err != nil {
					out = append(out, e)
					continue
				}
				var was []string
				for _, p := range in.Deleted {
					if g.Match("/" + p) {
						was = append(was, p)
					}
				}
				if len(was) == 0 {
					out = append(out, e)
					continue
				}
				left := false
				for _, p := range remaining {
					if g.Match("/" + p) {
						left = true
						break
					}
				}
				if left {
					out = append(out, e)
					continue
				}
				slices.Sort(was)
				en := Entry{List: ref.List, Entry: e, Tier: tier, Profile: ref.Profile, Set: ref.Set, Profiles: profiles, Paths: was, Selected: ticked[ref]}
				pl.Empty = append(pl.Empty, en)
				if !en.Selected {
					out = append(out, e)
				}
			default:
				out = append(out, e)
			}
		}
		return out
	}

	next, cleared := editLists(in.Policy, in.Options.KeepCreate, usersOf, func(ref Ref, tier string, entries, profiles []string) []string {
		return filter(ref, tier, entries, profiles, true)
	})
	pl.Cleared = cleared
	sortEntries(pl.Removed)
	sortEntries(pl.Empty)
	sortEntries(pl.Kept)
	slices.Sort(pl.Cleared)

	// A ticked entry must be one this plan offers.
	offered := map[Ref]bool{}
	for _, e := range pl.Empty {
		offered[e.Ref()] = true
	}
	for _, r := range in.Options.ClearEmpty {
		if !offered[r] {
			pl.Problems = append(pl.Problems, Problem{Path: r.Entry, Code: CodeUnknownEntry, Detail: "the entry " + r.Entry + " is not offered for removal by this delete; preview again"})
		}
	}
	if len(pl.Problems) > 0 {
		return pl
	}
	selected := 0
	for _, e := range pl.Empty {
		if e.Selected {
			selected++
		}
	}
	pl.Changed = len(pl.Removed)+selected > 0
	if !pl.Changed {
		return pl
	}
	pl.Policy = next
	verify(in, pl)
	return pl
}

func sortEntries(es []Entry) {
	slices.SortFunc(es, func(a, b Entry) int {
		for _, c := range []int{
			strings.Compare(a.Profile, b.Profile), strings.Compare(a.Set, b.Set),
			strings.Compare(a.List, b.List), strings.Compare(a.Entry, b.Entry),
		} {
			if c != 0 {
				return c
			}
		}
		return 0
	})
}

// verify proves the edit only narrows access. For every profile, over every
// secret that exists now: use reach (ReachDiff) gains nothing and changes no
// tier, and the secrets that stay lose nothing; create and rotate decisions
// never become more permissive.
func verify(in Input, pl *Plan) {
	oldC, errs := policy.Compile(in.Policy)
	if len(errs) > 0 {
		pl.Problems = append(pl.Problems, Problem{Code: CodePolicyInvalid, Detail: "the active policy does not compile; nothing was changed"})
		return
	}
	newC, errs := policy.Compile(pl.Policy)
	if len(errs) > 0 {
		for _, e := range errs {
			pl.Problems = append(pl.Problems, Problem{Code: CodePolicyInvalid, Detail: "the edited policy is invalid: " + e.Path + ": " + e.Message})
		}
		return
	}
	deleted := map[string]bool{}
	for _, p := range in.Deleted {
		deleted[p] = true
	}
	metas := make([]secretwrite.SecretMeta, len(in.Secrets))
	for i, m := range in.Secrets {
		m.Usable = true // the edit must be safe whatever state a secret is in
		metas[i] = m
	}
	names := map[string]bool{}
	for n := range in.Policy.Profiles {
		names[n] = true
	}
	for n := range pl.Policy.Profiles {
		names[n] = true
	}
	bad := func(path, detail string) {
		pl.Problems = append(pl.Problems, Problem{Path: path, Code: CodeAccessChange, Detail: detail + "; nothing was changed"})
	}
	for _, name := range slices.Sorted(mapKeys(names)) {
		caller := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_delete_check", Profile: name, EnrollmentOrigin: true}
		d := policy.ReachDiff(oldC, newC, caller, metas)
		for _, r := range d.NewlyUsable {
			bad(r.Path, "profile "+name+" would gain use of "+r.Path)
		}
		for _, t := range d.TierChanged {
			if t.Widened() || !deleted[t.Path] {
				bad(t.Path, "profile "+name+" would reach "+t.Path+" through a different tier")
			}
		}
		for _, r := range d.NoLongerUsable {
			if !deleted[r.Path] {
				bad(r.Path, "profile "+name+" would lose use of "+r.Path+", which is not being deleted")
			}
		}
		for _, m := range metas {
			for _, op := range []contract.SecretOp{contract.SecretOpCreate, contract.SecretOpRotate} {
				for _, k := range []contract.SecretKind{"", m.Kind} {
					a := contract.SecretAction{Op: op, Path: m.Path, Kind: k}
					od, nd := oldC.DecideSecret(caller, a), newC.DecideSecret(caller, a)
					if widens(od, nd) {
						bad(m.Path, "profile "+name+" would be able to "+string(op)+" "+m.Path+" where it could not, or without approval")
						break
					}
				}
			}
		}
	}
}

// widens reports whether nd grants more than od: allowed where od was not, or
// allowed without approval where od asked for it.
func widens(od, nd contract.SecretDecision) bool {
	if nd.Effect != contract.EffectAllow {
		return false
	}
	if od.Effect != contract.EffectAllow {
		return true
	}
	return od.Activate != contract.ActivateAuto && nd.Activate == contract.ActivateAuto
}

func mapKeys[M ~map[K]V, K comparable, V any](m M) func(yield func(K) bool) {
	return func(yield func(K) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// Digest identifies what a delete is about to do: the secrets, the policy it
// was computed against, the entries that go with them and the wildcard entries
// it offers. The preview returns it and the apply must present it, so what is
// applied is what was shown. Which offered entries the operator ticked is not
// part of it: that is the operator's choice at apply time, limited to the offer.
func Digest(ids []string, pl *Plan, basePolicySHA string) string {
	sorted := slices.Clone(ids)
	slices.Sort(sorted)
	refs := func(es []Entry) []Entry {
		out := make([]Entry, len(es))
		for i, e := range es {
			e.Selected = false
			out[i] = e
		}
		return out
	}
	h := sha256.New()
	_ = json.NewEncoder(h).Encode(struct {
		IDs     []string
		Base    string
		Removed []Entry
		Empty   []Entry
		Kept    []Entry
	}{sorted, basePolicySHA, pl.Removed, refs(pl.Empty), pl.Kept})
	return hex.EncodeToString(h.Sum(nil))
}

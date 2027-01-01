// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package secretdelete

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// CleanupInput is everything BuildCleanup reads.
type CleanupInput struct {
	Policy  contract.Policy
	Secrets []secretwrite.SecretMeta // every live secret
	// Trashed holds the paths of secrets that wait in the trash. An entry for
	// one of them is neither offered nor listed: a restore brings its secret back.
	Trashed map[string]bool
	// Seen holds the paths that appear as a secret in the audit history. An
	// entry whose path never did may be staged on purpose, so it is not ticked
	// by default.
	Seen map[string]bool
	// Remove are the entries to remove. With UseDefaults it is ignored and the
	// defaults are ticked.
	Remove      []Ref
	UseDefaults bool
}

// CleanupPlan is the edit that removes entries pointing at no secret.
type CleanupPlan struct {
	// Entries are the literal entries that match no live secret. Selected marks
	// the ones that are removed.
	Entries  []Entry   `json:"entries"`
	Kept     []Entry   `json:"kept"`
	Cleared  []string  `json:"activate_cleared"`
	Problems []Problem `json:"problems"`

	Policy  contract.Policy `json:"-"`
	Changed bool            `json:"-"`
}

// OK reports whether the clean-up can be applied.
func (p *CleanupPlan) OK() bool { return len(p.Problems) == 0 }

// DefaultSelected is the tick a leftover entry gets unasked: on for entries of
// a path that was a secret once (the lists that govern use and rotation), off
// for create entries (policy may be staged before its secrets exist) and for
// any entry whose path never matched a secret.
func DefaultSelected(list string, seen bool) bool {
	return seen && list != ListCreate
}

// BuildCleanup lists the literal entries of the path lists that match no live
// secret and plans the removal of the selected ones. Wildcard entries are
// never listed: they govern secrets that do not exist yet.
func BuildCleanup(in CleanupInput) *CleanupPlan {
	pl := &CleanupPlan{Entries: []Entry{}, Kept: []Entry{}, Cleared: []string{}, Problems: []Problem{}, Policy: in.Policy}
	live := map[string]bool{}
	for _, m := range in.Secrets {
		live[m.Path] = true
	}
	ticked := map[Ref]bool{}
	for _, r := range in.Remove {
		ticked[r] = true
	}
	users := setUsers(in.Policy)
	guards := newGuard(in.Policy)
	next, cleared := editLists(in.Policy, false, users, func(ref Ref, tier string, entries, profiles []string) []string {
		out := make([]string, 0, len(entries))
		for _, e := range entries {
			if isWild(e) || live[e] || in.Trashed[e] {
				out = append(out, e)
				continue
			}
			ref.Entry = e
			en := Entry{List: ref.List, Entry: e, Tier: tier, Profile: ref.Profile, Set: ref.Set, Profiles: profiles, Paths: []string{e}, Seen: in.Seen[e]}
			if guards(ref, e, profiles) {
				pl.Kept = append(pl.Kept, en)
				out = append(out, e)
				continue
			}
			en.Selected = ticked[ref]
			if in.UseDefaults {
				en.Selected = DefaultSelected(ref.List, en.Seen)
			}
			pl.Entries = append(pl.Entries, en)
			if !en.Selected {
				out = append(out, e)
			}
		}
		return out
	})
	pl.Cleared = cleared
	sortEntries(pl.Entries)
	sortEntries(pl.Kept)
	slices.Sort(pl.Cleared)
	if !in.UseDefaults {
		offered := map[Ref]bool{}
		for _, e := range pl.Entries {
			offered[e.Ref()] = true
		}
		for _, r := range in.Remove {
			if !offered[r] {
				pl.Problems = append(pl.Problems, Problem{Path: r.Entry, Code: CodeUnknownEntry, Detail: "the entry " + r.Entry + " is not offered for removal; preview again"})
			}
		}
	}
	if len(pl.Problems) > 0 {
		return pl
	}
	for _, e := range pl.Entries {
		if e.Selected {
			pl.Changed = true
		}
	}
	if !pl.Changed {
		return pl
	}
	pl.Policy = next
	// The edit may remove entries of no live secret only: prove it, for every profile.
	vp := &Plan{Policy: next, Problems: []Problem{}}
	verify(Input{Policy: in.Policy, Secrets: in.Secrets}, vp)
	pl.Problems = append(pl.Problems, vp.Problems...)
	return pl
}

// CleanupDigest identifies the offer of a clean-up (the policy it was computed
// against and the entries it lists), not the ticks.
func CleanupDigest(pl *CleanupPlan, basePolicySHA string) string {
	es := make([]Entry, len(pl.Entries))
	for i, e := range pl.Entries {
		e.Selected, e.Seen = false, false
		es[i] = e
	}
	h := sha256.New()
	_ = json.NewEncoder(h).Encode(struct {
		Base    string
		Entries []Entry
		Kept    []Entry
	}{basePolicySHA, es, pl.Kept})
	return hex.EncodeToString(h.Sum(nil))
}

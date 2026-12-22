// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package secretmove

import (
	"slices"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// verify proves that the rewritten document gives every profile exactly the
// access the old one did, by secret id: same secrets, same class and tier
// (immediate or ask). It also proves every service, lease and stored-service
// secret reference still names the same secret, and that no reference that was
// not rewritten now resolves to a different one. Any difference is a Problem
// and the batch is refused; the rewrite is never trusted on its own.
func verify(in Input, pl *Plan, before, after map[string]string, byID map[string]contract.Secret) {
	oldC, errs := policy.Compile(in.Policy)
	if len(errs) > 0 {
		pl.Problems = append(pl.Problems, Problem{Code: CodePolicyInvalid, Detail: "the active policy does not compile; nothing was changed"})
		return
	}
	newC, errs := policy.Compile(pl.Policy)
	if len(errs) > 0 {
		for _, e := range errs {
			pl.Problems = append(pl.Problems, Problem{Code: CodePolicyInvalid, Detail: "the rewritten policy is invalid: " + e.Path + ": " + e.Message})
		}
		return
	}

	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	metaBefore := make([]secretwrite.SecretMeta, 0, len(ids))
	metaAfter := make([]secretwrite.SecretMeta, 0, len(ids))
	idAtBefore, idAtAfter := map[string]string{}, map[string]string{}
	for _, id := range ids {
		sec := byID[id]
		var cur contract.SecretVersion
		for _, v := range in.Versions[id] {
			if v.Version == sec.CurrentVersion {
				cur = v
			}
		}
		mb := secretwrite.MetaOf(sec, cur)
		ma := mb
		mb.Path, ma.Path = before[id], after[id]
		metaBefore, metaAfter = append(metaBefore, mb), append(metaAfter, ma)
		idAtBefore[before[id]], idAtAfter[after[id]] = id, id
	}

	profiles := map[string]bool{}
	for n := range in.Policy.Profiles {
		profiles[n] = true
	}
	for n := range pl.Policy.Profiles {
		profiles[n] = true
	}
	for name := range profiles {
		pl.Profiles = append(pl.Profiles, name)
	}
	slices.Sort(pl.Profiles)

	type grant struct{ class, tier string }
	reach := func(sp contract.SecretPolicy, name string, metas []secretwrite.SecretMeta, idAt map[string]string) map[string]grant {
		caller := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_move_check", Profile: name, EnrollmentOrigin: true}
		out := map[string]grant{}
		for _, r := range policy.Reach(sp, caller, metas) {
			out[idAt[r.Path]] = grant{string(r.Class), string(r.Tier)}
		}
		return out
	}
	for _, name := range pl.Profiles {
		was := reach(oldC, name, metaBefore, idAtBefore)
		now := reach(newC, name, metaAfter, idAtAfter)
		for _, id := range ids {
			w, hadIt := was[id]
			n, hasIt := now[id]
			switch {
			case hadIt && !hasIt:
				pl.Problems = append(pl.Problems, Problem{From: before[id], To: after[id], Code: CodeAccessChange,
					Detail: "profile " + name + " could use " + before[id] + " and would lose access to it; nothing was changed"})
			case !hadIt && hasIt:
				pl.Problems = append(pl.Problems, Problem{From: before[id], To: after[id], Code: CodeAccessChange,
					Detail: "profile " + name + " could not use " + before[id] + " and would gain access to it (a grant on the target folder would cover it); nothing was changed"})
			case hadIt && w != n:
				pl.Problems = append(pl.Problems, Problem{From: before[id], To: after[id], Code: CodeAccessChange,
					Detail: "profile " + name + " would reach " + after[id] + " through a different tier (approval needed or not); nothing was changed"})
			}
		}
		// Rotation: an agent may rotate an existing secret through rotate.paths.
		// Same effect and same activation mode (immediate or approval) per secret.
		caller := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_move_check", Profile: name, EnrollmentOrigin: true}
		for _, id := range ids {
			kind := byID[id].Kind
			for _, k := range []contract.SecretKind{"", kind} {
				wd := oldC.DecideSecret(caller, contract.SecretAction{Op: contract.SecretOpRotate, Path: before[id], Kind: k})
				nd := newC.DecideSecret(caller, contract.SecretAction{Op: contract.SecretOpRotate, Path: after[id], Kind: k})
				if wd.Effect != nd.Effect || (wd.Effect == contract.EffectAllow && wd.Activate != nd.Activate) {
					pl.Problems = append(pl.Problems, Problem{From: before[id], To: after[id], Code: CodeAccessChange,
						Detail: "profile " + name + " would be able to rotate " + after[id] + " differently from " + before[id] + " (rotate.paths); nothing was changed"})
					break
				}
			}
		}
	}

	// Secret references. A reference names a secret by path: after the move it
	// must name the same secret (or none, if it named none).
	checkRef := func(where, oldRef, newRef string) {
		if oldRef == "" && newRef == "" {
			return
		}
		if idAtBefore[oldRef] != idAtAfter[newRef] {
			pl.Problems = append(pl.Problems, Problem{From: oldRef, To: newRef, Code: CodeAccessChange,
				Detail: where + " would refer to a different secret after the move; nothing was changed"})
		}
	}
	for name, sv := range in.Policy.Services {
		checkRef("service "+name, sv.Secret, pl.Policy.Services[name].Secret)
	}
	for pn, spec := range in.Policy.Profiles {
		for ln, l := range spec.Leases {
			checkRef("lease "+ln+" of profile "+pn, l.Secret, pl.Policy.Profiles[pn].Leases[ln].Secret)
		}
	}
	renamed := map[string]contract.ServiceRecord{}
	for _, r := range pl.Services {
		renamed[r.Name] = r
	}
	for _, rec := range in.Services {
		nr := rec.Spec.Secret
		if r, ok := renamed[rec.Name]; ok {
			nr = r.Spec.Secret
		}
		checkRef("stored service "+rec.Name, rec.Spec.Secret, nr)
	}
	// Deterministic output.
	slices.SortStableFunc(pl.Problems, func(a, b Problem) int {
		if c := strings.Compare(a.From, b.From); c != 0 {
			return c
		}
		return strings.Compare(a.Detail, b.Detail)
	})
}

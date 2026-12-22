// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package secretmove

import (
	"path"
	"slices"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// Edit is one rewritten policy entry, for the preview ("policy diff" at entry
// granularity). Where names the list, for example
// "profile hermes secrets.use.operator_paths". New is empty when the entry is
// dropped because the only secret it granted moved elsewhere.
type Edit struct {
	Where string   `json:"where"`
	Old   string   `json:"old"`
	New   []string `json:"new"`
}

// rewriter rewrites path-grant lists against one move batch. before and after
// map secret id to path before and after the batch.
type rewriter struct {
	before, after map[string]string
	ids           []string // sorted
}

func newRewriter(before, after map[string]string) *rewriter {
	ids := make([]string, 0, len(before))
	for id := range before {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return &rewriter{before: before, after: after, ids: ids}
}

// matches returns the ids that entry matches in the given path map.
func (rw *rewriter) matches(g *policy.Glob, paths map[string]string) map[string]bool {
	out := map[string]bool{}
	for _, id := range rw.ids {
		if g.Match("/" + paths[id]) {
			out[id] = true
		}
	}
	return out
}

// children returns the ids that sit directly inside folder after the batch.
func (rw *rewriter) children(folder string) []string {
	var out []string
	for _, id := range rw.ids {
		if path.Dir(rw.after[id]) == folder {
			out = append(out, id)
		}
	}
	return out
}

// list rewrites one grant list. An entry that still matches everything it
// matched before is kept untouched. An entry that lost secrets (they moved out
// of its scope) keeps what it still covers and gains, for each lost secret,
// the folder wildcard of the new folder only when every secret that will sit in that
// folder was matched by this same entry before the move, otherwise the literal new path.
//
// dropEmptied: a wildcard entry whose every secret left is dropped (operator
// grant lists: a grant of a folder that no longer holds anything is stale).
// Write-rule globs (rotate, use.paths) keep such an entry: it also governs
// secrets created there later, not only the ones that moved.
//
// This is a best-effort rewrite, not the proof: Plan re-derives what every
// profile can obtain from the old and the new document and refuses the batch if
// they differ (verify.go).
func (rw *rewriter) list(where string, entries []string, dropEmptied bool) ([]string, []Edit) {
	return rw.rewriteList(where, entries, dropEmptied, false)
}

// protectedList rewrites the protected-paths guard list: an entry is never
// dropped for being emptied (a guard keeps governing what is created there
// later) and the result is validated by the caller.
func (rw *rewriter) protectedList(where string, entries []string) ([]string, []Edit) {
	return rw.rewriteList(where, entries, false, true)
}

func (rw *rewriter) rewriteList(where string, entries []string, dropEmptied, guard bool) ([]string, []Edit) {
	if len(entries) == 0 {
		return entries, nil
	}
	type compiled struct {
		g      *policy.Glob
		before map[string]bool
	}
	cs := make([]compiled, len(entries))
	for i, e := range entries {
		g, err := policy.CompileGlob("/" + e)
		if err != nil {
			continue // not a path pattern the matcher knows: leave it alone
		}
		cs[i] = compiled{g: g, before: rw.matches(g, rw.before)}
	}
	var out []string
	var edits []Edit
	seen := map[string]bool{}
	add := func(e string) {
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	for i, e := range entries {
		c := cs[i]
		if c.g == nil {
			add(e)
			continue
		}
		afterSet := rw.matches(c.g, rw.after)
		var lost []string
		for _, id := range rw.ids {
			if c.before[id] && !afterSet[id] {
				lost = append(lost, id)
			}
		}
		if len(lost) == 0 {
			add(e)
			continue
		}
		var repl []string
		remains := len(c.before) > len(lost)
		isGlob := strings.Contains(e, "*")
		if (remains || (isGlob && !dropEmptied)) && isGlob {
			repl = append(repl, e)
		}
		for _, id := range lost {
			np := rw.after[id]
			folder := path.Dir(np)
			wild := folder + "/*"
			// A wildcard entry yields a folder wildcard ONLY where every secret
			// that will sit in the target folder was matched by THIS entry before
			// the move: then the wildcard covers exactly what the entry covered.
			// Anything else (a literal grant of a neighbour, another entry's
			// secret) gets the literal new path, because a folder wildcard would
			// also cover every secret created there later.
			useWild := isGlob
			kids := rw.children(folder)
			for _, ch := range kids {
				if !c.before[ch] {
					useWild = false
					break
				}
			}
			if guard {
				// A protection list only ever restricts: a wildcard over the
				// target folder is safe (and shorter); fall back to the literal
				// path when the wildcard is not a valid protected entry.
				useWild = isGlob && policy.ValidateProtectedEntry(wild) == nil
			}
			if useWild && len(kids) > 0 {
				repl = append(repl, wild)
			} else {
				repl = append(repl, np)
			}
		}
		for _, r := range repl {
			add(r)
		}
		edits = append(edits, Edit{Where: where, Old: e, New: dedupe(repl)})
	}
	return out, edits
}

func dedupe(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// rewritePolicy returns pol with every path grant and secret reference
// rewritten for the batch. pol is not modified (copy on write).
func (rw *rewriter) rewritePolicy(pol contract.Policy, renames map[string]string) (contract.Policy, []Edit) {
	var edits []Edit
	next := pol
	next.Profiles = make(map[string]contract.ProfileSpec, len(pol.Profiles))
	for name, spec := range pol.Profiles {
		sec := spec.Secrets
		var e []Edit
		pfx := "profile " + name + " secrets."
		sec.Use.OperatorPaths, e = rw.list(pfx+"use.operator_paths", sec.Use.OperatorPaths, true)
		edits = append(edits, e...)
		sec.Use.ApproveOperatorPaths, e = rw.list(pfx+"use.approve_operator_paths", sec.Use.ApproveOperatorPaths, true)
		edits = append(edits, e...)
		sec.Use.Paths, e = rw.list(pfx+"use.paths", sec.Use.Paths, false)
		edits = append(edits, e...)
		sec.Rotate.Paths, e = rw.list(pfx+"rotate.paths", sec.Rotate.Paths, false)
		edits = append(edits, e...)
		// create.paths governs where NEW secrets may be written, not who may
		// obtain an existing one; a move changes nothing there, so it is left alone.
		spec.Secrets = sec
		if len(spec.Leases) > 0 {
			ls := make(map[string]contract.LeaseSpec, len(spec.Leases))
			for ln, l := range spec.Leases {
				if np, ok := renames[l.Secret]; ok && l.Secret != "" {
					edits = append(edits, Edit{Where: "profile " + name + " leases." + ln + ".secret", Old: l.Secret, New: []string{np}})
					l.Secret = np
				}
				ls[ln] = l
			}
			spec.Leases = ls
		}
		next.Profiles[name] = spec
	}
	if len(pol.Services) > 0 {
		next.Services = make(map[string]contract.ServiceSpec, len(pol.Services))
		for name, sv := range pol.Services {
			if np, ok := renames[sv.Secret]; ok && sv.Secret != "" {
				edits = append(edits, Edit{Where: "service " + name + ".secret", Old: sv.Secret, New: []string{np}})
				sv.Secret = np
			}
			next.Services[name] = sv
		}
	}
	if len(pol.SecretSets) > 0 {
		next.SecretSets = make(map[string]contract.SecretSet, len(pol.SecretSets))
		for name, set := range pol.SecretSets {
			var e []Edit
			set.OperatorPaths, e = rw.list("set "+name+" operator_paths", set.OperatorPaths, true)
			edits = append(edits, e...)
			set.ApproveOperatorPaths, e = rw.list("set "+name+" approve_operator_paths", set.ApproveOperatorPaths, true)
			edits = append(edits, e...)
			next.SecretSets[name] = set
		}
	}
	slices.SortStableFunc(edits, func(a, b Edit) int {
		if c := strings.Compare(a.Where, b.Where); c != 0 {
			return c
		}
		return strings.Compare(a.Old, b.Old)
	})
	return next, edits
}

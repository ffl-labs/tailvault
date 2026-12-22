// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// WarnUseOverlap is the Warning.Kind for a profile whose secrets.use.paths
// glob overlaps the create or rotate paths of another profile (AUTH-6).
const WarnUseOverlap = "use_overlap"

// PathsOverlap reports whether some secret path could match both policy path
// patterns (for example "agents/t/**" and "agents/**"). It errs on the side of
// "yes": a pattern that does not compile counts as overlapping.
func PathsOverlap(a, b string) bool {
	ga, err := CompileGlob("/" + a)
	if err != nil {
		return true
	}
	gb, err := CompileGlob("/" + b)
	if err != nil {
		return true
	}
	return globsOverlap(ga, gb)
}

// globsOverlap reports whether some secret path could match both a and b. It
// errs on the side of "yes": a segment with a partial wildcard ("v*") is
// treated as compatible with any segment.
func globsOverlap(a, b *Glob) bool {
	na, nb := len(a.segs), len(b.segs)
	memo := make(map[[2]int]bool)
	seen := make(map[[2]int]bool)
	var ov func(i, j int) bool
	ov = func(i, j int) bool {
		k := [2]int{i, j}
		if seen[k] {
			return memo[k]
		}
		seen[k] = true
		var r bool
		switch {
		case i == na && j == nb:
			r = true
		case i < na && a.segs[i].dstar:
			r = ov(i+1, j) || (j < nb && ov(i, j+1))
		case j < nb && b.segs[j].dstar:
			r = ov(i, j+1) || (i < na && ov(i+1, j))
		case i == na || j == nb:
			r = false
		default:
			r = segsCompatible(a.segs[i].lit, b.segs[j].lit) && ov(i+1, j+1)
		}
		memo[k] = r
		return r
	}
	return ov(0, 0)
}

func segsCompatible(x, y string) bool {
	if strings.Contains(x, "*") || strings.Contains(y, "*") {
		return true
	}
	return x == y
}

// UseOverlaps returns one warning per (profile, use glob) that overlaps a
// create or rotate glob of ANOTHER profile and whose writer is not listed in
// that profile's use.from_profiles. Such a profile will not be handed the other
// profile's agent-written values (the writer's profile must equal the caller's),
// but the overlap is almost always a mistake: it either does nothing or hides a
// namespace the operator meant to share. Warnings never block an apply.
func UseOverlaps(p contract.Policy) []Warning {
	// use.paths and from_profiles are not fed by sets; Expand is applied so this
	// reader, like every other, only ever sees the set-free policy.
	p = Expand(p)
	var out []Warning
	names := slices.Sorted(maps.Keys(p.Profiles))
	compile := func(pats []string) []*Glob {
		var gs []*Glob
		for _, s := range pats {
			if g, err := CompileGlob("/" + s); err == nil {
				gs = append(gs, g)
			}
		}
		return gs
	}
	for _, reader := range names {
		use := p.Profiles[reader].Secrets.Use
		for _, up := range use.Paths {
			ug, err := CompileGlob("/" + up)
			if err != nil {
				continue
			}
			for _, writer := range names {
				if writer == reader || slices.Contains(use.FromProfiles, writer) {
					continue
				}
				w := p.Profiles[writer].Secrets
				var hit string
				for _, wp := range slices.Concat(w.Create.Paths, w.Rotate.Paths) {
					for _, g := range compile([]string{wp}) {
						if globsOverlap(ug, g) {
							hit = wp
						}
					}
					if hit != "" {
						break
					}
				}
				if hit == "" {
					continue
				}
				out = append(out, Warning{Kind: WarnUseOverlap, Scope: "profile", Profile: reader, Secret: up,
					Summary: fmt.Sprintf("profile %s: secrets.use.paths %q overlaps profile %s's write path %q; %s will not receive values written by %s unless you list it under use.from_profiles",
						reader, up, writer, hit, reader, writer)})
			}
		}
	}
	return out
}

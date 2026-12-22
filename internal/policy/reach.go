// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"slices"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// Reach answers "which secrets can this agent use, and how", for the
// access views and intent plans of docs/design/policy-ux.md (§3.5, §4, §5, §9).
// It is built on secretwrite.ResolveUse, the pure release resolution that
// `tailvault run --secret` itself runs, and not on bare DecideSecret: origin,
// kind (ssh_ca/db_admin), the version writer and the caller's tags all change
// the answer. It is pure: no store, no audit, no values.

// Reachable is one secret a caller can obtain: now, or after an approval.
type Reachable struct {
	Path  string
	Class secretwrite.UseClass
	// Tier is immediate or ask for the operator class; empty for agent-written secrets.
	Tier secretwrite.UseTier
	// Via is the policy entry that decides (for example "shared/prod/dns/*"),
	// when the policy can name it; empty otherwise.
	Via string
}

// viaResolver is implemented by the compiled policy and the engine; Reach uses
// it to name the deciding entry. Any other SecretPolicy yields an empty Via.
type viaResolver interface {
	useVia(profile string, class secretwrite.UseClass, tier secretwrite.UseTier, path string) string
}

// Reach returns the secrets among metas that caller can obtain under pol,
// sorted by path. Secrets the caller cannot obtain are omitted; Reach does not
// say why (see secretwrite.Release.Reason for that).
func Reach(pol contract.SecretPolicy, caller contract.Caller, metas []secretwrite.SecretMeta) []Reachable {
	var out []Reachable
	// Snapshot once: an Engine can swap policies under a concurrent apply, and
	// the decision and its Via must come from the same version.
	if e, ok := pol.(*Engine); ok {
		if cp := e.cur.Load(); cp != nil {
			pol = cp
		}
	}
	vr, _ := pol.(viaResolver)
	for _, m := range metas {
		rel := secretwrite.ResolveUse(pol, caller, m)
		if !rel.Usable() {
			continue
		}
		r := Reachable{Path: m.Path, Class: rel.Class, Tier: rel.Tier}
		if vr != nil {
			r.Via = vr.useVia(caller.Profile, rel.Class, rel.Tier, m.Path)
		}
		out = append(out, r)
	}
	slices.SortStableFunc(out, func(a, b Reachable) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// TierChange is a secret that stays reachable but whose tier changed.
type TierChange struct {
	Path     string
	Class    secretwrite.UseClass
	From, To secretwrite.UseTier
}

// Widened reports whether the change releases with less friction (ask → immediate).
func (t TierChange) Widened() bool {
	return t.From == secretwrite.TierAsk && t.To == secretwrite.TierImmediate
}

// ReachDelta is the difference in reach between two policies for one caller.
type ReachDelta struct {
	NewlyUsable    []Reachable
	NoLongerUsable []Reachable
	TierChanged    []TierChange
}

// Empty reports whether nothing changed.
func (d ReachDelta) Empty() bool {
	return len(d.NewlyUsable) == 0 && len(d.NoLongerUsable) == 0 && len(d.TierChanged) == 0
}

// ReachDiff compares what caller can reach under before and after, over metas.
// A change of Via alone (the same secret, same class and tier, reached through
// a different entry) is not a change. ReachDiff == ∅ is the assertion a
// profile split or a set extraction makes ("no effective access changed").
func ReachDiff(before, after contract.SecretPolicy, caller contract.Caller, metas []secretwrite.SecretMeta) ReachDelta {
	b := map[string]Reachable{}
	for _, r := range Reach(before, caller, metas) {
		b[r.Path] = r
	}
	var d ReachDelta
	seen := map[string]bool{}
	for _, a := range Reach(after, caller, metas) {
		seen[a.Path] = true
		old, ok := b[a.Path]
		switch {
		case !ok:
			d.NewlyUsable = append(d.NewlyUsable, a)
		case old.Class != a.Class || old.Tier != a.Tier:
			d.TierChanged = append(d.TierChanged, TierChange{Path: a.Path, Class: a.Class, From: old.Tier, To: a.Tier})
		}
	}
	for p, r := range b {
		if !seen[p] {
			d.NoLongerUsable = append(d.NoLongerUsable, r)
		}
	}
	slices.SortFunc(d.NoLongerUsable, func(x, y Reachable) int { return strings.Compare(x.Path, y.Path) })
	return d
}

// ---- Via ----

func firstMatch(gs []*Glob, path string) string {
	for _, g := range gs {
		if g.Match("/" + path) {
			return strings.TrimPrefix(g.String(), "/")
		}
	}
	return ""
}

func (c *Compiled) useVia(profile string, class secretwrite.UseClass, tier secretwrite.UseTier, path string) string {
	cp := c.profiles[profile]
	if cp == nil || cp.secrets == nil {
		return ""
	}
	switch {
	case class == secretwrite.ClassAgentWritten:
		return firstMatch(cp.secrets.use, path)
	case tier == secretwrite.TierAsk:
		return firstMatch(cp.secrets.useApprove, path)
	case tier == secretwrite.TierImmediate:
		return firstMatch(cp.secrets.useOp, path)
	}
	return ""
}

func (e *Engine) useVia(profile string, class secretwrite.UseClass, tier secretwrite.UseTier, path string) string {
	if cp := e.cur.Load(); cp != nil {
		return cp.useVia(profile, class, tier, path)
	}
	return ""
}

var (
	_ viaResolver = (*Compiled)(nil)
	_ viaResolver = (*Engine)(nil)
)

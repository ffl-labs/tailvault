// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// Guardrails of docs/design/policy-ux.md §7: protected paths, the reach
// thresholds and the closed set of flags a plan can carry. Constants, not
// settings, to start with (§7.2).

const (
	// ReachWarnThreshold: at this many newly usable secrets (or a new folder
	// grant with this many direct children) the preview shows a warning banner.
	ReachWarnThreshold = 10
	// ReachConfirmThreshold: at this many newly usable secrets the apply needs a
	// typed confirmation and the wide_reach acknowledgement.
	ReachConfirmThreshold = 50
)

// Flag is one entry of the closed `flags` enum on a plan and in policy.apply
// audit meta. The console renders each with a fixed sentence.
type Flag string

const (
	// FlagProtectedImmediate: a protected path becomes releasable with no approval.
	FlagProtectedImmediate Flag = "protected_immediate"
	// FlagWideReach: at least ReachConfirmThreshold secrets become usable.
	FlagWideReach Flag = "wide_reach"
	// FlagSharedProfile: the edited profile serves more than one agent.
	FlagSharedProfile Flag = "shared_profile"
	// FlagGrantsMissingPath: a granted entry matches no existing secret.
	FlagGrantsMissingPath Flag = "grants_missing_path"
	// FlagAutoActivate: a write rule makes new versions live without approval.
	FlagAutoActivate Flag = "auto_activate"
)

// Flags is the closed enum, in display order.
var Flags = []Flag{FlagProtectedImmediate, FlagWideReach, FlagSharedProfile, FlagGrantsMissingPath, FlagAutoActivate}

// Valid reports whether f is in the enum.
func (f Flag) Valid() bool { return slices.Contains(Flags, f) }

// Assessment is what the guardrails say about a ReachDelta.
type Assessment struct {
	// NewlyUsable is the count the banner and the typed confirmation use.
	NewlyUsable int
	// Warn: show the amber banner (>= ReachWarnThreshold).
	Warn bool
	// ConfirmRequired: the apply needs a typed confirmation of NewlyUsable and
	// the matching acknowledge entries (wide reach, or a protected path made immediate).
	ConfirmRequired bool
	// Flags raised by the delta, in enum order. shared_profile, grants_missing_path
	// and auto_activate depend on the intent, not on reach; callers add them.
	Flags []Flag
}

// Has reports whether f is raised.
func (a Assessment) Has(f Flag) bool { return slices.Contains(a.Flags, f) }

// Assess applies the §7.1/§7.2 rules to d. prot may be nil (nothing protected).
func Assess(d ReachDelta, prot *Protected) Assessment {
	a := Assessment{NewlyUsable: len(d.NewlyUsable)}
	a.Warn = a.NewlyUsable >= ReachWarnThreshold
	var flags []Flag
	protImm := false
	for _, r := range d.NewlyUsable {
		if r.Class == secretwrite.ClassOperator && r.Tier == secretwrite.TierImmediate && prot.Covers(r.Path) {
			protImm = true
		}
	}
	for _, t := range d.TierChanged {
		if t.Class == secretwrite.ClassOperator && t.Widened() && prot.Covers(t.Path) {
			protImm = true
		}
	}
	if protImm {
		flags = append(flags, FlagProtectedImmediate)
	}
	if a.NewlyUsable >= ReachConfirmThreshold {
		flags = append(flags, FlagWideReach)
	}
	a.Flags = flags
	a.ConfirmRequired = protImm || a.NewlyUsable >= ReachConfirmThreshold
	return a
}

// WideFolderGrant reports whether a new folder grant should warn on its own:
// the folder has at least ReachWarnThreshold direct children.
func WideFolderGrant(folder string, existing []string) bool {
	return len(DirectChildren(folder, existing)) >= ReachWarnThreshold
}

// DirectChildren returns the paths in existing that sit directly inside
// folder: one segment deep, exactly what a `folder/*` entry covers. Subfolder
// contents are not included.
func DirectChildren(folder string, existing []string) []string {
	folder = strings.Trim(folder, "/")
	var out []string
	for _, p := range existing {
		if folder != "" && path.Dir(p) == folder && path.Base(p) != "" {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

// Subfolders returns the distinct immediate subfolders of folder implied by
// existing (a path two or more segments below it): the ones a `folder/*` entry
// does not cover.
func Subfolders(folder string, existing []string) []string {
	folder = strings.Trim(folder, "/")
	set := map[string]bool{}
	for _, p := range existing {
		rest, ok := strings.CutPrefix(p, folder+"/")
		if !ok {
			continue
		}
		if seg, _, nested := strings.Cut(rest, "/"); nested {
			set[folder+"/"+seg] = true
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// MissingEntries returns the grant entries (literal paths or "folder/*") that
// match none of the existing secret paths: the grants_missing_path case. A
// grant ahead of an import is allowed; it is flagged, not refused.
func MissingEntries(entries, existing []string) []string {
	var out []string
	for _, e := range entries {
		g, err := CompileGlob("/" + e)
		if err != nil {
			continue
		}
		if !slices.ContainsFunc(existing, func(p string) bool { return g.Match("/" + p) }) {
			out = append(out, e)
		}
	}
	return out
}

// ---- protected paths (§7.1) ----

// ProtectedPathsKey is the key in the vault's `system` table holding the
// operator-maintained protected list: a JSON array of path entries, paths only,
// never values (so it needs no sealing and travels in a backup with the rest of
// `system`). It is deliberately not part of the policy document.
const ProtectedPathsKey = "protected_paths"

// MaxProtectedPaths bounds the stored list.
const MaxProtectedPaths = 500

// Protected is the set of paths whose grants default to "ask me each time":
// the union of every profile's approve_operator_paths (the T0 convention, so
// existing choices count with no setup) and the stored operator list.
type Protected struct {
	globs []*Glob
}

// ValidateProtectedEntry checks one stored-list entry: the same shape rules as
// operator_paths (at least two literal segments, an optional final "*", no
// "**"), and nothing under the reserved restricted/ project (which is
// un-grantable, not protected).
func ValidateProtectedEntry(e string) error {
	switch {
	case len(e) > 200:
		return errors.New("entry is too long (max 200 bytes)")
	case !explicitOperatorPath(e):
		return fmt.Errorf("entry %q must name its folder explicitly: at least two literal segments, an optional final \"*\", no \"**\"", e)
	case operatorPathRestricted(e):
		return fmt.Errorf("entry %q is under restricted/, which is never grantable and so cannot be protected", e)
	}
	for _, r := range e {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' || r == '/' || r == '*') {
			return fmt.Errorf("entry %q may only contain [A-Za-z0-9._-], \"/\" and a final \"*\"", e)
		}
	}
	if strings.Contains(e, "//") || strings.HasPrefix(e, "/") || strings.HasSuffix(e, "/") {
		return fmt.Errorf("entry %q has an empty segment", e)
	}
	return nil
}

// NormalizeProtectedPaths validates, de-duplicates and sorts a stored list.
func NormalizeProtectedPaths(entries []string) ([]string, error) {
	if len(entries) > MaxProtectedPaths {
		return nil, fmt.Errorf("too many protected entries (max %d)", MaxProtectedPaths)
	}
	set := map[string]bool{}
	for _, e := range entries {
		if err := ValidateProtectedEntry(e); err != nil {
			return nil, err
		}
		set[e] = true
	}
	out := make([]string, 0, len(set))
	for e := range set {
		out = append(out, e)
	}
	slices.Sort(out)
	return out, nil
}

// SystemKV is the slice of contract.Store the protected list needs.
type SystemKV interface {
	GetSystem(ctx context.Context, key string) ([]byte, error)
	PutSystem(ctx context.Context, key string, value []byte) error
}

// LoadProtectedPaths reads the stored list. A missing key is an empty list. A
// stored value that fails validation is an error (callers fail closed: treat
// it as "everything the policy marks ask is protected" and surface the fault).
func LoadProtectedPaths(ctx context.Context, kv SystemKV) ([]string, error) {
	raw, err := kv.GetSystem(ctx, ProtectedPathsKey)
	if errors.Is(err, contract.ErrNotFound) || (err == nil && len(raw) == 0) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var entries []string
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("protected_paths: stored value is not a JSON list of paths: %w", err)
	}
	return NormalizeProtectedPaths(entries)
}

// SaveProtectedPaths validates and stores the list, returning what was stored.
// Authorisation (step-up) and the policy.protected.update audit event belong to
// the caller (card C2); this is the storage rule.
func SaveProtectedPaths(ctx context.Context, kv SystemKV, entries []string) ([]string, error) {
	norm, err := NormalizeProtectedPaths(entries)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(norm)
	if err != nil {
		return nil, err
	}
	return norm, kv.PutSystem(ctx, ProtectedPathsKey, raw)
}

// NewProtected builds the protected set from the policy before and after a
// change, and the stored list. Both are required: a change that moves a path
// from approve_operator_paths to operator_paths only shows the path as
// approve-listed in before, and that is exactly the change the
// protected_immediate flag exists for. Pass the same policy twice when there is
// no change. Either may be the zero Policy.
// Entries that do not compile are skipped (the policy compiler and
// NormalizeProtectedPaths already reject them).
func NewProtected(before, after contract.Policy, stored []string) *Protected {
	p := &Protected{}
	add := func(e string) {
		if g, err := CompileGlob("/" + e); err == nil {
			p.globs = append(p.globs, g)
		}
	}
	for _, pol := range []contract.Policy{before, after} {
		// A set's approve entries protect their paths exactly as a profile's own do.
		pol = Expand(pol)
		for _, name := range slices.Sorted(mapKeys(pol.Profiles)) {
			for _, e := range pol.Profiles[name].Secrets.Use.ApproveOperatorPaths {
				add(e)
			}
		}
	}
	for _, e := range stored {
		add(e)
	}
	return p
}

func mapKeys[V any](m map[string]V) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// Covers reports whether secretPath is protected. Safe on a nil *Protected.
func (p *Protected) Covers(secretPath string) bool {
	if p == nil {
		return false
	}
	return globsMatch(p.globs, secretPath)
}

// CoversEntry reports whether a grant entry (a literal path or "folder/*")
// would reach a protected path: a protected path among existing that the entry
// matches, or, when nothing matches yet, the entry being itself covered or
// naming the same pattern as a protected entry (granting ahead of an import
// into a protected folder is still protected).
func (p *Protected) CoversEntry(entry string, existing []string) bool {
	if p == nil {
		return false
	}
	g, err := CompileGlob("/" + entry)
	if err != nil {
		return false
	}
	if slices.ContainsFunc(existing, func(s string) bool { return g.Match("/"+s) && p.Covers(s) }) {
		return true
	}
	if p.Covers(entry) {
		return true
	}
	// "folder/*" is protected when a protected entry names the same folder.
	return slices.ContainsFunc(p.globs, func(pg *Glob) bool { return pg.String() == "/"+entry })
}

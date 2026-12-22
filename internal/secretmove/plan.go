// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package secretmove plans a bulk secret move/rename (docs/design/secret-move.md).
// It is pure: no store, no keys, no values. Plan validates a batch of
// old -> new path pairs and computes the policy rewrite that goes with it; the
// API layer applies both in one transaction.
//
// The central rule is "never changes who can read a secret". The rewrite of the
// grant lists is best effort (rewrite.go); verify.go then proves the result by
// re-deriving, for every profile, what it can obtain from the old and from the
// new document (policy.Reach, the same resolution `tailvault run --secret`
// uses) and refuses the batch on any difference.
package secretmove

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// MaxMoves bounds one batch (one passkey, one transaction, one audit event).
const MaxMoves = 1000

// Grace period bounds. DefaultGrace is how long an old path keeps working.
const (
	DefaultGrace = 7 * 24 * time.Hour
	MaxGrace     = 90 * 24 * time.Hour
)

// Problem codes (closed set; the console and CLI show a fixed sentence for each).
const (
	CodeInvalidPath   = "invalid_path"   // not a valid secret path
	CodeSamePath      = "same_path"      // old == new
	CodeDuplicate     = "duplicate"      // path used twice in the batch
	CodeNotFound      = "not_found"      // no secret at the old path
	CodeExists        = "exists"         // a secret already holds the new path
	CodeAliasConflict = "alias_conflict" // the new path is a live grace alias of another secret
	CodeRestricted    = "restricted"     // would cross the restricted/ boundary
	CodeAgentOrigin   = "agent_origin"   // agent-written secrets are not moved
	CodePending       = "pending_version"
	CodeAccessChange  = "access_change" // the rewrite would change who can obtain a secret
	CodePolicyInvalid = "policy_invalid"
)

// Move is one requested rename.
type Move struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Problem is one reason a batch cannot be applied. From/To locate it (either may
// be empty for a batch-wide problem). Paths only; never a value.
type Problem struct {
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// Item is one planned move.
type Item struct {
	SecretID string              `json:"secret_id"`
	From     string              `json:"from"`
	To       string              `json:"to"`
	Kind     contract.SecretKind `json:"kind"`
	Versions int                 `json:"versions"`
	// Resealed is how many versions are re-sealed because their AAD binds the
	// path (SecretAADv2); legacy v1 versions do not bind it and stay as they are.
	Resealed int `json:"resealed"`
}

// Input is everything Plan reads.
type Input struct {
	Moves     []Move
	Secrets   []contract.Secret
	Versions  map[string][]contract.SecretVersion // by secret id
	Aliases   []contract.SecretAlias
	Policy    contract.Policy // the stored document as parsed (secret sets not expanded)
	Protected []string        // stored protected_paths list
	Services  []contract.ServiceRecord
	Now       time.Time
}

// Plan is the validated batch and everything that changes with it.
type Plan struct {
	Items    []Item    `json:"moves"`
	Problems []Problem `json:"problems"`
	// Policy is the rewritten document, Protected the rewritten protected list and
	// Services the stored service records whose secret reference changes. Edits is
	// the same rewrite at entry granularity, for the preview.
	Policy    contract.Policy          `json:"-"`
	Protected []string                 `json:"-"`
	Services  []contract.ServiceRecord `json:"-"`
	Edits     []Edit                   `json:"policy_edits"`
	// DropAliases are old paths of live aliases that the batch makes real paths
	// again (a secret moved back); they are deleted in the same transaction.
	DropAliases []string `json:"-"`
	// Profiles are the profiles whose grants the verification covered.
	Profiles []string `json:"-"`
}

// OK reports whether the batch can be applied.
func (p *Plan) OK() bool { return len(p.Problems) == 0 }

func restricted(p string) bool { return strings.Split(p, "/")[0] == "restricted" }

// Build validates in.Moves and, when they are sound, computes the policy rewrite
// and proves it changes no one's access. It never returns an error: every
// refusal is a Problem, and a batch with any problem changes nothing.
func Build(in Input) *Plan { return plan(in) }

func plan(in Input) *Plan {
	pl := &Plan{Items: []Item{}, Problems: []Problem{}, Edits: []Edit{}}
	if len(in.Moves) == 0 {
		pl.Problems = append(pl.Problems, Problem{Code: CodeInvalidPath, Detail: "no moves given"})
		return pl
	}
	if len(in.Moves) > MaxMoves {
		pl.Problems = append(pl.Problems, Problem{Code: CodeInvalidPath, Detail: "too many moves in one batch (max " + itoa(MaxMoves) + "); split the batch"})
		return pl
	}
	byPath := make(map[string]contract.Secret, len(in.Secrets))
	byID := make(map[string]contract.Secret, len(in.Secrets))
	for _, s := range in.Secrets {
		byPath[s.Path] = s
		byID[s.ID] = s
	}
	liveAlias := map[string]contract.SecretAlias{}
	for _, a := range in.Aliases {
		if a.Live(in.Now) {
			liveAlias[a.OldPath] = a
		}
	}
	bad := func(m Move, code, detail string) {
		pl.Problems = append(pl.Problems, Problem{From: m.From, To: m.To, Code: code, Detail: detail})
	}
	froms, tos := map[string]bool{}, map[string]bool{}
	renames := map[string]string{} // old path -> new path
	before, after := map[string]string{}, map[string]string{}
	for _, s := range in.Secrets {
		before[s.ID], after[s.ID] = s.Path, s.Path
	}
	for _, m := range in.Moves {
		ok := true
		if !secretwrite.ValidPath(m.From) {
			bad(m, CodeInvalidPath, "the old path is not a valid secret path")
			ok = false
		}
		if !secretwrite.ValidPath(m.To) {
			bad(m, CodeInvalidPath, "the new path must be slash-separated segments of [A-Za-z0-9._-], no empty or dot segments")
			ok = false
		}
		if !ok {
			continue
		}
		if m.From == m.To {
			bad(m, CodeSamePath, "the old and the new path are the same")
			continue
		}
		if froms[m.From] || tos[m.To] {
			bad(m, CodeDuplicate, "a path appears twice in the batch")
			continue
		}
		froms[m.From], tos[m.To] = true, true
		sec, found := byPath[m.From]
		if !found {
			bad(m, CodeNotFound, "no secret at the old path")
			continue
		}
		if restricted(m.From) != restricted(m.To) {
			bad(m, CodeRestricted, "a move never leaves or enters restricted/; that is a sensitivity change, not a rename")
			continue
		}
		if sec.Origin == contract.OriginAgent {
			bad(m, CodeAgentOrigin, "agent-written secrets are not moved: their path is their writer's namespace")
			continue
		}
		if _, taken := byPath[m.To]; taken {
			bad(m, CodeExists, "a secret already exists at the new path (chains and swaps inside one batch are refused; move in two batches)")
			continue
		}
		if a, isAlias := liveAlias[m.To]; isAlias && a.SecretID != sec.ID {
			bad(m, CodeAliasConflict, "the new path is the grace alias of another moved secret; wait for it to expire")
			continue
		}
		vs := in.Versions[sec.ID]
		pending := false
		resealed := 0
		for _, v := range vs {
			if v.Status == contract.VersionPending {
				pending = true
			}
			if v.AADVersion >= contract.SecretAADVersion2 {
				resealed++
			}
		}
		if pending {
			bad(m, CodePending, "the secret has a version waiting for activation; decide it first")
			continue
		}
		if a, isAlias := liveAlias[m.To]; isAlias && a.SecretID == sec.ID {
			pl.DropAliases = append(pl.DropAliases, m.To) // moving back onto its own old path
		}
		pl.Items = append(pl.Items, Item{SecretID: sec.ID, From: m.From, To: m.To, Kind: sec.Kind, Versions: len(vs), Resealed: resealed})
		renames[m.From] = m.To
		after[sec.ID] = m.To
	}
	if len(pl.Problems) > 0 {
		return pl
	}
	slices.SortFunc(pl.Items, func(a, b Item) int { return strings.Compare(a.From, b.From) })

	rw := newRewriter(before, after)
	pl.Policy, pl.Edits = rw.rewritePolicy(in.Policy, renames)
	if pl.Edits == nil {
		pl.Edits = []Edit{}
	}
	var pe []Edit
	pl.Protected, pe = rw.protectedList("protected_paths", in.Protected)
	if len(pl.Protected) > 0 {
		norm, err := policy.NormalizeProtectedPaths(pl.Protected)
		if err != nil {
			pl.Problems = append(pl.Problems, Problem{Code: CodePolicyInvalid, Detail: "the rewritten protected-paths list is invalid: " + err.Error()})
			return pl
		}
		pl.Protected = norm
	}
	pl.Edits = append(pl.Edits, pe...)
	for _, rec := range in.Services {
		if np, ok := renames[rec.Spec.Secret]; ok && rec.Spec.Secret != "" {
			pl.Edits = append(pl.Edits, Edit{Where: "stored service " + rec.Name + ".secret", Old: rec.Spec.Secret, New: []string{np}})
			rec.Spec.Secret = np
			pl.Services = append(pl.Services, rec)
		}
	}
	verify(in, pl, before, after, byID)
	return pl
}

// Digest identifies a plan: the moves, the grace period, the policy it was
// computed against and the resulting document. The preview returns it and the
// apply must present it, so what is applied is what was shown.
func Digest(pl *Plan, basePolicySHA string, grace time.Duration, newPolicyYAML []byte) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	type mv struct{ ID, From, To string }
	type d struct {
		Moves  []mv
		Base   string
		Grace  int64
		Policy string
		Prot   []string
	}
	// Version counts are left out on purpose: a rotation between preview and
	// apply must not invalidate the preview (Apply re-reads every version).
	moves := make([]mv, len(pl.Items))
	for i, it := range pl.Items {
		moves[i] = mv{it.SecretID, it.From, it.To}
	}
	sum := sha256.Sum256(newPolicyYAML)
	_ = enc.Encode(d{Moves: moves, Base: basePolicySHA, Grace: int64(grace), Policy: hex.EncodeToString(sum[:]), Prot: pl.Protected})
	return hex.EncodeToString(h.Sum(nil))
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

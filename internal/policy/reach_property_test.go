// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
)

// The property: for generated policies, callers and secret metadata, what
// policy.Reach reports equals what the REAL secret-env handler
// (secretwrite.Service.Env, against the fake store, keyring and approvals) does:
// released, parked behind an approval, or not found. It is deliberately not
// compared with DecideSecret alone, which is wrong for ssh_ca/db_admin kinds,
// agent-written secrets from another profile's writer, operator-rotated
// versions, v1 versions and callers without the profile's tag.

type outcome string

const (
	oReleased outcome = "released"
	oPending  outcome = "pending_approval"
	oNone     outcome = "not_found"
)

var (
	entryPool = []string{
		"shared/prod/dns/*", "shared/prod/dns/TOKEN", "shared/prod/mail/*", "shared/prod/mail/SMTP",
		"shared/prod/db/ADMIN", "shared/prod/ca/KEY", "agents/a/keys/*",
	}
	usePathPool = []string{"agents/a/**", "agents/b/**", "agents/a/keys/*", "shared/prod/dns/*"}
	secretPool  = []string{
		"shared/prod/dns/TOKEN", "shared/prod/dns/OTHER", "shared/prod/dns/sub/DEEP", "shared/prod/mail/SMTP",
		"shared/prod/mail/POP", "shared/prod/db/ADMIN", "shared/prod/ca/KEY", "agents/a/keys/K1", "agents/a/misc/M1",
		"agents/b/keys/K2", "shared/prod/x/TOKEN",
	}
	kinds = []contract.SecretKind{contract.SecretAPIKey, contract.SecretAPIKey, contract.SecretGeneric, contract.SecretSSHCA, contract.SecretDBAdmin, contract.SecretPassword}
)

func pick[T any](r *rand.Rand, in []T, n int) []T {
	var out []T
	for _, i := range r.Perm(len(in))[:min(n, len(in))] {
		out = append(out, in[i])
	}
	return out
}

func genPolicy(r *rand.Rand) contract.Policy {
	p := contract.Policy{Version: 1, Profiles: map[string]contract.ProfileSpec{}}
	for _, name := range []string{"alpha", "beta"} {
		other := "beta"
		if name == "beta" {
			other = "alpha"
		}
		use := contract.SecretUse{
			Paths:                pick(r, usePathPool, r.IntN(3)),
			OperatorPaths:        pick(r, entryPool, r.IntN(5)),
			ApproveOperatorPaths: pick(r, entryPool, r.IntN(4)),
		}
		if r.IntN(2) == 0 {
			use.FromProfiles = []string{other}
		}
		p.Profiles[name] = contract.ProfileSpec{
			Name: name, Tailnet: contract.TailnetMatch{Tags: []string{"tag:agent-" + name}},
			Secrets: contract.SecretRules{Use: use},
		}
	}
	return p
}

type genSecret struct {
	sec contract.Secret
	ver contract.SecretVersion
}

func genSecrets(r *rand.Rand, ring *crypto.Keyring) []genSecret {
	var out []genSecret
	for i, path := range pick(r, secretPool, 5+r.IntN(len(secretPool)-4)) {
		sec := contract.Secret{ID: fmt.Sprintf("sec_%d", i), Path: path, Kind: kinds[r.IntN(len(kinds))], CreatedAt: fakes.FixedEpoch, CurrentVersion: 1}
		switch r.IntN(4) {
		case 0:
			sec.Origin, sec.CreatedBy = contract.OriginAgent, "agt_w"
		case 1:
			sec.Origin, sec.CreatedBy = contract.OriginImport, "opr_1"
		default:
			sec.Origin, sec.CreatedBy = contract.OriginOperator, "opr_1"
		}
		if r.IntN(8) == 0 {
			sec.CurrentVersion = 0 // pending activation: no usable version
		}
		ver := contract.SecretVersion{SecretID: sec.ID, Version: 1, CreatedBy: "opr_1", CreatedAt: fakes.FixedEpoch, Status: contract.VersionActive}
		if sec.CurrentVersion == 0 {
			ver.Status = contract.VersionPending
		}
		// The writer of the current version: usually consistent with the origin,
		// but the interesting cases are the inconsistent ones (operator-rotated
		// agent secret, v1 row, writer profile of the other profile or empty).
		switch r.IntN(6) {
		case 0, 1:
			ver.CreatedBy, ver.WriterProfile, ver.AADVersion = "agt_w", "alpha", contract.SecretAADVersion2
		case 2:
			ver.CreatedBy, ver.WriterProfile, ver.AADVersion = "agt_w", "beta", contract.SecretAADVersion2
		case 3:
			ver.CreatedBy, ver.AADVersion = "opr_1", 0 // operator rotated / v1
		case 4:
			ver.CreatedBy, ver.WriterProfile, ver.AADVersion = "agt_w", "", contract.SecretAADVersion2
		default:
			ver.CreatedBy, ver.WriterProfile, ver.AADVersion = "agt_w", "alpha", 0 // v1 legacy
		}
		env, err := ring.Seal(contract.VersionAAD(sec, ver), []byte("example-secret-value"))
		if err != nil {
			panic(err)
		}
		ver.Envelope = env
		out = append(out, genSecret{sec, ver})
	}
	return out
}

func genCallers(r *rand.Rand) []contract.Caller {
	var out []contract.Caller
	for _, prof := range []string{"alpha", "beta", "ghost"} {
		out = append(out,
			contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_" + prof, Profile: prof, Tags: []string{"tag:agent-" + prof}},
			contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_" + prof, Profile: prof}, // missing tag
			contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_" + prof, Profile: prof, EnrollmentOrigin: true},
			contract.Caller{Kind: contract.CallerOperator, Profile: prof, Tags: []string{"tag:agent-" + prof}},
			contract.Caller{Kind: contract.CallerAgent, Profile: prof, Tags: []string{"tag:agent-" + prof}}, // empty AgentID
		)
	}
	return out
}

func envOutcome(t *testing.T, svc *secretwrite.Service, c contract.Caller, path string) outcome {
	t.Helper()
	_, err := svc.Env(context.Background(), c, contract.SecretEnvRequest{
		Items: []contract.SecretEnvItem{{Path: path, Env: "EXAMPLE"}}, Reason: "property test",
	})
	if err == nil {
		return oReleased
	}
	switch p := contract.AsProblem(err); p.Code {
	case contract.CodePendingApproval:
		return oPending
	case contract.CodeNotFound, contract.CodeNotGranted, contract.CodePathNotAllowed:
		return oNone
	default:
		t.Fatalf("Env(%s): unexpected error code %q", path, p.Code)
		return ""
	}
}

func reachOutcome(rs []policy.Reachable, path string) (outcome, policy.Reachable) {
	for _, r := range rs {
		if r.Path == path {
			if r.Tier == secretwrite.TierAsk {
				return oPending, r
			}
			return oReleased, r
		}
	}
	return oNone, policy.Reachable{}
}

func TestReachEqualsSecretEnv(t *testing.T) {
	ctx := context.Background()
	ring := crypto.NewKeyring()
	mk, _ := crypto.GenerateMK()
	if err := ring.Unlock(mk); err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewPCG(7, 11))
	seen := map[string]int{}
	cases := 0
	for iter := 0; iter < 120; iter++ {
		pol := genPolicy(r)
		comp, errs := policy.Compile(pol)
		if len(errs) > 0 {
			t.Fatalf("generated policy does not compile: %v", errs)
		}
		st := fakes.NewStore()
		secrets := genSecrets(r, ring)
		var metas []secretwrite.SecretMeta
		for _, gs := range secrets {
			if err := st.CreateSecret(ctx, gs.sec, gs.ver); err != nil {
				t.Fatal(err)
			}
			metas = append(metas, secretwrite.MetaOf(gs.sec, gs.ver))
		}
		svc, err := secretwrite.New(secretwrite.Config{Store: st, Keyring: ring, Deriver: ring, Policy: comp,
			Approvals: &fakes.Approvals{}, Audit: &fakes.AuditLog{}, Clock: fakes.NewClock(fakes.FixedEpoch)})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range genCallers(r) {
			reach := policy.Reach(comp, c, metas)
			for _, m := range metas {
				want := envOutcome(t, svc, c, m.Path)
				got, rr := reachOutcome(reach, m.Path)
				if got != want {
					t.Fatalf("iter %d caller %s(tags=%v enrolled=%v) secret %s origin=%s kind=%s usable=%v writer=%+v:\n Reach=%s Env=%s\n policy=%+v",
						iter, c.Profile, c.Tags, c.EnrollmentOrigin, m.Path, m.Origin, m.Kind, m.Usable, m.Writer, got, want, pol.Profiles[c.Profile].Secrets.Use)
				}
				// The pure resolution must agree with itself through both entry points.
				rel := secretwrite.ResolveUse(comp, c, m)
				if rel.Usable() != (got != oNone) {
					t.Fatalf("ResolveUse and Reach disagree for %s", m.Path)
				}
				cases++
				key := string(want) + "/" + string(rel.Class) + "/" + string(rel.Reason)
				seen[key]++
				if got != oNone && rr.Via == "" {
					t.Fatalf("usable secret %s has no Via", m.Path)
				}
			}
		}
	}
	// The generator must actually reach every interesting branch, or the
	// property is vacuous.
	for _, k := range []string{
		"released/operator/", "pending_approval/operator/", "released/agent_written/",
		"not_found//" + string(secretwrite.ReasonNoGrant),
		"not_found//" + string(secretwrite.ReasonNotUsable),
		"not_found//" + string(secretwrite.ReasonLeaseKind),
		"not_found//" + string(secretwrite.ReasonVersionNotAllowed),
		"not_found//" + string(secretwrite.ReasonWrongClass),
	} {
		if seen[k] == 0 {
			t.Errorf("generator never produced %q (seen: %v)", k, seen)
		}
	}
	t.Logf("%d (caller, secret) cases compared", cases)
}

// ReachDiff over generated policy pairs equals the difference of the real Env
// outcomes: it is Reach(before) vs Reach(after), so it inherits the property,
// but this pins the delta bookkeeping (new, gone, tier changed).
func TestReachDiffMatchesEnvOutcomes(t *testing.T) {
	ctx := context.Background()
	ring := crypto.NewKeyring()
	mk, _ := crypto.GenerateMK()
	if err := ring.Unlock(mk); err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewPCG(3, 5))
	for iter := 0; iter < 60; iter++ {
		pa, pb := genPolicy(r), genPolicy(r)
		ca, ea := policy.Compile(pa)
		cb, eb := policy.Compile(pb)
		if len(ea)+len(eb) > 0 {
			t.Fatal(ea, eb)
		}
		st := fakes.NewStore()
		var metas []secretwrite.SecretMeta
		for _, gs := range genSecrets(r, ring) {
			if err := st.CreateSecret(ctx, gs.sec, gs.ver); err != nil {
				t.Fatal(err)
			}
			metas = append(metas, secretwrite.MetaOf(gs.sec, gs.ver))
		}
		mk := func(c *policy.Compiled) *secretwrite.Service {
			s, err := secretwrite.New(secretwrite.Config{Store: st, Keyring: ring, Deriver: ring, Policy: c,
				Approvals: &fakes.Approvals{}, Audit: &fakes.AuditLog{}, Clock: fakes.NewClock(fakes.FixedEpoch)})
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		sa, sb := mk(ca), mk(cb)
		for _, c := range genCallers(r) {
			d := policy.ReachDiff(ca, cb, c, metas)
			newly, gone, changed := map[string]bool{}, map[string]bool{}, map[string]bool{}
			for _, x := range d.NewlyUsable {
				newly[x.Path] = true
			}
			for _, x := range d.NoLongerUsable {
				gone[x.Path] = true
			}
			for _, x := range d.TierChanged {
				changed[x.Path] = true
			}
			for _, m := range metas {
				before, after := envOutcome(t, sa, c, m.Path), envOutcome(t, sb, c, m.Path)
				wantNew := before == oNone && after != oNone
				wantGone := before != oNone && after == oNone
				wantChanged := before != oNone && after != oNone && before != after
				if newly[m.Path] != wantNew || gone[m.Path] != wantGone || changed[m.Path] != wantChanged {
					t.Fatalf("iter %d %s: before=%s after=%s delta new=%v gone=%v changed=%v", iter, m.Path, before, after, newly[m.Path], gone[m.Path], changed[m.Path])
				}
			}
			if !policy.ReachDiff(ca, ca, c, metas).Empty() {
				t.Fatal("ReachDiff(p, p) must be empty")
			}
		}
	}
}

func TestReachSortedAndDeterministic(t *testing.T) {
	pol := contract.Policy{Version: 1, Profiles: map[string]contract.ProfileSpec{"alpha": {
		Tailnet: contract.TailnetMatch{Tags: []string{"tag:agent-alpha"}},
		Secrets: contract.SecretRules{Use: contract.SecretUse{OperatorPaths: []string{"shared/prod/dns/*"}}},
	}}}
	comp, errs := policy.Compile(pol)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	c := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1", Profile: "alpha", Tags: []string{"tag:agent-alpha"}}
	var metas []secretwrite.SecretMeta
	for _, p := range []string{"shared/prod/dns/Z", "shared/prod/dns/A", "shared/prod/dns/M"} {
		metas = append(metas, secretwrite.SecretMeta{Path: p, Origin: contract.OriginOperator, Kind: contract.SecretAPIKey, Usable: true})
	}
	got := policy.Reach(comp, c, metas)
	paths := make([]string, len(got))
	for i, g := range got {
		paths[i] = g.Path
		if g.Via != "shared/prod/dns/*" || g.Tier != secretwrite.TierImmediate || g.Class != secretwrite.ClassOperator {
			t.Fatalf("bad row %+v", g)
		}
	}
	if !slices.IsSorted(paths) || len(paths) != 3 {
		t.Fatalf("paths %v", paths)
	}
}

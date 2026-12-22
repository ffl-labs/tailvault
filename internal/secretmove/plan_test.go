// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package secretmove_test

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretmove"
)

var t0 = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

type fixture struct {
	secs []contract.Secret
	vers map[string][]contract.SecretVersion
}

func newFixture(paths ...string) *fixture {
	f := &fixture{vers: map[string][]contract.SecretVersion{}}
	for i, p := range paths {
		id := fmt.Sprintf("sec_%03d", i)
		f.secs = append(f.secs, contract.Secret{ID: id, Path: p, Kind: contract.SecretAPIKey, Origin: contract.OriginOperator, CurrentVersion: 1, CreatedAt: t0})
		f.vers[id] = []contract.SecretVersion{{SecretID: id, Version: 1, Status: contract.VersionActive, AADVersion: contract.SecretAADVersion2, CreatedAt: t0}}
	}
	return f
}

func (f *fixture) id(path string) string {
	for _, s := range f.secs {
		if s.Path == path {
			return s.ID
		}
	}
	panic("no fixture secret " + path)
}

func mustPolicy(t *testing.T, doc string) contract.Policy {
	t.Helper()
	c, errs := policy.CompileDoc([]byte(doc))
	if len(errs) > 0 {
		t.Fatalf("fixture policy: %v", errs)
	}
	return c.Source()
}

func mvs(pairs ...string) []secretmove.Move {
	var out []secretmove.Move
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, secretmove.Move{From: pairs[i], To: pairs[i+1]})
	}
	return out
}

func (f *fixture) input(pol contract.Policy, moves []secretmove.Move) secretmove.Input {
	return secretmove.Input{Moves: moves, Secrets: f.secs, Versions: f.vers, Policy: pol, Now: t0}
}

func codes(pl *secretmove.Plan) []string {
	var out []string
	for _, p := range pl.Problems {
		out = append(out, p.Code)
	}
	slices.Sort(out)
	return out
}

const basePolicy = `
version: 1
profiles:
  hermes:
    tailnet: { tags: [tag:agent-test] }
    enrollment: approve
    services: {}
    secrets:
      use:
        operator_paths: [shared/prod/dns/*, shared/prod/mail/SMTP_PASS, tools/prod/apis/EXAMPLE_API_KEY]
        approve_operator_paths: [shared/prod/db/*]
  other:
    tailnet: { tags: [tag:agent-other] }
    enrollment: approve
    services: {}
    secrets:
      use:
        operator_paths: [shared/prod/mail/*]
`

func TestWholeFolderMoveRewritesWildcardAndKeepsTier(t *testing.T) {
	f := newFixture("shared/prod/dns/A", "shared/prod/dns/B", "shared/prod/db/URL", "shared/prod/mail/SMTP_PASS", "shared/prod/mail/SMTP_USER")
	pol := mustPolicy(t, basePolicy)
	pl := secretmove.Build(f.input(pol, mvs(
		"shared/prod/dns/A", "shared/dns/A", "shared/prod/dns/B", "shared/dns/B",
		"shared/prod/db/URL", "shared/db/URL")))
	if !pl.OK() {
		t.Fatalf("problems: %+v", pl.Problems)
	}
	h := pl.Policy.Profiles["hermes"].Secrets.Use
	if got := strings.Join(h.OperatorPaths, ","); got != "shared/dns/*,shared/prod/mail/SMTP_PASS,tools/prod/apis/EXAMPLE_API_KEY" {
		t.Fatalf("operator_paths = %s", got)
	}
	if got := strings.Join(h.ApproveOperatorPaths, ","); got != "shared/db/*" {
		t.Fatalf("approve_operator_paths = %s (the tier must survive)", got)
	}
	if got := pl.Policy.Profiles["other"].Secrets.Use.OperatorPaths; !slices.Equal(got, []string{"shared/prod/mail/*"}) {
		t.Fatalf("an unrelated profile changed: %v", got)
	}
	if !slices.Equal(pl.Profiles, []string{"hermes", "other"}) {
		t.Fatalf("verified profiles = %v", pl.Profiles)
	}
}

func TestPartialFolderMoveSplitsTheGrant(t *testing.T) {
	// shared/prod/dns/* is granted; only A moves, to a folder that already holds an
	// ungranted secret, so the moved one is granted by its literal path, not by a
	// wildcard that would also hand out the neighbour.
	f := newFixture("shared/prod/dns/A", "shared/prod/dns/B", "shared/new/NEIGHBOUR")
	pol := mustPolicy(t, basePolicy)
	pl := secretmove.Build(f.input(pol, mvs("shared/prod/dns/A", "shared/new/A")))
	if !pl.OK() {
		t.Fatalf("problems: %+v", pl.Problems)
	}
	got := pl.Policy.Profiles["hermes"].Secrets.Use.OperatorPaths
	want := []string{"shared/prod/dns/*", "shared/new/A", "shared/prod/mail/SMTP_PASS", "tools/prod/apis/EXAMPLE_API_KEY"}
	if !slices.Equal(got, want) {
		t.Fatalf("operator_paths = %v, want %v", got, want)
	}
}

func TestMoveIntoAGrantedFolderIsRefusedNotWidened(t *testing.T) {
	// hermes holds shared/prod/dns/*; moving the ungranted shared/prod/mail/SMTP_USER
	// into that folder would hand it out. The batch is refused, nothing is planned.
	f := newFixture("shared/prod/dns/A", "shared/prod/mail/SMTP_USER")
	pol := mustPolicy(t, basePolicy)
	pl := secretmove.Build(f.input(pol, mvs("shared/prod/mail/SMTP_USER", "shared/prod/dns/SMTP_USER")))
	if pl.OK() {
		t.Fatal("a move that widens a grant was accepted")
	}
	found := false
	for _, p := range pl.Problems {
		if p.Code == secretmove.CodeAccessChange && strings.Contains(p.Detail, "hermes") && strings.Contains(p.Detail, "gain") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no access_change problem naming the profile: %+v", pl.Problems)
	}
}

func TestProblems(t *testing.T) {
	f := newFixture("a/b/one", "a/b/two", "restricted/x/y/R", "agents/hermes/mine", "a/c/pend")
	f.secs[3].Origin = contract.OriginAgent
	f.vers[f.id("a/c/pend")] = append(f.vers[f.id("a/c/pend")], contract.SecretVersion{Version: 2, Status: contract.VersionPending})
	f.secs = append(f.secs, contract.Secret{ID: "sec_alias_owner", Path: "z/z/z", Kind: contract.SecretAPIKey, CurrentVersion: 1})
	pol := mustPolicy(t, basePolicy)
	aliases := []contract.SecretAlias{{OldPath: "q/old/path", SecretID: "sec_alias_owner", ExpiresAt: t0.Add(time.Hour)},
		{OldPath: "q/expired/path", SecretID: "sec_alias_owner", ExpiresAt: t0.Add(-time.Hour)}}
	cases := []struct {
		name  string
		moves []secretmove.Move
		want  []string
	}{
		{"missing", mvs("no/such/path", "n/e/w"), []string{"not_found"}},
		{"exists", mvs("a/b/one", "a/b/two"), []string{"exists"}},
		{"duplicate target", mvs("a/b/one", "n/e/w", "a/b/two", "n/e/w"), []string{"duplicate"}},
		{"duplicate source", mvs("a/b/one", "n/e/w", "a/b/one", "n/e/x"), []string{"duplicate"}},
		{"same path", mvs("a/b/one", "a/b/one"), []string{"same_path"}},
		{"into restricted", mvs("a/b/one", "restricted/a/b/one"), []string{"restricted"}},
		{"out of restricted", mvs("restricted/x/y/R", "shared/x/R"), []string{"restricted"}},
		{"agent written", mvs("agents/hermes/mine", "shared/h/mine"), []string{"agent_origin"}},
		{"pending version", mvs("a/c/pend", "a/c/moved"), []string{"pending_version"}},
		{"chain in one batch", mvs("a/b/one", "a/b/two", "a/b/two", "a/b/three"), []string{"exists"}},
		{"onto a live alias of another secret", mvs("a/b/one", "q/old/path"), []string{"alias_conflict"}},
		{"bad path", mvs("a/b/one", "n//w"), []string{"invalid_path"}},
		{"empty", nil, []string{"invalid_path"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := f.input(pol, c.moves)
			in.Aliases = aliases
			pl := secretmove.Build(in)
			if pl.OK() || !slices.Equal(codes(pl), c.want) {
				t.Fatalf("codes = %v (ok=%v), want %v: %+v", codes(pl), pl.OK(), c.want, pl.Problems)
			}
			if len(pl.Policy.Profiles) != 0 {
				t.Fatal("a refused batch must not carry a rewritten policy")
			}
		})
	}
	// restricted -> restricted is fine, and an EXPIRED alias does not block its path.
	in := f.input(pol, mvs("restricted/x/y/R", "restricted/new/folder/R", "a/b/one", "q/expired/path"))
	in.Aliases = aliases
	if pl := secretmove.Build(in); !pl.OK() {
		t.Fatalf("restricted -> restricted / expired alias target refused: %+v", pl.Problems)
	}
}

func TestMovingBackOntoItsOwnAliasDropsTheAlias(t *testing.T) {
	f := newFixture("n/e/w")
	in := f.input(mustPolicy(t, basePolicy), mvs("n/e/w", "o/l/d"))
	in.Aliases = []contract.SecretAlias{{OldPath: "o/l/d", SecretID: f.id("n/e/w"), ExpiresAt: t0.Add(time.Hour)}}
	pl := secretmove.Build(in)
	if !pl.OK() || !slices.Equal(pl.DropAliases, []string{"o/l/d"}) {
		t.Fatalf("ok=%v drop=%v problems=%+v", pl.OK(), pl.DropAliases, pl.Problems)
	}
}

func TestServiceLeaseSetProtectedAndStoredReferences(t *testing.T) {
	f := newFixture("db/admin", "github/pat", "shared/prod/dns/A", "shared/prod/dns/B")
	pol := mustPolicy(t, `
version: 1
secret_sets:
  dns:
    operator_paths: [shared/prod/dns/*]
profiles:
  p1:
    tailnet: { tags: [tag:agent-test] }
    enrollment: approve
    services: {}
    leases:
      pg: { mode: dynamic, secret: db/admin, role: ro, ttl: 30m }
    secrets:
      use: { sets: [dns] }
services:
  github:
    upstream: https://api.github.com
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: github/pat
`)
	in := f.input(pol, mvs("db/admin", "shared/db/admin", "github/pat", "shared/github/pat", "shared/prod/dns/A", "shared/dns/A", "shared/prod/dns/B", "shared/dns/B"))
	in.Protected = []string{"shared/prod/dns/*"}
	in.Services = []contract.ServiceRecord{{ID: "svc_1", Name: "stored", Spec: contract.ServiceSpec{Secret: "github/pat"}}}
	pl := secretmove.Build(in)
	if !pl.OK() {
		t.Fatalf("problems: %+v", pl.Problems)
	}
	if got := pl.Policy.Profiles["p1"].Leases["pg"].Secret; got != "shared/db/admin" {
		t.Fatalf("lease secret = %q", got)
	}
	if got := pl.Policy.Services["github"].Secret; got != "shared/github/pat" {
		t.Fatalf("service secret = %q", got)
	}
	if got := pl.Policy.SecretSets["dns"].OperatorPaths; !slices.Equal(got, []string{"shared/dns/*"}) {
		t.Fatalf("set = %v", got)
	}
	if !slices.Equal(pl.Protected, []string{"shared/dns/*", "shared/prod/dns/*"}) { // the emptied guard stays
		t.Fatalf("protected = %v", pl.Protected)
	}
	if len(pl.Services) != 1 || pl.Services[0].Spec.Secret != "shared/github/pat" {
		t.Fatalf("stored services = %+v", pl.Services)
	}
}

func TestDanglingReferenceThatWouldStartResolvingIsRefused(t *testing.T) {
	// A service points at a path with no secret yet; moving some other secret there
	// would silently hand that service a credential it never had.
	f := newFixture("a/b/c")
	pol := mustPolicy(t, `
version: 1
profiles: {}
services:
  svc:
    upstream: https://example.com
    inject: { header: X-Key, format: "{{secret}}" }
    secret: not/yet/there
`)
	pl := secretmove.Build(f.input(pol, mvs("a/b/c", "not/yet/there")))
	if pl.OK() || !slices.Equal(codes(pl), []string{"access_change"}) {
		t.Fatalf("ok=%v problems=%+v", pl.OK(), pl.Problems)
	}
}

func TestDigestIsStableAndSensitive(t *testing.T) {
	f := newFixture("a/b/one", "a/b/two")
	pol := mustPolicy(t, basePolicy)
	a := secretmove.Build(f.input(pol, mvs("a/b/one", "n/e/w")))
	b := secretmove.Build(f.input(pol, mvs("a/b/one", "n/e/w")))
	c := secretmove.Build(f.input(pol, mvs("a/b/one", "n/e/x")))
	da, db, dc := secretmove.Digest(a, "base", time.Hour, []byte("doc")), secretmove.Digest(b, "base", time.Hour, []byte("doc")), secretmove.Digest(c, "base", time.Hour, []byte("doc"))
	if da != db || da == dc {
		t.Fatalf("digest not deterministic / not move-sensitive: %s %s %s", da, db, dc)
	}
	if da == secretmove.Digest(a, "base2", time.Hour, []byte("doc")) || da == secretmove.Digest(a, "base", 2*time.Hour, []byte("doc")) || da == secretmove.Digest(a, "base", time.Hour, []byte("doc2")) {
		t.Fatal("digest ignores base policy, grace or document")
	}
}

// TestRandomBatchesNeverChangeAccess cross-checks the planner against an oracle
// that shares none of its code: for random trees, grants and batches, whenever the
// planner accepts a batch, the set of secret ids each profile's operator lists
// match is identical before and after.
func TestRandomBatchesNeverChangeAccess(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	owners := []string{"shared", "tooling", "hermes"}
	folders := []string{"dns", "mail", "db", "apis", "bots"}
	accepted, refused := 0, 0
	for iter := 0; iter < 400; iter++ {
		var paths []string
		seen := map[string]bool{}
		for i := 0; i < 6+rng.Intn(10); i++ {
			p := fmt.Sprintf("%s/prod/%s/N%d", owners[rng.Intn(len(owners))], folders[rng.Intn(len(folders))], rng.Intn(6))
			if !seen[p] {
				seen[p] = true
				paths = append(paths, p)
			}
		}
		f := newFixture(paths...)
		grants := func() []string {
			var g []string
			for i := 0; i < 1+rng.Intn(3); i++ {
				o, fo := owners[rng.Intn(len(owners))], folders[rng.Intn(len(folders))]
				if rng.Intn(3) == 0 {
					g = append(g, fmt.Sprintf("%s/prod/%s/N%d", o, fo, rng.Intn(6)))
				} else {
					g = append(g, fmt.Sprintf("%s/prod/%s/*", o, fo))
				}
			}
			return g
		}
		opG, apG := grants(), grants()
		doc := fmt.Sprintf("version: 1\nprofiles:\n  p:\n    tailnet: { tags: [tag:t] }\n    enrollment: approve\n    services: {}\n    secrets:\n      use:\n        operator_paths: [%s]\n        approve_operator_paths: [%s]\n",
			strings.Join(opG, ", "), strings.Join(apG, ", "))
		pol := mustPolicy(t, doc)
		var moves []secretmove.Move
		used := map[string]bool{}
		for _, p := range paths {
			if rng.Intn(2) == 0 {
				continue
			}
			mid := ""
			if rng.Intn(2) == 0 {
				mid = "prod/" // lands inside folders the grants may cover
			}
			to := fmt.Sprintf("%s/%s%s/M%d", owners[rng.Intn(len(owners))], mid, folders[rng.Intn(len(folders))], rng.Intn(4))
			if used[to] || seen[to] {
				continue
			}
			used[to] = true
			moves = append(moves, secretmove.Move{From: p, To: to})
		}
		if len(moves) == 0 {
			continue
		}
		pl := secretmove.Build(f.input(pol, moves))
		if !pl.OK() {
			refused++
			continue
		}
		accepted++
		after := map[string]string{}
		for _, s := range f.secs {
			after[s.ID] = s.Path
		}
		for _, it := range pl.Items {
			after[it.SecretID] = it.To
		}
		matchSet := func(entries []string, pathOf func(s contract.Secret) string) []string {
			var ids []string
			for _, s := range f.secs {
				for _, e := range entries {
					g, err := policy.CompileGlob("/" + e)
					if err != nil {
						t.Fatal(err)
					}
					if g.Match("/" + pathOf(s)) {
						ids = append(ids, s.ID)
						break
					}
				}
			}
			return ids
		}
		np := pl.Policy.Profiles["p"].Secrets.Use
		// Effective grant per secret: a path in both lists needs approval (ask).
		effective := func(op, ap []string, pathOf func(s contract.Secret) string) map[string]string {
			out := map[string]string{}
			for _, id := range matchSet(op, pathOf) {
				out[id] = "immediate"
			}
			for _, id := range matchSet(ap, pathOf) {
				out[id] = "ask"
			}
			return out
		}
		b := effective(opG, apG, func(s contract.Secret) string { return s.Path })
		a := effective(np.OperatorPaths, np.ApproveOperatorPaths, func(s contract.Secret) string { return after[s.ID] })
		if fmt.Sprint(b) != fmt.Sprint(a) {
			t.Fatalf("iter %d: effective access changed\nmoves %v\nbefore op=%v ap=%v -> %v\nafter  op=%v ap=%v -> %v", iter, moves, opG, apG, b, np.OperatorPaths, np.ApproveOperatorPaths, a)
		}
	}
	if accepted < 50 || refused == 0 {
		t.Fatalf("degenerate run: %d accepted, %d refused (the generator should exercise both)", accepted, refused)
	}
}

// A literal grant next to a moved-in folder must not become a folder wildcard:
// that would also cover every secret created in the folder later.
func TestLiteralGrantAndMovedInFolderStaysLiteral(t *testing.T) {
	f := newFixture("shared/forgejo/TOKEN", "agents/prod/example-ref/FORGEJO_URL")
	pol := mustPolicy(t, `
version: 1
profiles:
  hermes:
    tailnet: { tags: [tag:agent-test] }
    enrollment: approve
    services: {}
    secrets:
      use:
        operator_paths: [shared/forgejo/TOKEN, agents/prod/example-ref/*]
`)
	pl := secretmove.Build(f.input(pol, mvs("agents/prod/example-ref/FORGEJO_URL", "shared/forgejo/FORGEJO_URL")))
	if !pl.OK() {
		t.Fatalf("problems: %+v", pl.Problems)
	}
	got := pl.Policy.Profiles["hermes"].Secrets.Use.OperatorPaths
	for _, e := range got {
		if e == "shared/forgejo/*" {
			t.Fatalf("a literal grant turned into a folder wildcard: %v", got)
		}
	}
	if !slices.Contains(got, "shared/forgejo/FORGEJO_URL") || !slices.Contains(got, "shared/forgejo/TOKEN") {
		t.Fatalf("operator_paths = %v", got)
	}
}

// Rotate decisions are proved too: a rotate glob that already covers the target
// folder would let an agent rotate a secret it could not rotate before.
func TestRotateReachChangeIsRefused(t *testing.T) {
	f := newFixture("shared/prod/x/A", "mail/B")
	pol := mustPolicy(t, `
version: 1
profiles:
  hermes:
    tailnet: { tags: [tag:agent-test] }
    enrollment: approve
    services: {}
    secrets:
      rotate:
        paths: [mail/*]
`)
	pl := secretmove.Build(f.input(pol, mvs("shared/prod/x/A", "mail/A")))
	if pl.OK() || !slices.Contains(codes(pl), secretmove.CodeAccessChange) {
		t.Fatalf("want access_change, got ok=%v problems=%+v", pl.OK(), pl.Problems)
	}
}

// The protected list: an emptied guard is kept, and a rewrite that would yield
// an invalid entry falls back to literals instead of failing at apply.
func TestProtectedPathsKeepGuardAndStayValid(t *testing.T) {
	f := newFixture("shared/prod/x/A", "shared/prod/x/B")
	pol := mustPolicy(t, basePolicy)
	in := f.input(pol, mvs("shared/prod/x/A", "top/A", "shared/prod/x/B", "top/B"))
	in.Protected = []string{"shared/prod/x/*"}
	pl := secretmove.Build(in)
	if !pl.OK() {
		t.Fatalf("problems: %+v", pl.Problems)
	}
	if _, err := policy.NormalizeProtectedPaths(pl.Protected); err != nil {
		t.Fatalf("rewritten protected list is invalid: %v (%v)", err, pl.Protected)
	}
	want := []string{"shared/prod/x/*", "top/A", "top/B"}
	if !slices.Equal(pl.Protected, want) {
		t.Fatalf("protected = %v, want %v", pl.Protected, want)
	}
}

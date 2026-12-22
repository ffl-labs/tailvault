// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// split_profile apply (policy UX card C4b): one transaction for the document and the
// agent row, audit first, enrollment-origin agents only.

// splitStore wraps the store so a test can act inside the apply transaction: after
// the document and profile sync, at the moment the agent row is re-pointed.
type splitStore struct {
	contract.Store
	hook func(tx contract.Store) error // runs instead of the plain call when set
}

func (s *splitStore) Tx(ctx context.Context, fn func(tx contract.Store) error) error {
	return s.Store.Tx(ctx, func(tx contract.Store) error { return fn(&splitTx{Store: tx, parent: s}) })
}

type splitTx struct {
	contract.Store
	parent *splitStore
}

func (t *splitTx) SetAgentProfile(ctx context.Context, id, from, to string) error {
	if h := t.parent.hook; h != nil {
		if err := h(t.Store); err != nil {
			return err
		}
	}
	return t.Store.SetAgentProfile(ctx, id, from, to)
}

// splitEnv is an access env where b (shared with a on profile builder) is moved onto
// revealer next to r, both enrollment-origin, so a split of b plans cleanly.
func newSplitEnv(t *testing.T) (*accessEnv, *splitStore) {
	t.Helper()
	ss := &splitStore{}
	e := newAccessEnvWith(t, func(c *api.Config) { ss.Store = c.Store; c.Store = ss })
	raw := e.rawDB()
	for _, id := range []string{e.b.id, e.r.id} {
		if _, err := raw.Exec(`UPDATE agents SET origin = 'enrollment' WHERE id = ?`, id); err != nil {
			t.Fatal(err)
		}
	}
	e.moveAgent(e.b.id, "revealer")
	// their rows are enrollment-origin now, so their nodes authenticate by the enrollment tag + grant
	e.idr.Set(netip.MustParseAddr(nodeOther), contract.Caller{NodeID: "nB", NodeName: "builder-2", Tags: []string{contract.DefaultTagEnroll}, Caps: enrollGrantCaps()})
	e.idr.Set(netip.MustParseAddr(nodeReveal), contract.Caller{NodeID: "nR", NodeName: "revealer-1", Tags: []string{contract.DefaultTagEnroll}, Caps: enrollGrantCaps()})
	return e, ss
}

func (e *accessEnv) agentProfile(id string) string {
	e.t.Helper()
	var name string
	err := e.rawDB().QueryRow(`SELECT p.name FROM agents a JOIN profiles p ON p.id = a.profile_id WHERE a.id = ?`, id).Scan(&name)
	if err != nil {
		e.t.Fatal(err)
	}
	return name
}

func (e *accessEnv) profileRows(name string) int {
	e.t.Helper()
	var n int
	if err := e.rawDB().QueryRow(`SELECT count(*) FROM profiles WHERE name = ?`, name).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func splitIntent(agent, name string) api.AccessIntent {
	return api.AccessIntent{Action: "split_profile", AgentID: agent, NewProfile: name}
}

func TestSplitProfileApply(t *testing.T) {
	e, _ := newSplitEnv(t)
	in := splitIntent(e.b.id, "solo")
	plan := e.plan(in)
	reachBefore := e.reachOf("revealer")
	v0, polEvents := e.version(), len(e.auditEvents("policy.apply"))

	wantCode(t, e.applyRec("op-stale", in, plan.PlanDigest), contract.CodeStepUpRequired)
	if e.agentProfile(e.b.id) != "revealer" || e.version() != v0 {
		t.Fatal("a refused (no step-up) apply changed state")
	}

	if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	// the document and the agent row moved together
	if got := e.agentProfile(e.b.id); got != "solo" {
		t.Fatalf("agent profile %q", got)
	}
	if got := e.agentProfile(e.r.id); got != "revealer" {
		t.Fatalf("the other agent moved too: %q", got)
	}
	if e.version() != v0+1 {
		t.Fatalf("policy version %d -> %d", v0, e.version())
	}
	if _, ok := e.engine.Current().Profiles["solo"]; !ok {
		t.Fatal("the active policy has no solo profile")
	}
	// no effective access changed: the copy reaches what the original did, and the original is untouched
	if got, want := e.reachOf("solo"), reachBefore; len(got) != len(want) {
		t.Fatalf("solo reach %v, revealer was %v", got, want)
	} else {
		for p, tier := range want {
			if got[p] != tier {
				t.Fatalf("solo reach %s=%q want %q", p, got[p], tier)
			}
		}
	}
	// sessions: the moved agent's EXISTING session is re-resolved from the row on its next call
	rec := e.b.do("GET", "/v1/whoami", nil)
	if rec.Code != 200 {
		t.Fatalf("whoami with the old session: %d %s", rec.Code, rec.Body)
	}
	if w := decode[contract.WhoAmI](t, rec); w.Profile != "solo" {
		t.Fatalf("session still on %q", w.Profile)
	}
	if w := decode[contract.WhoAmI](t, e.r.do("GET", "/v1/whoami", nil)); w.Profile != "revealer" {
		t.Fatalf("other agent on %q", w.Profile)
	}

	// audit: access.change, agent.profile.change, policy.apply, in that order, one each
	evs := e.auditEvents("agent.profile.change")
	if len(evs) != 1 || len(e.auditEvents("policy.apply")) != polEvents+1 {
		t.Fatalf("audit: %d agent.profile.change, policy.apply %d -> %d", len(evs), polEvents, len(e.auditEvents("policy.apply")))
	}
	ev := evs[0]
	if ev.ActorType != contract.ActorOperator || ev.Decision != "allow" || ev.Target != "agent "+e.b.id {
		t.Fatalf("event: %+v", ev)
	}
	for k, want := range map[string]any{
		"agent_id": e.b.id, "from": "revealer", "to": "solo", "cached_profile": "revealer",
		"origin": "enrollment", "status": "active", "plan_digest": plan.PlanDigest[:16],
	} {
		if ev.Meta[k] != want {
			t.Fatalf("audit meta %s = %v, want %v (%v)", k, ev.Meta[k], want, ev.Meta)
		}
	}
	if id, _ := ev.Meta["cached_profile_id"].(string); !strings.HasPrefix(id, "prf_") {
		t.Fatalf("cached profile id: %v", ev.Meta["cached_profile_id"])
	}
	var seq = map[string]int64{}
	for _, x := range e.auditEventsAll() {
		switch x.Action {
		case "access.change", "agent.profile.change", "policy.apply":
			seq[x.Action] = x.Seq // the last one of each
		}
	}
	if !(seq["access.change"] < seq["agent.profile.change"] && seq["agent.profile.change"] < seq["policy.apply"]) {
		t.Fatalf("audit order: %v", seq)
	}

	// canary: no secret value in any output channel of the split
	out := rec.Body.String()
	for _, x := range e.auditEventsAll() {
		out += x.Action + x.Target + toJSON(t, x.Meta)
	}
	for _, c := range []string{canaryDNS, canaryDNS + "-2", canaryDeep, canaryCF, canaryDB, canaryAgent} {
		if strings.Contains(out, c) {
			t.Fatalf("canary %q in the split's output or audit", c)
		}
	}

	// the same plan again is stale (the profile exists now): nothing moves twice
	wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest), contract.CodeInvalidRequest)
}

// A failure partway through changes nothing: not the document, not the profile row, not the agent.
func TestSplitProfileCrashOrdering(t *testing.T) {
	e, ss := newSplitEnv(t)
	in := splitIntent(e.b.id, "solo")
	plan := e.plan(in)
	before := e.state()

	// 1. the agent step fails AFTER the document and the profile sync were written in the Tx
	ss.hook = func(contract.Store) error { return errors.New("disk on fire") }
	wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest), contract.CodeInternal)
	ss.hook = nil
	if e.agentProfile(e.b.id) != "revealer" {
		t.Fatal("agent moved although its Tx failed")
	}
	if e.profileRows("solo") != 0 {
		t.Fatal("profile row survived a failed Tx")
	}
	if _, ok := e.engine.Current().Profiles["solo"]; ok {
		t.Fatal("policy activated although its Tx failed")
	}
	if v, _, p := e.snapshotState(); v != before[0] || p != before[2]+1 {
		t.Fatalf("version moved, or policy.apply attempt not recorded: %v -> v%d policy.apply %d", before, v, p)
	}
	// audit first, fail closed: the attempt is on record, and the retry is a fresh apply of the same plan
	if len(e.auditEvents("agent.profile.change")) != 1 {
		t.Fatal("the attempt was not audited")
	}

	// 2. the retry on a healthy store succeeds with the very same plan
	if rec := e.applyRec("op-fresh", in, plan.PlanDigest); rec.Code != 200 {
		t.Fatalf("retry: %d %s", rec.Code, rec.Body)
	}
	if e.agentProfile(e.b.id) != "solo" {
		t.Fatal("retry did not move the agent")
	}
}

// With the audit log down the split is refused before anything is written.
func TestSplitProfileAuditFailsClosed(t *testing.T) {
	var fa *failAudit
	ss := &splitStore{}
	e := newAccessEnvWith(t, func(c *api.Config) {
		ss.Store = c.Store
		c.Store = ss
		fa = &failAudit{inner: c.Audit}
		c.Audit = fa
	})
	for _, id := range []string{e.b.id, e.r.id} {
		if _, err := e.rawDB().Exec(`UPDATE agents SET origin = 'enrollment' WHERE id = ?`, id); err != nil {
			t.Fatal(err)
		}
	}
	e.moveAgent(e.b.id, "revealer")
	in := splitIntent(e.b.id, "solo")
	plan := e.plan(in)
	before := e.state()
	fa.fail.Store(true)
	wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest), contract.CodeInternal)
	fa.fail.Store(false)
	e.mustNotChange(before, "a split with the audit log down")
	if e.agentProfile(e.b.id) != "revealer" || e.profileRows("solo") != 0 {
		t.Fatal("state changed with the audit log down")
	}
}

// A compare-and-set miss inside the transaction is a 409 and rolls the document back.
func TestSplitProfileCompareAndSetRace(t *testing.T) {
	e, ss := newSplitEnv(t)
	in := splitIntent(e.b.id, "solo")
	plan := e.plan(in)
	v0 := e.version()

	// someone else re-points the agent between the read and the write (inside the Tx)
	ss.hook = func(tx contract.Store) error {
		return tx.SetAgentProfile(context.Background(), e.b.id, "revealer", "builder")
	}
	p := wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest), contract.CodeConflict)
	ss.hook = nil
	if !strings.Contains(p.Detail, "nothing was changed") {
		t.Fatalf("detail: %q", p.Detail)
	}
	if got := e.agentProfile(e.b.id); got != "revealer" {
		t.Fatalf("the racing move leaked out of the rolled-back Tx: %q", got)
	}
	if e.profileRows("solo") != 0 || e.version() != v0 {
		t.Fatal("document survived a CAS miss")
	}

	// and the ordinary race: the agent moved after the preview, before the apply
	e.moveAgent(e.b.id, "builder")
	wantCode(t, e.applyRec("op-fresh", in, plan.PlanDigest), contract.CodeConflict)
	if got := e.agentProfile(e.b.id); got != "builder" || e.version() != v0 {
		t.Fatalf("stale apply changed state: %q v%d", got, e.version())
	}
}

// A legacy agent is bound by an ACL grant: refused on preview and on apply, with the
// ACL explanation, and nothing is audited or written.
func TestSplitProfileLegacyRefused(t *testing.T) {
	e, _ := newSplitEnv(t)
	// a stays legacy (ACL-bound) on builder, next to b? b moved: put a second agent on builder
	e.moveAgent(e.b.id, "builder")
	in := splitIntent(e.a.id, "solo")
	before := e.state()
	p := wantCode(t, e.previewRec(in), contract.CodeInvalidRequest)
	if _, ok := p.Fields["agent_id"]; !ok || !strings.Contains(p.Detail, "ACL") {
		t.Fatalf("preview: %v %q", p.Fields, p.Detail)
	}
	// apply with any digest is refused the same way, after the step-up
	p = wantCode(t, e.applyRec("op-fresh", in, strings.Repeat("a", 64)), contract.CodeInvalidRequest)
	if !strings.Contains(p.Detail, "ACL") {
		t.Fatalf("apply: %q", p.Detail)
	}
	e.mustNotChange(before, "a legacy split")
	if len(e.auditEvents("agent.profile.change")) != 0 || e.agentProfile(e.a.id) != "builder" || e.profileRows("solo") != 0 {
		t.Fatal("a legacy agent was moved or audited")
	}
}

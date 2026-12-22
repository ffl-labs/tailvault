// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package enrollment_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
)

// failingStore fails agent creation inside a transaction, to prove atomicity.
type failingStore struct {
	contract.Store
	failCreateAgent bool
}

func (s *failingStore) Tx(ctx context.Context, fn func(tx contract.Store) error) error {
	return s.Store.Tx(ctx, func(tx contract.Store) error {
		return fn(&failingStore{Store: tx, failCreateAgent: s.failCreateAgent})
	})
}

func (s *failingStore) CreateAgent(ctx context.Context, a contract.Agent) error {
	if s.failCreateAgent {
		return errors.New("disk full")
	}
	return s.Store.CreateAgent(ctx, a)
}

func TestApproveAppliesProfileAndBindingTogether(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	k, e := f.file("nA", "claude-devbox", tmpl("hermes-like", &contract.EnrollmentParams{Services: []string{"github"}}))
	p := f.plan(e.ID)
	got, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p))
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != contract.EnrollApproved || got.AgentID == "" {
		t.Fatalf("approved view: %+v", got)
	}
	// Profile, policy version, engine and agent all moved together.
	if f.policyVersion() != 2 || f.host.loads != 1 { // one engine load, by the approval
		t.Fatalf("policy v%d loads=%d", f.policyVersion(), f.host.loads)
	}
	if _, ok := f.host.engine.Current().Profiles[p.Profile]; !ok {
		t.Fatal("the engine does not know the new profile")
	}
	prof, err := f.store.GetProfileByName(ctx, p.Profile)
	if err != nil || prof.PolicyVersion != 2 {
		t.Fatalf("profile row: %+v %v", prof, err)
	}
	ag, err := f.store.GetAgent(ctx, got.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	if ag.Status != contract.AgentActive || ag.Origin != contract.AgentOriginEnrollment || ag.NodeID != "nA" || ag.Profile != p.Profile || ag.ProfileID != prof.ID ||
		ag.Fingerprint != contract.KeyFingerprint(k.pub) || ag.EnrolledBy != "op_1" || ag.Name != "claude-devbox" || !slices.Equal(ag.Tags, []string{tag}) || ag.BindUntil != nil {
		t.Fatalf("agent: %+v", ag)
	}
	rec, _ := f.store.GetEnrollment(ctx, e.ID)
	if rec.Status != contract.EnrollApproved || rec.DecidedBy != "op_1" || rec.AppliedDigest != p.PlanDigest || rec.AppliedVersion != 2 || rec.AppliedSHA256 == "" {
		t.Fatalf("record: %+v", rec)
	}
	// Audit: the approval is recorded before the policy write, both before the agent event; nothing secret.
	want := []string{"enrollment.request:pending", "enrollment.approve:allow", "policy.apply:allow", "agent.approve:allow"}
	var got2 []string
	for _, a := range f.audit.actions() {
		if slices.Contains(want, a) {
			got2 = append(got2, a)
		}
	}
	if !slices.Equal(got2, want) {
		t.Fatalf("audit order %v, want %v", got2, want)
	}
	// The stored document is exactly what the plan said (applied == displayed).
	d, _ := f.store.LatestPolicyDoc(ctx)
	if d.SHA256 != rec.AppliedSHA256 || d.AppliedBy != "op_1" {
		t.Fatalf("doc: %+v rec sha %s", d, rec.AppliedSHA256)
	}
	spec, _ := f.storedProfile(p.Profile)
	if !slices.Equal(enrollment.Summarize(spec), p.Summary) {
		t.Fatalf("applied profile summarises differently from the plan the operator saw:\n%v\n%v", enrollment.Summarize(spec), p.Summary)
	}
	// A replay of the same approval is a conflict (T19).
	_, err = f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p))
	wantCode(t, err, contract.CodeConflict)
	if len(f.agents()) != 1 {
		t.Fatalf("agents: %d", len(f.agents()))
	}
}

func TestApproveRequiresOperatorAndStepUp(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	_, e := f.file("nA", "claude-devbox", tmpl("builder-namespace-only", nil))
	p := f.plan(e.ID)
	assertUntouched := func() {
		t.Helper()
		rec, _ := f.store.GetEnrollment(ctx, e.ID)
		if rec.Status != contract.EnrollPending || len(f.agents()) != 0 || f.policyVersion() != 1 {
			t.Fatalf("state changed: %s agents=%d policy v%d", rec.Status, len(f.agents()), f.policyVersion())
		}
	}
	_, err := f.svc.Approve(ctx, f.opStale(), e.ID, approvalFor(p))
	wantCode(t, err, contract.CodeStepUpRequired)
	assertUntouched()
	if f.audit.count("enrollment.approve", "deny") != 1 {
		t.Fatalf("a missing step-up must be audited: %v", f.audit.actions())
	}
	_, err = f.svc.Approve(ctx, contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_1"}, e.ID, approvalFor(p))
	wantCode(t, err, contract.CodeNotGranted)
	_, err = f.svc.Approve(ctx, taggedNode("nA"), e.ID, approvalFor(p))
	wantCode(t, err, contract.CodeNotGranted)
	assertUntouched()
	// The passkey layer saying no is final, whatever the caller's own timestamp claims.
	f.stepUpOK = false
	_, err = f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p))
	wantCode(t, err, contract.CodeStepUpRequired)
	assertUntouched()
}

// T4: what is applied is exactly what was shown; anything else is a conflict and changes nothing.
func TestApproveRefusesAnythingButTheShownPlan(t *testing.T) {
	ctx := context.Background()
	untouched := func(f *fixture, id string) {
		t.Helper()
		rec, _ := f.store.GetEnrollment(ctx, id)
		if rec.Status != contract.EnrollPending || len(f.agents()) != 0 || f.policyVersion() != 2 {
			t.Fatalf("state changed: %s agents=%d policy v%d", rec.Status, len(f.agents()), f.policyVersion())
		}
	}
	setup := func(t *testing.T) (*fixture, string, contract.EnrollmentPlan) {
		f := newFixture(t)
		f.host.apply(t, seedPolicy+"# edited once\n") // policy v2, so a stale v1 is detectable
		_, e := f.file("nA", "claude-devbox", sameAs("hermes"))
		return f, e.ID, f.plan(e.ID)
	}
	t.Run("policy edited after the plan was shown", func(t *testing.T) {
		f, id, p := setup(t)
		f.host.apply(t, seedPolicy+"# edited twice\n")
		_, err := f.svc.Approve(ctx, f.op(), id, approvalFor(p))
		wantCode(t, err, contract.CodeConflict)
		if f.policyVersion() != 3 || len(f.agents()) != 0 {
			t.Fatalf("v%d agents=%d", f.policyVersion(), len(f.agents()))
		}
		// Re-previewing gives the operator the fresh digest, and that works.
		p2 := f.plan(id)
		if p2.PolicyVersion != 3 || p2.PlanDigest == p.PlanDigest {
			t.Fatalf("fresh plan: %+v", p2)
		}
		if _, err := f.svc.Approve(ctx, f.op(), id, approvalFor(p2)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("same version number but different document", func(t *testing.T) {
		f, id, p := setup(t)
		bad := approvalFor(p)
		bad.PolicySHA256 = "0000"
		_, err := f.svc.Approve(ctx, f.op(), id, bad)
		wantCode(t, err, contract.CodeConflict)
		untouched(f, id)
	})
	t.Run("stale version", func(t *testing.T) {
		f, id, p := setup(t)
		bad := approvalFor(p)
		bad.PolicyVersion--
		_, err := f.svc.Approve(ctx, f.op(), id, bad)
		wantCode(t, err, contract.CodeConflict)
		untouched(f, id)
	})
	t.Run("mode changed after preview", func(t *testing.T) {
		f, id, p := setup(t)
		bad := approvalFor(p)
		bad.Mode = contract.ModeCopy
		_, err := f.svc.Approve(ctx, f.op(), id, bad)
		wantCode(t, err, contract.CodeConflict)
		untouched(f, id)
	})
	t.Run("exclude_services added after preview", func(t *testing.T) {
		f, id, _ := setup(t)
		pc, err := f.svc.Preview(ctx, f.op(), id, contract.EnrollmentPreviewOptions{Mode: contract.ModeCopy})
		if err != nil {
			t.Fatal(err)
		}
		bad := approvalFor(pc)
		bad.ExcludeServices = []string{"jira"}
		_, err = f.svc.Approve(ctx, f.op(), id, bad)
		wantCode(t, err, contract.CodeConflict)
		untouched(f, id)
	})
	t.Run("override swapped after preview", func(t *testing.T) {
		f, id, p := setup(t)
		bad := approvalFor(p)
		bad.Mode = ""
		bad.AccessOverride = &contract.EnrollmentAccess{Kind: contract.AccessTemplate, Name: "builder-namespace-only"}
		_, err := f.svc.Approve(ctx, f.op(), id, bad)
		wantCode(t, err, contract.CodeConflict)
		untouched(f, id)
	})
	t.Run("exclude_services on an attach", func(t *testing.T) {
		f, id, p := setup(t)
		bad := approvalFor(p)
		bad.ExcludeServices = []string{"jira"}
		_, err := f.svc.Approve(ctx, f.op(), id, bad)
		wantCode(t, err, contract.CodeInvalidRequest)
		untouched(f, id)
	})
	t.Run("garbage digest", func(t *testing.T) {
		f, id, p := setup(t)
		bad := approvalFor(p)
		bad.PlanDigest = ""
		_, err := f.svc.Approve(ctx, f.op(), id, bad)
		wantCode(t, err, contract.CodeConflict)
		untouched(f, id)
	})
}

// A concurrent policy edit is never silently clobbered or reverted (the stale-apply bug class).
func TestApprovalPreservesConcurrentPolicyEdits(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	_, e := f.file("nA", "claude-devbox", tmpl("builder-namespace-only", nil))
	p := f.plan(e.ID)
	// Another operator edits the policy: a new profile appears at v2.
	f.host.apply(t, strings.Replace(seedPolicy, "  quiet:", "  extra:\n    tailnet: { tags: [tag:extra] }\n    enrollment: approve\n    services: {}\n  quiet:", 1))
	if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p)); err == nil {
		t.Fatal("a stale approval must not apply")
	}
	p2 := f.plan(e.ID)
	if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p2)); err != nil {
		t.Fatal(err)
	}
	st, _ := f.host.State(ctx)
	for _, want := range []string{"hermes", "quiet", "extra", p.Profile} {
		if _, ok := st.Policy.Profiles[want]; !ok {
			t.Fatalf("profile %q lost: approval reverted a concurrent edit (have %v)", want, keys(st.Policy.Profiles))
		}
	}
	if st.Version != 3 {
		t.Fatalf("version %d, want 3", st.Version)
	}
}

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// T6: concurrent decisions: exactly one wins, and the policy moves exactly once.
func TestConcurrentApprovalsOfOneRequest(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	_, e := f.file("nA", "claude-devbox", tmpl("builder-namespace-only", nil))
	ap := approvalFor(f.plan(e.ID))
	var wg sync.WaitGroup
	var ok, conflict atomic.Int32
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.svc.Approve(ctx, f.op(), e.ID, ap)
			switch {
			case err == nil:
				ok.Add(1)
			case code(err) == contract.CodeConflict:
				conflict.Add(1)
			default:
				t.Errorf("unexpected: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 || conflict.Load() != 11 || len(f.agents()) != 1 || f.policyVersion() != 2 {
		t.Fatalf("ok=%d conflict=%d agents=%d policy v%d", ok.Load(), conflict.Load(), len(f.agents()), f.policyVersion())
	}
}

func TestConcurrentApproveAndReject(t *testing.T) {
	ctx := context.Background()
	for range 20 {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", sameAs("hermes"))
		ap := approvalFor(f.plan(e.ID))
		var wg sync.WaitGroup
		var approved, rejected atomic.Int32
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := f.svc.Approve(ctx, f.op(), e.ID, ap); err == nil {
				approved.Add(1)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := f.svc.Reject(ctx, f.op(), e.ID, "no"); err == nil {
				rejected.Add(1)
			}
		}()
		wg.Wait()
		if approved.Load()+rejected.Load() != 1 {
			t.Fatalf("approved=%d rejected=%d: exactly one decision may win", approved.Load(), rejected.Load())
		}
		if approved.Load() == 0 && len(f.agents()) != 0 {
			t.Fatal("rejected request left an agent behind")
		}
	}
}

// Two approvals racing over the same policy base: the loser conflicts, nothing is clobbered, and
// re-previewing lets it through.
func TestConcurrentApprovalsOfTwoRequestsNeverClobber(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	_, e1 := f.file("nA", "first", tmpl("builder-namespace-only", nil))
	_, e2 := f.file("nB", "second", tmpl("builder-namespace-only", nil))
	a1, a2 := approvalFor(f.plan(e1.ID)), approvalFor(f.plan(e2.ID))
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); _, errs[0] = f.svc.Approve(ctx, f.op(), e1.ID, a1) }()
	go func() { defer wg.Done(); _, errs[1] = f.svc.Approve(ctx, f.op(), e2.ID, a2) }()
	wg.Wait()
	wins := 0
	for _, err := range errs {
		if err == nil {
			wins++
		} else {
			wantCode(t, err, contract.CodeConflict)
		}
	}
	if wins != 1 || f.policyVersion() != 2 {
		t.Fatalf("wins=%d policy v%d", wins, f.policyVersion())
	}
	loser := e1.ID
	if errs[0] == nil {
		loser = e2.ID
	}
	if _, err := f.svc.Approve(ctx, f.op(), loser, approvalFor(f.plan(loser))); err != nil {
		t.Fatal(err)
	}
	st, _ := f.host.State(ctx)
	if st.Version != 3 || len(f.agents()) != 2 {
		t.Fatalf("v%d agents=%d profiles=%v", st.Version, len(f.agents()), keys(st.Policy.Profiles))
	}
	for _, n := range []string{"builder-namespace-only-first", "builder-namespace-only-second"} {
		if _, ok := st.Policy.Profiles[n]; !ok {
			t.Fatalf("profile %s clobbered; have %v", n, keys(st.Policy.Profiles))
		}
	}
}

// B4: audit first and fail closed; one transaction; load after commit.
func TestApprovalIsAuditedFirstAndFailsClosed(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	_, e := f.file("nA", "claude-devbox", tmpl("builder-namespace-only", nil))
	p := f.plan(e.ID)
	f.audit.fail = true
	_, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p))
	wantCode(t, err, contract.CodeInternal)
	f.audit.fail = false
	rec, _ := f.store.GetEnrollment(ctx, e.ID)
	if rec.Status != contract.EnrollPending || len(f.agents()) != 0 || f.policyVersion() != 1 || f.host.loads != 0 {
		t.Fatalf("no log, no change: %s agents=%d policy v%d loads=%d", rec.Status, len(f.agents()), f.policyVersion(), f.host.loads)
	}
}

func TestApprovalIsAtomic(t *testing.T) {
	ctx := context.Background()
	fs := &failingStore{}
	f := newFixture(t, func(c *enrollment.Config) { fs.Store = c.Store; c.Store = fs })
	_, e := f.file("nA", "claude-devbox", tmpl("builder-namespace-only", nil))
	p := f.plan(e.ID)
	fs.failCreateAgent = true
	_, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p))
	wantCode(t, err, contract.CodeInternal)
	// The policy insert and the profile row rolled back with the failed agent insert.
	rec, _ := f.store.GetEnrollment(ctx, e.ID)
	if rec.Status != contract.EnrollPending || f.policyVersion() != 1 || len(f.agents()) != 0 || f.host.loads != 0 {
		t.Fatalf("half-applied: %s policy v%d agents=%d loads=%d", rec.Status, f.policyVersion(), len(f.agents()), f.host.loads)
	}
	if _, err := f.store.GetProfileByName(ctx, p.Profile); !errors.Is(err, contract.ErrNotFound) {
		t.Fatalf("profile row survived the rollback: %v", err)
	}
	// The approve:allow audit record is followed by its failure record.
	acts := f.audit.actions()
	if f.audit.count("enrollment.approve", "allow") != 1 || f.audit.count("enrollment.approve", "deny") != 1 {
		t.Fatalf("audit: %v", acts)
	}
	// Once the fault clears the same plan applies.
	fs.failCreateAgent = false
	if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(f.plan(e.ID))); err != nil {
		t.Fatal(err)
	}
}

func TestApprovalWhenTheEngineCannotLoad(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	_, e := f.file("nA", "claude-devbox", tmpl("builder-namespace-only", nil))
	f.host.loadErr = errors.New("engine refused")
	_, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(f.plan(e.ID)))
	wantCode(t, err, contract.CodeInternal)
	// Stored, not activated: the agent stays deny-by-default until the next boot loads the stored version.
	if f.policyVersion() != 2 {
		t.Fatalf("policy v%d", f.policyVersion())
	}
	if _, ok := f.host.engine.Current().Profiles["builder-namespace-only-claude-devbox"]; ok {
		t.Fatal("engine activated a profile it refused to load")
	}
}

func TestApproveAfterAnAgentTookTheName(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	_, e := f.file("nA", "claude-devbox", sameAs("hermes"))
	p := f.plan(e.ID)
	_ = f.store.CreateAgent(ctx, contract.Agent{ID: "agt_x", Name: "claude-devbox", Fingerprint: "SHA256:x", Status: contract.AgentActive, PubKeyEd25519: []byte{1}})
	_, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p))
	wantCode(t, err, contract.CodeConflict)
}

// B4: approval runs under the same mutex as a policy apply, so the engine can never end up on an
// older version than the store. While the lock is held elsewhere, approval waits.
func TestApprovalHoldsThePolicyLock(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	_, e := f.file("nA", "claude-devbox", tmpl("builder-namespace-only", nil))
	ap := approvalFor(f.plan(e.ID))
	unlock := f.host.Lock() // a policy apply in flight
	done := make(chan error, 1)
	go func() { _, err := f.svc.Approve(ctx, f.op(), e.ID, ap); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("approval ran without the policy lock (err=%v)", err)
	case <-time.After(150 * time.Millisecond):
	}
	if f.policyVersion() != 1 || len(f.agents()) != 0 {
		t.Fatal("approval changed state while the policy lock was held elsewhere")
	}
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

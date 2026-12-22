// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package enrollment_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// storedProfile reads a profile from the policy the store currently holds.
func (f *fixture) storedProfile(name string) (contract.ProfileSpec, bool) {
	st, err := f.host.State(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	p, ok := st.Policy.Profiles[name]
	return p, ok
}

func TestPresetResolution(t *testing.T) {
	ctx := context.Background()
	t.Run("profile attaches and diffs nothing", func(t *testing.T) {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", profileAcc("hermes"))
		p := f.plan(e.ID)
		if p.Action != contract.ActionAttachProfile || p.Profile != "hermes" || len(p.Diff) != 0 {
			t.Fatalf("plan: %+v", p)
		}
		if !contains(p.Widens, enrollment.FlagServiceAccess) || !contains(p.Widens, enrollment.FlagPinBypass) {
			t.Fatalf("hermes is pinned to another tag and has services: %v", p.Widens)
		}
		if contains(p.Widens, enrollment.FlagNewProfile) || contains(p.Widens, enrollment.FlagSharedProfile) {
			t.Fatalf("flags: %v", p.Widens)
		}
		if !strings.Contains(strings.Join(p.Summary, "\n"), "github:") || !strings.Contains(strings.Join(p.Summary, "\n"), "this agent will use it from "+tag) {
			t.Fatalf("summary lists the whole effective access and the pin bypass: %v", p.Summary)
		}
	})
	t.Run("same_as attach is the default", func(t *testing.T) {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", sameAs("hermes"))
		p := f.plan(e.ID)
		if p.Mode != contract.ModeAttach || p.Action != contract.ActionAttachProfile || p.Profile != "hermes" {
			t.Fatalf("plan: %+v", p)
		}
	})
	t.Run("same_as copy is verbatim except the forced lines", func(t *testing.T) {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", sameAs("hermes"))
		p, err := f.svc.Preview(ctx, f.op(), e.ID, contract.EnrollmentPreviewOptions{Mode: contract.ModeCopy})
		if err != nil {
			t.Fatal(err)
		}
		if p.Action != contract.ActionCreateProfile || p.Profile != "hermes--claude-devbox" || !contains(p.Widens, enrollment.FlagNewProfile) {
			t.Fatalf("plan: %+v", p)
		}
		if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p)); err != nil {
			t.Fatal(err)
		}
		src, _ := f.storedProfile("hermes")
		cp, ok := f.storedProfile("hermes--claude-devbox")
		if !ok {
			t.Fatal("copy not stored")
		}
		if cp.Enrollment != contract.EnrollApprove || !slices.Equal(cp.Tailnet.Tags, []string{tag}) {
			t.Fatalf("copy must be forced to approve + the enrollment tag: %+v", cp)
		}
		if len(cp.Services) != len(src.Services) || len(cp.Leases) != len(src.Leases) || cp.Secrets.Create.Paths[0] != src.Secrets.Create.Paths[0] {
			t.Fatalf("copy differs from the source beyond the forced lines:\n%+v\n%+v", src, cp)
		}
		// The source profile is untouched (M1).
		if !slices.Equal(src.Tailnet.Tags, []string{"tag:hermes"}) {
			t.Fatalf("source pin changed: %v", src.Tailnet.Tags)
		}
	})
	t.Run("copy can narrow by excluding services", func(t *testing.T) {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", sameAs("hermes"))
		p, err := f.svc.Preview(ctx, f.op(), e.ID, contract.EnrollmentPreviewOptions{Mode: contract.ModeCopy, ExcludeServices: []string{"jira"}})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(p.Summary, "\n"), "jira:") || !strings.Contains(strings.Join(p.Summary, "\n"), "github:") {
			t.Fatalf("summary: %v", p.Summary)
		}
		if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p)); err != nil {
			t.Fatal(err)
		}
		cp, _ := f.storedProfile("hermes--claude-devbox")
		if _, ok := cp.Services["jira"]; ok || len(cp.Services) != 1 {
			t.Fatalf("services: %v", cp.Services)
		}
	})
	t.Run("exclude_services on an attach is refused", func(t *testing.T) {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", sameAs("hermes"))
		_, err := f.svc.Preview(ctx, f.op(), e.ID, contract.EnrollmentPreviewOptions{ExcludeServices: []string{"jira"}})
		wantCode(t, err, contract.CodeInvalidRequest)
		_, err = f.svc.Preview(ctx, f.op(), e.ID, contract.EnrollmentPreviewOptions{Mode: contract.ModeCopy, ExcludeServices: []string{"nope"}})
		wantCode(t, err, contract.CodeInvalidRequest)
	})
	t.Run("mode only for same_as", func(t *testing.T) {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", profileAcc("hermes"))
		_, err := f.svc.Preview(ctx, f.op(), e.ID, contract.EnrollmentPreviewOptions{Mode: contract.ModeCopy})
		wantCode(t, err, contract.CodeInvalidRequest)
		_, err = f.svc.Preview(ctx, f.op(), e.ID, contract.EnrollmentPreviewOptions{Mode: "clone"})
		wantCode(t, err, contract.CodeInvalidRequest)
	})
	t.Run("a second agent on the same profile is flagged as shared fate", func(t *testing.T) {
		f := newFixture(t)
		_, e1 := f.file("nA", "first", sameAs("hermes"))
		if _, err := f.svc.Approve(ctx, f.op(), e1.ID, approvalFor(f.plan(e1.ID))); err != nil {
			t.Fatal(err)
		}
		_, e2 := f.file("nB", "second", sameAs("hermes"))
		p := f.plan(e2.ID)
		if !contains(p.Widens, enrollment.FlagSharedProfile) || !slices.Equal(p.SharedWith, []string{"first"}) {
			t.Fatalf("plan: %+v", p)
		}
	})
}

func TestProfileUnknown(t *testing.T) {
	ctx := context.Background()
	cases := map[string]contract.EnrollmentAccess{
		"missing profile":                profileAcc("ghost"),
		"missing same_as source":         sameAs("ghost"),
		"unknown template":               tmpl("root-everything", nil),
		"template names a gone service":  tmpl("hermes-like", &contract.EnrollmentParams{Services: []string{"github", "removed"}}),
		"ci names a lease nobody has":    tmpl("ci", &contract.EnrollmentParams{Services: []string{"github"}, Leases: []string{"missing-lease"}}),
		"ci cannot reach a static lease": tmpl("ci", &contract.EnrollmentParams{Services: []string{"github"}, Leases: []string{"static-smtp"}}),
	}
	for name, acc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			_, _, err := f.svc.Create(ctx, taggedNode("nA"), authority, f.request(newKey(), "claude-devbox", acc))
			p := wantCode(t, err, contract.CodeProfileUnknown)
			// The message is the fixed one and names nothing.
			if want := contract.EnrollProblem(contract.CodeProfileUnknown, contract.EnrollSitAny, contract.EnrollVars{}).Detail; p.Detail != want {
				t.Fatalf("detail %q", p.Detail)
			}
			if p.NextAction == nil || p.NextAction.Kind != "retry" {
				t.Fatalf("next_action: %+v", p.NextAction)
			}
			for _, secret := range []string{"ghost", "removed", "missing-lease", "static-smtp", "root-everything"} {
				if strings.Contains(p.Detail, secret) {
					t.Fatalf("message echoes %q", secret)
				}
			}
			if recs, _ := f.store.ListEnrollments(ctx, contract.EnrollmentFilter{}); len(recs) != 0 {
				t.Fatal("an unresolvable request was stored")
			}
		})
	}
}

func TestTemplates(t *testing.T) {
	ctx := context.Background()
	t.Run("builder-namespace-only", func(t *testing.T) {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", tmpl("builder-namespace-only", nil))
		p := f.plan(e.ID)
		if p.Profile != "builder-namespace-only-claude-devbox" || p.TemplateVersion != "builder-namespace-only@1" || p.Action != contract.ActionCreateProfile {
			t.Fatalf("plan: %+v", p)
		}
		if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p)); err != nil {
			t.Fatal(err)
		}
		sp, ok := f.storedProfile(p.Profile)
		if !ok {
			t.Fatal("profile not stored")
		}
		if len(sp.Services) != 0 || len(sp.Leases) != 0 || sp.AllowReveal || sp.Enrollment != contract.EnrollApprove || !slices.Equal(sp.Tailnet.Tags, []string{tag}) {
			t.Fatalf("profile: %+v", sp)
		}
		if got := sp.Secrets.Create.Paths; !slices.Equal(got, []string{"agents/claude-devbox/**"}) {
			t.Fatalf("namespace default: %v", got)
		}
		if sp.Secrets.Rate.String() != "60/h" || sp.Secrets.MaxSecrets != 100 {
			t.Fatalf("limits: %+v", sp.Secrets)
		}
	})
	t.Run("hermes-like covers every service by default and gates DELETE", func(t *testing.T) {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", tmpl("hermes-like", nil))
		p := f.plan(e.ID)
		for _, want := range []string{enrollment.FlagNewProfile, enrollment.FlagServiceAccess, enrollment.FlagWriteMethods, enrollment.FlagDeleteMethod, enrollment.FlagWildcardPath, enrollment.FlagSecretWrite} {
			if !contains(p.Widens, want) {
				t.Fatalf("missing flag %s in %v", want, p.Widens)
			}
		}
		if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p)); err != nil {
			t.Fatal(err)
		}
		sp, _ := f.storedProfile(p.Profile)
		if len(sp.Services) != 2 {
			t.Fatalf("services: %v", sp.Services)
		}
		gh := sp.Services["github"]
		if len(gh.Approve) != 1 || gh.Approve[0].Methods[0] != "DELETE" || gh.Rate.String() != "600/h" || len(sp.Leases) != 0 {
			t.Fatalf("github rules: %+v leases=%v", gh, sp.Leases)
		}
	})
	t.Run("hermes-like honours the service list", func(t *testing.T) {
		f := newFixture(t)
		_, e := f.file("nA", "claude-devbox", tmpl("hermes-like", &contract.EnrollmentParams{Services: []string{"github"}, Namespace: "work/devbox"}))
		p := f.plan(e.ID)
		if strings.Contains(strings.Join(p.Summary, "\n"), "jira:") || !strings.Contains(strings.Join(p.Summary, "\n"), "work/devbox/**") {
			t.Fatalf("summary: %v", p.Summary)
		}
	})
	t.Run("ci needs services, copies only dynamic leases and caps their TTL", func(t *testing.T) {
		f := newFixture(t)
		_, _, err := f.svc.Create(ctx, taggedNode("nA"), authority, f.request(newKey(), "ci-bot", tmpl("ci", nil)))
		wantCode(t, err, contract.CodeInvalidRequest)

		_, e := f.file("nB", "ci-bot", tmpl("ci", &contract.EnrollmentParams{Services: []string{"github"}, Leases: []string{"pg-analytics"}}))
		p := f.plan(e.ID)
		if !contains(p.Widens, "lease_dynamic") {
			t.Fatalf("flags: %v", p.Widens)
		}
		if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p)); err != nil {
			t.Fatal(err)
		}
		sp, _ := f.storedProfile(p.Profile)
		l := sp.Leases["pg-analytics"]
		if l.Mode != contract.LeaseDynamic || l.TTL.D().Minutes() != 30 || l.MaxTTL.D().Hours() != 4 || l.Role != "readonly" || l.Secret != "db/admin" {
			t.Fatalf("lease: %+v", l)
		}
		if sp.Services["github"].Rate.String() != "300/h" || sp.KeyTTL != 0 || sp.Enrollment != contract.EnrollApprove {
			t.Fatalf("profile: %+v", sp)
		}
	})
	t.Run("hostile params", func(t *testing.T) {
		for name, params := range map[string]*contract.EnrollmentParams{
			"wildcard namespace":   {Namespace: "**"},
			"absolute namespace":   {Namespace: "/etc"},
			"traversal namespace":  {Namespace: "a/../b"},
			"uppercase namespace":  {Namespace: "Agents/X"},
			"builder with service": {Services: []string{"github"}},
			"builder with lease":   {Leases: []string{"pg-analytics"}},
		} {
			t.Run(name, func(t *testing.T) {
				f := newFixture(t)
				_, _, err := f.svc.Create(ctx, taggedNode("nA"), authority, f.request(newKey(), "claude-devbox", tmpl("builder-namespace-only", params)))
				wantCode(t, err, contract.CodeInvalidRequest)
			})
		}
	})
	t.Run("every template output validates and never grants reveal, auto, static or ssh_cert", func(t *testing.T) {
		f := newFixture(t)
		st, _ := f.host.State(ctx)
		for _, name := range enrollment.TemplateNames() {
			tp := enrollment.Templates[name]
			params := contract.EnrollmentParams{Services: []string{"github", "jira"}, Leases: []string{"pg-analytics"}}
			if name == "builder-namespace-only" {
				params = contract.EnrollmentParams{}
			}
			if name == "hermes-like" {
				params.Leases = nil
			}
			spec, err := tp.Build(params, "x", tag, st.Policy)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if spec.AllowReveal || spec.Enrollment != contract.EnrollApprove || spec.KeyTTL != 0 || !slices.Equal(spec.Tailnet.Tags, []string{tag}) {
				t.Fatalf("%s: %+v", name, spec)
			}
			for ln, l := range spec.Leases {
				if l.Mode != contract.LeaseDynamic {
					t.Fatalf("%s lease %s is %s", name, ln, l.Mode)
				}
			}
			doc, _ := f.host.Marshal(contract.Policy{Version: 1, Profiles: map[string]contract.ProfileSpec{name + "-x": spec}, Services: st.Policy.Services})
			if _, errs := policy.CompileDoc(doc); len(errs) > 0 {
				t.Fatalf("%s does not compile: %v", name, errs)
			}
		}
	})
}

// The diff is what the operator reads (ADR §4.3).
func TestPlanDiffContents(t *testing.T) {
	f := newFixture(t)
	_, e := f.file("nA", "claude-devbox", tmpl("hermes-like", &contract.EnrollmentParams{Services: []string{"github"}}))
	p := f.plan(e.ID)
	if len(p.Diff) == 0 {
		t.Fatal("a created profile must show a diff")
	}
	var kinds, text []string
	for _, r := range p.Diff {
		kinds = append(kinds, r.Kind)
		text = append(text, r.Summary)
		if r.Profile != "" && r.Profile != p.Profile {
			t.Fatalf("diff row for another profile: %+v", r)
		}
		if r.Direction != "widened" {
			t.Fatalf("a new profile widens everything it grants: %+v", r)
		}
	}
	if !contains(kinds, "profile_added") {
		t.Fatalf("kinds: %v", kinds)
	}
	joined := strings.Join(text, "\n")
	if !strings.Contains(joined, p.Profile) || !strings.Contains(joined, "github") {
		t.Fatalf("diff text does not name the profile and service:\n%s", joined)
	}
	if p.PlanDigest == "" || p.PolicyVersion != 1 || p.PolicySHA256 == "" {
		t.Fatalf("binding fields: %+v", p)
	}
	// The summary is the same function the policy screen uses.
	sp, _ := f.storedProfile("hermes")
	if len(enrollment.Summarize(sp)) == 0 {
		t.Fatal("Summarize returned nothing for a real profile")
	}
}

// The operator can replace what was requested (m13); it is previewed, flagged and audited as both.
func TestOperatorOverride(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	_, e := f.file("nA", "claude-devbox", tmpl("hermes-like", nil))
	over := contract.EnrollmentAccess{Kind: contract.AccessTemplate, Name: "builder-namespace-only"}
	p, err := f.svc.Preview(ctx, f.op(), e.ID, contract.EnrollmentPreviewOptions{AccessOverride: &over})
	if err != nil {
		t.Fatal(err)
	}
	if p.AccessOverride == nil || p.Effective.Name != "builder-namespace-only" || !contains(p.Widens, enrollment.FlagOperatorOverrid) || p.Profile != "builder-namespace-only-claude-devbox" {
		t.Fatalf("plan: %+v", p)
	}
	if _, err := f.svc.Approve(ctx, f.op(), e.ID, approvalFor(p)); err != nil {
		t.Fatal(err)
	}
	var meta map[string]any
	for _, ev := range f.audit.all() {
		if ev.Action == "enrollment.approve" {
			meta = ev.Meta
		}
	}
	if meta["requested"] != "template:hermes-like" || meta["approving"] != "template:builder-namespace-only" || meta["operator_override"] != true {
		t.Fatalf("audit must record both: %v", meta)
	}
	// An override naming nothing that exists is refused.
	_, e2 := f.file("nB", "other", tmpl("hermes-like", nil))
	bad := contract.EnrollmentAccess{Kind: contract.AccessProfile, Name: "ghost"}
	_, err = f.svc.Preview(ctx, f.op(), e2.ID, contract.EnrollmentPreviewOptions{AccessOverride: &bad})
	wantCode(t, err, contract.CodeProfileUnknown)
}

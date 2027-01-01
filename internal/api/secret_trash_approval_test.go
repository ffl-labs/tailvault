// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// Restoring with some of the removed entries ticked must not bring access back
// with less approval than it had, and must warn about an operator secret that a
// ticked rotate entry lets agents replace.

const approvalBase = `use: { paths: ["agents/builder/**"] }`

// approvalEnv is a vault whose policy is the test policy with the builder's use
// rules replaced by use, and with a secret set named shared when sets is set.
func approvalEnv(t *testing.T, use, sets string, paths ...string) *senv {
	t.Helper()
	e := newSecretsEnv(t, spo{}, withTrash)
	for _, p := range paths {
		e.bulkSecret(p)
	}
	e.applyApprovalPolicy(use, sets)
	return e
}

func (e *senv) applyApprovalPolicy(use, sets string) {
	e.t.Helper()
	p := secretsPolicy(spo{})
	if sets != "" {
		p = strings.Replace(p, "\nprofiles:", "\nsecret_sets:\n  shared:\n"+sets+"\nprofiles:", 1)
	}
	p = strings.Replace(p, approvalBase, use, 1)
	if rec := e.putPolicy(strings.NewReader(p)); rec.Code != 200 {
		e.t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
}

func setTick(list, entry string) map[string]any {
	return map[string]any{"list": list, "entry": entry, "set": "shared"}
}

func restoreBody(path string, ticks ...map[string]any) map[string]any {
	b := map[string]any{"paths": []string{path}}
	if len(ticks) > 0 {
		r := make([]any, 0, len(ticks))
		for _, tk := range ticks {
			r = append(r, tk)
		}
		b["regrant"] = r
	}
	return b
}

// wantRefusedForApproval checks that the preview refuses and the apply cannot follow.
func wantRefusedForApproval(t *testing.T, e *senv, path string, ticks ...map[string]any) {
	t.Helper()
	body := restoreBody(path, ticks...)
	pre := e.restorePreview(body)
	if pre.OK || pre.PlanDigest != "" || len(pre.Problems) == 0 ||
		!strings.Contains(pre.Problems[0].Detail, "no approval") || !strings.Contains(pre.Problems[0].Detail, "tick the approval entry too") {
		t.Fatalf("a partial tick was accepted: %+v", pre)
	}
	if rec := e.restoreWith(body, pre); rec.Code != 400 && rec.Code != 409 {
		t.Fatalf("applying a refused plan: %d %s", rec.Code, rec.Body)
	}
	if e.secretExists(path) {
		t.Fatal("a refused restore restored")
	}
}

// wantApprovalKept previews and applies the ticks and checks that the profile
// still needs an approval: no widening flag, no acknowledgement asked for.
func wantApprovalKept(t *testing.T, e *senv, path string, ticks ...map[string]any) {
	t.Helper()
	body := restoreBody(path, ticks...)
	pre := e.restorePreview(body)
	if !pre.OK || pre.Regrant == nil || len(pre.Regrant.Flags) != 0 || pre.Regrant.ConfirmRequired {
		t.Fatalf("ticks %v: %+v problems=%+v", ticks, pre.Regrant, pre.Problems)
	}
	for _, nu := range pre.Regrant.Reach.NewlyUsable {
		if nu.Tier != "ask" {
			t.Fatalf("the restored access is %q, want ask: %+v", nu.Tier, nu)
		}
	}
	if rec := e.restoreWith(body, pre); rec.Code != 200 {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
}

func TestRestorePartialTickKeepsTheApprovalOnTheProfile(t *testing.T) {
	use := `use: { paths: ["agents/builder/**"], operator_paths: ["team/app/one"], approve_operator_paths: ["team/app/one"] }`
	imm := tick("use.operator_paths", "team/app/one", "builder")
	app := tick("use.approve_operator_paths", "team/app/one", "builder")
	restored := func(t *testing.T, ticks ...map[string]any) {
		e := approvalEnv(t, use, "", "team/app/one")
		deleteOne(t, e, "team/app/one")
		if strings.Contains(e.policyText(), "team/app/one") {
			t.Fatal("the delete kept an entry")
		}
		if len(ticks) == 0 {
			return
		}
		if len(ticks) == 1 && ticks[0]["list"] == "use.operator_paths" {
			wantRefusedForApproval(t, e, "team/app/one", ticks...)
			return
		}
		wantApprovalKept(t, e, "team/app/one", ticks...)
		if !e.secretExists("team/app/one") || !strings.Contains(e.policyText(), "approve_operator_paths") {
			t.Fatalf("restore did not land:\n%s", e.policyText())
		}
	}
	t.Run("immediate only is refused", func(t *testing.T) { restored(t, imm) })
	t.Run("approval only is allowed", func(t *testing.T) { restored(t, app) })
	t.Run("both give the approval tier", func(t *testing.T) { restored(t, imm, app) })
}

func TestRestorePartialTickSeesApprovalEntriesInASet(t *testing.T) {
	// The approval is in a set the profile uses; immediate use is on the profile.
	t.Run("approve in set, immediate on profile", func(t *testing.T) {
		e := approvalEnv(t, `use: { paths: ["agents/builder/**"], operator_paths: ["team/app/one"], sets: [shared] }`,
			`    approve_operator_paths: ["team/app/one"]`, "team/app/one")
		deleteOne(t, e, "team/app/one")
		wantRefusedForApproval(t, e, "team/app/one", tick("use.operator_paths", "team/app/one", "builder"))
		wantApprovalKept(t, e, "team/app/one", tick("use.operator_paths", "team/app/one", "builder"),
			setTick("approve_operator_paths", "team/app/one"))
	})
	// The reverse: immediate use in the set, the approval on the profile.
	t.Run("immediate in set, approve on profile", func(t *testing.T) {
		e := approvalEnv(t, `use: { paths: ["agents/builder/**"], approve_operator_paths: ["team/app/one"], sets: [shared] }`,
			`    operator_paths: ["team/app/one"]`, "team/app/one")
		deleteOne(t, e, "team/app/one")
		wantRefusedForApproval(t, e, "team/app/one", setTick("operator_paths", "team/app/one"))
		wantApprovalKept(t, e, "team/app/one", setTick("operator_paths", "team/app/one"),
			tick("use.approve_operator_paths", "team/app/one", "builder"))
	})
}

// When the approval entry cannot be put back because the policy already holds
// it, the path is still behind an approval and the immediate entry can be ticked.
func TestRestoreImmediateTickIsFineWhileThePolicyStillGatesThePath(t *testing.T) {
	e := approvalEnv(t, `use: { paths: ["agents/builder/**"], operator_paths: ["team/app/one"], approve_operator_paths: ["team/app/one"] }`, "", "team/app/one")
	deleteOne(t, e, "team/app/one")
	e.applyApprovalPolicy(`use: { paths: ["agents/builder/**"], approve_operator_paths: ["team/app/one"] }`, "")
	pre := e.restorePreview(restoreBody("team/app/one"))
	var gated bool
	for _, en := range pre.Secrets[0].RemovedEntries {
		if en.List == "use.approve_operator_paths" {
			gated = strings.Contains(en.Unavailable, "already has")
		}
	}
	if !gated {
		t.Fatalf("setup: the approval entry should be unavailable: %+v", pre.Secrets[0].RemovedEntries)
	}
	wantApprovalKept(t, e, "team/app/one", tick("use.operator_paths", "team/app/one", "builder"))
}

// A ticked rotate entry lets the profile's agents write a new version over an
// operator secret: the preview says so, as it does for a create or an import.
func TestRestoreWarnsWhenATickedRotateEntryLetsAgentsReplaceTheSecret(t *testing.T) {
	e := entryEnv(t, withTrash)
	deleteOne(t, e, "team/app/two")
	landing := func(pre api.TrashRestoreResult) bool {
		return slices.ContainsFunc(pre.Secrets[0].Warnings, func(w string) bool { return strings.Contains(w, "can write new versions") })
	}
	plain := e.restorePreview(restoreBody("team/app/two"))
	if landing(plain) {
		t.Fatalf("no entry ticked, no agent can rotate it: %v", plain.Secrets[0].Warnings)
	}
	body := restoreBody("team/app/two", tick("rotate.paths", "team/app/two", "builder"))
	pre := e.restorePreview(body)
	if !pre.OK || !landing(pre) {
		t.Fatalf("a ticked rotate entry gave no landing warning: ok=%v %v", pre.OK, pre.Secrets[0].Warnings)
	}
	if n := strings.Count(strings.Join(pre.Secrets[0].Warnings, "\n"), "can write new versions"); n != 1 {
		t.Fatalf("the warning is shown %d times", n)
	}
	// The warning is part of what the operator approves: another digest.
	if pre.PlanDigest == plain.PlanDigest {
		t.Fatal("the digest does not cover the warning")
	}
}

// A crafted record whose entry is a wildcard that would reach a live restricted/
// secret is refused, whatever the entry's first segment looks like.
func TestRestoreRefusesATickThatWouldReachRestrictedPaths(t *testing.T) {
	e := entryEnv(t, withTrash)
	// A live agent-written secret under restricted/, written straight to the store.
	now := e.clk.Now()
	sec := contract.Secret{ID: "sec_restricted_probe", Path: "restricted/zone/key", Kind: contract.SecretGeneric, CurrentVersion: 1, CreatedAt: now, Origin: contract.OriginAgent, CreatedBy: "agt_probe"}
	ver := contract.SecretVersion{SecretID: sec.ID, Version: 1, Envelope: contract.Envelope{Version: 1, KeyID: "k", WrappedDEK: []byte("x"), Nonce: []byte("n"), Ciphertext: []byte("c")}, CreatedBy: "agt_probe", WriterProfile: "revealer", CreatedAt: now, Status: contract.VersionActive, AADVersion: 2}
	if err := e.st.CreateSecret(context.Background(), sec, ver); err != nil {
		t.Fatal(err)
	}
	e.bulkSecret("crafted/zone/key")
	e.trashCrafted("crafted/zone/key", []map[string]any{tick("use.paths", "**/zone/key", "revealer")})
	body := restoreBody("crafted/zone/key", tick("use.paths", "**/zone/key", "revealer"))
	pre := e.restorePreview(body)
	if pre.OK || pre.PlanDigest != "" || !slices.ContainsFunc(pre.Problems, func(p api.BulkDeleteProblem) bool {
		return p.Path == "restricted/zone/key" && strings.Contains(p.Detail, "restricted/")
	}) {
		t.Fatalf("a wildcard reaching restricted/ was accepted: %+v", pre)
	}
	if rec := e.restoreWith(body, pre); rec.Code != 400 && rec.Code != 409 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if e.secretExists("crafted/zone/key") {
		t.Fatal("a refused restore restored")
	}
}

// The restored secret counts as usable in the reach even when its only version
// is still waiting for approval.
func TestRestoreReachCountsASecretWhoseOnlyVersionIsPending(t *testing.T) {
	e := entryEnv(t, withTrash)
	// An operator secret whose only version waits for approval, written straight
	// to the store: it has no current version.
	now := e.clk.Now()
	sec := contract.Secret{ID: "sec_pending_probe", Path: "pend/app/one", Kind: contract.SecretGeneric, CreatedAt: now, Origin: contract.OriginOperator, CreatedBy: "op"}
	ver := contract.SecretVersion{SecretID: sec.ID, Version: 1, Envelope: contract.Envelope{Version: 1, KeyID: "k", WrappedDEK: []byte("x"), Nonce: []byte("n"), Ciphertext: []byte("c")}, CreatedBy: "op", CreatedAt: now, Status: contract.VersionPending}
	if err := e.st.CreateSecret(context.Background(), sec, ver); err != nil {
		t.Fatal(err)
	}
	if got := e.mustSecret("pend/app/one"); got.CurrentVersion != 0 {
		t.Fatalf("setup: %+v", got)
	}
	tk := tick("use.operator_paths", "pend/app/one", "builder")
	e.trashCrafted("pend/app/one", []map[string]any{tk})
	pre := e.restorePreview(restoreBody("pend/app/one", tk))
	if !pre.OK || pre.Regrant == nil || pre.Regrant.Reach.TotalNewlyUsable != 1 {
		t.Fatalf("the restored secret must count as usable: ok=%v problems=%+v regrant=%+v", pre.OK, pre.Problems, pre.Regrant)
	}
}

// A secret that appears at the path between the preview and the transaction is
// caught by the plan made again inside the transaction, with or without ticks.
func TestRestoreReplansInsideTheTransaction(t *testing.T) {
	for _, withTicks := range []bool{false, true} {
		name := "no ticks"
		if withTicks {
			name = "ticks"
		}
		t.Run(name, func(t *testing.T) {
			var bt *beforeTx
			var inner contract.Store
			e := entryEnv(t, withTrash, func(c *api.Config) { inner = c.Store; bt = &beforeTx{Store: c.Store}; c.Store = bt })
			afterDelete := deleteOne(t, e, "team/app/one")
			var body map[string]any
			if withTicks {
				body = restoreBody("team/app/one", tick("use.operator_paths", "team/app/one", "builder"))
			} else {
				body = restoreBody("team/app/one")
			}
			pre := e.restorePreview(body)
			if !pre.OK {
				t.Fatalf("preview: %+v", pre)
			}
			// What a move leaves behind, written directly: the apply holds the
			// lock a move would need, so the write goes around it.
			other := e.bulkSecret("team/app/other")
			bt.hook = func() {
				a := contract.SecretAlias{OldPath: "team/app/one", SecretID: other.ID, CreatedAt: e.clk.Now(), ExpiresAt: e.clk.Now().Add(30 * 24 * time.Hour)}
				if err := inner.PutSecretAlias(context.Background(), a); err != nil {
					t.Errorf("alias: %v", err)
				}
			}
			bt.armed.Store(true)
			var rec *httptest.ResponseRecorder
			if withTicks {
				rec = e.restoreWith(body, pre)
			} else {
				rec = e.restoreApply(body, pre)
			}
			if rec.Code != 409 || !strings.Contains(rec.Body.String(), "can no longer be applied") {
				t.Fatalf("restore after the path was taken: %d %s", rec.Code, rec.Body)
			}
			if e.secretExists("team/app/one") || e.policyDoc().Version != afterDelete.Version || strings.Contains(e.policyText(), "team/app/one") {
				t.Fatal("a refused restore changed something")
			}
		})
	}
}

// wantRefusedWithoutTickFix checks that the preview refuses an immediate-only
// tick and tells the operator to untick it rather than to tick an approval
// entry that cannot bring the approval back.
func wantRefusedWithoutTickFix(t *testing.T, e *senv, path string, ticks ...map[string]any) {
	t.Helper()
	body := restoreBody(path, ticks...)
	pre := e.restorePreview(body)
	if pre.OK || pre.PlanDigest != "" || len(pre.Problems) == 0 {
		t.Fatalf("the tick was accepted: %+v", pre)
	}
	d := pre.Problems[0].Detail
	if !strings.Contains(d, "no approval") || !strings.Contains(d, "untick the entry that allows immediate use") ||
		!strings.Contains(d, "access page") || strings.Contains(d, "tick the approval entry too") {
		t.Fatalf("wording: %s", d)
	}
	if rec := e.restoreWith(body, pre); rec.Code != 400 && rec.Code != 409 {
		t.Fatalf("applying a refused plan: %d %s", rec.Code, rec.Body)
	}
	if e.secretExists(path) {
		t.Fatal("a refused restore restored")
	}
}

const approvalUseSet = `use: { paths: ["agents/builder/**"], operator_paths: ["team/app/one"], sets: [shared] }`
const approvalUseNoSet = `use: { paths: ["agents/builder/**"], operator_paths: ["team/app/one"] }`

// The approval came from a set that the policy no longer has, or that the
// profile no longer uses: what applied when the secret was deleted decides.
func TestRestoreRefusesAnImmediateTickWhenTheApprovalCameFromASetThatIsGone(t *testing.T) {
	newEnv := func(t *testing.T) *senv {
		e := approvalEnv(t, approvalUseSet, `    approve_operator_paths: ["team/app/one"]`, "team/app/one")
		deleteOne(t, e, "team/app/one")
		return e
	}
	imm := tick("use.operator_paths", "team/app/one", "builder")
	t.Run("set removed from the policy", func(t *testing.T) {
		e := newEnv(t)
		e.applyApprovalPolicy(approvalBase, "")
		wantRefusedWithoutTickFix(t, e, "team/app/one", imm)
	})
	t.Run("set kept but the profile no longer uses it", func(t *testing.T) {
		e := newEnv(t)
		e.applyApprovalPolicy(approvalBase, `    operator_paths: ["team/app/other"]`)
		wantRefusedWithoutTickFix(t, e, "team/app/one", imm)
	})
	t.Run("a profile that never used the set is not refused", func(t *testing.T) {
		e := approvalEnv(t, approvalUseNoSet, `    approve_operator_paths: ["team/app/one"]`, "team/app/one")
		// Only the other profile uses the set, so only it needed the approval.
		p := strings.Replace(e.policyText(), "    allow_reveal: true\n", "    allow_reveal: true\n    secrets:\n      use: { sets: [shared] }\n", 1)
		if rec := e.putPolicy(strings.NewReader(p)); rec.Code != 200 {
			t.Fatalf("policy: %d %s", rec.Code, rec.Body)
		}
		deleteOne(t, e, "team/app/one")
		pre := e.restorePreview(restoreBody("team/app/one", imm))
		for _, pr := range pre.Problems {
			if strings.Contains(pr.Detail, "no approval") && strings.Contains(pr.Detail, "profile builder") {
				t.Fatalf("builder was refused for a set it never used: %+v", pr)
			}
		}
		if !pre.OK {
			t.Fatalf("preview: %+v", pre)
		}
	})
}

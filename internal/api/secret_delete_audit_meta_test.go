// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/secretdelete"
)

func metaInt(t *testing.T, m map[string]any, k string) int {
	t.Helper()
	switch n := m[k].(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	}
	t.Fatalf("meta %q is not a number: %v", k, m)
	return 0
}

func metaStrings(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		var out []string
		for _, i := range x {
			if s, ok := i.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func deleteEventFor(t *testing.T, evs []contract.Event, path string) contract.Event {
	t.Helper()
	for _, ev := range evs {
		if ev.Action == "secret.delete" && strings.Contains(ev.Target, path) {
			return ev
		}
	}
	t.Fatalf("no secret.delete event for %s in %+v", path, evs)
	return contract.Event{}
}

// wildcardCommentEnv has a commented policy with the wildcard team/old/* and no
// literal entry for the secrets it covers.
func wildcardCommentEnv(t *testing.T) *senv {
	e := entryEnv(t)
	p := strings.Replace(secretsPolicy(spo{}), `use: { paths: ["agents/builder/**"] }`, `use: { paths: ["agents/builder/**"], operator_paths: ["team/old/*"] } # keep this note`, 1)
	p = "# hand-written header\n" + p
	if rec := e.putPolicy(strings.NewReader(p)); rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	e.bulkSecret("team/old/one")
	e.bulkSecret("team/old/two")
	e.bulkSecret("plain/x")
	return e
}

func TestTickOnlyDeleteAnnouncesPolicyRewriteAndWritesPerSecretMeta(t *testing.T) {
	e := wildcardCommentEnv(t)
	paths := []string{"team/old/one", "team/old/two", "plain/x"}
	base := map[string]any{"paths": paths}

	// Without the tick the policy is not touched and nothing is announced.
	plain := e.deletePreview(base)
	if plain.PolicyVersion != 0 || len(plain.Notes) != 0 || plain.DropsComments || len(plain.EmptyEntries) != 1 || plain.EmptyEntries[0].Selected {
		t.Fatalf("untick preview: %+v", plain)
	}

	body := map[string]any{"paths": paths, "clear_empty": []secretdelete.Ref{plain.EmptyEntries[0].Ref()}}
	before := e.policyDoc()
	pre := e.deletePreview(body)
	if !pre.OK || pre.PolicyVersion != before.Version+1 || len(pre.PolicyEdits) != 0 {
		t.Fatalf("ticked preview: %+v", pre)
	}
	if !pre.DropsComments || !strings.Contains(strings.Join(pre.Notes, " "), "comments") {
		t.Fatalf("comments not announced: %+v", pre)
	}
	if len(pre.EmptyEntries) != 1 || !pre.EmptyEntries[0].Selected {
		t.Fatalf("wildcard not ticked: %+v", pre.EmptyEntries)
	}
	// builder's create/rotate lists are untouched, so nothing is cleared.
	if len(pre.ActivateCleared) != 0 {
		t.Fatalf("activate_cleared: %v", pre.ActivateCleared)
	}
	if e.policyDoc().Version != before.Version {
		t.Fatal("preview changed the policy")
	}

	nAudit := len(e.auditEvents(""))
	if rec := e.deleteApply(body, pre); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(e.policyText(), "team/old/*") || e.policyDoc().Version != before.Version+1 {
		t.Fatalf("wildcard left:\n%s", e.policyText())
	}
	evs := e.auditEvents("")[nAudit:]
	want := "profile builder use.operator_paths team/old/*"
	for _, p := range []string{"team/old/one", "team/old/two"} {
		ev := deleteEventFor(t, evs, p)
		if n := metaInt(t, ev.Meta, "entries_removed"); n != 1 {
			t.Fatalf("%s entries_removed = %d: %v", p, n, ev.Meta)
		}
		if ents := metaStrings(ev.Meta["policy_entries"]); len(ents) != 1 || ents[0] != want {
			t.Fatalf("%s policy_entries = %v", p, ev.Meta["policy_entries"])
		}
	}
	other := deleteEventFor(t, evs, "plain/x")
	if n := metaInt(t, other.Meta, "entries_removed"); n != 0 {
		t.Fatalf("plain/x is not covered by the wildcard: %v", other.Meta)
	}
	if ents := metaStrings(other.Meta["policy_entries"]); slicesContain(ents, want) {
		t.Fatalf("plain/x names the wildcard: %v", ents)
	}
}

func slicesContain(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func TestMultiSecretDeleteCountsEntriesPerSecret(t *testing.T) {
	e := entryEnv(t) // one: operator; two: operator + rotate
	e.bulkSecret("team/app/three")
	body := map[string]any{"paths": []string{"team/app/one", "team/app/two", "team/app/three"}}
	pre := e.deletePreview(body)
	if len(pre.PolicyEdits) != 3 {
		t.Fatalf("edits: %+v", pre.PolicyEdits)
	}
	nAudit := len(e.auditEvents(""))
	if rec := e.deleteApply(body, pre); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	evs := e.auditEvents("")[nAudit:]
	for p, n := range map[string]int{"team/app/one": 1, "team/app/two": 2, "team/app/three": 0} {
		ev := deleteEventFor(t, evs, p)
		if got := metaInt(t, ev.Meta, "entries_removed"); got != n {
			t.Fatalf("%s entries_removed = %d, want %d (batch total %d): %v", p, got, n, len(pre.PolicyEdits), ev.Meta)
		}
		if got := len(metaStrings(ev.Meta["policy_entries"])); n > 0 && got != n {
			t.Fatalf("%s policy_entries: %v", p, ev.Meta["policy_entries"])
		}
	}
}

func TestPolicyCleanupStaleDigestAfterOtherDelete(t *testing.T) {
	e := leftoverEnv(t)
	pre := e.cleanupPreview(nil)
	// Deleting a secret by other means creates a new leftover; the policy SHA stays.
	if err := e.st.DeleteSecret(context.Background(), e.mustSecret("team/app/two").ID); err != nil {
		t.Fatal(err)
	}
	cur := e.policyDoc()
	if cur.SHA256 != pre.PolicySHA256 {
		t.Fatal("policy changed")
	}
	nAudit := len(e.auditEvents(""))
	one := secretdelete.Ref{List: "use.operator_paths", Entry: "team/app/one", Profile: "builder"}
	rec := e.do("POST", "/v1/policy/cleanup", jsonBody(map[string]any{"remove": []secretdelete.Ref{one}, "plan_digest": pre.PlanDigest}),
		asOp("op-fresh"), withHeader("If-Match", `"`+cur.SHA256+`"`))
	if rec.Code != 409 {
		t.Fatalf("stale digest: %d %s", rec.Code, rec.Body)
	}
	if e.policyDoc().Version != cur.Version || len(e.auditEvents("")) != nAudit || !strings.Contains(e.policyText(), "team/app/one") {
		t.Fatal("a refused clean-up changed something")
	}
}

func (e *senv) appendTransferImport(secrets []map[string]any) {
	e.t.Helper()
	_, err := e.audit.Append(context.Background(), contract.Event{
		ActorType: contract.ActorSystem,
		Action:    "secret.transfer_import",
		Decision:  "allow",
		Meta:      map[string]any{"secrets": secrets},
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

func TestPolicyCleanupReadsTransferImportDestinationOnly(t *testing.T) {
	e := leftoverEnv(t)
	find := func(entry string) secretdelete.Entry {
		t.Helper()
		for _, en := range e.cleanupPreview(nil).Entries {
			if en.List == "use.operator_paths" && en.Entry == entry {
				return en
			}
		}
		t.Fatalf("entry %s not listed", entry)
		return secretdelete.Entry{}
	}
	if g := find("ghost/never"); g.Seen || g.Selected {
		t.Fatalf("baseline: %+v", g)
	}
	// An import whose SOURCE path equals a leftover does not mark the leftover as seen.
	e.appendTransferImport([]map[string]any{{"from": "ghost/never", "to": "elsewhere/copy"}})
	if g := find("ghost/never"); g.Seen || g.Selected {
		t.Fatalf("a source path marked the entry seen: %+v", g)
	}
	// The destination does.
	e.appendTransferImport([]map[string]any{{"from": "src/other/vault/path", "to": "ghost/never"}})
	if g := find("ghost/never"); !g.Seen || !g.Selected {
		t.Fatalf("a destination path did not mark the entry seen: %+v", g)
	}
}

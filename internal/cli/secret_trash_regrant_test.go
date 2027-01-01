// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/cli"
)

const regrantEntry = `{"list":"use.operator_paths","entry":"team/old/one","profile":"builder","tier":"immediate"`

func restoreTickResponder(flags string) func(map[string]any, bool) string {
	return func(body map[string]any, dry bool) string {
		ticked := body["regrant"] != nil
		if !dry {
			return `{"ok":true,"restored":["team/old/one"],"secrets":[{"id":"sec_9","path":"team/old/one"}],"regrant":{"policy_version":8,"reach":{"newly_usable":[],"total_newly_usable":1}}}`
		}
		sel, extra := "", ""
		if ticked {
			sel = `,"selected":true`
			extra = `,"regrant":{"selected":1,"policy_version":8,"diff_text":"+ profile builder use team/old/one","reach":{"total_newly_usable":51,"newly_usable":[{"path":"team/old/one","tier":"immediate"}]},"flags":` + flags + `,"confirm_required":true,"profiles":["builder"]}`
		}
		return `{"dry_run":true,"ok":true,"plan_digest":"rdig-` + map[bool]string{true: "ticked", false: "plain"}[ticked] + `","policy_sha256":"sha-a",` +
			`"secrets":[{"id":"sec_9","path":"team/old/one","kind":"api_key","origin":"operator","deleted_at":"2026-01-02T03:04:05Z","versions":2,"profiles":[],"warnings":[],` +
			`"removed_entries":[` + regrantEntry + sel + `},{"list":"use.operator_paths","entry":"gone/x","profile":"old","unavailable":"profile old no longer exists"}]}]` + extra + `}`
	}
}

func TestSecretRestoreRegrantPreviewsAgainAndAppliesWithIfMatch(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	ps := &planServer{}
	ps.serve(r, "POST /v1/secrets/trash/restore", restoreTickResponder(`["wide_reach"]`))
	if err := r.run(cli.RunSecretRestore, "team/old/one", "--regrant", "team/old/one", "--acknowledge", "wide_reach", "--confirm-count", "51", "--apply"); err != nil {
		t.Fatal(err)
	}
	// plain preview, the preview with the tick, then the apply.
	if len(ps.posts) != 3 || !ps.posts[0].dry || !ps.posts[1].dry || ps.posts[2].dry {
		t.Fatalf("posts: %+v", ps.posts)
	}
	if ps.posts[0].body["regrant"] != nil || ps.posts[1].body["regrant"] == nil {
		t.Fatalf("the second preview must carry the tick and the first must not: %v / %v", ps.posts[0].body, ps.posts[1].body)
	}
	ap := ps.posts[2]
	if ap.body["plan_digest"] != "rdig-ticked" || ap.ifMatch != `"sha-a"` {
		t.Errorf("apply must carry the ticked plan's digest and the policy ETag: %+v", ap)
	}
	if ack, _ := ap.body["acknowledge"].([]any); len(ack) != 1 || ack[0] != "wide_reach" || ap.body["confirm_count"] != float64(51) {
		t.Errorf("acknowledgements: %v", ap.body)
	}
	if reg, _ := ap.body["regrant"].([]any); len(reg) != 1 {
		t.Errorf("ticks on apply: %v", ap.body)
	}
	out := r.stdout.String()
	for _, w := range []string{"put back", "unavailable: profile old no longer exists", "51 secret(s) become usable", "--acknowledge wide_reach --confirm-count 51", "policy is now version 8"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
}

func TestSecretRestoreWithoutTicksSendsNoPolicyPrecondition(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	ps := &planServer{}
	ps.serve(r, "POST /v1/secrets/trash/restore", restoreTickResponder(`[]`))
	if err := r.run(cli.RunSecretRestore, "team/old/one", "--apply"); err != nil {
		t.Fatal(err)
	}
	if len(ps.posts) != 2 || ps.posts[1].ifMatch != "" || ps.posts[1].body["regrant"] != nil {
		t.Fatalf("posts: %+v", ps.posts)
	}
	if out := r.stdout.String(); !strings.Contains(out, "not put back") || strings.Contains(out, "become usable") {
		t.Errorf("output: %s", out)
	}
}

func TestSecretRestoreRefusesARegrantTheNoPlanOffers(t *testing.T) {
	for _, entry := range []string{"never/listed", "gone/x"} { // unknown, and unavailable
		r := newRig(t)
		r.env[cli.EnvOperatorCookie] = operatorCook
		ps := &planServer{}
		ps.serve(r, "POST /v1/secrets/trash/restore", restoreTickResponder(`[]`))
		err := r.run(cli.RunSecretRestore, "team/old/one", "--regrant", entry, "--apply")
		if err == nil || !strings.Contains(err.Error(), "--regrant "+entry) {
			t.Fatalf("--regrant %s: %v", entry, err)
		}
		for _, p := range ps.posts {
			if !p.dry {
				t.Fatalf("--regrant %s reached the apply", entry)
			}
		}
	}
}

// A preview the server refuses because a tick would drop an approval is shown
// with the server's wording, and the apply is never sent.
func TestSecretRestorePrintsTheServersApprovalRefusal(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	ps := &planServer{}
	detail := "profile builder would use team/old/one with no approval, but it needed one before the delete; tick the approval entry too"
	ps.serve(r, "POST /v1/secrets/trash/restore", func(body map[string]any, dry bool) string {
		if body["regrant"] == nil {
			return `{"dry_run":true,"ok":true,"plan_digest":"rdig-plain","policy_sha256":"sha-a","secrets":[{"id":"sec_9","path":"team/old/one","kind":"api_key","origin":"operator","deleted_at":"2026-01-02T03:04:05Z","versions":1,"profiles":[],"warnings":[],"removed_entries":[` + regrantEntry + `},{"list":"use.approve_operator_paths","entry":"team/old/one","profile":"builder"}]}]}`
		}
		return `{"dry_run":true,"ok":false,"secrets":[],"problems":[{"path":"team/old/one","code":"conflict","detail":"` + detail + `"}]}`
	})
	err := r.run(cli.RunSecretRestore, "team/old/one", "--regrant", "team/old/one", "--apply")
	if err == nil {
		t.Fatal("a refused plan was applied")
	}
	if !strings.Contains(r.stdout.String(), "tick the approval entry too") {
		t.Errorf("the refusal text is not shown:\n%s", r.stdout.String())
	}
	for _, p := range ps.posts {
		if !p.dry {
			t.Fatal("the apply was sent")
		}
	}
}

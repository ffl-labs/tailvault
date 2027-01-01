// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/ffl-labs/tailvault/internal/cli"
)

const commentsNote = "The policy is re-written as a whole, so the comments in the stored YAML are dropped."

// post is one request a fake plan server received.
type post struct {
	dry     bool
	ifMatch string
	body    map[string]any
}

type planServer struct {
	mu    sync.Mutex
	posts []post
}

func (p *planServer) serve(r *rig, pattern string, respond func(body map[string]any, dry bool) string) {
	r.v.Operator(pattern, func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		dry := req.URL.Query().Get("dry_run") == "true"
		p.mu.Lock()
		p.posts = append(p.posts, post{dry: dry, ifMatch: req.Header.Get("If-Match"), body: body})
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, respond(body, dry))
	})
}

func (p *planServer) dryCount() int {
	n := 0
	for _, x := range p.posts {
		if x.dry {
			n++
		}
	}
	return n
}

const wildcardEntry = `{"list":"use.operator_paths","entry":"team/old/*","profile":"p","tier":"immediate","paths":["team/old/one"],"selected":true}`

func deleteResponder(body map[string]any, dry bool) string {
	_, ticked := body["clear_empty"]
	if !dry {
		return `{"ok":true,"secrets":[{"id":"sec_1","path":"team/old/one"}],"policy_version":8}`
	}
	if !ticked {
		return `{"dry_run":true,"ok":true,"secrets":[{"id":"sec_1","path":"team/old/one"}],"policy_sha256":"sha-a","policy_version":0,"plan_digest":"dig-a",` +
			`"empty_entries":[` + strings.Replace(wildcardEntry, `,"selected":true`, "", 1) + `]}`
	}
	return `{"dry_run":true,"ok":true,"secrets":[{"id":"sec_1","path":"team/old/one"}],"policy_sha256":"sha-a","policy_version":8,"plan_digest":"dig-b",` +
		`"empty_entries":[` + wildcardEntry + `],"activate_cleared":["profile p create"],"notes":["` + commentsNote + `"]}`
}

func TestSecretDeleteClearEmptyPreviewsAgainWithTheTicks(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	ps := &planServer{}
	ps.serve(r, "POST /v1/secrets/delete", deleteResponder)

	if err := r.run(cli.RunSecretDelete, "team/old/one", "--clear-empty", "team/old/*"); err != nil {
		t.Fatal(err)
	}
	if len(ps.posts) != 2 || ps.dryCount() != 2 {
		t.Fatalf("posts: %+v", ps.posts)
	}
	if _, ok := ps.posts[0].body["clear_empty"]; ok {
		t.Fatalf("the first preview carries clear_empty: %v", ps.posts[0].body)
	}
	if ce, _ := ps.posts[1].body["clear_empty"].([]any); len(ce) != 1 {
		t.Fatalf("the second preview lacks clear_empty: %v", ps.posts[1].body)
	}
	out := r.stdout.String()
	for _, want := range []string{"version 8", commentsNote, "profile p create"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestSecretDeleteClearEmptyApplySendsTheSecondPlan(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	ps := &planServer{}
	ps.serve(r, "POST /v1/secrets/delete", deleteResponder)

	if err := r.run(cli.RunSecretDelete, "team/old/one", "--clear-empty", "team/old/*", "--apply"); err != nil {
		t.Fatal(err)
	}
	if len(ps.posts) != 3 || ps.dryCount() != 2 || ps.posts[2].dry {
		t.Fatalf("posts: %+v", ps.posts)
	}
	last := ps.posts[2]
	if last.body["plan_digest"] != "dig-b" {
		t.Errorf("the apply carries the first plan's digest: %v", last.body)
	}
	if last.ifMatch != `"sha-a"` {
		t.Errorf("If-Match: %q", last.ifMatch)
	}
	if ce, _ := last.body["clear_empty"].([]any); len(ce) != 1 {
		t.Errorf("the apply lacks clear_empty: %v", last.body)
	}
	if !strings.Contains(r.stdout.String(), "version 8") {
		t.Errorf("output: %s", r.stdout.String())
	}
}

// cleanupResponder offers two entries, neither ticked by default.
func cleanupResponder(body map[string]any, dry bool) string {
	if !dry {
		return `{"ok":true,"policy_version":8}`
	}
	entries := `"entries":[` +
		`{"list":"use.operator_paths","entry":"ghost/never","profile":"p","tier":"immediate","paths":["ghost/never"]},` +
		`{"list":"create.paths","entry":"team/staged/new","profile":"p","tier":"immediate","paths":["team/staged/new"]}]`
	if _, ok := body["remove"]; !ok || len(body["remove"].([]any)) == 0 {
		return `{"ok":true,"policy_sha256":"sha-a","policy_version":0,"plan_digest":"dig-a",` + entries + `}`
	}
	return `{"ok":true,"policy_sha256":"sha-a","policy_version":8,"plan_digest":"dig-b",` + entries +
		`,"notes":["` + commentsNote + `"]}`
}

func TestPolicyCleanupIncludePreviewsAgainWithTheSelection(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	ps := &planServer{}
	ps.serve(r, "POST /v1/policy/cleanup", cleanupResponder)

	if err := r.run(cli.RunPolicyCleanup, "--include", "ghost/never"); err != nil {
		t.Fatal(err)
	}
	if len(ps.posts) != 2 || ps.dryCount() != 2 {
		t.Fatalf("posts: %+v", ps.posts)
	}
	rm, _ := ps.posts[1].body["remove"].([]any)
	if len(rm) != 1 || rm[0].(map[string]any)["entry"] != "ghost/never" {
		t.Fatalf("second preview remove: %v", ps.posts[1].body)
	}
	out := r.stdout.String()
	for _, want := range []string{"version 8 (from 7)", commentsNote, "[x]"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	ps.posts = nil
	if err := r.run(cli.RunPolicyCleanup, "--include", "ghost/never", "--apply"); err != nil {
		t.Fatal(err)
	}
	if len(ps.posts) != 3 || ps.posts[2].dry {
		t.Fatalf("posts: %+v", ps.posts)
	}
	last := ps.posts[2]
	if rm, _ := last.body["remove"].([]any); len(rm) != 1 || last.body["plan_digest"] != "dig-b" || last.ifMatch != `"sha-a"` {
		t.Fatalf("apply: %+v", last)
	}
	if !strings.Contains(r.stdout.String(), "version 8 (from 7)") {
		t.Errorf("output: %s", r.stdout.String())
	}
}

func TestPolicyCleanupRefusesAnUnknownEntry(t *testing.T) {
	for _, flag := range []string{"--include", "--exclude"} {
		for _, apply := range []bool{false, true} {
			r := newRig(t)
			r.env[cli.EnvOperatorCookie] = operatorCook
			ps := &planServer{}
			ps.serve(r, "POST /v1/policy/cleanup", cleanupResponder)
			args := []string{flag, "typo"}
			if apply {
				args = append(args, "--apply")
			}
			err := r.run(cli.RunPolicyCleanup, args...)
			var xe *cli.ExitError
			if !errors.As(err, &xe) || xe.Code != cli.ExitUsage || !strings.Contains(xe.Msg, "does not offer that entry") {
				t.Fatalf("%s typo apply=%v: %v", flag, apply, err)
			}
			if len(ps.posts) != 1 || !ps.posts[0].dry {
				t.Fatalf("%s typo apply=%v: posts %+v", flag, apply, ps.posts)
			}
		}
	}
}

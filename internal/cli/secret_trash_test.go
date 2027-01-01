// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/cli"
)

func trashDeleteResponder(trash bool) func(map[string]any, bool) string {
	return func(body map[string]any, dry bool) string {
		if !dry {
			return `{"ok":true,"secrets":[{"id":"sec_1","path":"team/old/one"}]}`
		}
		tr := "false"
		if trash {
			tr = "true"
		}
		return `{"dry_run":true,"ok":true,"secrets":[{"id":"sec_1","path":"team/old/one"}],"plan_digest":"dig","trash":` + tr + `,"retention_hours":168}`
	}
}

func TestSecretDeleteTrashAndDestroy(t *testing.T) {
	for _, c := range []struct {
		name    string
		args    []string
		trash   bool
		destroy bool
		want    []string
		absent  string
	}{
		{"trash preview", nil, true, false, []string{"Moves to the trash; destroyed automatically after 7 days; restore with: tailvault secret restore PATH", "dry run"}, "Destroys for good"},
		{"trash apply", []string{"--apply"}, true, false, []string{"moved to the trash: 1 secret(s)"}, "Destroys for good\n"},
		{"destroy preview", []string{"--destroy"}, false, true, []string{"Destroys for good"}, "Moves to the trash"},
		{"destroy apply", []string{"--destroy", "--apply"}, false, true, []string{"Destroys for good", "deleted 1 secret(s)"}, "Moves to the trash"},
		{"server trash off", nil, false, false, []string{"Destroys for good"}, "Moves to the trash"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.env[cli.EnvOperatorCookie] = operatorCook
			ps := &planServer{}
			ps.serve(r, "POST /v1/secrets/delete", trashDeleteResponder(c.trash))
			if err := r.run(cli.RunSecretDelete, append([]string{"team/old/one"}, c.args...)...); err != nil {
				t.Fatal(err)
			}
			for _, p := range ps.posts {
				if got, _ := p.body["destroy"].(bool); got != c.destroy {
					t.Errorf("dry=%v: destroy=%v want %v (body %v)", p.dry, got, c.destroy, p.body)
				}
			}
			out := r.stdout.String()
			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Errorf("output lacks %q:\n%s", w, out)
				}
			}
			if strings.Contains(out, c.absent) {
				t.Errorf("output has %q:\n%s", c.absent, out)
			}
		})
	}
}

const trashListJSON = `{"enabled":true,"retention_hours":168,"items":[` +
	`{"id":"sec_1","path":"team/old/one","kind":"api_key","origin":"operator","created_at":"2026-01-01T00:00:00Z","deleted_at":"2026-01-02T03:04:05Z","deleted_by":"op-1","expires_at":"2026-01-09T03:04:05Z","versions":3,"current_version":3,"removed_entries":[]}]}`

func (r *rig) serveGet(pattern, body string) {
	r.v.Operator(pattern, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, body)
	})
}

func TestSecretTrashList(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	r.serveGet("GET /v1/secrets/trash", trashListJSON)
	if err := r.run(cli.RunSecretTrashList); err != nil {
		t.Fatal(err)
	}
	out := r.stdout.String()
	for _, w := range []string{"PATH", "team/old/one", "api_key", "2026-01-02 03:04", "op-1", "2026-01-09 03:04", "sec_1"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}

	r.json = true
	if err := r.run(cli.RunSecretTrashList); err != nil {
		t.Fatal(err)
	}
	out = r.stdout.String()
	for _, w := range []string{`"enabled":true`, `"path":"team/old/one"`, `"deleted_by":"op-1"`, `"versions":3`} {
		if !strings.Contains(out, w) {
			t.Errorf("json lacks %q:\n%s", w, out)
		}
	}
}

func TestSecretTrashListEmpty(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	r.serveGet("GET /v1/secrets/trash", `{"enabled":false,"retention_hours":0,"items":[]}`)
	if err := r.run(cli.RunSecretTrashList); err != nil {
		t.Fatal(err)
	}
	if out := r.stdout.String(); !strings.Contains(out, "the trash is empty") || !strings.Contains(out, "off on this server") {
		t.Errorf("output: %s", out)
	}
}

const restorePlanJSON = `{"dry_run":true,"ok":true,"plan_digest":"rdig","notes":["Policy entries that still cover a path apply to the restored secret."],` +
	`"secrets":[{"id":"sec_9","path":"team/old/one","kind":"api_key","origin":"operator","deleted_at":"2026-01-02T03:04:05Z","versions":2,` +
	`"profiles":["builder"],"warnings":["profile builder can use it as soon as it is back","1 policy entries were removed with it and are not put back"],` +
	`"removed_entries":[{"list":"use.operator_paths","entry":"team/old/one","profile":"builder","tier":"immediate"}]}]}`

func restoreResponder(body map[string]any, dry bool) string {
	if dry {
		return restorePlanJSON
	}
	return `{"ok":true,"restored":["team/old/one"],"secrets":[{"id":"sec_9","path":"team/old/one"}]}`
}

func TestSecretRestoreDryRunThenApply(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	ps := &planServer{}
	ps.serve(r, "POST /v1/secrets/trash/restore", restoreResponder)

	if err := r.run(cli.RunSecretRestore, "team/old/one", "team/folder/"); err != nil {
		t.Fatal(err)
	}
	if len(ps.posts) != 1 || !ps.posts[0].dry {
		t.Fatalf("a dry run must only preview: %+v", ps.posts)
	}
	if p, _ := ps.posts[0].body["paths"].([]any); len(p) != 1 || p[0] != "team/old/one" {
		t.Errorf("paths: %v", ps.posts[0].body)
	}
	if p, _ := ps.posts[0].body["prefixes"].([]any); len(p) != 1 || p[0] != "team/folder/" {
		t.Errorf("prefixes: %v", ps.posts[0].body)
	}
	out := r.stdout.String()
	for _, w := range []string{"1 secret(s) to restore", "team/old/one", "builder", "warning: profile builder can use it", "not put back", "use.operator_paths", "dry run: nothing was restored"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}

	ps.posts = nil
	if err := r.run(cli.RunSecretRestore, "team/old/one", "--apply"); err != nil {
		t.Fatal(err)
	}
	if len(ps.posts) != 2 || !ps.posts[0].dry || ps.posts[1].dry {
		t.Fatalf("posts: %+v", ps.posts)
	}
	last := ps.posts[1].body
	if last["plan_digest"] != "rdig" {
		t.Errorf("apply lacks the plan digest: %v", last)
	}
	if ids, _ := last["ids"].([]any); len(ids) != 1 || ids[0] != "sec_9" {
		t.Errorf("apply names the planned copy: %v", last)
	}
	if !strings.Contains(r.stdout.String(), "restored 1 secret(s)") {
		t.Errorf("output: %s", r.stdout.String())
	}
}

func TestSecretRestoreByID(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	ps := &planServer{}
	ps.serve(r, "POST /v1/secrets/trash/restore", restoreResponder)
	if err := r.run(cli.RunSecretRestore, "--id", "sec_9"); err != nil {
		t.Fatal(err)
	}
	if ids, _ := ps.posts[0].body["ids"].([]any); len(ids) != 1 || ids[0] != "sec_9" {
		t.Fatalf("body: %v", ps.posts[0].body)
	}
}

func TestSecretRestoreRefusesOnConflict(t *testing.T) {
	const conflict = `{"dry_run":true,"ok":false,"secrets":[],"problems":[{"path":"team/old/one","code":"conflict","detail":"a secret already exists at this path; a restore never overwrites"}]}`
	for _, apply := range []bool{false, true} {
		r := newRig(t)
		r.env[cli.EnvOperatorCookie] = operatorCook
		ps := &planServer{}
		ps.serve(r, "POST /v1/secrets/trash/restore", func(map[string]any, bool) string { return conflict })
		args := []string{"team/old/one"}
		if apply {
			args = append(args, "--apply")
		}
		err := r.run(cli.RunSecretRestore, args...)
		var xe *cli.ExitError
		if err == nil || errors.As(err, &xe) && xe.Code == cli.ExitUsage {
			t.Fatalf("apply=%v: want a conflict refusal, got %v", apply, err)
		}
		if len(ps.posts) != 1 || !ps.posts[0].dry {
			t.Fatalf("apply=%v: a refused plan must not be applied: %+v", apply, ps.posts)
		}
		if !strings.Contains(r.stdout.String(), "a restore never overwrites") {
			t.Errorf("apply=%v: the conflict is not shown:\n%s", apply, r.stdout.String())
		}
	}
}

func TestSecretRestoreNeedsATarget(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	var xe *cli.ExitError
	if err := r.run(cli.RunSecretRestore); !errors.As(err, &xe) || xe.Code != cli.ExitUsage {
		t.Fatalf("got %v", err)
	}
}

const destroyPlanJSON = `{"dry_run":true,"ok":true,"plan_digest":"ddig","secrets":[` +
	`{"id":"sec_1","path":"team/old/one","kind":"api_key","deleted_at":"2026-01-02T03:04:05Z","versions":1},` +
	`{"id":"sec_2","path":"team/old/one","kind":"api_key","deleted_at":"2026-01-01T03:04:05Z","versions":2}]}`

func TestSecretTrashDestroyDryRunIsTheDefault(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	ps := &planServer{}
	ps.serve(r, "POST /v1/secrets/trash/destroy", func(map[string]any, bool) string { return destroyPlanJSON })
	if err := r.run(cli.RunSecretTrashDestroy, "team/old/one"); err != nil {
		t.Fatal(err)
	}
	if len(ps.posts) != 1 || !ps.posts[0].dry {
		t.Fatalf("posts: %+v", ps.posts)
	}
	out := r.stdout.String()
	for _, w := range []string{"2 trashed secret(s) to destroy for good", "sec_1", "sec_2", "dry run: nothing was destroyed"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
}

func TestSecretTrashDestroyApplyNamesThePlannedCopies(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	ps := &planServer{}
	ps.serve(r, "POST /v1/secrets/trash/destroy", func(_ map[string]any, dry bool) string {
		if dry {
			return destroyPlanJSON
		}
		return strings.Replace(destroyPlanJSON, `"dry_run":true`, `"dry_run":false`, 1)
	})
	if err := r.run(cli.RunSecretTrashDestroy, "team/old/one", "--apply"); err != nil {
		t.Fatal(err)
	}
	if len(ps.posts) != 2 || !ps.posts[0].dry || ps.posts[1].dry {
		t.Fatalf("posts: %+v", ps.posts)
	}
	if ids, _ := ps.posts[1].body["ids"].([]any); len(ids) != 2 {
		t.Errorf("apply body: %v", ps.posts[1].body)
	}
	if ps.posts[1].body["plan_digest"] != "ddig" {
		t.Errorf("the apply must carry the preview's plan_digest: %v", ps.posts[1].body)
	}
	if !strings.Contains(r.stdout.String(), "destroyed 2 trashed secret(s) for good") {
		t.Errorf("output: %s", r.stdout.String())
	}
}

func TestSecretTrashDestroyRefusesWhenNothingMatches(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	ps := &planServer{}
	ps.serve(r, "POST /v1/secrets/trash/destroy", func(map[string]any, bool) string {
		return `{"dry_run":true,"ok":false,"secrets":[],"problems":[{"path":"nope","code":"not_found","detail":"nothing in the trash at this path"}]}`
	})
	if err := r.run(cli.RunSecretTrashDestroy, "nope", "--apply"); err == nil {
		t.Fatal("want a refusal")
	}
	if len(ps.posts) != 1 {
		t.Fatalf("posts: %+v", ps.posts)
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
)

func TestParseMoveMap(t *testing.T) {
	// The generator's TSV (old, new, status, note), a header, comments, a keep row
	// (same path) and an unmapped row (no new path): only real moves come out.
	tsv := "old\tnew\tstatus\tnote\n" +
		"# comment\n" +
		"shared/prod/dns/A\tshared/dns/A\tok\t\n" +
		"hermes/prod/B\tshared/hermes/B\tmoved\tmerged with shared/prod/hermes; both granted\n" +
		"agents/hermes/keep\tagents/hermes/keep\tkeep\tunchanged\n" +
		"tooling/prod/apis/NOPE\t\tUNMAPPED\tno rule\n" +
		"\n"
	got, err := cli.ParseMoveMap([]byte(tsv))
	if err != nil || len(got) != 2 {
		t.Fatalf("tsv: %+v %v", got, err)
	}
	b, _ := json.Marshal(got)
	if string(b) != `[{"from":"shared/prod/dns/A","to":"shared/dns/A"},{"from":"hermes/prod/B","to":"shared/hermes/B"}]` {
		t.Fatalf("tsv: %s", b)
	}
	// Plain "OLD NEW" lines work too.
	got, err = cli.ParseMoveMap([]byte("a/b/c  d/e/f\r\n  g/h/i j/k/l extra column\n"))
	if err != nil || len(got) != 2 || got[1].To != "j/k/l" {
		t.Fatalf("spaces: %+v %v", got, err)
	}
	// A line that is not a pair of paths is an error that names the line.
	if _, err := cli.ParseMoveMap([]byte("a/b/c d/e/f\nnonsense here\n")); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("junk line: %v", err)
	}
}

func TestSecretMoveDryRunThenApply(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	plan := `{"dry_run":true,"ok":true,"moves":[{"secret_id":"sec_1","from":"shared/prod/dns/A","to":"shared/dns/A","kind":"api_key","versions":2,"resealed":2}],
	  "problems":[],"collisions":[],"policy_sha256":"` + strings.Repeat("c", 64) + `","policy_version":9,"plan_digest":"digest-1","grace_days":7,
	  "diff_text":"- shared/prod/dns/* (hermes)\n+ shared/dns/* (hermes)","policy_edits":[{"where":"profile hermes secrets.use.operator_paths","old":"shared/prod/dns/*","new":["shared/dns/*"]}],
	  "access_unchanged":true,"profiles_checked":["hermes"]}`
	var queries, ifMatch []string
	var bodies []map[string]any
	r.v.Operator("POST /v1/secrets/move", func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		queries, ifMatch, bodies = append(queries, req.URL.RawQuery), append(ifMatch, req.Header.Get("If-Match")), append(bodies, m)
		w.Header().Set("Content-Type", "application/json")
		if req.URL.Query().Get("dry_run") == "true" {
			io.WriteString(w, plan)
			return
		}
		io.WriteString(w, strings.Replace(strings.Replace(plan, `"dry_run":true`, `"dry_run":false`, 1), `"policy_version":9`, `"policy_version":10`, 1))
	})

	// Default is a dry run: one request, says so, prints old -> new, diff and the proof.
	if err := r.run(cli.RunSecretMove, "shared/prod/dns/A", "shared/dns/A"); err != nil {
		t.Fatal(err)
	}
	out := r.stdout.String()
	for _, want := range []string{"shared/prod/dns/A -> shared/dns/A", "policy entries rewritten", "access unchanged", "dry run: nothing was changed", "--apply"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run output lacks %q:\n%s", want, out)
		}
	}
	if len(queries) != 1 || queries[0] != "dry_run=true" || ifMatch[0] != "" {
		t.Fatalf("a dry run must be exactly one dry_run request: %v %v", queries, ifMatch)
	}

	// --apply with a map file: preview first, then the real run bound to the plan.
	mf := filepath.Join(t.TempDir(), "map.tsv")
	if err := os.WriteFile(mf, []byte("shared/prod/dns/A\tshared/dns/A\tok\t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	queries, ifMatch, bodies = nil, nil, nil
	r.stdout.Reset()
	if err := r.run(cli.RunSecretMove, "--map", mf, "--apply", "--grace-days", "3"); err != nil {
		t.Fatal(err)
	}
	if len(queries) != 2 || queries[0] != "dry_run=true" || queries[1] != "" {
		t.Fatalf("apply = preview then real run: %v", queries)
	}
	if ifMatch[1] != `"`+strings.Repeat("c", 64)+`"` || bodies[1]["plan_digest"] != "digest-1" || bodies[1]["grace_days"] != float64(3) {
		t.Fatalf("the real run must carry the preview's policy ETag and plan_digest: %v %v", ifMatch, bodies[1])
	}
	if !strings.Contains(r.stdout.String(), "moved 1 secret(s); policy is now version 10") {
		t.Errorf("apply output:\n%s", r.stdout.String())
	}

	// A plan with problems prints them and exits with a conflict, never applies.
	plan = strings.Replace(strings.Replace(plan, `"ok":true`, `"ok":false`, 1), `"problems":[]`,
		`"problems":[{"from":"a/b/c","to":"d/e/f","code":"exists","detail":"a secret already exists at the new path"}]`, 1)
	r.stdout.Reset()
	bodies = nil
	err := r.run(cli.RunSecretMove, "a/b/c", "d/e/f", "--apply")
	var p *contract.Problem
	if err == nil || (!errors.As(err, &p) || p.Code != contract.CodeConflict) || !strings.Contains(r.stdout.String(), "[exists] a/b/c -> d/e/f") {
		t.Fatalf("problems: %v\n%s", err, r.stdout.String())
	}
	if len(bodies) != 1 {
		t.Fatalf("a plan with problems was applied: %d requests", len(bodies))
	}

	// Usage errors.
	var xe *cli.ExitError
	for _, args := range [][]string{{}, {"only-one"}, {"--map", mf, "a/b", "c/d"}} {
		if err := r.run(cli.RunSecretMove, args...); !errors.As(err, &xe) || xe.Code != cli.ExitUsage {
			t.Errorf("%v: %v", args, err)
		}
	}
}

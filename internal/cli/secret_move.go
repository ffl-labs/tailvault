// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// `tailvault secret move` (docs/design/secret-move.md): rename one secret or a
// batch (--map FILE) together with the policy that names them, in one
// transaction. Operator command: it needs the console session cookie, and
// --apply needs that session to have a fresh passkey step-up (one for the whole
// batch). Without --apply it is a dry run: it prints every old -> new path, the
// collisions and the policy diff, and writes nothing. No value is read or
// printed; paths only.

type moveItem struct {
	SecretID string `json:"secret_id"`
	From     string `json:"from"`
	To       string `json:"to"`
	Kind     string `json:"kind"`
	Versions int    `json:"versions"`
	Resealed int    `json:"resealed"`
}

type moveProblem struct {
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type moveEdit struct {
	Where string   `json:"where"`
	Old   string   `json:"old"`
	New   []string `json:"new"`
}

type moveResult struct {
	DryRun          bool          `json:"dry_run"`
	OK              bool          `json:"ok"`
	Moves           []moveItem    `json:"moves"`
	Problems        []moveProblem `json:"problems"`
	Collisions      []moveProblem `json:"collisions"`
	PolicySHA256    string        `json:"policy_sha256"`
	PolicyVersion   int           `json:"policy_version"`
	PlanDigest      string        `json:"plan_digest"`
	GraceDays       int           `json:"grace_days"`
	AliasExpiresAt  string        `json:"alias_expires_at,omitempty"`
	DiffText        string        `json:"diff_text"`
	PolicyEdits     []moveEdit    `json:"policy_edits"`
	AccessUnchanged bool          `json:"access_unchanged"`
	ProfilesChecked []string      `json:"profiles_checked"`
}

type moveRequest struct {
	Moves      []moveSpec `json:"moves"`
	GraceDays  *int       `json:"grace_days,omitempty"`
	PlanDigest string     `json:"plan_digest,omitempty"`
}

type moveSpec struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// ParseMoveMap reads a move map: one "OLD NEW" pair per line, separated by a tab
// or spaces. Blank lines, `#` comments and a header line are ignored; extra
// columns are ignored, so a mapping file (old, new,
// status, note) works as it is. A row whose new path is empty or equal to the old
// one (status keep / UNMAPPED) moves nothing and is skipped.
func ParseMoveMap(b []byte) ([]moveSpec, error) {
	var out []moveSpec
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimRight(sc.Text(), "\r")
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		var cols []string
		if strings.Contains(line, "\t") {
			cols = strings.Split(line, "\t")
		} else {
			cols = strings.Fields(line)
		}
		for i := range cols {
			cols[i] = strings.TrimSpace(cols[i])
		}
		if len(cols) < 2 || cols[1] == "" {
			continue // an unmapped or keep row
		}
		from, to := cols[0], cols[1]
		if !strings.Contains(from, "/") || !strings.Contains(to, "/") {
			if n == 1 {
				continue // a header line ("old new status note")
			}
			return nil, usagef("map line %d: want OLD NEW paths, got %q", n, line)
		}
		if from == to {
			continue
		}
		out = append(out, moveSpec{From: from, To: to})
	}
	if err := sc.Err(); err != nil {
		return nil, localf("read map: %v", err)
	}
	return out, nil
}

// RunSecretMove implements `tailvault secret move`.
func RunSecretMove(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault secret move", flag.ContinueOnError)
	var of operatorFlags
	of.register(fs)
	mapFile := fs.String("map", "", "bulk move: a file of OLD NEW pairs, one per line (- for stdin); a map file of OLD NEW pairs works as it is")
	apply := fs.Bool("apply", false, "do it (default is a dry run that prints the plan and writes nothing); needs a fresh passkey step-up in the console session")
	grace := fs.Int("grace-days", -1, "how many days the old paths keep working (0..90; default: the server's, 7)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	var moves []moveSpec
	switch {
	case *mapFile != "" && len(pos) > 0:
		return usagef("give either OLD NEW or --map FILE, not both")
	case *mapFile != "":
		b, err := e.readInput(*mapFile)
		if err != nil {
			return err
		}
		if moves, err = ParseMoveMap(b); err != nil {
			return err
		}
	case len(pos) == 2:
		moves = []moveSpec{{From: pos[0], To: pos[1]}}
	default:
		return usagef("usage: tailvault secret move OLD NEW | --map FILE [--apply] [--grace-days N]")
	}
	if len(moves) == 0 {
		return usagef("nothing to move: the map has no OLD NEW rows with a different new path")
	}
	req := moveRequest{Moves: moves}
	if *grace >= 0 {
		req.GraceDays = grace
	}
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	post := func(target string, rq moveRequest, hdr http.Header) (moveResult, error) {
		h := http.Header{"Content-Type": {"application/json"}}
		for k, v := range hdr {
			h[k] = v
		}
		b, _, err := c.bytes(e.ctx(), request{method: http.MethodPost, target: target, body: jsonBody(rq), header: h, mode: authOperator})
		var res moveResult
		if err != nil {
			return res, err
		}
		if err := json.Unmarshal(b, &res); err != nil {
			return res, contract.NewProblem(contract.CodeInternal, "server sent an unreadable response")
		}
		return res, nil
	}
	plan, err := post("/v1/secrets/move?dry_run=true", req, nil)
	if err != nil {
		return err
	}
	if !*apply || !plan.OK {
		if err := printMovePlan(e, plan, !*apply); err != nil {
			return err
		}
		if !plan.OK {
			return contract.NewProblem(contract.CodeConflict, fmt.Sprintf("the move cannot be applied (%d problem(s)); nothing was changed", len(plan.Problems)))
		}
		return nil
	}
	// The write is bound to the policy the plan was made against (If-Match) and to
	// the plan itself (plan_digest): what is applied is what was just shown.
	if !e.JSON {
		if err := printMovePlan(e, plan, false); err != nil {
			return err
		}
	}
	req.PlanDigest = plan.PlanDigest
	res, err := post("/v1/secrets/move", req, http.Header{"If-Match": {`"` + plan.PolicySHA256 + `"`}})
	if err != nil {
		return err
	}
	return e.say(res, "moved %d secret(s); policy is now version %d; old paths work for %d day(s)\n", len(res.Moves), res.PolicyVersion, res.GraceDays)
}

func printMovePlan(e *Env, r moveResult, dry bool) error {
	if e.JSON {
		return e.printJSON(r)
	}
	w := e.Stdout
	fmt.Fprintf(w, "%d secret(s) to move (policy version %d -> %d, old paths kept %d day(s))\n", len(r.Moves), r.PolicyVersion-1, r.PolicyVersion, r.GraceDays)
	for _, m := range r.Moves {
		fmt.Fprintf(w, "  %s -> %s\n", clean(m.From), clean(m.To))
	}
	if len(r.Problems) > 0 {
		fmt.Fprintf(w, "%d problem(s):\n", len(r.Problems))
		for _, p := range r.Problems {
			fmt.Fprintf(w, "  [%s] %s -> %s: %s\n", p.Code, clean(p.From), clean(p.To), clean(p.Detail))
		}
	}
	if len(r.Collisions) > 0 {
		fmt.Fprintf(w, "%d collision(s) (listed above)\n", len(r.Collisions))
	}
	if len(r.PolicyEdits) > 0 {
		fmt.Fprintf(w, "policy entries rewritten (%d):\n", len(r.PolicyEdits))
		for _, ed := range r.PolicyEdits {
			fmt.Fprintf(w, "  %s: %s -> %s\n", clean(ed.Where), clean(ed.Old), clean(strings.Join(ed.New, ", ")))
		}
	}
	if strings.TrimSpace(r.DiffText) != "" {
		fmt.Fprintf(w, "policy diff:\n%s\n", clean(r.DiffText))
	}
	if r.OK {
		fmt.Fprintf(w, "access unchanged for every profile (checked: %s)\n", strings.Join(r.ProfilesChecked, ", "))
	}
	if dry && r.OK {
		fmt.Fprintln(w, "dry run: nothing was changed. Re-run with --apply (fresh passkey step-up in the console session) to move.")
	}
	return nil
}

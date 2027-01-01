// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// `tailvault secret delete`: delete one secret or a batch in one transaction. Operator
// command (console session cookie); --apply needs a fresh passkey step-up, one for the
// whole batch. Without --apply it is a dry run that prints what would go and writes
// nothing. An argument ending in "/" names a folder (every secret below it). The batch
// is all-or-nothing: an unknown or still-referenced secret refuses the whole thing.
//
// The policy entries that name a deleted secret go with it, in the same transaction.
// The plan lists them; --apply sends the plan's digest and the policy ETag, so what is
// applied is what was printed.

// policyEntryRef names one entry of one list of one profile or set.
type policyEntryRef struct {
	List    string `json:"list"`
	Entry   string `json:"entry"`
	Profile string `json:"profile,omitempty"`
	Set     string `json:"set,omitempty"`
}

// policyEntry is a policy entry a delete or a clean-up removes or offers to remove.
type policyEntry struct {
	policyEntryRef
	Tier     string   `json:"tier"`
	Profiles []string `json:"profiles,omitempty"`
	Paths    []string `json:"paths"`
	Seen     bool     `json:"seen,omitempty"`
	Selected bool     `json:"selected,omitempty"`
}

// where names the profile or set an entry belongs to.
func (p policyEntry) where() string {
	if p.Set != "" {
		w := "set " + p.Set
		if len(p.Profiles) > 0 {
			w += " (used by " + strings.Join(p.Profiles, ", ") + ")"
		}
		return w
	}
	return "profile " + p.Profile
}

func printEntries(w io.Writer, title string, es []policyEntry) {
	if len(es) == 0 {
		return
	}
	fmt.Fprintf(w, "%s:\n", title)
	for _, en := range es {
		fmt.Fprintf(w, "  %s  %s  %s  (%s)\n", clean(en.where()), clean(en.List), clean(en.Entry), clean(en.Tier))
	}
}

type bulkDeleteRequest struct {
	IDs        []string         `json:"ids,omitempty"`
	Paths      []string         `json:"paths,omitempty"`
	Prefixes   []string         `json:"prefixes,omitempty"`
	PlanDigest string           `json:"plan_digest,omitempty"`
	KeepCreate bool             `json:"keep_create,omitempty"`
	ClearEmpty []policyEntryRef `json:"clear_empty,omitempty"`
	Destroy    bool             `json:"destroy,omitempty"`
}

type bulkDeleteResult struct {
	DryRun  bool `json:"dry_run"`
	OK      bool `json:"ok"`
	Secrets []struct {
		ID   string `json:"id"`
		Path string `json:"path"`
	} `json:"secrets"`
	Problems []struct {
		Path   string `json:"path"`
		Code   string `json:"code"`
		Detail string `json:"detail"`
	} `json:"problems"`
	PolicySHA256    string        `json:"policy_sha256"`
	PolicyVersion   int           `json:"policy_version"`
	PlanDigest      string        `json:"plan_digest"`
	PolicyEdits     []policyEntry `json:"policy_edits"`
	EmptyEntries    []policyEntry `json:"empty_entries"`
	KeptEntries     []policyEntry `json:"kept_entries"`
	ActivateCleared []string      `json:"activate_cleared"`
	DiffText        string        `json:"diff_text"`
	DropsComments   bool          `json:"drops_comments"`
	Notes           []string      `json:"notes"`
	// Trash is true when the secrets go to the trash, false when they are
	// destroyed; RetentionHours is how long the trash keeps them.
	Trash          bool `json:"trash"`
	RetentionHours int  `json:"retention_hours"`
}

// applyRequest names exactly the planned secrets by id, never the folders: a secret
// created below a folder after the plan was printed is not deleted unseen. It carries
// the digest of the plan, so the policy edit applied is the one that was shown.
func (r bulkDeleteResult) applyRequest(keepCreate bool, clear []policyEntryRef) bulkDeleteRequest {
	req := bulkDeleteRequest{PlanDigest: r.PlanDigest, KeepCreate: keepCreate, ClearEmpty: clear}
	for _, s := range r.Secrets {
		req.IDs = append(req.IDs, s.ID)
	}
	return req
}

// clearRefs maps the --clear-empty entries to the wildcard entries the plan offers.
func (r bulkDeleteResult) clearRefs(entries []string) ([]policyEntryRef, error) {
	var out []policyEntryRef
	for _, want := range entries {
		n := 0
		for _, e := range r.EmptyEntries {
			if e.Entry == want {
				out = append(out, e.policyEntryRef)
				n++
			}
		}
		if n == 0 {
			return nil, usagef("--clear-empty %s: this delete does not leave that entry covering no secret (see the plan)", want)
		}
	}
	return out, nil
}

// ParseDeleteList reads a list of secret paths, one per line. Blank lines and `#` comments
// are ignored; only the first column is used, so a listing with extra columns works.
func ParseDeleteList(b []byte) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		t := strings.TrimSpace(sc.Text())
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		out = append(out, strings.Fields(t)[0])
	}
	if err := sc.Err(); err != nil {
		return nil, localf("read list: %v", err)
	}
	return out, nil
}

func splitDeleteTargets(targets []string) bulkDeleteRequest {
	var req bulkDeleteRequest
	seen := map[string]bool{}
	for _, t := range targets {
		if seen[t] {
			continue
		}
		seen[t] = true
		if strings.HasSuffix(t, "/") {
			req.Prefixes = append(req.Prefixes, t)
		} else {
			req.Paths = append(req.Paths, t)
		}
	}
	return req
}

// RunSecretDelete implements `tailvault secret delete`.
func RunSecretDelete(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault secret delete", flag.ContinueOnError)
	var of operatorFlags
	of.register(fs)
	file := fs.String("file", "", "a file of secret paths or folders/, one per line (- for stdin)")
	apply := fs.Bool("apply", false, "do it (default is a dry run that prints the plan and deletes nothing); needs a fresh passkey step-up in the console session")
	destroy := fs.Bool("destroy", false, "delete for good instead of moving to the trash (the secrets cannot be restored afterwards)")
	keepCreate := fs.Bool("keep-create", false, "leave the create.paths entries of the deleted secrets in the policy (by default they go with them)")
	var clearEmpty multiFlag
	fs.Var(&clearEmpty, "clear-empty", "also remove this wildcard entry when the delete leaves it covering no secret (repeatable; a wildcard entry is never removed otherwise)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	targets := pos
	if *file != "" {
		b, err := e.readInput(*file)
		if err != nil {
			return err
		}
		more, err := ParseDeleteList(b)
		if err != nil {
			return err
		}
		targets = append(targets, more...)
	}
	if len(targets) == 0 {
		return usagef("usage: tailvault secret delete PATH|FOLDER/ ... | --file LIST [--keep-create] [--clear-empty ENTRY] [--destroy] [--apply]")
	}
	req := splitDeleteTargets(targets)
	req.KeepCreate = *keepCreate
	req.Destroy = *destroy
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	post := func(target string, req bulkDeleteRequest, hdr http.Header) (bulkDeleteResult, error) {
		var res bulkDeleteResult
		h := http.Header{"Content-Type": {"application/json"}}
		for k, v := range hdr {
			h[k] = v
		}
		b, _, err := c.bytes(e.ctx(), request{method: http.MethodPost, target: target, body: jsonBody(req), header: h, mode: authOperator})
		if err != nil {
			return res, err
		}
		if err := json.Unmarshal(b, &res); err != nil {
			return res, contract.NewProblem(contract.CodeInternal, "server sent an unreadable response")
		}
		return res, nil
	}
	plan, err := post("/v1/secrets/delete?dry_run=true", req, nil)
	if err != nil {
		return err
	}
	clear, err := plan.clearRefs(clearEmpty)
	if err != nil {
		return err
	}
	if len(clear) > 0 {
		// A ticked entry changes the plan (the policy version, the comments note,
		// which activate settings are cleared): preview again with the selection
		// and show and apply that plan.
		withClear := req
		withClear.ClearEmpty = clear
		if plan, err = post("/v1/secrets/delete?dry_run=true", withClear, nil); err != nil {
			return err
		}
	}
	if !*apply || !plan.OK {
		if err := printDeletePlan(e, plan, clear); err != nil {
			return err
		}
		if !plan.OK {
			return contract.NewProblem(contract.CodeConflict, fmt.Sprintf("the delete cannot be applied (%d problem(s)); nothing was changed", len(plan.Problems)))
		}
		if !e.JSON {
			fmt.Fprintln(e.Stdout, "dry run: nothing was deleted. Re-run with --apply (fresh passkey step-up in the console session) to delete.")
		}
		return nil
	}
	if !e.JSON {
		if err := printDeletePlan(e, plan, clear); err != nil {
			return err
		}
	}
	// The write is bound to the policy the plan was made against (If-Match) and to
	// the plan itself (plan_digest): what is applied is what was just shown.
	res, err := post("/v1/secrets/delete", applyReq(plan, *keepCreate, *destroy, clear), http.Header{"If-Match": {`"` + plan.PolicySHA256 + `"`}})
	if err != nil {
		return err
	}
	verb := "deleted"
	if plan.Trash {
		verb = "moved to the trash:"
	}
	if res.PolicyVersion > 0 && plan.PolicyVersion > 0 && len(plan.PolicyEdits)+len(clear) > 0 {
		return e.say(res, "%s %d secret(s); policy is now version %d\n", verb, len(res.Secrets), res.PolicyVersion)
	}
	return e.say(res, "%s %d secret(s)\n", verb, len(res.Secrets))
}

// applyReq is the apply request of plan; it repeats --destroy, because a trash
// preview and a destroy preview are different plans.
func applyReq(plan bulkDeleteResult, keepCreate, destroy bool, clear []policyEntryRef) bulkDeleteRequest {
	req := plan.applyRequest(keepCreate, clear)
	req.Destroy = destroy
	return req
}

func printDeletePlan(e *Env, r bulkDeleteResult, clear []policyEntryRef) error {
	if e.JSON {
		return e.printJSON(r)
	}
	w := e.Stdout
	fmt.Fprintf(w, "%d secret(s) to delete\n", len(r.Secrets))
	for _, s := range r.Secrets {
		fmt.Fprintf(w, "  %s\n", clean(s.Path))
	}
	if r.Trash {
		fmt.Fprintf(w, "Moves to the trash; destroyed automatically after %s; restore with: tailvault secret restore PATH\n", retentionText(r.RetentionHours))
	} else {
		fmt.Fprintln(w, "Destroys for good")
	}
	if len(r.Problems) > 0 {
		fmt.Fprintf(w, "%d problem(s):\n", len(r.Problems))
		for _, p := range r.Problems {
			fmt.Fprintf(w, "  [%s] %s\n", p.Code, clean(p.Detail))
		}
	}
	if r.PolicyVersion > 0 && len(r.PolicyEdits) == 0 {
		fmt.Fprintf(w, "the policy is saved as version %d (from %d) with the ticked entries removed\n", r.PolicyVersion, r.PolicyVersion-1)
	}
	printEntries(w, fmt.Sprintf("policy entries removed with them (policy version %d -> %d)", r.PolicyVersion-1, r.PolicyVersion), r.PolicyEdits)
	if len(r.ActivateCleared) > 0 {
		fmt.Fprintf(w, "no path is left, so the activate setting is cleared for: %s\n", clean(strings.Join(r.ActivateCleared, ", ")))
	}
	var offered []policyEntry
	for _, en := range r.EmptyEntries {
		ticked := false
		for _, c := range clear {
			ticked = ticked || c == en.policyEntryRef
		}
		if ticked {
			en.Tier += ", removed too"
		}
		offered = append(offered, en)
	}
	printEntries(w, "wildcard entries left covering no secret (kept unless you add --clear-empty ENTRY)", offered)
	printEntries(w, "entries kept because they still hold back a wildcard grant", r.KeptEntries)
	for _, n := range r.Notes {
		fmt.Fprintf(w, "note: %s\n", clean(n))
	}
	return nil
}

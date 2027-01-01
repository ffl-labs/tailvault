// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// `tailvault policy cleanup`: remove policy entries that point at no secret.
// Operator command. A dry run by default; --apply needs a fresh passkey step-up
// and sends the plan's digest and the policy ETag, so what is applied is what was
// printed. Wildcard entries are never listed.

type cleanupRequest struct {
	Remove     []policyEntryRef `json:"remove"`
	PlanDigest string           `json:"plan_digest,omitempty"`
}

type cleanupResult struct {
	OK              bool          `json:"ok"`
	Entries         []policyEntry `json:"entries"`
	KeptEntries     []policyEntry `json:"kept_entries"`
	ActivateCleared []string      `json:"activate_cleared"`
	Problems        []struct {
		Path   string `json:"path"`
		Code   string `json:"code"`
		Detail string `json:"detail"`
	} `json:"problems"`
	PolicySHA256  string   `json:"policy_sha256"`
	PolicyVersion int      `json:"policy_version"`
	PlanDigest    string   `json:"plan_digest"`
	DiffText      string   `json:"diff_text"`
	DropsComments bool     `json:"drops_comments"`
	Notes         []string `json:"notes"`
}

// selection is the entries to remove: the plan's default ticks, plus --include,
// minus --exclude (matched by entry text).
func (r cleanupResult) selection(include, exclude []string) ([]policyEntryRef, error) {
	in := func(l []string, s string) bool {
		for _, x := range l {
			if x == s {
				return true
			}
		}
		return false
	}
	// A name that is not a listed entry is a typo or a stale plan: refuse it, so
	// a misspelt --exclude never removes an entry the operator meant to keep.
	for _, flagName := range []struct {
		name  string
		names []string
	}{{"--include", include}, {"--exclude", exclude}} {
		for _, n := range flagName.names {
			if !slices.ContainsFunc(r.Entries, func(en policyEntry) bool { return en.Entry == n }) {
				return nil, usagef("%s %s: the clean-up does not offer that entry (see the plan)", flagName.name, n)
			}
		}
	}
	out := []policyEntryRef{}
	for _, en := range r.Entries {
		if (en.Selected || in(include, en.Entry)) && !in(exclude, en.Entry) {
			out = append(out, en.policyEntryRef)
		}
	}
	return out, nil
}

// RunPolicyCleanup implements `tailvault policy cleanup`.
func RunPolicyCleanup(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault policy cleanup", flag.ContinueOnError)
	var of operatorFlags
	of.register(fs)
	apply := fs.Bool("apply", false, "do it (default is a dry run that prints the plan and changes nothing); needs a fresh passkey step-up in the console session")
	var include, exclude multiFlag
	fs.Var(&include, "include", "also remove this entry (repeatable; for entries that are not ticked by default)")
	fs.Var(&exclude, "exclude", "keep this entry (repeatable; for entries that are ticked by default)")
	if _, err := parseFlags(fs, args); err != nil {
		return err
	}
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	post := func(target string, req *cleanupRequest, hdr http.Header) (cleanupResult, error) {
		var res cleanupResult
		h := http.Header{"Content-Type": {"application/json"}}
		for k, v := range hdr {
			h[k] = v
		}
		var body any = map[string]any{}
		if req != nil {
			body = req
		}
		b, _, err := c.bytes(e.ctx(), request{method: http.MethodPost, target: target, body: jsonBody(body), header: h, mode: authOperator})
		if err != nil {
			return res, err
		}
		if err := json.Unmarshal(b, &res); err != nil {
			return res, contract.NewProblem(contract.CodeInternal, "server sent an unreadable response")
		}
		return res, nil
	}
	plan, err := post("/v1/policy/cleanup?dry_run=true", nil, nil)
	if err != nil {
		return err
	}
	sel, err := plan.selection(include, exclude)
	if err != nil {
		return err
	}
	// The ticks change the plan (the policy version, the comments note, which
	// activate settings are cleared): preview again with the actual selection
	// and show and apply that plan.
	if plan, err = post("/v1/policy/cleanup?dry_run=true", &cleanupRequest{Remove: sel}, nil); err != nil {
		return err
	}
	if !*apply {
		if err := printCleanupPlan(e, plan, sel); err != nil {
			return err
		}
		if !e.JSON {
			fmt.Fprintln(e.Stdout, "dry run: nothing was changed. Re-run with --apply (fresh passkey step-up in the console session) to remove the ticked entries.")
		}
		return nil
	}
	if len(sel) == 0 {
		return usagef("nothing is selected: no entry is ticked by default here; name entries with --include ENTRY")
	}
	if !e.JSON {
		if err := printCleanupPlan(e, plan, sel); err != nil {
			return err
		}
	}
	res, err := post("/v1/policy/cleanup", &cleanupRequest{Remove: sel, PlanDigest: plan.PlanDigest}, http.Header{"If-Match": {`"` + plan.PolicySHA256 + `"`}})
	if err != nil {
		return err
	}
	return e.say(res, "removed %d entr(ies); policy is now version %d\n", len(sel), res.PolicyVersion)
}

func printCleanupPlan(e *Env, r cleanupResult, sel []policyEntryRef) error {
	if e.JSON {
		return e.printJSON(r)
	}
	w := e.Stdout
	fmt.Fprintf(w, "%d entr(ies) point at no secret\n", len(r.Entries))
	for _, en := range r.Entries {
		mark := " "
		for _, s := range sel {
			if s == en.policyEntryRef {
				mark = "x"
			}
		}
		hist := "never matched a secret in the audit history"
		if en.Seen {
			hist = "was a secret once"
		}
		fmt.Fprintf(w, "  [%s] %s  %s  %s  (%s; %s)\n", mark, clean(en.where()), clean(en.List), clean(en.Entry), clean(en.Tier), hist)
	}
	printEntries(w, "entries kept because they still hold back a wildcard grant", r.KeptEntries)
	if r.PolicyVersion > 0 {
		fmt.Fprintf(w, "the policy is saved as version %d (from %d)\n", r.PolicyVersion, r.PolicyVersion-1)
	}
	if len(r.ActivateCleared) > 0 {
		fmt.Fprintf(w, "no path is left, so the activate setting is cleared for: %s\n", clean(strings.Join(r.ActivateCleared, ", ")))
	}
	for _, n := range r.Notes {
		fmt.Fprintf(w, "note: %s\n", clean(n))
	}
	return nil
}

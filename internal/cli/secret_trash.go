// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// `tailvault secret trash ls`, `secret restore` and `secret trash destroy`: the
// operator commands for deleted secrets that wait in the trash. They need the
// console session cookie. The two that change something are a dry run unless
// --apply is given, and --apply needs a fresh passkey step-up. Names and
// metadata only: no value is read or printed.

type trashedEntry struct {
	List          string `json:"list"`
	Entry         string `json:"entry"`
	Tier          string `json:"tier,omitempty"`
	Profile       string `json:"profile,omitempty"`
	Set           string `json:"set,omitempty"`
	PolicyVersion int    `json:"policy_version,omitempty"`
	// Restore preview only: the entry is ticked, or why it cannot be put back.
	Selected    bool   `json:"selected,omitempty"`
	Unavailable string `json:"unavailable,omitempty"`
}

func (t trashedEntry) where() string {
	if t.Set != "" {
		return "set " + t.Set
	}
	return "profile " + t.Profile
}

type trashItem struct {
	ID             string         `json:"id"`
	Path           string         `json:"path"`
	Kind           string         `json:"kind"`
	Origin         string         `json:"origin"`
	CreatedAt      time.Time      `json:"created_at"`
	DeletedAt      time.Time      `json:"deleted_at"`
	DeletedBy      string         `json:"deleted_by,omitempty"`
	ExpiresAt      time.Time      `json:"expires_at"`
	Versions       int            `json:"versions"`
	CurrentVersion int            `json:"current_version"`
	RemovedEntries []trashedEntry `json:"removed_entries"`
}

type trashList struct {
	Enabled        bool        `json:"enabled"`
	RetentionHours int         `json:"retention_hours"`
	Items          []trashItem `json:"items"`
}

type trashProblem struct {
	ID     string `json:"id,omitempty"`
	Path   string `json:"path,omitempty"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type trashSelect struct {
	IDs        []string `json:"ids,omitempty"`
	Paths      []string `json:"paths,omitempty"`
	Prefixes   []string `json:"prefixes,omitempty"`
	PlanDigest string   `json:"plan_digest,omitempty"`
	// Restore only: the removed policy entries to put back, and the answers to
	// the flags the plan raised.
	Regrant      []policyEntryRef `json:"regrant,omitempty"`
	Acknowledge  []string         `json:"acknowledge,omitempty"`
	ConfirmCount *int             `json:"confirm_count,omitempty"`
}

type restoreItem struct {
	ID             string         `json:"id"`
	Path           string         `json:"path"`
	Kind           string         `json:"kind"`
	Origin         string         `json:"origin"`
	DeletedAt      time.Time      `json:"deleted_at"`
	Versions       int            `json:"versions"`
	Profiles       []string       `json:"profiles"`
	Warnings       []string       `json:"warnings"`
	RemovedEntries []trashedEntry `json:"removed_entries"`
}

type restoreRegrant struct {
	Selected      int    `json:"selected"`
	PolicyVersion int    `json:"policy_version"`
	DiffText      string `json:"diff_text"`
	DropsComments bool   `json:"drops_comments"`
	Reach         struct {
		NewlyUsable []struct {
			Path string `json:"path"`
			Tier string `json:"tier"`
		} `json:"newly_usable"`
		TotalNewlyUsable int `json:"total_newly_usable"`
	} `json:"reach"`
	Flags           []string `json:"flags"`
	ConfirmRequired bool     `json:"confirm_required"`
	Profiles        []string `json:"profiles"`
}

type restoreResult struct {
	DryRun       bool            `json:"dry_run"`
	OK           bool            `json:"ok"`
	Secrets      []restoreItem   `json:"secrets"`
	Problems     []trashProblem  `json:"problems"`
	PlanDigest   string          `json:"plan_digest,omitempty"`
	PolicySHA256 string          `json:"policy_sha256,omitempty"`
	Regrant      *restoreRegrant `json:"regrant,omitempty"`
	Notes        []string        `json:"notes"`
	Restored     []string        `json:"restored,omitempty"`
}

// regrantRefs maps the --regrant ENTRY values to the entries the plan offers
// (every offered entry with that path or pattern, in any list).
func (r restoreResult) regrantRefs(entries []string) ([]policyEntryRef, error) {
	var out []policyEntryRef
	for _, want := range entries {
		n := 0
		for _, s := range r.Secrets {
			for _, en := range s.RemovedEntries {
				if en.Entry != want || en.Unavailable != "" {
					continue
				}
				ref := policyEntryRef{List: en.List, Entry: en.Entry, Profile: en.Profile, Set: en.Set}
				if !slices.Contains(out, ref) {
					out = append(out, ref)
				}
				n++
			}
		}
		if n == 0 {
			return nil, usagef("--regrant %s: the plan offers no such entry that can be put back (see the plan)", want)
		}
	}
	return out, nil
}

type trashDestroyResult struct {
	DryRun     bool           `json:"dry_run"`
	OK         bool           `json:"ok"`
	Secrets    []trashItem    `json:"secrets"`
	Problems   []trashProblem `json:"problems"`
	PlanDigest string         `json:"plan_digest,omitempty"`
}

// splitTrashTargets turns PATH and FOLDER/ arguments and --id values into selectors.
func splitTrashTargets(targets, ids []string) trashSelect {
	var q trashSelect
	seen := map[string]bool{}
	for _, t := range targets {
		if seen[t] {
			continue
		}
		seen[t] = true
		if strings.HasSuffix(t, "/") {
			q.Prefixes = append(q.Prefixes, t)
		} else {
			q.Paths = append(q.Paths, t)
		}
	}
	seenID := map[string]bool{}
	for _, id := range ids {
		if !seenID[id] {
			seenID[id] = true
			q.IDs = append(q.IDs, id)
		}
	}
	return q
}

// trashPost sends q to a trash endpoint and decodes the answer into out.
func trashPost(e *Env, c *Client, target string, q trashSelect, out any) error {
	return trashPostH(e, c, target, q, nil, out)
}

// trashPostH is trashPost with extra request headers.
func trashPostH(e *Env, c *Client, target string, q trashSelect, hdr http.Header, out any) error {
	h := http.Header{"Content-Type": {"application/json"}}
	for k, v := range hdr {
		h[k] = v
	}
	b, _, err := c.bytes(e.ctx(), request{method: http.MethodPost, target: target, body: jsonBody(q),
		header: h, mode: authOperator})
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return contract.NewProblem(contract.CodeInternal, "server sent an unreadable response")
	}
	return nil
}

func printTrashProblems(w io.Writer, ps []trashProblem) {
	if len(ps) == 0 {
		return
	}
	fmt.Fprintf(w, "%d problem(s):\n", len(ps))
	for _, p := range ps {
		name := p.Path
		if name == "" {
			name = p.ID
		}
		fmt.Fprintf(w, "  [%s] %s: %s\n", p.Code, clean(name), clean(p.Detail))
	}
}

// retentionText says how long the trash keeps a secret.
func retentionText(hours int) string {
	if hours > 0 && hours%24 == 0 {
		if hours == 24 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", hours/24)
	}
	return fmt.Sprintf("%d hours", hours)
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04")
}

// RunSecretTrashList implements `tailvault secret trash ls`.
func RunSecretTrashList(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault secret trash ls", flag.ContinueOnError)
	var of operatorFlags
	of.register(fs)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("usage: tailvault secret trash ls [--json]")
	}
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	b, _, err := c.bytes(e.ctx(), request{method: http.MethodGet, target: "/v1/secrets/trash", mode: authOperator})
	if err != nil {
		return err
	}
	var l trashList
	if err := json.Unmarshal(b, &l); err != nil {
		return contract.NewProblem(contract.CodeInternal, "server sent an unreadable response")
	}
	if l.Items == nil {
		l.Items = []trashItem{}
	}
	if e.JSON {
		return e.printJSON(l)
	}
	if len(l.Items) == 0 {
		if !l.Enabled {
			fmt.Fprintln(e.Stdout, "the trash is empty (it is off on this server: deleted secrets are destroyed)")
		} else {
			fmt.Fprintln(e.Stdout, "the trash is empty")
		}
		return nil
	}
	tw := e.table()
	fmt.Fprintln(tw, "PATH\tKIND\tDELETED\tBY\tEXPIRES\tVERSIONS\tID")
	for _, it := range l.Items {
		by := clean(it.DeletedBy)
		if by == "" {
			by = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n", clean(it.Path), clean(it.Kind), stamp(it.DeletedAt), by, stamp(it.ExpiresAt), it.Versions, clean(it.ID))
	}
	return tw.Flush()
}

// RunSecretRestore implements `tailvault secret restore`.
func RunSecretRestore(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault secret restore", flag.ContinueOnError)
	var of operatorFlags
	of.register(fs)
	apply := fs.Bool("apply", false, "do it (default is a dry run that prints the plan and restores nothing); needs a fresh passkey step-up in the console session")
	var ids multiFlag
	fs.Var(&ids, "id", "restore this trashed copy (an id from `secret trash ls`; repeatable); use it when a path was trashed more than once")
	var regrant, ack multiFlag
	fs.Var(&regrant, "regrant", "also put back this policy entry that was removed with the secret (repeatable; the plan lists them; none is put back otherwise)")
	fs.Var(&ack, "acknowledge", "acknowledge a flag the plan raised for the ticked entries: protected_immediate or wide_reach (repeatable)")
	confirm := fs.Int("confirm-count", -1, "with wide_reach: the number of newly usable secrets the plan shows")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos)+len(ids) == 0 {
		return usagef("usage: tailvault secret restore PATH|FOLDER/ ... | --id ID [--regrant ENTRY] [--acknowledge FLAG] [--confirm-count N] [--apply]")
	}
	q := splitTrashTargets(pos, ids)
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	var plan restoreResult
	if err := trashPost(e, c, "/v1/secrets/trash/restore?dry_run=true", q, &plan); err != nil {
		return err
	}
	refs, err := plan.regrantRefs(regrant)
	if err != nil {
		return err
	}
	if len(refs) > 0 {
		// A ticked entry changes the plan (the policy edit, the reach, the
		// flags, the digest): preview again with the ticks and show and apply
		// that plan.
		q.Regrant = refs
		plan = restoreResult{}
		if err := trashPost(e, c, "/v1/secrets/trash/restore?dry_run=true", q, &plan); err != nil {
			return err
		}
	}
	if !*apply || !plan.OK {
		if err := printRestorePlan(e, plan, !*apply); err != nil {
			return err
		}
		if !plan.OK {
			return contract.NewProblem(contract.CodeConflict, fmt.Sprintf("the restore cannot be applied (%d problem(s)); nothing was changed", len(plan.Problems)))
		}
		return nil
	}
	if !e.JSON {
		if err := printRestorePlan(e, plan, false); err != nil {
			return err
		}
	}
	// Name exactly the planned copies, with the plan's digest: what is restored
	// is what was just shown.
	ap := trashSelect{PlanDigest: plan.PlanDigest, Regrant: refs, Acknowledge: ack}
	if *confirm >= 0 {
		ap.ConfirmCount = confirm
	}
	for _, s := range plan.Secrets {
		ap.IDs = append(ap.IDs, s.ID)
	}
	var hdr http.Header
	if plan.Regrant != nil {
		// The ticked entries edit the policy: bound to the one the plan was made against.
		hdr = http.Header{"If-Match": {`"` + plan.PolicySHA256 + `"`}}
	}
	var res restoreResult
	if err := trashPostH(e, c, "/v1/secrets/trash/restore", ap, hdr, &res); err != nil {
		return err
	}
	n := len(res.Restored)
	if res.Restored == nil {
		n = len(res.Secrets)
	}
	if res.Regrant != nil && res.Regrant.PolicyVersion > 0 {
		return e.say(res, "restored %d secret(s); policy is now version %d\n", n, res.Regrant.PolicyVersion)
	}
	return e.say(res, "restored %d secret(s)\n", n)
}

func printRestorePlan(e *Env, r restoreResult, dry bool) error {
	if e.JSON {
		return e.printJSON(r)
	}
	w := e.Stdout
	fmt.Fprintf(w, "%d secret(s) to restore\n", len(r.Secrets))
	for _, s := range r.Secrets {
		fmt.Fprintf(w, "  %s  (%s, %d version(s), deleted %s)\n", clean(s.Path), clean(s.Kind), s.Versions, stamp(s.DeletedAt))
		if len(s.Profiles) > 0 {
			fmt.Fprintf(w, "    can be used as soon as it is back by: %s\n", clean(strings.Join(s.Profiles, ", ")))
		}
		for _, wn := range s.Warnings {
			fmt.Fprintf(w, "    warning: %s\n", clean(wn))
		}
		if len(s.RemovedEntries) > 0 {
			fmt.Fprintln(w, "    policy entries removed with it (put back only when ticked with --regrant ENTRY):")
			for _, en := range s.RemovedEntries {
				state := "not put back"
				switch {
				case en.Unavailable != "":
					state = "unavailable: " + en.Unavailable
				case en.Selected:
					state = "put back"
				}
				fmt.Fprintf(w, "      %s  %s  %s  (%s)\n", clean(en.where()), clean(en.List), clean(en.Entry), clean(state))
			}
		}
	}
	if g := r.Regrant; g != nil {
		fmt.Fprintf(w, "the policy is saved as version %d with %d entry(ies) put back; profiles affected: %s\n", g.PolicyVersion, g.Selected, clean(strings.Join(g.Profiles, ", ")))
		fmt.Fprintf(w, "%d secret(s) become usable through them\n", g.Reach.TotalNewlyUsable)
		if strings.TrimSpace(g.DiffText) != "" {
			fmt.Fprintf(w, "%s\n", clean(strings.TrimSpace(g.DiffText)))
		}
		if len(g.Flags) > 0 {
			line := "this needs your acknowledgement: " + strings.Join(g.Flags, ", ")
			for _, f := range g.Flags {
				line += " --acknowledge " + f
			}
			if slices.Contains(g.Flags, "wide_reach") {
				line += fmt.Sprintf(" --confirm-count %d", g.Reach.TotalNewlyUsable)
			}
			fmt.Fprintf(w, "%s\n", clean(line))
		}
	}
	printTrashProblems(w, r.Problems)
	for _, n := range r.Notes {
		fmt.Fprintf(w, "note: %s\n", clean(n))
	}
	if dry && r.OK {
		fmt.Fprintln(w, "dry run: nothing was restored. Re-run with --apply (fresh passkey step-up in the console session) to restore.")
	}
	return nil
}

// RunSecretTrashDestroy implements `tailvault secret trash destroy`.
func RunSecretTrashDestroy(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault secret trash destroy", flag.ContinueOnError)
	var of operatorFlags
	of.register(fs)
	apply := fs.Bool("apply", false, "do it (default is a dry run that lists what would be destroyed and destroys nothing); needs a fresh passkey step-up in the console session")
	var ids multiFlag
	fs.Var(&ids, "id", "destroy this trashed copy (an id from `secret trash ls`; repeatable)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos)+len(ids) == 0 {
		return usagef("usage: tailvault secret trash destroy PATH|FOLDER/ ... | --id ID [--apply]")
	}
	q := splitTrashTargets(pos, ids)
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	var plan trashDestroyResult
	if err := trashPost(e, c, "/v1/secrets/trash/destroy?dry_run=true", q, &plan); err != nil {
		return err
	}
	if !*apply || !plan.OK {
		if err := printDestroyPlan(e, plan, !*apply); err != nil {
			return err
		}
		if !plan.OK {
			return contract.NewProblem(contract.CodeConflict, fmt.Sprintf("the destroy cannot be applied (%d problem(s)); nothing was changed", len(plan.Problems)))
		}
		return nil
	}
	if !e.JSON {
		if err := printDestroyPlan(e, plan, false); err != nil {
			return err
		}
	}
	ap := trashSelect{PlanDigest: plan.PlanDigest}
	for _, s := range plan.Secrets {
		ap.IDs = append(ap.IDs, s.ID)
	}
	var res trashDestroyResult
	if err := trashPost(e, c, "/v1/secrets/trash/destroy", ap, &res); err != nil {
		return err
	}
	return e.say(res, "destroyed %d trashed secret(s) for good\n", len(res.Secrets))
}

func printDestroyPlan(e *Env, r trashDestroyResult, dry bool) error {
	if e.JSON {
		return e.printJSON(r)
	}
	w := e.Stdout
	fmt.Fprintf(w, "%d trashed secret(s) to destroy for good; they cannot be restored afterwards\n", len(r.Secrets))
	for _, s := range r.Secrets {
		fmt.Fprintf(w, "  %s  (%d version(s), deleted %s, id %s)\n", clean(s.Path), s.Versions, stamp(s.DeletedAt), clean(s.ID))
	}
	printTrashProblems(w, r.Problems)
	if dry && r.OK {
		fmt.Fprintln(w, "dry run: nothing was destroyed. Re-run with --apply (fresh passkey step-up in the console session) to destroy.")
	}
	return nil
}

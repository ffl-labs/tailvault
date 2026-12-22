// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// clean makes untrusted text (an agent's stated reason, audit targets) safe
// for a terminal: control characters, including ESC, become '?'.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return '?'
		}
		return r
	}, s)
}

// operatorFlags are shared by the operator-only commands.
type operatorFlags struct{ url, cookieFile string }

func (o *operatorFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&o.url, "url", "", "vault base URL")
	fs.StringVar(&o.cookieFile, "cookie-file", "", "file holding the operator console session cookie (default: $"+EnvOperatorCookie+")")
}

// RunApprove implements `tailvault approve`.
func RunApprove(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault approve", flag.ContinueOnError)
	var of operatorFlags
	of.register(fs)
	once := fs.Bool("once", false, "approve exactly this request, one use")
	window := fs.Duration("window", 0, "approve the same agent+rule for this long, e.g. 15m")
	deny := fs.Bool("deny", false, "deny the request")
	agent := fs.String("agent", "", "approve a pending agent enrollment by agent id")
	status := fs.String("status", "pending", "list filter: pending, approved, denied, expired, consumed")
	all := fs.Bool("all", false, "list approvals in every status")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	decisions := 0
	for _, b := range []bool{*once, *window != 0, *deny} {
		if b {
			decisions++
		}
	}
	switch {
	case *agent != "":
		if len(pos) > 0 || decisions > 0 {
			return usagef("usage: tailvault approve --agent <agent-id>")
		}
		c, err := e.NewOperatorClient(of.url, of.cookieFile)
		if err != nil {
			return err
		}
		if err := c.json(e.ctx(), request{method: http.MethodPost, target: "/v1/agents/" + url.PathEscape(*agent) + "/approve", mode: authOperator}, nil); err != nil {
			return err
		}
		return e.say(map[string]any{"approved_agent": *agent}, "approved agent %s\n", *agent)
	case len(pos) == 0:
		if decisions > 0 {
			return usagef("usage: tailvault approve <approval-id> --once|--window 15m|--deny")
		}
		st := *status
		if *all {
			st = ""
		}
		return approvalList(e, of, st)
	case len(pos) > 1:
		return usagef("usage: tailvault approve <approval-id> --once|--window 15m|--deny")
	}
	id := pos[0]
	if decisions == 0 {
		return approvalShow(e, of, id)
	}
	if decisions > 1 {
		return usagef("choose exactly one of --once, --window, --deny")
	}
	d := contract.ApprovalDecision{Verdict: contract.VerdictApprove, Scope: contract.Scope{Mode: contract.ScopeOnce}}
	switch {
	case *deny:
		d.Verdict = contract.VerdictDeny
	case *window != 0:
		if *window < 0 {
			return usagef("--window must be positive")
		}
		d.Scope = contract.Scope{Mode: contract.ScopeWindow, Duration: contract.Duration(*window)}
	}
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	if err := c.json(e.ctx(), request{method: http.MethodPost, target: "/v1/approvals/" + url.PathEscape(id) + "/decide",
		body: jsonBody(d), header: jsonHeader, mode: authOperator}, nil); err != nil {
		return err
	}
	return e.say(map[string]any{"approval": id, "verdict": d.Verdict, "scope": d.Scope},
		"%s %s (%s)\n", id, map[contract.Verdict]string{contract.VerdictApprove: "approved", contract.VerdictDeny: "denied"}[d.Verdict], d.Scope.Mode)
}

// say prints v as JSON under --json, else the formatted line.
func (e *Env) say(v any, format string, a ...any) error {
	if e.JSON {
		return e.printJSON(v)
	}
	_, err := fmt.Fprintf(e.Stdout, format, a...)
	return err
}

// listClient prefers the operator cookie when one is configured (operators
// see every agent's approvals), else the agent's own session.
func (e *Env) listClient(of operatorFlags) (*Client, request, error) {
	if of.cookieFile != "" || e.getenv(EnvOperatorCookie) != "" {
		c, err := e.NewOperatorClient(of.url, of.cookieFile)
		return c, request{method: http.MethodGet, mode: authOperator}, err
	}
	c, err := e.NewAgentClient(of.url)
	return c, request{method: http.MethodGet, mode: authAgent}, err
}

func approvalList(e *Env, of operatorFlags, status string) error {
	c, rq, err := e.listClient(of)
	if err != nil {
		return err
	}
	rq.target = "/v1/approvals"
	if status != "" {
		rq.target += "?status=" + url.QueryEscape(status)
	}
	var aps []contract.Approval
	if err := c.json(e.ctx(), rq, &aps); err != nil {
		return err
	}
	if aps == nil {
		aps = []contract.Approval{}
	}
	if e.JSON {
		return e.printJSON(aps)
	}
	if len(aps) == 0 {
		fmt.Fprintln(e.Stdout, "no approvals")
		return nil
	}
	tw := e.table()
	fmt.Fprintln(tw, "ID\tSTATUS\tAGENT\tACTION\tREASON\tEXPIRES")
	for _, a := range aps {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", clean(a.ID), a.Status, clean(a.AgentID), clean(a.Action.String()), clean(a.Reason), a.ExpiresAt.Format(time.RFC3339))
	}
	return tw.Flush()
}

func approvalShow(e *Env, of operatorFlags, id string) error {
	c, rq, err := e.listClient(of)
	if err != nil {
		return err
	}
	rq.target = "/v1/approvals/" + url.PathEscape(id)
	var a contract.Approval
	if err := c.json(e.ctx(), rq, &a); err != nil {
		return err
	}
	if e.JSON {
		return e.printJSON(a)
	}
	fmt.Fprintf(e.Stdout, "%s  %s\nagent:  %s\naction: %s\nreason: %s\nrule:   %s\nexpires %s\n",
		clean(a.ID), a.Status, clean(a.AgentID), clean(a.Action.String()), clean(a.Reason), clean(a.RuleID), a.ExpiresAt.Format(time.RFC3339))
	return nil
}

// ---- policy ----

// RunPolicyApply implements `tailvault policy apply -f FILE`.
func RunPolicyApply(e *Env, args []string) error { return runPolicy(e, args, true) }

// RunPolicyDiff implements `tailvault policy diff -f FILE`.
func RunPolicyDiff(e *Env, args []string) error { return runPolicy(e, args, false) }

// RunPolicyExport implements `tailvault policy export [--expand]`: the active
// policy document on stdout. With --expand every named secret set is inlined
// into the profiles that use it, so the document is valid for a Tailvault that
// predates sets: export it that way before a downgrade.
func RunPolicyExport(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault policy export", flag.ContinueOnError)
	var of operatorFlags
	of.register(fs)
	expand := fs.Bool("expand", false, "inline secret sets into the profiles that use them (comments and layout are not kept); valid for a Tailvault without secret sets")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("usage: tailvault policy export [--expand]")
	}
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	target := "/v1/policy"
	if *expand {
		target += "?expand=1"
	}
	b, _, err := c.bytes(e.ctx(), request{method: http.MethodGet, target: target, mode: authOperator})
	if err != nil {
		return err
	}
	_, err = e.Stdout.Write(b)
	return err
}

type policyResult struct {
	Version int    `json:"version"`
	SHA256  string `json:"sha256"`
	DryRun  bool   `json:"dry_run,omitempty"`
	Changes []struct {
		Scope     string `json:"scope"`
		Kind      string `json:"kind"`
		Direction string `json:"direction"`
		Profile   string `json:"profile,omitempty"`
		Service   string `json:"service,omitempty"`
		Subject   string `json:"subject,omitempty"`
		Summary   string `json:"summary"`
	} `json:"changes"`
}

func runPolicy(e *Env, args []string, apply bool) error {
	verb := "diff"
	if apply {
		verb = "apply"
	}
	fs := flag.NewFlagSet("tailvault policy "+verb, flag.ContinueOnError)
	var of operatorFlags
	of.register(fs)
	file := fs.String("f", "", "policy YAML file (- for stdin)")
	fs.StringVar(file, "file", "", "alias of -f")
	dry := new(bool)
	base := new(string)
	force := new(bool)
	if apply {
		dry = fs.Bool("dry-run", false, "validate and diff without storing")
		base = fs.String("base", "", "apply only if the active policy still has this sha256 (the ETag of the document the file was edited from)")
		force = fs.Bool("force", false, "overwrite the active policy even if it changed since the diff (If-Match: *)")
	}
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || *file == "" {
		return usagef("usage: tailvault policy %s -f policy.yaml%s", verb, map[bool]string{true: " [--dry-run | --base SHA256 | --force]", false: ""}[apply])
	}
	if *base != "" && *force {
		return usagef("--base and --force cannot be combined")
	}
	if *dry && (*base != "" || *force) {
		return usagef("--dry-run stores nothing; --base and --force do not apply to it")
	}
	if *base != "" && !validSHA256(*base) {
		return usagef("--base must be the 64-hex sha256 of the policy the file was edited from (the ETag of `GET /v1/policy`)")
	}
	doc, err := e.readInput(*file)
	if err != nil {
		return err
	}
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	yamlHdr := func() http.Header { return http.Header{"Content-Type": {"application/yaml"}} }
	rq := request{method: http.MethodPost, target: "/v1/policy/diff", body: doc, header: yamlHdr(), mode: authOperator}
	if apply && *dry {
		rq.method, rq.target = http.MethodPut, "/v1/policy?dry_run=true"
	}
	b, hdr, err := c.bytes(e.ctx(), rq)
	if err != nil {
		return err
	}
	var res policyResult
	if err := json.Unmarshal(b, &res); err != nil {
		return contract.NewProblem(contract.CodeInternal, "server sent an unreadable response")
	}
	if res.Changes == nil {
		res.Changes = policyResult{}.Changes
	}
	// apply: the diff above is what the operator is shown; the write is bound
	// to the exact document it was computed against, so "you applied what you
	// were shown". --base binds it to the file's authoring base instead and
	// --force overwrites whatever is active. With no active policy the diff
	// returns no ETag and the first apply is create-only.
	var diffRes policyResult
	if apply && !*dry {
		diffRes = res
		pre := http.Header{}
		switch etag := hdr.Get("ETag"); {
		case *base != "": // always asserted; the server answers 409 if nothing is stored
			pre.Set("If-Match", `"`+strings.ToLower(*base)+`"`)
		case etag == "": // no active policy
			pre.Set("If-None-Match", "*")
		case *force:
			pre.Set("If-Match", "*")
		default:
			pre.Set("If-Match", etag)
		}
		pre.Set("Content-Type", "application/yaml")
		b, _, err = c.bytes(e.ctx(), request{method: http.MethodPut, target: "/v1/policy", body: doc, header: pre, mode: authOperator})
		if err != nil {
			if !e.JSON {
				printPolicyChanges(e, "diff against active policy (candidate sha256 "+diffRes.SHA256+")", diffRes)
			}
			return err
		}
		res = policyResult{}
		if err := json.Unmarshal(b, &res); err != nil {
			return contract.NewProblem(contract.CodeInternal, "server sent an unreadable response")
		}
	}
	if e.JSON {
		var raw bytes.Buffer
		if err := json.Compact(&raw, b); err != nil {
			return localf("encode output: %v", err)
		}
		raw.WriteByte('\n')
		_, err := e.Stdout.Write(raw.Bytes())
		return err
	}
	switch {
	case apply && !*dry:
		printPolicyChanges(e, "diff against active policy (candidate sha256 "+diffRes.SHA256+")", diffRes)
		fmt.Fprintf(e.Stdout, "applied policy version %d (sha256 %s)\n", res.Version, res.SHA256)
	case apply:
		printPolicyChanges(e, "policy is valid (dry run, sha256 "+res.SHA256+")", res)
	default:
		printPolicyChanges(e, "diff against active policy (candidate sha256 "+res.SHA256+")", res)
	}
	return nil
}

func printPolicyChanges(e *Env, title string, res policyResult) {
	fmt.Fprintln(e.Stdout, title)
	if len(res.Changes) == 0 {
		fmt.Fprintln(e.Stdout, "no changes")
	}
	for _, ch := range res.Changes {
		mark := map[string]string{"widened": "+", "narrowed": "-", "changed": "~"}[ch.Direction]
		fmt.Fprintf(e.Stdout, "  %s %-9s %s\n", mark, ch.Direction, clean(ch.Summary))
	}
}

func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}

// ---- audit ----

// RunAuditTail implements `tailvault audit tail`.
func RunAuditTail(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault audit tail", flag.ContinueOnError)
	var of operatorFlags
	of.register(fs)
	n := fs.Int("n", 20, "number of most recent events to show")
	follow := fs.Bool("f", false, "keep polling for new events")
	fs.BoolVar(follow, "follow", false, "alias of -f")
	interval := fs.Duration("interval", 2*time.Second, "poll interval with --follow")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || *n < 0 {
		return usagef("usage: tailvault audit tail [-n 20] [-f] [--json]")
	}
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	ctx := e.ctx()
	// The API pages ascending from a seq; walk to the head keeping the last n.
	var tail []contract.Event
	var next int64
	for {
		page, err := auditPage(ctx, c, next)
		if err != nil {
			return err
		}
		for _, ev := range page {
			tail = append(tail, ev)
			if len(tail) > *n {
				tail = tail[1:]
			}
			next = ev.Seq + 1
		}
		if len(page) < auditPageSize {
			break
		}
	}
	for _, ev := range tail {
		if err := e.printEvent(ev); err != nil {
			return err
		}
	}
	for *follow {
		e.sleep(ctx, *interval)
		if ctx.Err() != nil {
			return nil
		}
		page, err := auditPage(ctx, c, next)
		if err != nil {
			return err
		}
		for _, ev := range page {
			if err := e.printEvent(ev); err != nil {
				return err
			}
			next = ev.Seq + 1
		}
	}
	return nil
}

const auditPageSize = 500

func auditPage(ctx context.Context, c *Client, from int64) ([]contract.Event, error) {
	var evs []contract.Event
	err := c.json(ctx, request{method: http.MethodGet, mode: authOperator,
		target: "/v1/audit?from=" + strconv.FormatInt(from, 10) + "&limit=" + strconv.Itoa(auditPageSize)}, &evs)
	return evs, err
}

func (e *Env) printEvent(ev contract.Event) error {
	if e.JSON {
		return e.printJSON(ev)
	}
	st := ""
	if ev.Status != 0 {
		st = " " + strconv.Itoa(ev.Status)
	}
	_, err := fmt.Fprintf(e.Stdout, "%d %s %s:%s %s %s %s%s\n", ev.Seq, ev.TS.Format(time.RFC3339), ev.ActorType, clean(ev.ActorID),
		clean(ev.Action), clean(ev.Target), clean(ev.Decision), st)
	return err
}

// VerifyOutput is the --json output of `tailvault audit verify`.
type VerifyOutput struct {
	OK       bool   `json:"ok"`
	HeadSeq  int64  `json:"head_seq"`
	BrokenAt int64  `json:"broken_at,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// RunAuditVerify implements `tailvault audit verify`; exit 3 on a broken chain.
func RunAuditVerify(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault audit verify", flag.ContinueOnError)
	var of operatorFlags
	of.register(fs)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("usage: tailvault audit verify [--json]")
	}
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	var v VerifyOutput
	if err := c.json(e.ctx(), request{method: http.MethodPost, target: "/v1/audit/verify", mode: authOperator}, &v); err != nil {
		return err
	}
	if e.JSON {
		if err := e.printJSON(v); err != nil {
			return err
		}
	} else if v.OK {
		fmt.Fprintf(e.Stdout, "audit chain ok (head seq %d)\n", v.HeadSeq)
	} else {
		fmt.Fprintf(e.Stdout, "audit chain BROKEN at seq %d: %s\n", v.BrokenAt, clean(v.Reason))
	}
	if !v.OK {
		return &ExitError{Code: ExitVerifyFailed, Msg: "audit chain verification failed", Silent: true}
	}
	return nil
}

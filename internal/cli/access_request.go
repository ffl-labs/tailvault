// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ffl-labs/tailvault/internal/contract"
)

const accessRequestUsage = "tailvault access request [<path|folder/>...] [--write-folder FOLDER] --reason \"why\" [--wait] [--wait-timeout 15m]"

// AccessRequestResult is the --json output of `tailvault access request`.
type AccessRequestResult struct {
	ID           string    `json:"id"`
	Status       string    `json:"status"` // pending | approved
	ExpiresAt    time.Time `json:"expires_at"`
	PollAfterS   int       `json:"poll_after_s,omitempty"`
	Paths        []string  `json:"paths"`
	TellOperator string    `json:"tell_operator"`
}

// RunAccessRequest implements `tailvault access request` (policy-ux §8): the
// agent names exact secret paths and a reason, never a tier or policy text;
// an operator decides in the console with one passkey. Without --wait it
// prints the id and the sentence to relay and exits 0. With --wait it polls
// until the operator decides: approved exits 0, rejected is approval_denied
// (20), expired or timed out is pending_approval (19), as `--wait` does for
// approvals.
func RunAccessRequest(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault access request", flag.ContinueOnError)
	reason := fs.String("reason", "", "why you need it (8-280 characters of plain text; shown to the operator as untrusted text)")
	wait := fs.Bool("wait", false, "poll until the operator decides")
	timeout := fs.Duration("wait-timeout", 15*time.Minute, "give up waiting after this long")
	writeFolder := fs.String("write-folder", "", "ask for one folder (no wildcard) where you may create, rotate and use secrets; the operator decides")
	urlFlag := fs.String("url", "", "vault base URL")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	wf := strings.TrimSuffix(strings.TrimSpace(*writeFolder), "/")
	entries := len(pos)
	if wf != "" {
		entries++
		if strings.ContainsAny(wf, "*?[]{}") {
			return usagef("--write-folder %q: wildcards cannot be requested; name one folder", *writeFolder)
		}
	}
	if entries == 0 || entries > contract.AccessRequestMaxPaths {
		return usagef("usage: %s  (1 to %d exact paths or one write folder; a trailing / asks for the secrets directly inside a folder)", accessRequestUsage, contract.AccessRequestMaxPaths)
	}
	r := strings.TrimSpace(*reason)
	if n := utf8.RuneCountInString(r); n < contract.AccessRequestMinReason || n > contract.AccessRequestMaxReason {
		return usagef("--reason is required: %d to %d characters saying what you are doing, so the operator can decide", contract.AccessRequestMinReason, contract.AccessRequestMaxReason)
	}
	if strings.ContainsFunc(r, func(c rune) bool { return unicode.IsControl(c) || unicode.Is(unicode.Cf, c) }) {
		return usagef("--reason must be a single line of plain text")
	}
	if *timeout <= 0 {
		return usagef("--wait-timeout must be positive")
	}
	req := contract.AccessRequestCreate{Reason: r, WriteFolder: wf}
	var shown []string
	if wf != "" {
		shown = append(shown, "write access to "+wf+"/")
	}
	for _, p := range pos {
		if strings.ContainsAny(p, "*?[]{}") {
			return usagef("%q: wildcards cannot be requested; name the exact secret or folder", p)
		}
		if f, ok := strings.CutSuffix(p, "/"); ok {
			req.Paths = append(req.Paths, contract.AccessRequestPath{Folder: f})
			shown = append(shown, f+"/")
			continue
		}
		req.Paths = append(req.Paths, contract.AccessRequestPath{Path: p})
		shown = append(shown, p)
	}
	c, err := e.NewAgentClient(*urlFlag)
	if err != nil {
		return err
	}
	h := http.Header{"Content-Type": {"application/json"}}
	var out contract.AccessRequest
	if err := c.json(e.ctx(), request{method: http.MethodPost, target: "/v1/agent/access-requests", body: jsonBody(req), header: h, mode: authAgent}, &out); err != nil {
		if p := contract.AsProblem(err); wf != "" && p != nil && p.Code == contract.CodeInvalidRequest && strings.Contains(p.Detail, "unknown field") {
			return usagef("this vault is too old to take --write-folder (it does not know the field); ask the operator to upgrade it, or request the secrets by path")
		}
		return err
	}
	if out.ID == "" {
		return localf("the vault answered without a request id")
	}
	res := AccessRequestResult{ID: out.ID, Status: string(out.Status), ExpiresAt: out.ExpiresAt, PollAfterS: out.PollAfterS, Paths: shown,
		TellOperator: tellOperatorSentence(out.ID, shown)}
	if !*wait {
		return e.printAccessRequest(res)
	}
	if !e.JSON {
		fmt.Fprintf(e.Stdout, "access request %s filed for %s\n%s\n", res.ID, strings.Join(shown, ", "), res.TellOperator)
	}
	fmt.Fprintf(e.Stderr, "tailvault: waiting for the operator to decide access request %s\n", res.ID)
	if err := c.awaitAccessRequest(out.ID, time.Duration(out.PollAfterS)*time.Second, *timeout); err != nil {
		return err
	}
	res.Status, res.PollAfterS = string(contract.EnrollApproved), 0
	if e.JSON {
		return e.printJSON(res)
	}
	_, err = fmt.Fprintf(e.Stdout, "access request %s approved: retry the original command\n", res.ID)
	return err
}

func (e *Env) printAccessRequest(r AccessRequestResult) error {
	if e.JSON {
		return e.printJSON(r)
	}
	_, err := fmt.Fprintf(e.Stdout, "access request %s filed for %s (pending, expires %s)\n%s\nOnce the operator says it is approved, retry your command. To block until they decide, run the same command again with --wait (an identical pending request is reused).\n",
		r.ID, strings.Join(r.Paths, ", "), r.ExpiresAt.UTC().Format(time.RFC3339), r.TellOperator)
	return err
}

// tellOperatorSentence is the one sentence an agent relays to its human.
func tellOperatorSentence(id string, paths []string) string {
	return fmt.Sprintf("Tell the operator: \"I asked Tailvault for access to %s; please open Approvals in the Tailvault console and approve access request %s with your passkey (the default is to ask you each time).\"",
		strings.Join(paths, ", "), id)
}

// awaitAccessRequest polls GET /v1/agent/access-requests/{id} to a decision.
func (c *Client) awaitAccessRequest(id string, pollAfter, timeout time.Duration) error {
	if pollAfter < time.Second {
		pollAfter = 3 * time.Second
	}
	if pollAfter > 15*time.Second {
		pollAfter = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(c.env.ctx(), timeout)
	defer cancel()
	for {
		c.env.sleep(ctx, pollAfter)
		if ctx.Err() != nil {
			p := contract.Problemf(contract.CodePendingApproval, "access request %s still pending after %s", id, timeout)
			p.NextAction = &contract.NextAction{Kind: "contact_operator", Message: "Tell the operator to approve access request " + id + " in the console under Approvals."}
			return p
		}
		var ar contract.AccessRequest
		if err := c.json(ctx, request{method: http.MethodGet, target: "/v1/agent/access-requests/" + url.PathEscape(id), mode: authAgent}, &ar); err != nil {
			if ctx.Err() != nil {
				continue
			}
			return err
		}
		switch ar.Status {
		case contract.EnrollPending:
		case contract.EnrollApproved:
			return nil
		case contract.EnrollRejected:
			return contract.Problemf(contract.CodeApprovalDenied, "access request %s was rejected by the operator", id)
		default:
			return contract.Problemf(contract.CodePendingApproval, "access request %s is %s; file a new one", id, ar.Status)
		}
	}
}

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

// `tailvault secret delete`: delete one secret or a batch in one transaction. Operator
// command (console session cookie); --apply needs a fresh passkey step-up, one for the
// whole batch. Without --apply it is a dry run that prints what would go and writes
// nothing. An argument ending in "/" names a folder (every secret below it). The batch
// is all-or-nothing: an unknown or still-referenced secret refuses the whole thing.

type bulkDeleteRequest struct {
	IDs      []string `json:"ids,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	Prefixes []string `json:"prefixes,omitempty"`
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
}

// applyRequest names exactly the planned secrets by id, never the folders: a secret
// created below a folder after the plan was printed is not deleted unseen.
func (r bulkDeleteResult) applyRequest() bulkDeleteRequest {
	var req bulkDeleteRequest
	for _, s := range r.Secrets {
		req.IDs = append(req.IDs, s.ID)
	}
	return req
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
		return usagef("usage: tailvault secret delete PATH|FOLDER/ ... | --file LIST [--apply]")
	}
	req := splitDeleteTargets(targets)
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	post := func(target string, req bulkDeleteRequest) (bulkDeleteResult, error) {
		var res bulkDeleteResult
		h := http.Header{"Content-Type": {"application/json"}}
		b, _, err := c.bytes(e.ctx(), request{method: http.MethodPost, target: target, body: jsonBody(req), header: h, mode: authOperator})
		if err != nil {
			return res, err
		}
		if err := json.Unmarshal(b, &res); err != nil {
			return res, contract.NewProblem(contract.CodeInternal, "server sent an unreadable response")
		}
		return res, nil
	}
	plan, err := post("/v1/secrets/delete?dry_run=true", req)
	if err != nil {
		return err
	}
	if !*apply || !plan.OK {
		if err := printDeletePlan(e, plan); err != nil {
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
		if err := printDeletePlan(e, plan); err != nil {
			return err
		}
	}
	res, err := post("/v1/secrets/delete", plan.applyRequest())
	if err != nil {
		return err
	}
	return e.say(res, "deleted %d secret(s)\n", len(res.Secrets))
}

func printDeletePlan(e *Env, r bulkDeleteResult) error {
	if e.JSON {
		return e.printJSON(r)
	}
	w := e.Stdout
	fmt.Fprintf(w, "%d secret(s) to delete\n", len(r.Secrets))
	for _, s := range r.Secrets {
		fmt.Fprintf(w, "  %s\n", clean(s.Path))
	}
	if len(r.Problems) > 0 {
		fmt.Fprintf(w, "%d problem(s):\n", len(r.Problems))
		for _, p := range r.Problems {
			fmt.Fprintf(w, "  [%s] %s\n", p.Code, clean(p.Detail))
		}
	}
	return nil
}

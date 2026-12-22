// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// `tailvault secret create|rotate|list` (S26). Agents may WRITE secrets and
// never read them back: every output here is metadata. The value comes from
// the vault (--generate), stdin or a file, never from argv, so it does not
// land in shell history or the process list.

type secretFlags struct {
	kind, reason, url, charset, file string
	generate, stdin, wait            bool
	length                           int
	meta                             multiFlag
	waitTimeout                      time.Duration
}

func (sf *secretFlags) register(fs *flag.FlagSet, create bool) {
	if create {
		fs.StringVar(&sf.kind, "kind", "api_key", "secret kind (api_key, password, token, ...; limited by policy)")
	}
	fs.BoolVar(&sf.generate, "generate", false, "have the vault generate the value (preferred: it never reaches you)")
	fs.IntVar(&sf.length, "length", 0, "generated value length (16..1024, default 32)")
	fs.StringVar(&sf.charset, "charset", "", "generated charset: alnum (default), hex, base64url, ascii")
	fs.BoolVar(&sf.stdin, "from-stdin", false, "read the value from standard input")
	fs.StringVar(&sf.file, "from-file", "", "read the value from a file")
	fs.StringVar(&sf.reason, "reason", "", "why (audited; shown to the approver)")
	fs.Var(&sf.meta, "meta", "non-secret metadata key=value (repeatable)")
	fs.BoolVar(&sf.wait, "wait", false, "if approval is required, wait for the decision")
	fs.DurationVar(&sf.waitTimeout, "wait-timeout", 15*time.Minute, "give up waiting for an approval after this long")
	fs.StringVar(&sf.url, "url", "", "vault base URL")
}

func (sf *secretFlags) request(e *Env, path string) (contract.SecretWriteRequest, error) {
	req := contract.SecretWriteRequest{Path: path, Kind: contract.SecretKind(sf.kind), Reason: sf.reason}
	if strings.ContainsAny(sf.reason, "\r\n\x00") {
		return req, usagef("--reason must be a single line")
	}
	sources := 0
	for _, b := range []bool{sf.generate, sf.stdin, sf.file != ""} {
		if b {
			sources++
		}
	}
	if sources != 1 {
		return req, usagef("give exactly one of --generate, --from-stdin, --from-file (values are never taken from the command line)")
	}
	if !sf.generate && (sf.length != 0 || sf.charset != "") {
		return req, usagef("--length/--charset only apply with --generate")
	}
	switch {
	case sf.generate:
		req.Generate = &contract.GenerateSpec{Length: sf.length, Charset: sf.charset}
	default:
		src := "-"
		if sf.file != "" {
			src = sf.file
		}
		b, err := e.readInput(src)
		if err != nil {
			return req, err
		}
		b = bytes.TrimSuffix(bytes.TrimSuffix(b, []byte("\n")), []byte("\r")) // `echo x |` adds one
		if len(b) == 0 {
			return req, usagef("the value is empty")
		}
		req.Value = string(b)
	}
	if len(sf.meta) > 0 {
		req.Metadata = map[string]any{}
		for _, kv := range sf.meta {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || k == "" {
				return req, usagef("--meta wants key=value, got %q", kv)
			}
			req.Metadata[k] = v
		}
	}
	return req, nil
}

// write posts req and prints metadata. A 202 is a success with an approval:
// the metadata is printed and the pending_approval problem returned (exit
// 19) unless --wait saw the decision.
func (sf *secretFlags) write(e *Env, target string, req contract.SecretWriteRequest) error {
	c, err := e.NewAgentClient(sf.url)
	if err != nil {
		return err
	}
	h := http.Header{"Content-Type": {"application/json"}}
	if req.Reason != "" {
		h.Set(contract.HeaderReason, req.Reason)
	}
	body := jsonBody(req)
	req.Value = ""
	resp, err := c.do(e.ctx(), request{method: http.MethodPost, target: target, body: body, header: h, mode: authAgent})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(http.MaxBytesReader(nil, resp.Body, 1<<20)); err != nil {
		return localf("read response: %v", err)
	}
	if resp.StatusCode >= 400 {
		return parseProblem(resp.Header, buf.Bytes(), resp.StatusCode)
	}
	out, err := decodeSecretResp(buf.Bytes())
	if err != nil {
		return err
	}
	pending := out.Status == string(contract.CodePendingApproval) && out.ApprovalID != ""
	if pending && sf.wait {
		fmt.Fprintf(e.Stderr, "tailvault: waiting for approval %s (an operator must decide)\n", out.ApprovalID)
		if err := c.awaitApproval(e.ctx(), out.ApprovalID, time.Duration(out.PollAfterS)*time.Second, sf.waitTimeout); err != nil {
			return err
		}
		out.Status, out.VersionStatus, pending = "active", contract.VersionActive, false
	}
	if e.JSON {
		if err := e.printJSON(out); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(e.Stdout, "%s v%d  %s  fingerprint %s\n", out.Path, out.Version, out.Status, out.Fingerprint)
		if pending {
			fmt.Fprintf(e.Stdout, "approval %s: an operator must activate this version\n", out.ApprovalID)
		}
	}
	if pending {
		p := contract.Problemf(contract.CodePendingApproval, "approval %s is pending an operator decision", out.ApprovalID)
		p.ApprovalID, p.PollAfterS = out.ApprovalID, out.PollAfterS
		return p
	}
	return nil
}

func decodeSecretResp(b []byte) (contract.SecretWriteResponse, error) {
	var out contract.SecretWriteResponse
	if err := json.Unmarshal(b, &out); err != nil {
		return out, contract.NewProblem(contract.CodeInternal, "server sent an unreadable response")
	}
	return out, nil
}

// RunSecretCreate implements `tailvault secret create PATH`.
func RunSecretCreate(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault secret create", flag.ContinueOnError)
	var sf secretFlags
	sf.register(fs, true)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: tailvault secret create PATH (--generate [--length N] | --from-stdin | --from-file F) [--kind K] [--reason WHY] [--wait]")
	}
	req, err := sf.request(e, pos[0])
	if err != nil {
		return err
	}
	return sf.write(e, "/v1/agent/secrets", req)
}

// RunSecretRotate implements `tailvault secret rotate PATH`.
func RunSecretRotate(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault secret rotate", flag.ContinueOnError)
	var sf secretFlags
	sf.register(fs, false)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: tailvault secret rotate PATH (--generate [--length N] | --from-stdin | --from-file F) [--reason WHY] [--wait]")
	}
	req, err := sf.request(e, pos[0])
	if err != nil {
		return err
	}
	req.Path = ""
	parts := strings.Split(pos[0], "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return sf.write(e, "/v1/agent/secrets/"+strings.Join(parts, "/")+"/versions", req)
}

// RunSecretList implements `tailvault secret list [PREFIX]` (alias `secret ls`):
// metadata only. PREFIX keeps the rows at or under that path (whole segments:
// "shared/prod/dns" matches "shared/prod/dns/TOKEN", not "shared/prod/dnsx").
func RunSecretList(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault secret list", flag.ContinueOnError)
	urlFlag := fs.String("url", "", "vault base URL")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return usagef("usage: tailvault secret ls [PREFIX] [--json]")
	}
	prefix := ""
	if len(pos) == 1 {
		prefix = strings.Trim(pos[0], "/")
		if prefix != "" && (!mappingPathRE.MatchString(prefix) || hasDotSegment(prefix)) {
			return usagef("PREFIX is invalid (segments of [A-Za-z0-9._-] joined by \"/\")")
		}
	}
	c, err := e.NewAgentClient(*urlFlag)
	if err != nil {
		return err
	}
	var all []contract.AgentSecret
	if err := c.json(e.ctx(), request{method: http.MethodGet, target: "/v1/agent/secrets", mode: authAgent}, &all); err != nil {
		return err
	}
	out := []contract.AgentSecret{}
	for _, s := range all {
		if prefix == "" || s.Path == prefix || strings.HasPrefix(s.Path, prefix+"/") {
			out = append(out, s)
		}
	}
	if e.JSON {
		return e.printJSON(out)
	}
	if len(out) == 0 {
		fmt.Fprintln(e.Stdout, "no secrets")
		return nil
	}
	tw := e.table()
	fmt.Fprintln(tw, "PATH\tKIND\tORIGIN\tVERSION\tFINGERPRINT\tUSE\tPENDING")
	for _, s := range out {
		pend := ""
		if s.PendingVersion > 0 {
			pend = fmt.Sprintf("v%d (%s)", s.PendingVersion, s.PendingApproval)
		}
		use := "-"
		switch {
		case s.CanUse && s.UseNeedsApproval:
			use = "approval"
		case s.CanUse:
			use = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\t%s\n", s.Path, s.Kind, s.Origin, s.CurrentVersion, s.Fingerprint, use, pend)
	}
	return tw.Flush()
}

// parseSecretItems parses repeated `--secret PATH[=ENV_NAME]`. Without
// =ENV_NAME the variable is the last path segment (`--secret shared/prod/mesh/TS_API_KEY`
// sets TS_API_KEY); a segment that is not a usable variable name is a usage
// error that names the fix (spell the target out), never silently mangled.
func parseSecretItems(specs []string) ([]contract.SecretEnvItem, error) {
	var items []contract.SecretEnvItem
	for _, s := range specs {
		p, env, ok := strings.Cut(s, "=")
		if p == "" || (ok && env == "") {
			return nil, usagef("--secret wants PATH or PATH=ENV_NAME, got %q", s)
		}
		if !ok {
			if !mappingPathRE.MatchString(p) || hasDotSegment(p) {
				return nil, usagef("--secret %q: secret path is invalid (segments of [A-Za-z0-9._-] joined by \"/\")", p)
			}
			env = p[strings.LastIndex(p, "/")+1:]
			if !envNameRE.MatchString(env) {
				return nil, usagef("--secret %q: the last path segment %q is not a valid environment variable name; give one: %s=ENV_NAME", p, env, p)
			}
		}
		if err := checkEnvName(env); err != nil {
			return nil, err
		}
		if slices.ContainsFunc(items, func(it contract.SecretEnvItem) bool { return it.Env == env }) {
			return nil, usagef("environment variable %s is mapped more than once (--secret / --secrets-from)", env)
		}
		items = append(items, contract.SecretEnvItem{Path: p, Env: env})
	}
	return items, nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

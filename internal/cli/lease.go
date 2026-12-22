// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

type leaseFlags struct {
	ttl, reason, pubkey string
	wait                bool
	waitTimeout         time.Duration
	url                 string
}

func (lf *leaseFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&lf.ttl, "ttl", "", "requested lifetime, e.g. 30m (capped by policy)")
	fs.StringVar(&lf.reason, "reason", "", "why the lease is needed (audited; shown to approvers)")
	fs.StringVar(&lf.pubkey, "pubkey", "", "ssh_cert leases: path to the OpenSSH public key to sign")
	fs.BoolVar(&lf.wait, "wait", false, "if approval is required, wait for the decision and retry")
	fs.DurationVar(&lf.waitTimeout, "wait-timeout", 15*time.Minute, "give up waiting for an approval after this long")
	fs.StringVar(&lf.url, "url", "", "vault base URL")
}

func (lf *leaseFlags) request(e *Env, name string, material, reveal bool) (contract.LeaseRequest, error) {
	req := contract.LeaseRequest{Lease: name, Reason: lf.reason, Deliver: "metadata"}
	if lf.ttl != "" {
		d, err := time.ParseDuration(lf.ttl)
		if err != nil || d <= 0 {
			return req, usagef("invalid --ttl %q (want e.g. 30m)", lf.ttl)
		}
		req.TTL = contract.Duration(d)
	}
	if lf.pubkey != "" {
		b, err := e.readInput(lf.pubkey)
		if err != nil {
			return req, err
		}
		req.PublicKey = strings.TrimSpace(string(b))
	}
	if strings.ContainsAny(lf.reason, "\r\n\x00") {
		return req, usagef("--reason must be a single line")
	}
	if material {
		req.Deliver = "material"
	}
	req.Reveal = reveal
	return req, nil
}

func (lf *leaseFlags) issue(e *Env, c *Client, req contract.LeaseRequest) (contract.LeaseResponse, error) {
	var out contract.LeaseResponse
	h := http.Header{"Content-Type": {"application/json"}}
	if req.Reason != "" {
		h.Set(contract.HeaderReason, req.Reason)
	}
	err := c.retryAfterApproval(lf.wait, lf.waitTimeout, func() error {
		out = contract.LeaseResponse{}
		return c.json(e.ctx(), request{method: http.MethodPost, target: "/v1/leases", body: jsonBody(req), header: h, mode: authAgent}, &out)
	})
	return out, err
}

// revokeLease revokes id independently of e.ctx(): on Ctrl-C/SIGTERM that
// context is already cancelled, and the revoke is exactly when it matters. A
// failure is reported on stderr with the lease id, since the credential is
// then still live until its TTL.
func revokeLease(e *Env, c *Client, id string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(e.ctx()), revokeTimeout)
	defer cancel()
	err := c.json(ctx, request{method: http.MethodDelete, target: "/v1/leases/" + url.PathEscape(id), mode: authAgent}, nil)
	if err != nil && e.Stderr != nil {
		fmt.Fprintf(e.Stderr, "warning: could not revoke lease %s (still live until it expires): %q\n", id, err.Error())
	}
}

const revokeTimeout = 10 * time.Second

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Variables a lease must never set: they change what code the child loads or
// how the shell parses its environment, not what credential it holds.
var blockedEnv = map[string]bool{
	"PATH": true, "IFS": true, "BASH_ENV": true, "ENV": true, "SHELLOPTS": true, "PS4": true,
	"NODE_OPTIONS": true, "PYTHONPATH": true, "PYTHONSTARTUP": true, "PERL5OPT": true, "RUBYOPT": true,
	"LD_PRELOAD": true, "LD_LIBRARY_PATH": true, "LD_AUDIT": true,
}

func checkEnvName(k string) error {
	if !envNameRE.MatchString(k) || blockedEnv[strings.ToUpper(k)] ||
		strings.HasPrefix(strings.ToUpper(k), "LD_") || strings.HasPrefix(strings.ToUpper(k), "DYLD_") ||
		strings.HasPrefix(strings.ToUpper(k), "TAILVAULT_") {
		return localf("lease tried to set forbidden environment variable %q", k)
	}
	return nil
}

// RunRun implements `tailvault run --lease NAME -- cmd args…`: the lease
// material goes into the child's environment (and 0600 files in a 0700 temp
// dir) and nowhere else: not this process's environment, stdout, stderr, logs
// or --json output.
func RunRun(e *Env, args []string) error {
	var own, child []string
	for i, a := range args {
		if a == "--" {
			own, child = args[:i], args[i+1:]
			break
		}
		if i == len(args)-1 {
			own = args
		}
	}
	fs := flag.NewFlagSet("tailvault run", flag.ContinueOnError)
	var leases, secrets multiFlag
	var secretsFrom string
	var retryFor time.Duration
	var keep bool
	var lf leaseFlags
	fs.Var(&leases, "lease", "lease to inject (repeatable)")
	fs.Var(&secrets, "secret", "inject a secret: PATH[=ENV_NAME] (repeatable; ENV_NAME defaults to the last path segment; needs a secrets.use rule)")
	fs.StringVar(&secretsFrom, "secrets-from", "", "inject every secret in this mapping file (ENV_NAME=path per line; names and paths only, never values)")
	fs.DurationVar(&retryFor, "retry-for", 0, "while the vault is sealed, rate limiting or unreachable, retry the secret fetch with backoff for up to this long before giving up (0 = fail at once); the child is never started without every secret")
	fs.BoolVar(&keep, "keep", false, "do not revoke the lease(s) when the command exits")
	lf.register(fs)
	pos, err := parseFlags(fs, own)
	if err != nil {
		return err
	}
	if len(pos) > 0 || (len(leases) == 0 && len(secrets) == 0 && secretsFrom == "") || len(child) == 0 {
		return usagef("usage: tailvault run (--lease NAME | --secret PATH=ENV_NAME | --secrets-from FILE) [--ttl 30m] [--reason WHY] [--wait] -- COMMAND [ARGS…]")
	}
	if secretsFrom != "" {
		more, err := readSecretsFrom(secretsFrom)
		if err != nil {
			return err
		}
		secrets = append(secrets, more...)
	}
	secretItems, err := parseSecretItems(secrets)
	if err != nil {
		return err
	}
	path, err := exec.LookPath(child[0])
	if err != nil {
		return &ExitError{Code: 127, Msg: fmt.Sprintf("command not found: %s", child[0])}
	}
	c, err := e.NewAgentClient(lf.url)
	if err != nil {
		return err
	}

	env := map[string]string{}
	files := map[string][]byte{}
	var issued []contract.Lease
	cleanup := func() {
		if !keep {
			for _, l := range issued {
				revokeLease(e, c, l.ID)
			}
		}
	}
	for _, name := range leases {
		req, err := lf.request(e, name, true, false)
		if err != nil {
			cleanup()
			return err
		}
		resp, err := lf.issue(e, c, req)
		if err != nil {
			cleanup()
			return err
		}
		issued = append(issued, resp.Lease)
		if resp.Material == nil {
			cleanup()
			return contract.Problemf(contract.CodeLeaseUnavailable, "server returned no material for lease %q", name)
		}
		for k, v := range resp.Material.Env {
			if err := checkEnvName(k); err != nil {
				cleanup()
				return err
			}
			if strings.ContainsRune(v, 0) {
				cleanup()
				return localf("lease %q returned an invalid value for %s", name, k)
			}
			if _, dup := env[k]; dup {
				cleanup()
				return localf("leases conflict on environment variable %s", k)
			}
			env[k] = v
		}
		for fn, b := range resp.Material.Files {
			if fn == "" || fn != filepath.Base(fn) || fn == "." || fn == ".." {
				cleanup()
				return localf("lease %q returned an unsafe file name", name)
			}
			if _, dup := files[fn]; dup {
				cleanup()
				return localf("leases conflict on file %s", fn)
			}
			files[fn] = append([]byte(nil), b...) // Zero below wipes the response's copy
		}
		resp.Material.Zero()
	}
	if len(secretItems) > 0 {
		var sr contract.SecretEnvResponse
		h := http.Header{"Content-Type": {"application/json"}}
		if lf.reason != "" {
			h.Set(contract.HeaderReason, lf.reason)
		}
		fetch := func() error {
			sr = contract.SecretEnvResponse{}
			return c.json(e.ctx(), request{method: http.MethodPost, target: "/v1/agent/secret-env", body: jsonBody(contract.SecretEnvRequest{Items: secretItems, Reason: lf.reason}), header: h, mode: authAgent}, &sr)
		}
		if err := e.retryUnavailable(retryFor, func() error { return c.retryAfterApproval(lf.wait, lf.waitTimeout, fetch) }); err != nil {
			cleanup()
			return err
		}
		for k, v := range sr.Material.Env {
			if err := checkEnvName(k); err != nil {
				cleanup()
				return err
			}
			if strings.ContainsRune(v, 0) {
				cleanup()
				return localf("secret returned an invalid value for %s", k)
			}
			if _, dup := env[k]; dup {
				cleanup()
				return localf("--secret and --lease conflict on environment variable %s", k)
			}
			env[k] = v
		}
		sr.Material.Zero()
	}
	defer func() {
		for _, b := range files {
			for i := range b {
				b[i] = 0
			}
		}
	}()

	var dir string
	if len(files) > 0 {
		if dir, err = os.MkdirTemp("", "tailvault-lease-"); err != nil { // TMPDIR; mode 0700
			cleanup()
			return localf("create lease dir: %v", err)
		}
		defer os.RemoveAll(dir)
		for fn, b := range files {
			if err := os.WriteFile(filepath.Join(dir, fn), b, 0o600); err != nil {
				cleanup()
				return localf("write lease file: %v", err)
			}
		}
		env["TAILVAULT_LEASE_DIR"] = dir
	}

	if e.Exec != nil && len(issued) == 0 && dir == "" && !e.JSON {
		// Only agent secrets: no lease to revoke, no temp dir to remove, so
		// nothing needs this process after the child starts. Replace ourselves
		// so the child keeps our PID (systemd MainPID, planned-stop marker) and
		// receives signals directly. Only the child's environment holds values.
		cenv := childEnv(e.environ(), env)
		for k := range env {
			delete(env, k)
		}
		err := e.Exec(path, append([]string{child[0]}, child[1:]...), cenv)
		return &ExitError{Code: 126, Msg: fmt.Sprintf("cannot start %s: %v", child[0], err)}
	}
	cmd := exec.Command(path, child[1:]...)
	cmd.Env = childEnv(e.environ(), env)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = e.Stdin, e.Stdout, e.Stderr
	// Material now lives only in cmd.Env; drop our copies.
	for k := range env {
		delete(env, k)
	}
	if e.JSON { // metadata only, on stderr so the child's stdout stays clean
		fmt.Fprintf(e.Stderr, "%s\n", jsonBody(map[string]any{"leases": issued}))
	}
	// Registered before Start so a signal that lands while the child is
	// launching is buffered and forwarded, never fatal to this wrapper.
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, forwardedSignals...)
	if err := cmd.Start(); err != nil {
		signal.Stop(sigs)
		cleanup()
		return &ExitError{Code: 126, Msg: fmt.Sprintf("cannot start %s: %v", child[0], err)}
	}
	done := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-sigs:
				_ = cmd.Process.Signal(s)
			case <-done:
				return
			}
		}
	}()
	werr := cmd.Wait()
	close(done)
	signal.Stop(sigs)
	cleanup()
	return childStatus(cmd, werr)
}

// childEnv is the parent environment plus lease material, minus Tailvault's
// own credentials (a child must not inherit the operator cookie).
func childEnv(base []string, material map[string]string) []string {
	out := make([]string, 0, len(base)+len(material))
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if k == EnvOperatorCookie {
			continue
		}
		if _, over := material[k]; over {
			continue
		}
		out = append(out, kv)
	}
	keys := make([]string, 0, len(material))
	for k := range material {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+material[k])
	}
	return out
}

func childStatus(cmd *exec.Cmd, werr error) error {
	if werr == nil {
		return nil
	}
	var ee *exec.ExitError
	if !errors.As(werr, &ee) {
		return localf("wait for command: %v", werr)
	}
	code := ee.ExitCode()
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		code = 128 + int(ws.Signal())
	}
	return &ExitError{Code: code, Msg: fmt.Sprintf("command exited with status %d", code), Silent: true}
}

// LeaseOutput is the --json output of `tailvault lease`. Material appears
// only with --reveal.
type LeaseOutput struct {
	Lease    contract.Lease     `json:"lease"`
	Command  string             `json:"command,omitempty"`
	Material *contract.Material `json:"material,omitempty"`
}

// LeaseRevokeOutput is the --json output of `tailvault lease revoke`.
type LeaseRevokeOutput struct {
	Revoked string `json:"revoked"`
}

// RunLease implements `tailvault lease <name>` (metadata) and --reveal.
func RunLease(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault lease", flag.ContinueOnError)
	var lf leaseFlags
	var reveal bool
	fs.BoolVar(&reveal, "reveal", false, "print the raw credential (needs allow_reveal on the profile; prefer `tailvault run`)")
	lf.register(fs)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: tailvault lease <name> [--ttl 30m] [--reason WHY] [--reveal] [--wait]   (also: lease list, lease revoke ID)")
	}
	req, err := lf.request(e, pos[0], reveal, reveal)
	if err != nil {
		return err
	}
	c, err := e.NewAgentClient(lf.url)
	if err != nil {
		return err
	}
	resp, err := lf.issue(e, c, req)
	if err != nil {
		return err
	}
	out := LeaseOutput{Lease: resp.Lease, Command: resp.Command}
	if reveal {
		if resp.Material == nil {
			revokeLease(e, c, resp.Lease.ID)
			return contract.Problemf(contract.CodeLeaseUnavailable, "server returned no material for lease %q", pos[0])
		}
		out.Material = resp.Material
		defer resp.Material.Zero()
		fmt.Fprintln(e.Stderr, "tailvault: printing a raw credential; prefer `tailvault run --lease` so it never touches your terminal")
	}
	if e.JSON {
		return e.printJSON(out)
	}
	printLease(e, resp.Lease)
	if resp.Command != "" && !reveal {
		fmt.Fprintf(e.Stdout, "use it: %s\n", resp.Command)
	}
	if m := out.Material; m != nil {
		keys := make([]string, 0, len(m.Env))
		for k := range m.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(e.Stdout, "%s=%s\n", k, m.Env[k])
		}
		fns := make([]string, 0, len(m.Files))
		for k := range m.Files {
			fns = append(fns, k)
		}
		sort.Strings(fns)
		for _, k := range fns {
			fmt.Fprintf(e.Stdout, "--- file %s ---\n%s\n", k, m.Files[k])
		}
	}
	return nil
}

func printLease(e *Env, l contract.Lease) {
	fmt.Fprintf(e.Stdout, "lease %s  %s (%s)  %s  expires %s\n", l.ID, l.Name, l.Kind, l.Status, l.ExpiresAt.Format(time.RFC3339))
}

// RunLeaseList implements `tailvault lease list`.
func RunLeaseList(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault lease list", flag.ContinueOnError)
	urlFlag := fs.String("url", "", "vault base URL")
	status := fs.String("status", "", "filter: active, expired or revoked")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("usage: tailvault lease list [--status active] [--json]")
	}
	c, err := e.NewAgentClient(*urlFlag)
	if err != nil {
		return err
	}
	target := "/v1/leases"
	if *status != "" {
		target += "?status=" + url.QueryEscape(*status)
	}
	var ls []contract.Lease
	if err := c.json(e.ctx(), request{method: http.MethodGet, target: target, mode: authAgent}, &ls); err != nil {
		return err
	}
	if ls == nil {
		ls = []contract.Lease{}
	}
	if e.JSON {
		return e.printJSON(ls)
	}
	if len(ls) == 0 {
		fmt.Fprintln(e.Stdout, "no leases")
	}
	for _, l := range ls {
		printLease(e, l)
	}
	return nil
}

// RunLeaseRevoke implements `tailvault lease revoke <id>`.
func RunLeaseRevoke(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault lease revoke", flag.ContinueOnError)
	urlFlag := fs.String("url", "", "vault base URL")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: tailvault lease revoke <lease-id>")
	}
	c, err := e.NewAgentClient(*urlFlag)
	if err != nil {
		return err
	}
	if err := c.json(e.ctx(), request{method: http.MethodDelete, target: "/v1/leases/" + url.PathEscape(pos[0]), mode: authAgent}, nil); err != nil {
		return err
	}
	if e.JSON {
		return e.printJSON(LeaseRevokeOutput{Revoked: pos[0]})
	}
	fmt.Fprintf(e.Stdout, "revoked %s\n", pos[0])
	return nil
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package cli implements the Tailvault agent CLI (SPEC §7, slice S16):
// enroll, whoami, services, curl, run, lease, approve, policy, audit and
// skill install. cmd/tailvault wires each Run* function into its command tree.
//
// Conventions shared by every command:
//   - --json (hoisted by main) switches stdout to machine output;
//   - failures are *contract.Problem (exit status = its code's ExitCode) or
//     *ExitError (1 local failure, 2 usage, 3 audit verification failed);
//   - secrets never reach stdout/stderr/JSON except through `run` (child
//     environment only) and `lease --reveal`.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/ffl-labs/tailvault/internal/flaghelp"
	"github.com/ffl-labs/tailvault/internal/hostnode"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"text/tabwriter"
	"time"
)

// Exit statuses owned by the CLI itself (contract codes use 10+).
const (
	ExitLocal        = 1 // local failure (I/O, network, bad key)
	ExitUsage        = 2 // bad flags/arguments
	ExitVerifyFailed = 3 // `audit verify` found a broken chain
)

// ExitError is a non-problem failure with an explicit exit status.
type ExitError struct {
	Code   int
	Msg    string
	Silent bool // the message was already shown (e.g. a child's exit status)
	// Unreachable marks a transport failure (connection refused, timeout):
	// the vault may simply be down, so `run --retry-for` may try again.
	Unreachable bool
}

func (e *ExitError) Error() string { return e.Msg }

func usagef(format string, a ...any) error {
	return &ExitError{Code: ExitUsage, Msg: fmt.Sprintf(format, a...)}
}

func localf(format string, a ...any) error {
	return &ExitError{Code: ExitLocal, Msg: fmt.Sprintf(format, a...)}
}

// Env carries process state so commands are testable.
type Env struct {
	Ctx    context.Context
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	JSON   bool

	// Optional overrides (zero values use the process).
	Getenv  func(string) string
	Environ func() []string
	HTTP    *http.Client
	Now     func() time.Time
	// RunCmd runs an external helper (secret-tool); used by the keychain store.
	RunCmd func(name string, stdin []byte, args ...string) ([]byte, error)
	// Sleep waits d or until ctx ends (polling loops); tests shorten it.
	Sleep func(ctx context.Context, d time.Duration)
	// Exec replaces the process image (execve). When set, `tailvault run` with
	// only --secret/--secrets-from (no leases, so nothing to revoke or clean up
	// afterwards) execs the child instead of spawning it: the child keeps this
	// PID, so a supervisor's MainPID is the real service. nil = spawn and wait.
	Exec func(path string, argv, env []string) error
	// NodeHook, when set, adjusts the private-node supervisor `enroll` builds
	// (test seams: fake spawner and LocalAPI). nil = the real tailscaled.
	NodeHook func(*hostnode.Node)

	forceHost bool            // enroll's pre-join phase: always use the host network
	priv      *http.Transport // cached private-node transport (see transport.go)
}

func (e *Env) getenv(k string) string {
	if e.Getenv != nil {
		return e.Getenv(k)
	}
	return os.Getenv(k)
}

func (e *Env) environ() []string {
	if e.Environ != nil {
		return e.Environ()
	}
	return os.Environ()
}

func (e *Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Env) ctx() context.Context {
	if e.Ctx != nil {
		return e.Ctx
	}
	return context.Background()
}

func (e *Env) sleep(ctx context.Context, d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(ctx, d)
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

func (e *Env) runCmd(name string, stdin []byte, args ...string) ([]byte, error) {
	if e.RunCmd != nil {
		return e.RunCmd(name, stdin, args...)
	}
	cmd := exec.Command(name, args...)
	if stdin != nil {
		cmd.Stdin = strings.NewReader(string(stdin))
	}
	return cmd.Output()
}

func (e *Env) httpClient() *http.Client {
	base := e.HTTP
	if base == nil {
		base = &http.Client{Timeout: 0}
		// After `tailvault enroll` on a host with a private node, every
		// command reaches the vault through that node (no proxy, no env).
		if rt := e.privateTransport(); rt != nil {
			base.Transport = rt
		}
	}
	c := *base
	// Never follow redirects: a redirect would replay our Authorization and
	// Tailvault-Signature headers to wherever the Location points.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// printJSON writes v as one compact JSON line.
func (e *Env) printJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return localf("encode output: %v", err)
	}
	_, err = fmt.Fprintf(e.Stdout, "%s\n", b)
	return err
}

func (e *Env) table() *tabwriter.Writer { return tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0) }

// parseFlags parses fs over args allowing flags after positionals
// (`curl github /x -X POST`). It returns the positionals.
func parseFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	flaghelp.Setup(fs, io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, usagef("see `%s --help`", fs.Name())
			}
			return nil, usagef("%v", err)
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// multiFlag collects a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func (e *Env) readInput(path string) ([]byte, error) {
	var r io.Reader
	if path == "-" {
		r = e.Stdin
		if r == nil {
			r = strings.NewReader("")
		}
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, localf("open %s: %v", path, err)
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxBody+1))
	if err != nil {
		return nil, localf("read %s: %v", path, err)
	}
	if len(b) > maxBody {
		return nil, usagef("%s is larger than %d bytes", path, maxBody)
	}
	return b, nil
}

// maxBody caps request bodies the CLI will sign and send.
const maxBody = 8 << 20

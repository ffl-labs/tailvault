// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importtest

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/importer"
)

// Cookie is the operator cookie the harness uses.
const Cookie = "cookie-value-123"

// Out is the captured output of one CLI run.
type Out struct {
	Stdout, Stderr bytes.Buffer
}

// All returns stdout+stderr.
func (o *Out) All() string { return o.Stdout.String() + o.Stderr.String() }

// Harness runs import commands against a Vault through the HTTP API.
type Harness struct {
	T     testing.TB
	Vault *Vault
	URL   string
	Env   map[string]string // extra environment for the source (credentials, VAULT_ADDR…)
	JSON  bool
}

// NewHarness starts the in-memory vault server.
func NewHarness(t testing.TB) *Harness {
	t.Helper()
	v := New()
	srv := v.Server(t)
	return &Harness{T: t, Vault: v, URL: srv.URL, Env: map[string]string{}}
}

// Run executes `import <spec>` with args and stdin and returns the captured
// output and the command error.
func (h *Harness) Run(spec importer.SourceSpec, stdin string, args ...string) (*Out, error) {
	h.T.Helper()
	env := map[string]string{
		"TAILVAULT_OPERATOR_COOKIE": Cookie, "TAILVAULT_URL": h.URL,
		"HOME": h.T.TempDir(), "XDG_CONFIG_HOME": h.T.TempDir(),
	}
	for k, v := range h.Env {
		env[k] = v
	}
	o := &Out{}
	c := importer.CLI{Stdout: &o.Stdout, Stderr: &o.Stderr, Stdin: strings.NewReader(stdin), JSON: h.JSON,
		Getenv: func(k string) string { return env[k] }}
	err := c.RunSource(context.Background(), args, spec)
	return o, err
}

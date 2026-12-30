// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"encoding/json"
	"flag"
	"net/http"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// `tailvault rewrap-keyd`: after a restore onto a different node (or a lost
// tsnet state) and a recovery-kit unseal, wrap the running vault's master key
// through keyd as the vault's current node so the next restart unseals by
// itself. Operator command (console session cookie) and needs a fresh passkey
// step-up. The server checks that keyd can unwrap the new blob to the same key
// before it replaces the stored one.

// RunKeydRewrap implements `tailvault rewrap-keyd`.
func RunKeydRewrap(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault rewrap-keyd", flag.ContinueOnError)
	var of operatorFlags
	of.register(fs)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usagef("usage: tailvault rewrap-keyd [--url URL] [--cookie-file FILE]")
	}
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	h := http.Header{"Content-Type": {"application/json"}}
	b, _, err := c.bytes(e.ctx(), request{method: http.MethodPost, target: "/v1/system/keyd-rewrap", body: jsonBody(struct{}{}), header: h, mode: authOperator})
	if err != nil {
		return err
	}
	var res struct {
		Rewrapped bool `json:"rewrapped"`
	}
	if err := json.Unmarshal(b, &res); err != nil || !res.Rewrapped {
		return contract.NewProblem(contract.CodeInternal, "server sent an unexpected response")
	}
	return e.say(res, "%s\n", "master key re-wrapped through keyd for this node; the next restart unseals by itself")
}

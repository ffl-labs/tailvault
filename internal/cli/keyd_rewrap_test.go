// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/cli"
)

// `rewrap-keyd` POSTs the operator action with the console session cookie and
// says what happened; a server refusal (for example a stale step-up) is
// returned, never reported as success.
func TestKeydRewrap(t *testing.T) {
	r := newRig(t)
	r.env[cli.EnvOperatorCookie] = operatorCook
	var calls int
	status := http.StatusOK
	r.v.Operator("POST /v1/system/keyd-rewrap", func(w http.ResponseWriter, req *http.Request) {
		calls++
		_, _ = io.Copy(io.Discard, req.Body)
		w.Header().Set("Content-Type", "application/json")
		if status != http.StatusOK {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(status)
			io.WriteString(w, `{"type":"about:blank","title":"x","status":401,"code":"step_up_required","detail":"fresh passkey step-up required"}`)
			return
		}
		io.WriteString(w, `{"rewrapped":true}`)
	})
	if err := r.run(cli.RunKeydRewrap); err != nil || calls != 1 || !strings.Contains(r.stdout.String(), "next restart unseals by itself") {
		t.Fatalf("ok: %v calls=%d out=%q", err, calls, r.stdout.String())
	}
	status = http.StatusUnauthorized
	if err := r.run(cli.RunKeydRewrap); err == nil || strings.Contains(r.stdout.String(), "unseals by itself") {
		t.Fatalf("stale step-up must fail: %v out=%q", err, r.stdout.String())
	}
	var xe *cli.ExitError
	if err := r.run(cli.RunKeydRewrap, "extra"); !errors.As(err, &xe) || xe.Code != cli.ExitUsage {
		t.Fatalf("extra arg: %v", err)
	}
}

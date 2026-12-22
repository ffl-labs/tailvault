// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package suite

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// TestLiveTwoNode is the gated live half of the harness (SPEC §16 over a real
// tailnet). It runs on an UNENROLLED agent node (tag:agent-*, with a
// tailvault.local/cap/agent grant, no key enrolled) against the deployed vault.
//
//	TAILVAULT_E2E_LIVE_URL=https://tailvault.<tailnet>.ts.net:8443 \
//	TAILVAULT_E2E_LIVE_PROFILE=claude-code-builder \
//	  go test -count=1 -run TestLiveTwoNode -v ./e2e/suite/
//
// See e2e/README.md for bringing the two nodes up (netns-nodes.sh).
func TestLiveTwoNode(t *testing.T) {
	base := strings.TrimRight(os.Getenv("TAILVAULT_E2E_LIVE_URL"), "/")
	if base == "" {
		t.Skip("gated: set TAILVAULT_E2E_LIVE_URL (and run from a tagged, unenrolled tailnet node); see e2e/README.md")
	}
	profile := os.Getenv("TAILVAULT_E2E_LIVE_PROFILE")
	cl := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string, hdr map[string]string) (int, []byte) {
		req, _ := http.NewRequest("GET", base+path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	spoof := map[string]string{
		"X-Forwarded-For": "100.64.0.1", "X-Real-Ip": "100.64.0.1", "Forwarded": "for=100.64.0.1",
		"Tailscale-User-Login": "operator@example.com", "X-Tailscale-User": "operator@example.com",
	}

	t.Run("status_unsealed", func(t *testing.T) {
		code, b := get("/v1/system/status", nil)
		var st struct {
			Sealed bool `json:"sealed"`
		}
		_ = json.Unmarshal(b, &st)
		if code != 200 || st.Sealed {
			t.Fatalf("status %d sealed=%v: %s", code, st.Sealed, b)
		}
	})
	t.Run("not_enrolled_exact_command", func(t *testing.T) {
		code, b := get("/v1/whoami", nil)
		var p contract.Problem
		_ = json.Unmarshal(b, &p)
		if code != 403 || p.Code != contract.CodeNotEnrolled {
			t.Fatalf("whoami: %d %s", code, b)
		}
		if p.NextAction == nil || !strings.HasPrefix(p.NextAction.Command, "tailvault enroll --profile ") {
			t.Fatalf("next_action %+v", p.NextAction)
		}
		if profile != "" && p.NextAction.Command != "tailvault enroll --profile "+profile {
			t.Fatalf("command %q, want profile %q", p.NextAction.Command, profile)
		}
	})
	t.Run("header_spoof_gets_no_access", func(t *testing.T) {
		for _, path := range []string{"/v1/whoami", "/v1/agents", "/v1/secrets", "/v1/audit", "/v1/policy"} {
			code, b := get(path, spoof)
			if code < 400 {
				t.Fatalf("%s with spoofed identity headers: %d %s", path, code, b)
			}
		}
	})
	t.Run("operator_routes_refuse_node_identity", func(t *testing.T) {
		code, b := get("/v1/agents", nil)
		if code != 401 && code != 403 {
			t.Fatalf("GET /v1/agents without a session: %d %s", code, b)
		}
	})
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func TestAgentHeaders(t *testing.T) {
	in := http.Header{
		"Accept": {"a", "b"}, "X_under_score": {"1"}, "X-Inject": {"agent"}, "Cookie": {"c"},
		"Authorization": {"x"}, "Tailscale_user_login": {"root"}, "X-Forwarded-For": {"y"}, "Content-Length": {"3"},
		"Connection": {"x-hop, X_Hop2", "keep-alive"}, "X-Hop": {"1"}, "X-Hop2": {"1"}, "X-Webauth-User": {"root"},
	}
	want := http.Header{"Accept": {"a", "b"}, "X-Under-Score": {"1"}}
	got, err := agentHeaders(in, "X_Inject")
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v %v, want %v", got, err, want)
	}
	got["Accept"][0] = "changed"
	if in["Accept"][0] != "a" {
		t.Fatal("result aliases the inbound header")
	}
}

// Two spellings of one header used to be resolved by map order. They are now
// refused, unless the header is not forwarded anyway.
func TestAgentHeadersRefusesAmbiguousNames(t *testing.T) {
	for i := 0; i < 50; i++ {
		_, err := agentHeaders(http.Header{"X-Mode": {"a"}, "X_mode": {"b"}, "Accept": {"c"}}, "")
		if contract.CodeOf(err) != contract.CodeInvalidRequest {
			t.Fatalf("err = %v", err)
		}
		if msg := err.Error(); strings.Contains(msg, "X-Mode") != true {
			t.Fatalf("error does not name the header: %q", msg)
		}
		if _, err := agentHeaders(http.Header{"X-Real-Ip": {"a"}, "X_real_ip": {"b"}}, ""); err != nil {
			t.Fatalf("dropped header: %v", err)
		}
	}
}

func TestAmbiguousHeaderNeverReachesUpstream(t *testing.T) {
	e := newEnv(t, func(http.ResponseWriter, *http.Request) {})
	resp, body := e.do(t, "GET", "/b/api/x", map[string]string{"X-Mode": "a", "X_Mode": "b"}, "")
	if resp.StatusCode != 400 || !strings.Contains(string(body), "invalid_request") || e.hits.Load() != 0 {
		t.Fatalf("%d %s (hits %d)", resp.StatusCode, body, e.hits.Load())
	}
}

func TestHeadersHashIsUnambiguous(t *testing.T) {
	seen := map[string]int{}
	for i, h := range []http.Header{
		{},
		{"A": {}},
		{"A": {""}},
		{"A": {"b"}},
		{"A": {"b", ""}},
		{"A": {"b", "c"}},
		{"A": {"c", "b"}},
		{"A": {"b, c"}},
		{"A": {"bc"}},
		{"Ab": {"c"}},
		{"A": {"b"}, "C": {"d"}},
		{"A": {"b", "C", "d"}},
		{"A": {"\xff"}},
		{"A": {"\xfe"}},
		{"A": {"\ufffd"}},
	} {
		sum, _ := bindHeaders(h)
		if j, dup := seen[sum]; dup {
			t.Errorf("headers %d and %d hash the same", i, j)
		}
		seen[sum] = i
		for range 10 {
			if again, _ := bindHeaders(h.Clone()); again != sum {
				t.Fatal("hash is not deterministic")
			}
		}
	}
	base, _ := bindHeaders(http.Header{"A": {"b"}})
	for name := range unboundHeaders {
		if name != http.CanonicalHeaderKey(name) {
			t.Errorf("%q is not canonical and never matches", name)
		}
		if sum, pv := bindHeaders(http.Header{"A": {"b"}, name: {"v"}}); sum != base || pv != "A: b" {
			t.Errorf("%s is bound", name)
		}
	}
}

// contract holds these as constants for approvals requested ahead of time.
func TestEmptyPayloadConstants(t *testing.T) {
	body := sha256.Sum256(nil)
	hdr, pv := bindHeaders(http.Header{"User-Agent": {"x"}})
	if contract.EmptyBodySHA256 != hex.EncodeToString(body[:]) || contract.EmptyHeadersSHA256 != hdr || pv != "" {
		t.Fatalf("body %x headers %s preview %q", body, hdr, pv)
	}
}

func TestHeadersPreview(t *testing.T) {
	for _, name := range []string{"X-Password", "X-Client-Secret", "X-Tokens", "Idempotency-Key", "X-Authz", "X-Credential", "X-Cookies", "X-Session-Id", "X-Hub-Signature"} {
		if _, pv := bindHeaders(http.Header{name: {canary, canary}}); pv != name+": ***" {
			t.Errorf("%s: %q", name, pv)
		}
	}
	for _, val := range []string{"Bearer " + canary, "basic " + canary, "password=" + canary, "p%61ssword=" + canary, `{"token":"` + canary + `"}`, "https://user:" + canary + "@example.com/", strings.Repeat("x", 90) + " token=" + canary} {
		if _, pv := bindHeaders(http.Header{"X-Note": {val}}); pv != "X-Note: ***" {
			t.Errorf("%q: %q", val, pv)
		}
	}
	if _, pv := bindHeaders(http.Header{"X-A": {"a\x1b[31m\u202e\u2028b\xffc", "d"}, "Accept": {"text/html"}}); pv != "Accept: text/html\nX-A: a [31m  bc\nX-A: d" {
		t.Errorf("control characters: %q", pv)
	}
	many := http.Header{"X-Long": {strings.Repeat("é", 5000)}}
	for i := range 500 {
		many["X-N"+strconv.Itoa(i)] = []string{"v"}
	}
	_, pv := bindHeaders(many)
	if len(pv) > headersPreviewMax+64 || !strings.Contains(pv, "more") || !strings.Contains(pv, "é…") {
		t.Errorf("%d bytes: %q", len(pv), pv)
	}
}

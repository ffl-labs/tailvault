// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

// Non-default names (OSS-5). Every check keyd makes must follow them.
var customNames = contract.NetNames{
	CapPrefix: "example.com/vault/cap",
	TagServer: "tag:example-vault",
	TagKeyd:   "tag:example-keyd",
}

func useCustomNames(t *testing.T) {
	t.Helper()
	contract.SetNetNames(customNames)
	t.Cleanup(func() { contract.SetNetNames(contract.NetNames{}) })
}

func customGrant(unwrap bool) map[string][]json.RawMessage {
	return map[string][]json.RawMessage{
		customNames.CapKeyd(): {json.RawMessage(`{"unwrap":` + map[bool]string{true: "true", false: "false"}[unwrap] + `}`)},
	}
}

// keyd's WhoIs gate honours the configured server tag and keyd capability: the
// custom pair is accepted, the default tag or default capability is not_granted.
func TestAuthorizeHonoursConfiguredNames(t *testing.T) {
	useCustomNames(t)
	good := caller([]string{customNames.TagServer}, customGrant(true))
	r := newRig(t, &good)
	wrapped, err := r.cl.Wrap(context.Background(), []byte("master-key-material-0123456789ab"))
	if err != nil {
		t.Fatalf("custom tag + custom cap refused: %v", err)
	}
	if pt, err := r.cl.Unwrap(context.Background(), wrapped); err != nil || string(pt) != "master-key-material-0123456789ab" {
		t.Fatalf("unwrap with custom names: %q %v", pt, err)
	}

	cases := map[string]contract.Caller{
		"default tag, custom cap": caller([]string{contract.DefaultTagServer}, customGrant(true)),
		"custom tag, default cap": caller([]string{customNames.TagServer}, grant(true)),
		"custom keyd tag":         caller([]string{customNames.TagKeyd}, customGrant(true)),
		"custom tag, unwrap off":  caller([]string{customNames.TagServer}, customGrant(false)),
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r.id.Set(loopback, c)
			for _, path := range []string{"/v1/wrap", "/v1/unwrap"} {
				if name == "custom tag, unwrap off" && path == "/v1/wrap" {
					continue // wrap needs no unwrap grant
				}
				resp, body := post(t, r.hs.URL+path, blob{Data: wrapped})
				if resp.StatusCode != http.StatusForbidden || problemCode(t, body) != contract.CodeNotGranted {
					t.Fatalf("%s: want 403 not_granted, got %d %s", path, resp.StatusCode, body)
				}
			}
		})
	}
}

// The LocalAPI resolver keeps capabilities in the configured namespace only and
// derives the server kind from the configured tag.
func TestResolverNames(t *testing.T) {
	useCustomNames(t)
	sock := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Node":{"ID":7,"StableID":"nSTABLE","Name":"vault.example-tailnet.ts.net.","Tags":["tag:example-vault"]},
"CapMap":{"example.com/vault/cap/keyd":[{"unwrap":true}],"tailvault.local/cap/keyd":[{"unwrap":true}],"example.com/other":[{"x":1}]}}`))
	})}
	go hs.Serve(ln)
	defer hs.Close()

	c, err := NewLocalAPIResolver(sock).Resolve(context.Background(), netip.MustParseAddrPort("100.64.0.9:1234"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind != contract.CallerServer {
		t.Fatalf("kind %v: configured server tag not recognised", c.Kind)
	}
	if _, ok := c.Caps["example.com/vault/cap/keyd"]; !ok {
		t.Fatalf("configured capability dropped: %v", c.Caps)
	}
	if _, ok := c.Caps["tailvault.local/cap/keyd"]; ok {
		t.Fatal("default-namespace capability kept under a custom prefix")
	}
	if _, ok := c.Caps["example.com/other"]; ok {
		t.Fatal("unrelated capability from the same domain kept")
	}
}

// NewAuthenticatedClient with no explicit Tag requires the configured keyd tag.
func TestAuthenticatedClientRequiresConfiguredKeydTag(t *testing.T) {
	useCustomNames(t)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(hs.Close)

	try := func(tag string) error {
		id := fakes.NewIdentityResolver()
		id.Set(loopback, contract.Caller{Kind: contract.CallerAnonymous, NodeID: "n", Tags: []string{tag}})
		c, err := NewAuthenticatedClient(ClientConfig{URL: hs.URL, Resolver: id})
		if err != nil {
			t.Fatal(err)
		}
		return c.Health(context.Background())
	}
	if err := try(customNames.TagKeyd); err != nil {
		t.Fatalf("peer with the configured keyd tag refused: %v", err)
	}
	if err := try(contract.DefaultTagKeyd); err == nil {
		t.Fatal("peer with the default keyd tag accepted although a custom tag is configured")
	}
}

// The refusal names what happened (keyd refused the caller), the tag keyd
// expects, and the variable that sets it.
func TestWrongTagRefusalNamesTagAndVariable(t *testing.T) {
	useCustomNames(t)
	bad := caller([]string{"tag:other-node"}, customGrant(true))
	r := newRig(t, &bad)
	resp, body := post(t, r.hs.URL+"/v1/wrap", blob{Data: []byte("x")})
	if resp.StatusCode != http.StatusForbidden || problemCode(t, body) != contract.CodeNotGranted {
		t.Fatalf("want 403 not_granted, got %d %s", resp.StatusCode, body)
	}
	for _, want := range []string{"keyd refused the caller", customNames.TagServer, "TAILVAULT_TAG_SERVER"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("body lacks %q: %s", want, body)
		}
	}
}

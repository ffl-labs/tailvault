// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/approval"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/store"
)

// fakeLocalAPI answers WhoIs for one tagged node.
type fakeLocalAPI struct{}

func (fakeLocalAPI) WhoIs(_ context.Context, remote string) (*apitype.WhoIsResponse, error) {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil || ap.Addr().String() != nodeBuilder {
		return nil, context.DeadlineExceeded
	}
	grant, _ := json.Marshal(contract.CapAgentGrant{Profiles: []string{"builder"}})
	return &apitype.WhoIsResponse{
		Node:   &tailcfg.Node{StableID: "nW", Name: "builder.tailnet.ts.net.", Tags: []string{"tag:agent-test"}},
		CapMap: tailcfg.PeerCapMap{contract.CapAgent: {tailcfg.RawMessage(grant)}},
	}, nil
}
func (fakeLocalAPI) CertPair(context.Context, string) ([]byte, []byte, error) {
	return nil, nil, context.Canceled
}
func (fakeLocalAPI) StatusWithoutPeers(context.Context) (*ipnstate.Status, error) {
	return &ipnstate.Status{CertDomains: []string{"tailvault.tailnet.ts.net"}}, nil
}

func wire(t *testing.T, mutate func(*store.Store, *api.Options)) (*api.Wired, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "tv.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	o := api.Options{Operators: []string{"me@example.com"}, Version: "wire-test"}
	if mutate != nil {
		mutate(st, &o)
	}
	w, err := api.Wire(context.Background(), api.Deps{
		Store: st, LocalAPI: fakeLocalAPI{}, Keyd: fakes.NewKeyService(),
		RPID: "tailvault.tailnet.ts.net", Origins: []string{"https://tailvault.tailnet.ts.net:8443"}, BaseURL: "https://tailvault.tailnet.ts.net:8443",
	}, o)
	if err != nil {
		t.Fatal(err)
	}
	return w, st
}

func get(h http.Handler, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", target, nil)
	req.RemoteAddr = nodeBuilder + ":4000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestWireBootsSealedThenServesAfterUnseal(t *testing.T) {
	w, _ := wire(t, nil)
	h := w.API.Handler()

	rec := get(h, "/v1/system/status")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"sealed":true`) {
		t.Fatalf("status while sealed: %d %s", rec.Code, rec.Body)
	}
	for _, target := range []string{"/llms.txt", "/v1/whoami", "/b/github/x"} {
		wantCode(t, get(h, target), contract.CodeSealed)
	}
	// The plain-HTTP surface is gated too.
	wantCode(t, get(w.API.BrokerHandler(), "/b/github/x"), contract.CodeSealed)

	if _, err := w.Seal.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if w.Seal.Sealed() {
		t.Fatal("still sealed after Initialize")
	}
	if rec := get(h, "/llms.txt"); rec.Code != 200 {
		t.Fatalf("llms.txt after unseal: %d", rec.Code)
	}
	// A granted node that never enrolled is told how to enroll.
	p := wantCode(t, get(h, "/v1/whoami"), contract.CodeNotEnrolled)
	if p.NextAction == nil || p.NextAction.Command != "tailvault enroll --profile builder" {
		t.Fatalf("next_action %+v", p.NextAction)
	}
	// Operator routes refuse a node that is not an operator node (real S6 authn).
	wantCode(t, get(h, "/v1/secrets"), contract.CodeNotGranted)
	// Passkey routes are mounted (login before setup completes is refused as invalid_request or not_granted, never 404).
	req := httptest.NewRequest("POST", "/v1/auth/passkey/login/begin", strings.NewReader("{}"))
	req.RemoteAddr = nodeBuilder + ":4000"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == 404 {
		t.Fatalf("passkey routes not mounted: %s", rec.Body)
	}
	// Broker route answers (unknown service for a node without a session is session/enrollment first).
	wantCode(t, get(w.API.BrokerHandler(), "/b/github/x"), contract.CodeNotEnrolled)
}

func TestWireLoadsStoredPolicyAtBoot(t *testing.T) {
	w, _ := wire(t, func(st *store.Store, _ *api.Options) {
		err := st.InsertPolicyDoc(context.Background(), contract.PolicyDoc{Version: 1, YAML: []byte(testPolicy), SHA256: "x", AppliedBy: "op_1", AppliedAt: time.Now().UTC()})
		if err != nil {
			t.Fatal(err)
		}
	})
	if _, ok := w.Engine.Current().Profiles["builder"]; !ok {
		t.Fatal("stored policy not loaded at boot")
	}
}

func TestWireRefusesToStartWithoutOperators(t *testing.T) {
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "tv.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, err = api.Wire(context.Background(), api.Deps{Store: st, LocalAPI: fakeLocalAPI{}, Keyd: fakes.NewKeyService(), RPID: "h", Origins: []string{"https://h"}, BaseURL: "https://h"}, api.Options{})
	if err == nil || !strings.Contains(err.Error(), "operators") {
		t.Fatalf("want operators error, got %v", err)
	}
}

// A pre-schema stored document used `version` as a revision counter. It must
// keep loading at boot (not deny-all).
func TestWireLoadsLegacyVersionedStoredPolicyAtBoot(t *testing.T) {
	legacy := strings.Replace(testPolicy, "version: 1", "version: 8", 1)
	if legacy == testPolicy {
		t.Skip("testPolicy has no version: 1 line to rewrite")
	}
	w, _ := wire(t, func(st *store.Store, _ *api.Options) {
		err := st.InsertPolicyDoc(context.Background(), contract.PolicyDoc{Version: 1, YAML: []byte(legacy), SHA256: "x", AppliedBy: "op_1", AppliedAt: time.Now().UTC()})
		if err != nil {
			t.Fatal(err)
		}
	})
	if _, ok := w.Engine.Current().Profiles["builder"]; !ok {
		t.Fatal("legacy version: 8 stored policy not loaded at boot (deny-all)")
	}
}

// Every alert link the real server builds opens a console page that exists.
func TestWireAlertLinksOpenConsolePages(t *testing.T) {
	w, _ := wire(t, nil)
	s := &sink{}
	w.Approvals.Notifiers = []approval.Notifier{s}

	caller := contract.Caller{Kind: contract.CallerAgent, AgentID: "a1", NodeID: "n1"}
	if _, err := w.Approvals.Request(context.Background(), caller,
		contract.Action{Kind: contract.ActionHTTP, Service: "github", Method: "DELETE", Path: "/repos/x"}, "r1", "why"); err != nil {
		t.Fatal(err)
	}
	w.Approvals.Announce(caller, "secret written", "")
	w.Approvals.AnnounceSecurity("test.event", "n1", "summary", "detail")
	hook := api.AccessRequestHookForTest(w.API)
	if hook == nil {
		t.Fatal("access request alert is not wired")
	}
	hook("a1", "builder", "n1", 1, time.Now().Add(time.Hour), "why")
	w.Approvals.Flush()

	const base = "https://tailvault.tailnet.ts.net:8443/ui"
	s.mu.Lock()
	defer s.mu.Unlock()
	got := map[string]string{}
	for _, n := range s.got {
		got[n.Event] = n.URL
	}
	var id string
	for _, n := range s.got {
		if n.ApprovalID != "" {
			id = n.ApprovalID
		}
	}
	if len(s.got) != 4 || id == "" {
		t.Fatalf("want 4 alerts, got %d: %+v", len(s.got), s.got)
	}
	want := map[string]bool{base + "/approvals?id=" + id: true, base + "/approvals": true, base + "/secrets": true, base + "/audit": true}
	for _, n := range s.got {
		if !want[n.URL] {
			t.Errorf("event %q has link %q; want one of %v", n.Event, n.URL, want)
		}
		delete(want, n.URL)
	}
	if len(want) != 0 {
		t.Errorf("links not produced: %v (got %v)", want, got)
	}
}

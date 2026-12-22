// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/mcp"
	"github.com/ffl-labs/tailvault/internal/store"
)

// /mcp is mounted by Wire when Options.MountMCP is set (same wiring as
// cmd/tailvault server) and authenticates like REST: a granted but
// not-enrolled node gets not_enrolled, never 404.
func TestWireMountsMCP(t *testing.T) {
	mount := func(p api.MCPParts) (http.Handler, error) {
		inner, err := p.Inner(mcp.ContextAgents(p.Agents))
		if err != nil {
			return nil, err
		}
		return mcp.New(mcp.Config{Auth: p.Auth, Policy: p.Policy, Broker: p.Broker, API: inner, Version: p.Version, Log: p.Log})
	}
	w, _ := wire(t, func(_ *store.Store, o *api.Options) { o.MountMCP = mount })
	if _, err := w.Seal.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantCode(t, get(w.API.Handler(), "/mcp"), contract.CodeNotEnrolled)

	// Without the hook there is no /mcp.
	w2, _ := wire(t, nil)
	if _, err := w2.Seal.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rec := get(w2.API.Handler(), "/mcp"); rec.Code != 404 {
		t.Fatalf("no MountMCP: want 404, got %d", rec.Code)
	}
}

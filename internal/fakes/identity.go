// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package fakes

import (
	"context"
	"net/http"
	"net/netip"
	"sync"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// IdentityResolver maps addresses to Callers. Unknown addresses fail with
// not_granted unless Default is set.
type IdentityResolver struct {
	mu      sync.Mutex
	byAddr  map[netip.Addr]contract.Caller
	Default *contract.Caller
	Calls   int
}

// NewIdentityResolver returns an empty resolver.
func NewIdentityResolver() *IdentityResolver {
	return &IdentityResolver{byAddr: map[netip.Addr]contract.Caller{}}
}

// Set registers the caller for addr (c.Addr is filled in).
func (f *IdentityResolver) Set(addr netip.Addr, c contract.Caller) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.byAddr == nil {
		f.byAddr = map[netip.Addr]contract.Caller{}
	}
	c.Addr = addr
	f.byAddr[addr] = c
}

func (f *IdentityResolver) Resolve(_ context.Context, remote netip.AddrPort) (contract.Caller, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls++
	if c, ok := f.byAddr[remote.Addr()]; ok {
		return c, nil
	}
	if f.Default != nil {
		c := *f.Default
		c.Addr = remote.Addr()
		return c, nil
	}
	return contract.Caller{}, contract.Problemf(contract.CodeNotGranted, "node %s has no %s grant", remote.Addr(), contract.CapAgentName())
}

// Authenticator authenticates by "Authorization: Tailvault <token>" against
// a token→Caller map; requests without a known token get session_expired.
type Authenticator struct {
	mu     sync.Mutex
	tokens map[string]contract.Caller
	// Err, if set, is returned for every request.
	Err error
}

// NewAuthenticator returns an empty authenticator.
func NewAuthenticator() *Authenticator {
	return &Authenticator{tokens: map[string]contract.Caller{}}
}

// Add registers token for c.
func (f *Authenticator) Add(token string, c contract.Caller) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tokens == nil {
		f.tokens = map[string]contract.Caller{}
	}
	f.tokens[token] = c
}

func (f *Authenticator) Authenticate(r *http.Request) (contract.Caller, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Err != nil {
		return contract.Caller{}, f.Err
	}
	tok, ok := contract.ParseAuthorization(r.Header.Get("Authorization"))
	if !ok {
		return contract.Caller{}, contract.NewProblem(contract.CodeSessionExpired, "missing Tailvault token")
	}
	c, ok := f.tokens[tok]
	if !ok {
		return contract.Caller{}, contract.NewProblem(contract.CodeSessionExpired, "unknown token")
	}
	return c, nil
}

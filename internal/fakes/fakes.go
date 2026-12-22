// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package fakes provides in-memory implementations of every interface in
// internal/contract, for slices to test against interfaces they don't own.
// Fakes are deterministic, concurrency-safe and dependency-free (stdlib only).
// They are NOT secure and must never be wired into the production binary.
package fakes

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Compile-time assertions: every fake satisfies its contract interface.
var (
	_ contract.IdentityResolver = (*IdentityResolver)(nil)
	_ contract.Authenticator    = (*Authenticator)(nil)
	_ contract.Keyring          = (*Keyring)(nil)
	_ contract.Unsealer         = (*Keyring)(nil)
	_ contract.KeyDeriver       = (*Keyring)(nil)
	_ contract.KeyService       = (*KeyService)(nil)
	_ contract.PolicyEngine     = (*PolicyEngine)(nil)
	_ contract.Broker           = (*Broker)(nil)
	_ contract.EgressGuard      = (*EgressGuard)(nil)
	_ contract.LeaseProvider    = (*LeaseProvider)(nil)
	_ contract.Approvals        = (*Approvals)(nil)
	_ contract.AuditLog         = (*AuditLog)(nil)
	_ contract.Store            = (*Store)(nil)
	_ contract.Clock            = (*Clock)(nil)
)

// Clock is a manually advanced clock. The zero value starts at a fixed instant.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// FixedEpoch is where a zero Clock starts.
var FixedEpoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// NewClock returns a clock at t.
func NewClock(t time.Time) *Clock { return &Clock{t: t} }

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.t.IsZero() {
		c.t = FixedEpoch
	}
	return c.t
}

// Advance moves the clock forward by d.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.t.IsZero() {
		c.t = FixedEpoch
	}
	c.t = c.t.Add(d)
}

// Set moves the clock to t.
func (c *Clock) Set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

func clockOr(c contract.Clock) contract.Clock {
	if c == nil {
		return contract.SystemClock{}
	}
	return c
}

// NewID returns prefix + "_" + 16 random hex chars.
func NewID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

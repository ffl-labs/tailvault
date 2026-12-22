// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"net"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/egress"
	"github.com/ffl-labs/tailvault/internal/keyd"
	"github.com/ffl-labs/tailvault/internal/tailnet"
)

// tailnetNet is the outbound surface of the embedded tsnet node
// (*tailnet.Node satisfies it).
type tailnetNet interface {
	egress.Dialer
	egress.Resolver
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
}

// netChoice is Run's tsnet-vs-sidecar outbound network selection.
type netChoice struct {
	// Dialer and Resolver carry broker egress and the pg lease provider
	// (Deps.Dialer/Resolver). nil = host defaults (sidecar: shared netns).
	Dialer   egress.Dialer
	Resolver egress.Resolver
	// KeydDial and KeydResolver configure the keyd client: dial through the
	// node in tsnet mode, and WhoIs through the node's LocalAPI client
	// (tsnet) or the tailscaled socket (sidecar). KeydResolver is nil when
	// insecureKeyd is set (tests only).
	KeydDial     func(ctx context.Context, network, addr string) (net.Conn, error)
	KeydResolver contract.IdentityResolver
}

// chooseNet makes the choice. In sidecar mode only KeydResolver is set (the
// LocalAPI socket); everything else stays nil so existing behaviour is
// unchanged.
func chooseNet(mode tailnet.Mode, n tailnetNet, lc keyd.WhoIser, tsSocket string, insecureKeyd bool) netChoice {
	var c netChoice
	if mode == tailnet.ModeTSNet {
		c.Dialer, c.Resolver, c.KeydDial = n, n, n.Dial
		if !insecureKeyd {
			c.KeydResolver = keyd.NewClientResolver(lc)
		}
		return c
	}
	if !insecureKeyd {
		c.KeydResolver = keyd.NewLocalAPIResolver(tsSocket)
	}
	return c
}

// keydConfig is the keyd client configuration for this choice.
func (c netChoice) keydConfig(o Options) keyd.ClientConfig {
	return keyd.ClientConfig{URL: o.KeydURL, PinSPKI: o.KeydPin, Insecure: o.InsecureKeyd,
		Resolver: c.KeydResolver, Dial: c.KeydDial}
}

// deps returns d with the egress Dialer and Resolver set.
func (c netChoice) deps(d Deps) Deps {
	d.Dialer, d.Resolver = c.Dialer, c.Resolver
	return d
}

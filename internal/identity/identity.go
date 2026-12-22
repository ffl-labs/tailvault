// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package identity implements contract.IdentityResolver on top of the
// Tailscale LocalAPI (WhoIs), plus operator detection and MagicDNS
// certificate fetching (slice S4).
//
// Design rules:
//   - The ONLY trusted input is the real TCP source address. Serve identity
//     headers are never consulted (tagged nodes get none, and any non-Serve
//     path allows spoofing).
//   - Resolve fails closed: any address outside the tailnet ranges, any
//     WhoIs error and any response without a node is an error, never an
//     anonymous Caller.
//   - A tagged node that holds no tailvault.local/* capability is refused with
//     a not_granted Problem. User-owned nodes carry no caps by nature; they
//     resolve as anonymous callers with Login set and are screened for
//     operator status by the human-auth slice using IsOperatorNode.
package identity

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// capNamespace is the namespace of capabilities that are copied into
// Caller.Caps (configurable: contract.CapNamespace, default "tailvault.local/").
func capNamespace() string { return contract.CapNamespace() }

// ErrNotTailnetAddr is returned when the source address is not a tailnet
// address. In Tailscale userspace-networking mode the app sees 127.0.0.1 /
// a docker address instead of the peer's 100.x address; see
// docs/tailscale-sidecar.md.
var ErrNotTailnetAddr = errors.New("identity: source address is not a tailnet address")

// ErrUnknownPeer is returned when LocalAPI does not know the address.
var ErrUnknownPeer = errors.New("identity: unknown tailnet peer")

var (
	cgnat                           = netip.MustParsePrefix("100.64.0.0/10")
	tsULA                           = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	_     contract.IdentityResolver = (*Resolver)(nil)
)

// IsTailnetAddr reports whether a is in the Tailscale CGNAT or ULA range.
// IPv4-mapped IPv6 addresses are unmapped first.
func IsTailnetAddr(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	return cgnat.Contains(a) || tsULA.Contains(a)
}

// LocalAPI is the subset of *local.Client used by this package.
type LocalAPI interface {
	WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
	CertPair(ctx context.Context, domain string) (certPEM, keyPEM []byte, err error)
	StatusWithoutPeers(ctx context.Context) (*ipnstate.Status, error)
}

var _ LocalAPI = (*local.Client)(nil)

// Resolver resolves tailnet source addresses via LocalAPI.
type Resolver struct {
	lc LocalAPI
}

// New returns a Resolver using lc. Pass &local.Client{} for the default
// tailscaled socket, or a client configured with a custom socket / Dial.
func New(lc LocalAPI) *Resolver { return &Resolver{lc: lc} }

// Resolve implements contract.IdentityResolver.
func (r *Resolver) Resolve(ctx context.Context, remote netip.AddrPort) (contract.Caller, error) {
	addr := remote.Addr().Unmap().WithZone("")
	if !addr.IsValid() || !IsTailnetAddr(addr) {
		return contract.Caller{}, fmt.Errorf("%w: %s", ErrNotTailnetAddr, remote.Addr())
	}
	// WhoIs needs ip:port; the port is only used to disambiguate in
	// userspace mode, any value works for a plain address.
	port := remote.Port()
	if port == 0 {
		port = 1
	}
	resp, err := r.lc.WhoIs(ctx, netip.AddrPortFrom(addr, port).String())
	if err != nil {
		if local.IsAccessDeniedError(err) {
			return contract.Caller{}, fmt.Errorf("identity: LocalAPI access denied: %w", err)
		}
		return contract.Caller{}, fmt.Errorf("%w: %s: %w", ErrUnknownPeer, addr, err)
	}
	if resp == nil || resp.Node == nil {
		return contract.Caller{}, fmt.Errorf("%w: %s: empty WhoIs response", ErrUnknownPeer, addr)
	}
	c := CallerFromWhoIs(resp)
	c.Addr = addr
	if c.Tagged() && len(c.Caps) == 0 {
		return contract.Caller{}, contract.Problemf(contract.CodeNotGranted,
			"node %s (%s) holds no %s* capability", c.NodeName, addr, capNamespace())
	}
	return c, nil
}

// CallerFromWhoIs builds the network part of a Caller from a WhoIs
// response. Caps is filtered to tailvault.local/* and deep-copied; Kind is
// anonymous (authn upgrades it). Login is set only for user-owned nodes.
func CallerFromWhoIs(resp *apitype.WhoIsResponse) contract.Caller {
	n := resp.Node
	c := contract.Caller{
		Kind:     contract.CallerAnonymous,
		NodeID:   string(n.StableID),
		NodeName: strings.TrimSuffix(n.Name, "."),
	}
	if n.IsTagged() {
		c.Tags = append([]string(nil), n.Tags...)
	} else if resp.UserProfile != nil {
		c.Login = resp.UserProfile.LoginName
	}
	c.Caps = FilterCaps(resp.CapMap)
	return c
}

// FilterCaps returns the tailvault.local/* entries of m with copied raw
// JSON, or nil if there are none. Entries that are not valid JSON are
// dropped so that consumers never see garbage; a capability whose values
// are all dropped is itself omitted. The namespace match is exact-prefix
// (no case folding).
func FilterCaps(m tailcfg.PeerCapMap) map[string][]json.RawMessage {
	var out map[string][]json.RawMessage
	for name, vals := range m {
		if !strings.HasPrefix(string(name), capNamespace()) {
			continue
		}
		var kept []json.RawMessage
		for _, v := range vals {
			if !json.Valid([]byte(v)) {
				continue
			}
			kept = append(kept, json.RawMessage(string(v)))
		}
		if len(kept) == 0 {
			continue
		}
		if out == nil {
			out = map[string][]json.RawMessage{}
		}
		out[string(name)] = kept
	}
	return out
}

// IsOperatorNode reports whether c is a user-owned (untagged) node whose
// owner login is one of operators (case-insensitive). Tagged nodes are never
// operator nodes, even if a login were somehow present.
func IsOperatorNode(c contract.Caller, operators []string) bool {
	if c.Tagged() || c.Login == "" {
		return false
	}
	for _, o := range operators {
		if strings.EqualFold(strings.TrimSpace(o), c.Login) {
			return true
		}
	}
	return false
}

// CertDomain returns the node's first MagicDNS cert domain (e.g.
// tailvault.tailnet.ts.net), from LocalAPI status.
func (r *Resolver) CertDomain(ctx context.Context) (string, error) {
	st, err := r.lc.StatusWithoutPeers(ctx)
	if err != nil {
		return "", fmt.Errorf("identity: status: %w", err)
	}
	if len(st.CertDomains) == 0 {
		return "", errors.New("identity: no MagicDNS cert domains (enable MagicDNS and HTTPS in the tailnet admin console)")
	}
	return st.CertDomains[0], nil
}

// SelfAddrs returns this node's own tailnet IPs from LocalAPI status.
func (r *Resolver) SelfAddrs(ctx context.Context) ([]netip.Addr, error) {
	st, err := r.lc.StatusWithoutPeers(ctx)
	if err != nil {
		return nil, fmt.Errorf("identity: status: %w", err)
	}
	if st.Self == nil || len(st.Self.TailscaleIPs) == 0 {
		return nil, errors.New("identity: this node has no tailnet addresses yet (is tailscaled up?)")
	}
	return slices.Clone(st.Self.TailscaleIPs), nil
}

// CertPair fetches the TLS certificate and key for domain via LocalAPI.
func (r *Resolver) CertPair(ctx context.Context, domain string) (certPEM, keyPEM []byte, err error) {
	return r.lc.CertPair(ctx, domain)
}

// TLSConfig returns a tls.Config that fetches (and lets tailscaled renew)
// the certificate for domain on each handshake via LocalAPI. Only the
// configured domain is served.
func (r *Resolver) TLSConfig(domain string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hi.ServerName != "" && !strings.EqualFold(hi.ServerName, domain) {
				return nil, fmt.Errorf("identity: unexpected SNI %q", hi.ServerName)
			}
			ctx := hi.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			certPEM, keyPEM, err := r.lc.CertPair(ctx, domain)
			if err != nil {
				return nil, err
			}
			pair, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				return nil, err
			}
			return &pair, nil
		},
	}
}

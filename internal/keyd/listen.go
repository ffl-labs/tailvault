// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"tailscale.com/client/local"
)

// TailnetIPsFunc returns this node's own tailnet addresses.
type TailnetIPsFunc func(ctx context.Context) ([]netip.Addr, error)

// NewTailnetIPs asks tailscaled (LocalAPI over socket) for the node's own
// TailscaleIPs. 100.64.0.0/10 is also what ISP CGNAT hands out on WAN
// interfaces, so a range check is not enough: only addresses tailscaled itself
// reports count as tailnet addresses.
func NewTailnetIPs(socket string) TailnetIPsFunc {
	socket = firstNonEmpty(socket, DefaultTailscaleSocket)
	return func(ctx context.Context) ([]netip.Addr, error) {
		lc := &local.Client{Socket: socket}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		st, err := lc.StatusWithoutPeers(cctx)
		if err != nil {
			return nil, fmt.Errorf("keyd: cannot read this node's tailnet addresses from tailscaled (%s): %w; is tailscaled up?", socket, err)
		}
		return st.TailscaleIPs, nil
	}
}

func (o Options) tailnetIPs() TailnetIPsFunc {
	if o.TailnetIPs != nil {
		return o.TailnetIPs
	}
	return NewTailnetIPs(o.TSSocket)
}

// errNeedsTailnet marks an address that is syntactically fine and not
// loopback, so only tailscaled's address list can vouch for it.
var errNeedsTailnet = errors.New("keyd: address needs tailnet check")

// ValidateListen is the SUPPLY-7 server-side bind check. keyd hands out the
// KEK-wrapped master key, so it must only ever listen on this node's tailnet
// address: a wildcard (":8443", "0.0.0.0:8443", "[::]:8443") would also
// answer on the LAN or an upstream interface where the tailnet WhoIs gate
// does not apply, and a hostname cannot be checked at all. Loopback is
// allowed (nothing off-host can reach it). Any other address must be one of
// tailnet, this node's TailscaleIPs from tailscaled; a bare 100.64.0.0/10
// address is not enough, since ISP CGNAT uses that range on WAN links.
func ValidateListen(addr string, tailnet []netip.Addr) error {
	err := validateListen(addr, tailnet)
	if errors.Is(err, errNeedsTailnet) {
		return fmt.Errorf("keyd: refusing --listen %q: not one of this node's tailnet addresses as reported by tailscaled (%v)", addr, tailnet)
	}
	return err
}

func validateListen(addr string, tailnet []netip.Addr) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("keyd: --listen %q: want <tailnet IP>:<port> (%v)", addr, err)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("keyd: --listen %q: bad port %q", addr, port)
	}
	if host == "" {
		return fmt.Errorf("keyd: refusing wildcard --listen %q: bind to this node's tailnet IP (tailscale ip -4)", addr)
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return fmt.Errorf("keyd: --listen host %q is not an IP literal; use the tailnet IP (tailscale ip -4)", host)
	}
	ip = ip.Unmap().WithZone("")
	if ip.IsUnspecified() {
		return fmt.Errorf("keyd: refusing wildcard --listen %q: bind to this node's tailnet IP (tailscale ip -4)", addr)
	}
	if ip.IsLoopback() {
		return nil
	}
	for _, t := range tailnet {
		if t.Unmap() == ip {
			return nil
		}
	}
	return errNeedsTailnet
}

// ResolveListen validates addr against tailscaled's view of this node, or when
// addr is empty picks this node's single tailnet IPv4 on DefaultPort. It never
// falls back to a wildcard or to an interface scan.
func ResolveListen(ctx context.Context, addr string, ips TailnetIPsFunc) (string, error) {
	if addr != "" {
		err := validateListen(addr, nil)
		if err == nil {
			return addr, nil // loopback
		}
		if !errors.Is(err, errNeedsTailnet) {
			return "", err // wildcard / malformed: no need to ask tailscaled
		}
	}
	tailnet, err := ips(ctx)
	if err != nil {
		return "", err
	}
	if addr == "" {
		var v4 []netip.Addr
		for _, a := range tailnet {
			if a.Unmap().Is4() {
				v4 = append(v4, a.Unmap())
			}
		}
		if len(v4) != 1 {
			return "", fmt.Errorf("keyd: --listen not set and tailscaled reports %d tailnet IPv4 addresses; set --listen <tailnet IP>:%s", len(v4), DefaultPort)
		}
		addr = net.JoinHostPort(v4[0].String(), DefaultPort)
	}
	if err := ValidateListen(addr, tailnet); err != nil {
		return "", err
	}
	return addr, nil
}

// tlsConfig returns the server TLS config and whether TLS is on. TLS is
// opt-in: --tls-cert/--tls-key (static files) or --tls-tailscale (this
// node's Tailscale certificate, fetched per handshake so tailscaled's
// renewals are picked up).
func (o Options) tlsConfig(ctx context.Context) (*tls.Config, bool, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	switch {
	case o.TLSTailscale:
		lc := &local.Client{Socket: o.TSSocket}
		st, err := lc.StatusWithoutPeers(ctx)
		if err != nil {
			return nil, false, fmt.Errorf("keyd: --tls-tailscale: tailscaled status: %w", err)
		}
		if len(st.CertDomains) == 0 {
			return nil, false, errors.New("keyd: --tls-tailscale: no cert domains (enable MagicDNS and HTTPS in the tailnet admin console)")
		}
		domain := st.CertDomains[0]
		cfg.GetCertificate = func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			hctx := hi.Context()
			if hctx == nil {
				hctx = ctx
			}
			c, k, err := lc.CertPair(hctx, domain)
			if err != nil {
				return nil, err
			}
			pair, err := tls.X509KeyPair(c, k)
			if err != nil {
				return nil, err
			}
			return &pair, nil
		}
		// Fail at start, not at the first vault unseal, if certs are unobtainable.
		if _, err := cfg.GetCertificate(&tls.ClientHelloInfo{}); err != nil {
			return nil, false, fmt.Errorf("keyd: --tls-tailscale: cannot obtain a certificate for %s: %w", domain, err)
		}
		return cfg, true, nil
	case o.TLSCert != "" || o.TLSKey != "":
		pair, err := tls.LoadX509KeyPair(o.TLSCert, o.TLSKey)
		if err != nil {
			return nil, false, fmt.Errorf("keyd: tls: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
		return cfg, true, nil
	}
	return cfg, false, nil
}

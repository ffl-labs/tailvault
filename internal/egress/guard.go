// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package egress implements contract.EgressGuard (S9): the only way Tailvault
// opens upstream connections. It resolves DNS once, pins the IP in the dialer,
// refuses private/special destinations, and bounds redirects, sizes and time.
package egress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Defaults.
const (
	DefaultMaxRedirects     = 3
	DefaultMaxRequestBytes  = 10 << 20
	DefaultMaxResponseBytes = 64 << 20
	DefaultTimeout          = 60 * time.Second
)

// Resolver resolves a hostname to IPs (net.Resolver satisfies it).
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Dialer opens a TCP connection to an already-pinned ip:port address.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Guard implements contract.EgressGuard.
type Guard struct {
	Resolver         Resolver // default net.DefaultResolver
	Dialer           Dialer   // default net.Dialer{Timeout: 10s}; only ever sees literal IPs
	MaxRedirects     int
	MaxRequestBytes  int64
	MaxResponseBytes int64
	Timeout          time.Duration

	mu  sync.Mutex
	trs [2]*http.Transport // cached per Internal value; every dial is still checked
}

var _ contract.EgressGuard = (*Guard)(nil)

// ErrTooLarge is returned when a request or response exceeds its cap.
var ErrTooLarge = errors.New("egress: size cap exceeded")

type ctxKey struct{}

// WithInternal marks ctx so Guard.DialContext applies the internal-service
// rules (RFC 1918 and 100.64/10 allowed). Loopback, link-local and metadata
// stay denied regardless.
func WithInternal(ctx context.Context, internal bool) context.Context {
	return context.WithValue(ctx, ctxKey{}, internal)
}

func isInternal(ctx context.Context) bool { b, _ := ctx.Value(ctxKey{}).(bool); return b }

func blocked(format string, args ...any) error {
	return contract.Problemf(contract.CodeUpstreamBlocked, format, args...)
}

var (
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
	ula   = netip.MustParsePrefix("fc00::/7")
	tsULA = netip.MustParsePrefix("fd7a:115c:a1e0::/48") // Tailscale 6to4 range, treated like 100.64/10
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
	// Cloud-metadata and Tailscale quad-100 service addresses sit inside
	// ranges internal services may use (100.64/10, fc00::/7); they are denied
	// in every mode, before the internal early return.
	metadataDeny = []netip.Prefix{
		netip.MustParsePrefix("100.100.100.0/24"),       // Tailscale quad-100 service; Alibaba metadata
		netip.MustParsePrefix("fd00:ec2::/64"),          // AWS IMDS over IPv6
		netip.MustParsePrefix("fd7a:115c:a1e0::53/128"), // Tailscale quad-100 (v6)
	}
	// IPv6 encodings that can smuggle or translate to a v4 address: denied outright.
	v6deny = []netip.Prefix{
		netip.MustParsePrefix("::/96"),           // IPv4-compatible (deprecated)
		netip.MustParsePrefix("::ffff:0:0:0/96"), // SIIT (RFC 2765)
		netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64 (RFC 8215)
		netip.MustParsePrefix("2002::/16"),       // 6to4
		netip.MustParsePrefix("2001::/32"),       // Teredo
	}
	rfc1918  = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}
	zeroNet  = netip.MustParsePrefix("0.0.0.0/8")
	reserved = []netip.Prefix{netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4")}
)

// checkIP returns a reason string when ip is not allowed.
func checkIP(ip netip.Addr, internal bool) string {
	ip = ip.Unmap().WithZone("")
	if ip.Is6() && nat64.Contains(ip) { // judge the embedded v4 address
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if ip.Is6() {
		for _, p := range v6deny {
			if p.Contains(ip) {
				return "IPv6 transition/embedded-IPv4 address"
			}
		}
	}
	switch {
	case !ip.IsValid():
		return "invalid address"
	case ip.IsUnspecified() || zeroNet.Contains(ip):
		return "unspecified address"
	case ip.IsLoopback():
		return "loopback address"
	case ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast():
		return "link-local address"
	case ip.IsMulticast():
		return "multicast address"
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return "reserved address"
		}
	}
	for _, p := range metadataDeny {
		if p.Contains(ip) {
			return "cloud-metadata or Tailscale service address"
		}
	}
	if internal {
		return ""
	}
	if cgnat.Contains(ip) || tsULA.Contains(ip) {
		return "100.64/10 address requires an internal service"
	}
	for _, p := range rfc1918 {
		if p.Contains(ip) {
			return "private (RFC 1918) address"
		}
	}
	if ula.Contains(ip) {
		return "IPv6 ULA address"
	}
	return ""
}

func (g *Guard) resolver() Resolver {
	if g.Resolver != nil {
		return g.Resolver
	}
	return net.DefaultResolver
}

func (g *Guard) dialer() Dialer {
	if g.Dialer != nil {
		return g.Dialer
	}
	return &net.Dialer{Timeout: 10 * time.Second}
}

// DialContext resolves addr's host once, rejects it if ANY resolved address
// is denied, and dials the pinned IP directly (no second lookup).
func (g *Guard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return g.dial(ctx, network, addr, isInternal(ctx))
}

func (g *Guard) dial(ctx context.Context, network, addr string, internal bool) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, blocked("network %q not allowed", network)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, blocked("bad address")
	}
	var ips []netip.Addr
	if ip, perr := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")); perr == nil {
		ips = []netip.Addr{ip}
	} else {
		ips, err = g.resolver().LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, blocked("cannot resolve %s", host)
		}
	}
	if len(ips) == 0 {
		return nil, blocked("no addresses for %s", host)
	}
	for _, ip := range ips {
		if why := checkIP(ip, internal); why != "" {
			return nil, blocked("destination %s refused: %s", host, why)
		}
	}
	var lastErr error
	for _, ip := range ips {
		if network == "tcp4" && !ip.Unmap().Is4() || network == "tcp6" && ip.Unmap().Is4() {
			continue
		}
		c, derr := g.dialer().DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if derr == nil {
			return c, nil
		}
		lastErr = derr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no usable address for %s", host)
	}
	return nil, lastErr
}

func defaultPort(scheme string) string {
	if strings.EqualFold(scheme, "http") {
		return "80"
	}
	return "443"
}

func effPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return defaultPort(u.Scheme)
}

// allowedHost reports whether u's host and port are permitted for svc. Hosts
// entries are "host" (port must equal the upstream's) or "host:port".
func allowedHost(u *url.URL, svc contract.ServiceSpec) bool {
	host := strings.ToLower(u.Hostname())
	port := effPort(u)
	upPort := defaultPort(u.Scheme)
	hosts := svc.Hosts
	if up, err := url.Parse(svc.Upstream); err == nil && up.Hostname() != "" {
		upPort = effPort(up)
		if len(hosts) == 0 {
			hosts = []string{up.Hostname()}
		}
	}
	for _, h := range hosts {
		h = strings.ToLower(h)
		if hh, pp, err := net.SplitHostPort(h); err == nil {
			if hh == host && pp == port {
				return true
			}
			continue
		}
		if strings.Trim(h, "[]") == host && port == upPort {
			return true
		}
	}
	return false
}

// CheckURL validates scheme, userinfo, host membership and IP literals before
// any request is sent.
func (g *Guard) CheckURL(u *url.URL, svc contract.ServiceSpec) error {
	if u == nil || u.Hostname() == "" {
		return blocked("missing host")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !svc.Internal {
			return blocked("https required")
		}
	default:
		return blocked("scheme %q not allowed", u.Scheme)
	}
	if u.User != nil {
		return blocked("userinfo in URL not allowed")
	}
	if !allowedHost(u, svc) {
		return blocked("host %s port %s not allowed for service", u.Hostname(), effPort(u))
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		if why := checkIP(ip, svc.Internal); why != "" {
			return blocked("destination %s refused: %s", u.Hostname(), why)
		}
	}
	return nil
}

func (g *Guard) maxRedirects() int {
	if g.MaxRedirects > 0 {
		return g.MaxRedirects
	}
	return DefaultMaxRedirects
}

func (g *Guard) maxReq() int64 {
	if g.MaxRequestBytes > 0 {
		return g.MaxRequestBytes
	}
	return DefaultMaxRequestBytes
}

func (g *Guard) maxResp() int64 {
	if g.MaxResponseBytes > 0 {
		return g.MaxResponseBytes
	}
	return DefaultMaxResponseBytes
}

func (g *Guard) timeout() time.Duration {
	if g.Timeout > 0 {
		return g.Timeout
	}
	return DefaultTimeout
}

func (g *Guard) transport(internal bool) *http.Transport {
	idx := 0
	if internal {
		idx = 1
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.trs[idx] == nil {
		g.trs[idx] = &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return g.dial(ctx, network, addr, internal)
			},
			ForceAttemptHTTP2:      true,
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  g.timeout(),
			MaxResponseHeaderBytes: 1 << 20,
			MaxIdleConns:           64,
			MaxIdleConnsPerHost:    4,
			IdleConnTimeout:        30 * time.Second,
		}
	}
	return g.trs[idx]
}

// Client returns an http.Client for svc: pinned dialer, no proxy, same-host
// redirects only (max 3) with credentials stripped, and a total timeout.
// Its errors are *url.Error and carry the full URL (possibly an injected
// query secret); use Do, which scrubs them.
func (g *Guard) Client(svc contract.ServiceSpec) *http.Client {
	tr := g.transport(svc.Internal)
	return &http.Client{
		Transport: tr,
		Timeout:   g.timeout(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > g.maxRedirects() {
				return blocked("too many redirects")
			}
			first := via[0].URL
			if !strings.EqualFold(req.URL.Hostname(), first.Hostname()) || req.URL.Port() != first.Port() {
				return blocked("cross-host redirect to %s refused", req.URL.Hostname())
			}
			if first.Scheme == "https" && req.URL.Scheme != "https" {
				return blocked("redirect downgrades to %s", req.URL.Scheme)
			}
			if err := g.CheckURL(req.URL, svc); err != nil {
				return err
			}
			stripCredentials(req, svc)
			return nil
		},
	}
}

// stripCredentials removes anything that could carry the injected secret.
func stripCredentials(req *http.Request, svc contract.ServiceSpec) {
	for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Cookie2"} {
		req.Header.Del(h)
	}
	if svc.Inject.Header != "" {
		req.Header.Del(svc.Inject.Header)
	}
	if svc.Inject.Query != "" {
		q := req.URL.Query()
		q.Del(svc.Inject.Query)
		req.URL.RawQuery = q.Encode()
	}
}

// Do validates req against svc, caps the request body, sends it through the
// guarded client and caps the response body (reads past the cap fail with
// ErrTooLarge). The caller must close resp.Body.
func (g *Guard) Do(req *http.Request, svc contract.ServiceSpec) (*http.Response, error) {
	if err := g.CheckURL(req.URL, svc); err != nil {
		return nil, err
	}
	if req.ContentLength > g.maxReq() {
		return nil, blocked("request body exceeds %d bytes", g.maxReq())
	}
	if req.Body != nil && req.Body != http.NoBody {
		req.Body = &capBody{rc: req.Body, left: g.maxReq()}
		if req.ContentLength > 0 { // known length: transport enforces it
		} else {
			req.ContentLength = -1
		}
	}
	resp, err := g.Client(svc).Do(req)
	if err != nil {
		return nil, scrubErr(err)
	}
	if resp.ContentLength > g.maxResp() {
		resp.Body.Close()
		return nil, blocked("response exceeds %d bytes", g.maxResp())
	}
	resp.Body = &capBody{rc: resp.Body, left: g.maxResp()}
	return resp, nil
}

// scrubErr maps a transport error to a Problem that never contains the URL.
func scrubErr(err error) error {
	var p *contract.Problem
	if errors.As(err, &p) {
		return p
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var ne net.Error
	switch {
	case errors.Is(err, ErrTooLarge):
		return blocked("request body exceeds size cap")
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return contract.Problemf(contract.CodeUpstreamError, "upstream timed out")
	}
	return contract.Problemf(contract.CodeUpstreamError, "upstream request failed")
}

// capBody fails with ErrTooLarge once more than `left` bytes would be read.
type capBody struct {
	rc   io.ReadCloser
	left int64
}

func (c *capBody) Read(p []byte) (int, error) {
	if c.left < 0 {
		return 0, ErrTooLarge
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.rc.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return n - int(-c.left), ErrTooLarge
	}
	return n, err
}

func (c *capBody) Close() error { return c.rc.Close() }

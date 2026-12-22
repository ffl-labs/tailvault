// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package fwdproxy implements the optional forward-proxy (HTTPS_PROXY) mode
// (SPEC §6, S22). It is OFF by default. Clients that cannot change base URLs
// point HTTPS_PROXY at it and trust the per-install CA; each CONNECT is
// accepted only for a host mapped to a service, the TLS session is terminated
// with a leaf certificate signed by that CA, and every decrypted request is
// rewritten to /b/{service}/… and handed to the gateway broker, so authn,
// policy, approvals, credential injection, redaction and audit are the same
// code path as gateway mode.
//
// The CA private key is sealed by the Keyring before it is persisted, lives
// in an unexported field, and is never returned by any API: only the
// certificate is published.
package fwdproxy

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/broker"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// DefaultListen is the suggested listener address (env TAILVAULT_FWDPROXY_ADDR).
const DefaultListen = ":8081"

// ErrDisabled is returned by ListenAndServe when the proxy is not enabled.
var ErrDisabled = errors.New("fwdproxy: disabled (off by default)")

// Config wires the proxy. Enabled must be set explicitly.
type Config struct {
	Enabled bool

	Broker  AuthenticatedBroker // gateway broker; authz/policy/audit/inject
	Auth    ProxyAuthenticator
	Policy  contract.PolicyEngine
	Audit   contract.AuditLog
	Keyring contract.Keyring
	CAStore CAStore
	Clock   contract.Clock
	Log     *slog.Logger

	// HostMap maps "host" or "host:port" to a service name and overrides
	// the policy-derived mapping (needed when two services share a host).
	HostMap map[string]string
}

// Proxy is the forward proxy.
type Proxy struct {
	cfg Config
	ca  *authority
}

// New builds a Proxy. When cfg.Enabled is false no CA is created or loaded.
func New(cfg Config) (*Proxy, error) {
	if cfg.Clock == nil {
		cfg.Clock = contract.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	p := &Proxy{cfg: cfg}
	if !cfg.Enabled {
		return p, nil
	}
	if cfg.Broker == nil || cfg.Auth == nil || cfg.Policy == nil || cfg.Audit == nil || cfg.Keyring == nil || cfg.CAStore == nil {
		return nil, errors.New("fwdproxy: incomplete Config")
	}
	ca, err := loadOrCreateCA(cfg.CAStore, cfg.Keyring, cfg.Clock.Now())
	if err != nil {
		return nil, err
	}
	p.ca = ca
	return p, nil
}

// Enabled reports whether the proxy will serve.
func (p *Proxy) Enabled() bool { return p.ca != nil }

// CACertPEM returns the public CA certificate for client trust stores. This
// is the only CA material that ever leaves the Proxy.
func (p *Proxy) CACertPEM() []byte {
	if p.ca == nil {
		return nil
	}
	return append([]byte(nil), p.ca.certPEM...)
}

// Handler is the proxy's HTTP entry point.
func (p *Proxy) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.ca == nil {
			http.NotFound(w, r)
			return
		}
		switch {
		case r.Method == http.MethodConnect:
			p.connect(w, r)
		case r.URL.IsAbs():
			p.plain(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/ca.pem":
			w.Header().Set("Content-Type", "application/x-pem-file")
			_, _ = w.Write(p.ca.certPEM)
		default:
			http.NotFound(w, r)
		}
	})
}

// ListenAndServe serves until ctx ends. It refuses to start when disabled.
func (p *Proxy) ListenAndServe(ctx context.Context, addr string) error {
	if !p.Enabled() {
		return ErrDisabled
	}
	if addr == "" {
		addr = DefaultListen
	}
	srv := &http.Server{Addr: addr, Handler: p.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

// ---- host → service mapping ----

// resolve returns the service for hostport ("host:port"), or "" when the host
// is unknown or ambiguous. Unknown/ambiguous fails closed.
func (p *Proxy) resolve(host, port string) (string, string) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if s, ok := p.cfg.HostMap[host+":"+port]; ok {
		return s, ""
	}
	if s, ok := p.cfg.HostMap[host]; ok {
		return s, ""
	}
	var found []string
	var basePath string
	for name, svc := range p.cfg.Policy.Current().Services {
		u, err := url.Parse(svc.Upstream)
		if err != nil || u.Hostname() == "" {
			continue
		}
		up := u.Port()
		if up == "" {
			up = map[string]string{"https": "443", "http": "80"}[u.Scheme]
		}
		if strings.EqualFold(u.Hostname(), host) && up == port {
			found = append(found, name)
			basePath = strings.TrimRight(u.EscapedPath(), "/")
		}
	}
	if len(found) != 1 {
		return "", ""
	}
	return found[0], basePath
}

// basePathOf returns the escaped upstream base path of a service.
func (p *Proxy) basePathOf(name string) string {
	svc, ok := p.cfg.Policy.Current().Services[name]
	if !ok {
		return ""
	}
	u, err := url.Parse(svc.Upstream)
	if err != nil {
		return ""
	}
	return strings.TrimRight(u.EscapedPath(), "/")
}

// ProxyAuthenticator authenticates a proxy request without a per-request
// signature (see authn.AgentAuth.AuthenticateProxy).
type ProxyAuthenticator interface {
	AuthenticateProxy(r *http.Request) (contract.Caller, error)
}

// AuthenticatedBroker serves a request for an already-authenticated caller
// (broker.Broker.ServeAuthenticated).
type AuthenticatedBroker interface {
	ServeAuthenticated(w http.ResponseWriter, r *http.Request, caller contract.Caller)
}

// ---- authentication ----

// proxyToken extracts the Tailvault token from Proxy-Authorization:
// "Tailvault <t>", "Bearer <t>", or Basic user:pass (token = pass, or user
// when the password is empty).
func proxyToken(v string) string {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(v), " ")
	if !ok {
		return ""
	}
	rest = strings.TrimSpace(rest)
	switch strings.ToLower(scheme) {
	case "tailvault", "bearer":
		return rest
	case "basic":
		raw, err := base64.StdEncoding.DecodeString(rest)
		if err != nil {
			return ""
		}
		user, pass, _ := strings.Cut(string(raw), ":")
		if pass != "" {
			return pass
		}
		return user
	}
	return ""
}

// authRequest builds the request the Authenticator sees: the client's real
// remote address plus a Tailvault Authorization derived from
// Proxy-Authorization. The tunnelled request's own Authorization is never used.
func authRequest(r *http.Request, token string) *http.Request {
	ar := r.Clone(r.Context())
	ar.Header = http.Header{}
	for k, v := range r.Header {
		ar.Header[k] = v
	}
	ar.Header.Del("Authorization")
	ar.Header.Del("Proxy-Authorization")
	if token != "" {
		ar.Header.Set("Authorization", contract.AuthScheme+" "+token)
	}
	return ar
}

// ---- CONNECT ----

func (p *Proxy) connect(w http.ResponseWriter, r *http.Request) {
	start := p.cfg.Clock.Now()
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, port = r.Host, "443"
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	token := proxyToken(r.Header.Get("Proxy-Authorization"))

	caller, aerr := p.cfg.Auth.AuthenticateProxy(authRequest(r, token))
	if aerr != nil {
		p.deny(w, r, start, contract.Caller{}, host+":"+port, aerr, http.StatusProxyAuthRequired)
		return
	}
	if caller.Kind != contract.CallerAgent || caller.AgentID == "" {
		p.deny(w, r, start, caller, host+":"+port, contract.NewProblem(contract.CodeNotGranted, "forward proxy requires an enrolled agent"), 0)
		return
	}
	service, _ := p.resolve(host, port)
	if service == "" {
		pr := contract.NewProblem(contract.CodeServiceUnknown, "no service is mapped to this host")
		p.deny(w, r, start, caller, host+":"+port, pr, http.StatusForbidden)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		conn.Close()
		return
	}
	p.mitm(conn, host, port, service, token, caller)
}

// mitm terminates TLS for host and serves the decrypted requests.
func (p *Proxy) mitm(conn net.Conn, host, port, service, token string, caller contract.Caller) {
	tc := tls.Server(conn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			der, key, err := p.ca.leafFor(host, p.cfg.Clock.Now())
			if err != nil {
				return nil, err
			}
			return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
		},
	})
	_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		tc.Close()
		return
	}
	_ = tc.SetDeadline(time.Time{})

	inner := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p.inner(w, r, host, port, service, token, caller)
		}),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	ln := newOneConn(tc)
	_ = inner.Serve(ln)
}

// inner rewrites one decrypted request into the gateway form and hands it to
// the broker. The tunnel is pinned to the CONNECT host: a different Host
// header (domain fronting) is refused.
func (p *Proxy) inner(w http.ResponseWriter, r *http.Request, host, port, service, token string, caller contract.Caller) {
	rh, rp, err := net.SplitHostPort(r.Host)
	if err != nil {
		rh, rp = r.Host, port
	}
	if !strings.EqualFold(strings.TrimSuffix(rh, "."), host) || rp != port {
		pr := contract.NewProblem(contract.CodeInvalidRequest, "Host header does not match the tunnel host")
		pr.Status = http.StatusMisdirectedRequest
		p.deny(w, r, p.cfg.Clock.Now(), caller, host+":"+port, pr, 0)
		return
	}
	// Re-check the session on every tunnelled request so revocation, expiry
	// and key rotation take effect mid-tunnel. r.RemoteAddr is the client's
	// real address (the hijacked connection), so node binding holds.
	c, aerr := p.cfg.Auth.AuthenticateProxy(authRequest(r, token))
	if aerr != nil || c.Kind != contract.CallerAgent || c.AgentID == "" {
		if aerr == nil {
			aerr = contract.NewProblem(contract.CodeNotGranted, "forward proxy requires an enrolled agent")
		}
		p.deny(w, r, p.cfg.Clock.Now(), caller, host+":"+port, aerr, http.StatusProxyAuthRequired)
		return
	}
	p.dispatch(w, r, service, c)
}

// plain handles absolute-URI proxy requests (plain HTTP to a mapped host).
func (p *Proxy) plain(w http.ResponseWriter, r *http.Request) {
	start := p.cfg.Clock.Now()
	host := strings.ToLower(r.URL.Hostname())
	port := r.URL.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[r.URL.Scheme]
	}
	token := proxyToken(r.Header.Get("Proxy-Authorization"))
	caller, aerr := p.cfg.Auth.AuthenticateProxy(authRequest(r, token))
	if aerr != nil {
		p.deny(w, r, start, contract.Caller{}, host+":"+port, aerr, http.StatusProxyAuthRequired)
		return
	}
	if caller.Kind != contract.CallerAgent || caller.AgentID == "" {
		p.deny(w, r, start, caller, host+":"+port, contract.NewProblem(contract.CodeNotGranted, "forward proxy requires an enrolled agent"), 0)
		return
	}
	service, _ := p.resolve(host, port)
	if service == "" {
		p.deny(w, r, start, caller, host+":"+port, contract.NewProblem(contract.CodeServiceUnknown, "no service is mapped to this host"), http.StatusForbidden)
		return
	}
	// Re-shape as an origin-form request.
	r2 := r.Clone(r.Context())
	r2.Host = r.URL.Host
	r2.RequestURI = ""
	u := *r.URL
	u.Scheme, u.Host = "", ""
	r2.URL = &u
	p.dispatch(w, r2, service, caller)
}

func (p *Proxy) dispatch(w http.ResponseWriter, r *http.Request, service string, caller contract.Caller) {
	esc := r.URL.EscapedPath()
	if base := p.basePathOf(service); base != "" {
		rest, ok := strings.CutPrefix(esc, base)
		if !ok || (rest != "" && !strings.HasPrefix(rest, "/")) {
			pr := contract.NewProblem(contract.CodePathNotAllowed, "path is outside the service base path")
			p.deny(w, r, p.cfg.Clock.Now(), caller, service, pr, 0)
			return
		}
		esc = rest
	}
	if esc == "" {
		esc = "/"
	}
	full := broker.Prefix + service + esc
	pth, err := url.PathUnescape(full)
	if err != nil {
		p.deny(w, r, p.cfg.Clock.Now(), caller, service, contract.NewProblem(contract.CodeInvalidRequest, "bad request path"), 0)
		return
	}
	out := r.Clone(r.Context())
	out.URL = &url.URL{Path: pth, RawPath: full, RawQuery: r.URL.RawQuery}
	out.RequestURI = ""
	out.Header = r.Header.Clone()
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Authorization") // placeholder keys from the client are never credentials
	// The caller is handed over in-process, never via a header.
	p.cfg.Broker.ServeAuthenticated(w, out, caller)
}

// deny audits and writes a problem for a request the proxy itself refused
// (the broker audits everything that reaches it).
func (p *Proxy) deny(w http.ResponseWriter, r *http.Request, start time.Time, caller contract.Caller, target string, err error, status int) {
	pr := contract.AsProblem(err)
	if status != 0 {
		pr.Status = status
	}
	st := pr.Status
	if st == 0 {
		st = pr.Code.HTTPStatus()
	}
	ev := contract.Event{
		TS: start, ActorType: contract.ActorNode, Action: "fwdproxy.connect", Target: target,
		Decision: "deny", Status: st, LatencyMS: p.cfg.Clock.Now().Sub(start).Milliseconds(),
		Meta: map[string]any{"code": string(pr.Code), "method": r.Method},
	}
	if caller.NodeID != "" || caller.AgentID != "" {
		ev.NodeID = caller.NodeID
		if caller.AgentID != "" {
			ev.ActorType, ev.ActorID = contract.ActorAgent, caller.AgentID
		}
	}
	if seq, aerr := p.cfg.Audit.Append(context.WithoutCancel(r.Context()), ev); aerr == nil {
		pr.AuditID = strconv.FormatInt(seq, 10)
	}
	if st == http.StatusProxyAuthRequired {
		w.Header().Set("Proxy-Authenticate", `Basic realm="tailvault"`)
	}
	contract.WriteProblem(w, pr)
}

// ---- single-connection listener ----

// oneConn yields one connection, then blocks until it closes so that
// http.Server.Serve returns only when the tunnel is done.
type oneConn struct {
	once sync.Once
	done chan struct{}
	ch   chan net.Conn
}

type trackedConn struct {
	net.Conn
	o *oneConn
}

func (t *trackedConn) Close() error {
	t.o.once.Do(func() { close(t.o.done) })
	return t.Conn.Close()
}

func newOneConn(c net.Conn) *oneConn {
	o := &oneConn{done: make(chan struct{}), ch: make(chan net.Conn, 1)}
	o.ch <- &trackedConn{Conn: c, o: o}
	return o
}

func (o *oneConn) Accept() (net.Conn, error) {
	select {
	case c := <-o.ch:
		return c, nil
	default:
	}
	<-o.done
	return nil, net.ErrClosed
}
func (o *oneConn) Close() error   { return nil }
func (o *oneConn) Addr() net.Addr { return &net.TCPAddr{} }

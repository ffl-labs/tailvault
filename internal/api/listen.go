// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/ffl-labs/tailvault/internal/identity"
)

// newHTTPServer builds one of the two listeners' http.Server. It sets a
// ReadTimeout so a peer trickling a request body cannot hold the connection
// open forever (INPUT-5). There is deliberately no WriteTimeout: broker
// responses can be long-lived SSE streams, and those clear the read deadline
// themselves once the request has been consumed. With a TLS config (the HTTPS
// listener) every response carries HSTS; the plain broker listener never does.
func newHTTPServer(addr string, h http.Handler, tlsCfg *tls.Config) *http.Server {
	if tlsCfg != nil {
		h = withHSTS(h)
	}
	return &http.Server{
		Addr: addr, Handler: h, TLSConfig: tlsCfg,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

// hstsValue covers this host only: no includeSubDomains and no preload, because
// sibling names on the tailnet are not ours to set policy for.
const hstsValue = "max-age=31536000"

func withHSTS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", hstsValue)
		next.ServeHTTP(w, r)
	})
}

// listenHosts returns the node's tailnet addresses when at least one of the
// configured listen addresses names no host (":8443"), so those listeners bind
// the tailnet interface only instead of every interface (INPUT-4). It returns
// nil when every address already names a host or --allow-non-tailnet is set.
func listenHosts(ctx context.Context, idr *identity.Resolver, o Options) ([]netip.Addr, error) {
	if o.AllowNonTailnet {
		return nil, nil
	}
	if !hostless(o.Listen) && !(o.BrokerHTTP != "" && o.BrokerHTTP != "off" && hostless(o.BrokerHTTP)) {
		return nil, nil
	}
	ips, err := idr.SelfAddrs(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: cannot determine the node's tailnet addresses to listen on (pass an explicit host in --listen/--broker-http): %w", err)
	}
	return ips, nil
}

func hostless(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	return err == nil && host == ""
}

// listenAll opens the listeners for addr: addr itself, or, for a hostless
// address with tailnet IPs, one listener per tailnet IP on the same port. An
// address family the host cannot bind is skipped as long as one listener
// opens.
func listenAll(addr string, ips []netip.Addr) ([]net.Listener, error) {
	if !hostless(addr) || len(ips) == 0 {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		return []net.Listener{ln}, nil
	}
	_, port, _ := net.SplitHostPort(addr)
	var lns []net.Listener
	var errs []error
	for _, ip := range ips {
		ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), port))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		lns = append(lns, ln)
	}
	if len(lns) == 0 {
		return nil, fmt.Errorf("api: listen on tailnet addresses: %w", errors.Join(errs...))
	}
	return lns, nil
}

// brokerEnabled reports whether the plain-HTTP broker listener is configured.
func brokerEnabled(o Options) bool { return o.BrokerHTTP != "" && o.BrokerHTTP != "off" }

// openListeners opens the API and broker listeners.
//
// tsnet mode: both come from the embedded node (tsListen), which accepts only
// on the node's own tailnet addresses. The host does not own those IPs, so the
// INPUT-4 host binding (listenHosts/listenAll) is skipped. --allow-non-tailnet
// and an explicit host that is not a tailnet IP are refused: the node cannot
// honour them and silently ignoring them would mislead.
//
// sidecar mode: the INPUT-4 path, unchanged. hosts is listenHosts (the tailnet
// IPs that hostless addresses bind to, or nil).
func openListeners(o Options, tsnetMode bool, tsListen func(network, addr string) (net.Listener, error),
	hosts func() ([]netip.Addr, error)) (api, broker []net.Listener, err error) {
	closeAll := func() {
		for _, ln := range append(append([]net.Listener{}, api...), broker...) {
			_ = ln.Close()
		}
	}
	if tsnetMode {
		if o.AllowNonTailnet {
			return nil, nil, errors.New("api: --allow-non-tailnet cannot be used with --tailnet-mode=tsnet (the embedded node only listens on tailnet addresses)")
		}
		addrs := []string{o.Listen}
		if brokerEnabled(o) {
			addrs = append(addrs, o.BrokerHTTP)
		}
		for _, a := range addrs {
			host, _, serr := net.SplitHostPort(a)
			if serr != nil {
				return nil, nil, fmt.Errorf("api: listen address %q: %w", a, serr)
			}
			if host == "" {
				continue
			}
			if ip, perr := netip.ParseAddr(host); perr != nil || !identity.IsTailnetAddr(ip) {
				return nil, nil, fmt.Errorf("api: listen address %q names a non-tailnet host; use a tailnet IP or omit the host with --tailnet-mode=tsnet", a)
			}
		}
		ln, lerr := tsListen("tcp", o.Listen)
		if lerr != nil {
			return nil, nil, fmt.Errorf("api: listen %s: %w", o.Listen, lerr)
		}
		api = []net.Listener{ln}
		if brokerEnabled(o) {
			bln, lerr := tsListen("tcp", o.BrokerHTTP)
			if lerr != nil {
				closeAll()
				return nil, nil, fmt.Errorf("api: listen %s: %w", o.BrokerHTTP, lerr)
			}
			broker = []net.Listener{bln}
		}
		return api, broker, nil
	}
	ips, err := hosts()
	if err != nil {
		return nil, nil, err
	}
	if api, err = listenAll(o.Listen, ips); err != nil {
		return nil, nil, err
	}
	if brokerEnabled(o) {
		if broker, err = listenAll(o.BrokerHTTP, ips); err != nil {
			closeAll()
			return nil, nil, err
		}
	}
	return api, broker, nil
}

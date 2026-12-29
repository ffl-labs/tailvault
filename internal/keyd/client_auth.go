// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// PeerVerifier decides whether the dialled keyd peer is the real keyd. It is
// called right after the TCP connect, before TLS or any request byte, and a
// non-nil error aborts the connection (CRYPTO-1 / SUPPLY-7: the vault must not
// hand key material to whatever node answers at TAILVAULT_KEYD_URL).
type PeerVerifier func(ctx context.Context, remote netip.AddrPort) error

// TagVerifier returns a PeerVerifier that resolves the peer with res (the
// tailscaled LocalAPI WhoIs) and requires tag (normally contract.KeydTag()).
func TagVerifier(res contract.IdentityResolver, tag string) PeerVerifier {
	return func(ctx context.Context, remote netip.AddrPort) error {
		c, err := res.Resolve(ctx, remote)
		if err != nil {
			return fmt.Errorf("keyd peer %s: whois failed: %w", remote.Addr(), err)
		}
		if !c.HasTag(tag) {
			return fmt.Errorf("keyd peer %s is not tagged %s", remote.Addr(), tag)
		}
		return nil
	}
}

// ClientConfig configures NewAuthenticatedClient.
type ClientConfig struct {
	URL string
	// Resolver is the WhoIs source (LocalAPI). nil = unavailable.
	Resolver contract.IdentityResolver
	// Tag required on the peer; default contract.KeydTag().
	Tag string
	// PinSPKI is an optional hex or base64 SHA-256 of keyd's
	// SubjectPublicKeyInfo (TAILVAULT_KEYD_PIN). Requires an https URL. When set
	// the certificate chain is not validated against roots; the pin is the trust
	// anchor.
	PinSPKI string
	// Insecure allows an unauthenticated client when neither Resolver nor a
	// pin is available (--insecure-keyd; tests only).
	Insecure bool
	Timeout  time.Duration
	// Dial overrides the outbound dialer (tsnet mode: the embedded node's
	// Dial, because the host has no route into the tailnet). nil = net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ErrKeydUnauthenticated is returned when no peer authentication is available.
var ErrKeydUnauthenticated = errors.New("keyd: no way to authenticate keyd (need tailscaled LocalAPI WhoIs or TAILVAULT_KEYD_PIN with an https URL); refusing to start (--insecure-keyd is for tests only)")

// NewAuthenticatedClient builds a Client that verifies the keyd peer before
// sending anything. It refuses (ErrKeydUnauthenticated) when neither WhoIs
// nor a pin is available unless cfg.Insecure.
func NewAuthenticatedClient(cfg ClientConfig) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("keyd: invalid URL %q (want http(s)://host:port)", cfg.URL)
	}
	var pin []byte
	if cfg.PinSPKI != "" {
		if u.Scheme != "https" {
			return nil, errors.New("keyd: TAILVAULT_KEYD_PIN requires an https:// keyd URL")
		}
		if pin, err = ParsePin(cfg.PinSPKI); err != nil {
			return nil, err
		}
	}
	if cfg.Resolver == nil && pin == nil && !cfg.Insecure {
		return nil, ErrKeydUnauthenticated
	}
	var verify PeerVerifier
	if cfg.Resolver != nil {
		tag := cfg.Tag
		if tag == "" {
			tag = contract.KeydTag()
		}
		verify = TagVerifier(cfg.Resolver, tag)
	}
	to := cfg.Timeout
	if to <= 0 {
		to = 10 * time.Second
	}
	return NewClient(cfg.URL, newTransportClient(verify, pin, to, cfg.Dial)), nil
}

// ParsePin accepts a SHA-256 SPKI hash as hex (64 chars), optionally with a
// "sha256/" or "sha256:" prefix, or as base64.
func ParsePin(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, p := range []string{"sha256/", "sha256:"} {
		s = strings.TrimPrefix(s, p)
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == sha256.Size {
		return b, nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == sha256.Size {
			return b, nil
		}
	}
	return nil, errors.New("keyd: TAILVAULT_KEYD_PIN must be a SHA-256 SPKI hash (hex or base64)")
}

// SPKIPin returns the SHA-256 of cert's SubjectPublicKeyInfo.
func SPKIPin(cert *x509.Certificate) []byte {
	h := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return h[:]
}

func newTransportClient(verify PeerVerifier, pin []byte, timeout time.Duration, dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	if dial == nil {
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	}
	tr := &http.Transport{
		Proxy:               nil, // never route key material through an env proxy
		TLSHandshakeTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if verify != nil {
				ap, perr := netip.ParseAddrPort(conn.RemoteAddr().String())
				if perr == nil {
					perr = verify(ctx, ap)
				}
				if perr != nil {
					conn.Close()
					return nil, perr
				}
			}
			return conn, nil
		},
	}
	if pin != nil {
		// Chain validation is replaced by an SPKI pin: the keyd certificate is
		// self-issued, so there is no CA chain to verify. VerifyConnection (not
		// VerifyPeerCertificate) is used because it also runs on resumed
		// sessions, so the pin is checked on every connection.
		tr.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // #nosec G402 -- pin enforced in VerifyConnection below
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("keyd: no peer certificate")
				}
				if subtle.ConstantTimeCompare(SPKIPin(cs.PeerCertificates[0]), pin) != 1 {
					return errors.New("keyd: peer certificate does not match TAILVAULT_KEYD_PIN")
				}
				return nil
			},
		}
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// EnvKeydPin names the optional SPKI pin variable (kept here, not in the
// frozen contract names, since only keyd clients read it).
const EnvKeydPin = "TAILVAULT_KEYD_PIN"

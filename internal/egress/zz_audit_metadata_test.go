// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package egress_test

// Security audit regression test (docs/security/findings-access-input.md,
// INPUT-3). Fails on main @ a828709:
//
//	go test -tags securityaudit -run TestAudit -count=1 ./internal/egress/

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/ffl-labs/tailvault/internal/egress"
)

type fixedResolver struct{ ip netip.Addr }

func (r fixedResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{r.ip}, nil
}

type recDialer struct{ dialed []string }

var errDialed = errors.New("dial reached the network")

func (d *recDialer) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	d.dialed = append(d.dialed, addr)
	return nil, errDialed
}

// INPUT-3: WithInternal documents "Loopback, link-local and metadata stay
// denied regardless", but internal mode allows all of 100.64/10 and fc00::/7,
// which contain cloud metadata endpoints (Alibaba 100.100.100.200, AWS IMDS
// over IPv6 fd00:ec2::254) and Tailscale's own quad-100 service
// (100.100.100.100: MagicDNS, and the peer web/DoH endpoints). An internal
// service whose DNS name an attacker can influence (or a typo'd upstream) is
// steered there with the vault's credential attached.
func TestAuditInternalModeStillDeniesMetadata(t *testing.T) {
	for _, s := range []string{"100.100.100.200", "fd00:ec2::254", "100.100.100.100", "fd7a:115c:a1e0::53"} {
		d := &recDialer{}
		g := &egress.Guard{Resolver: fixedResolver{netip.MustParseAddr(s)}, Dialer: d}
		_, err := g.DialContext(egress.WithInternal(context.Background(), true), "tcp", "internal.example:443")
		if len(d.dialed) > 0 || errors.Is(err, errDialed) {
			t.Errorf("internal-mode dial to metadata/quad-100 address %s was allowed (dialed %v)", s, d.dialed)
		}
	}
}

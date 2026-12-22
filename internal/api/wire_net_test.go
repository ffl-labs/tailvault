// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/store"
)

// recNet records every lookup and dial and then fails them, so a test can
// prove which path used it without any network.
type recNet struct {
	mu      sync.Mutex
	dials   []string
	lookups []string
	ip      netip.Addr
}

func (r *recNet) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dials = append(r.dials, addr)
	return nil, errors.New("recorded dial")
}

func (r *recNet) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lookups = append(r.lookups, host)
	return []netip.Addr{r.ip}, nil
}

func wireWithNet(t *testing.T, rn *recNet) (*api.Wired, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "tv.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	w, err := api.Wire(context.Background(), api.Deps{
		Store: st, LocalAPI: fakeLocalAPI{}, Keyd: fakes.NewKeyService(),
		Dialer: rn, Resolver: rn,
		RPID: "tailvault.example-tailnet.ts.net", Origins: []string{"https://tailvault.example-tailnet.ts.net"}, BaseURL: "https://tailvault.example-tailnet.ts.net",
	}, api.Options{Operators: []string{"me@example.com"}, Version: "wire-test"})
	if err != nil {
		t.Fatal(err)
	}
	return w, st
}

// Deps.Dialer/Resolver must reach broker egress: an internal upstream named by
// a tailnet hostname is resolved and dialled through them, never the host.
func TestWireBrokerEgressUsesDepsNet(t *testing.T) {
	rn := &recNet{ip: netip.MustParseAddr("100.64.0.5")}
	w, _ := wireWithNet(t, rn)
	svc := contract.ServiceSpec{Internal: true}
	c := w.Egress.Client(svc)
	c.Timeout = 5 * time.Second
	if resp, err := c.Get("http://svc.example-tailnet.ts.net:8082/"); err == nil {
		resp.Body.Close()
		t.Fatal("recorded dial unexpectedly succeeded")
	}
	rn.mu.Lock()
	defer rn.mu.Unlock()
	if len(rn.lookups) != 1 || rn.lookups[0] != "svc.example-tailnet.ts.net" {
		t.Fatalf("egress resolver lookups = %v", rn.lookups)
	}
	if len(rn.dials) != 1 || rn.dials[0] != "100.64.0.5:8082" {
		t.Fatalf("egress dials = %v", rn.dials)
	}
}

// The pg provider built by Wire resolves and dials the admin database through
// Deps.Dialer/Resolver.
func TestWirePGProviderUsesDepsNet(t *testing.T) {
	rn := &recNet{ip: netip.MustParseAddr("100.64.0.6")}
	w, st := wireWithNet(t, rn)
	ctx := context.Background()
	if _, err := w.Seal.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sec := contract.Secret{ID: "sec_db_admin", Path: "db/admin", Kind: contract.SecretDBAdmin, CurrentVersion: 1, CreatedAt: now}
	env, err := w.Keyring.Seal(contract.SecretAAD(sec.ID, 1, sec.Kind, now), []byte("postgres://postgres:pw@pg.example-tailnet.ts.net:5432/app?sslmode=disable"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSecret(ctx, sec, contract.SecretVersion{SecretID: sec.ID, Version: 1, Envelope: env, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	var pgp contract.LeaseProvider
	for _, p := range w.Providers {
		if p.Kind() == string(contract.LeaseDynamic) {
			pgp = p
		}
	}
	if pgp == nil {
		t.Fatal("no dynamic lease provider wired")
	}
	_, _, err = pgp.Issue(ctx, contract.Caller{Kind: contract.CallerAgent, AgentID: "agt1"}, contract.LeaseSpec{
		Name: "pg", Mode: contract.LeaseDynamic, Secret: "db/admin", Role: "analytics_ro", TTL: contract.Duration(time.Minute)})
	if err == nil {
		t.Fatal("issue succeeded against a recording dialer")
	}
	rn.mu.Lock()
	defer rn.mu.Unlock()
	if len(rn.lookups) == 0 || rn.lookups[0] != "pg.example-tailnet.ts.net" {
		t.Fatalf("pg resolver lookups = %v", rn.lookups)
	}
	if len(rn.dials) == 0 || rn.dials[0] != "100.64.0.6:5432" {
		t.Fatalf("pg dials = %v", rn.dials)
	}
}

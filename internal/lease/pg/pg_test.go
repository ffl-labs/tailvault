// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package pg_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/jackc/pgx/v5"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/lease"
	leasepg "github.com/ffl-labs/tailvault/internal/lease/pg"
)

// adminDSN is the DSN of a throwaway Postgres: TAILVAULT_TEST_PG_DSN (must be
// a superuser DSN on a disposable server) or an embedded server downloaded on
// first use. If neither is possible the tests fail loudly rather than skip,
// unless TAILVAULT_TEST_PG_SKIP=1.
var adminDSN string
var pgSetupErr error

func TestMain(m *testing.M) {
	code := 1
	func() {
		if dsn := os.Getenv("TAILVAULT_TEST_PG_DSN"); dsn != "" {
			adminDSN = dsn
			code = m.Run()
			return
		}
		dir, err := os.MkdirTemp("", "tv-pg-*")
		if err != nil {
			pgSetupErr = err
			code = m.Run()
			return
		}
		defer os.RemoveAll(dir)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			pgSetupErr = err
			code = m.Run()
			return
		}
		port := uint32(l.Addr().(*net.TCPAddr).Port)
		l.Close()
		cache := filepath.Join(os.TempDir(), "tv-embedded-pg-cache")
		ep := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().
			Port(port).Username("postgres").Password("adminpw").Database("app").
			RuntimePath(filepath.Join(dir, "run")).DataPath(filepath.Join(dir, "data")).
			CachePath(cache).StartTimeout(90 * time.Second))
		if err := ep.Start(); err != nil {
			pgSetupErr = fmt.Errorf("embedded postgres: %w", err)
			code = m.Run()
			return
		}
		defer ep.Stop()
		adminDSN = fmt.Sprintf("postgres://postgres:adminpw@127.0.0.1:%d/app?sslmode=disable", port)
		code = m.Run()
	}()
	os.Exit(code)
}

type env struct {
	p     *leasepg.Provider
	ring  *fakes.Keyring
	mgr   *lease.Manager
	store *fakes.Store
	clock contract.Clock
	fclk  *fakes.Clock
	agent contract.Caller
	spec  contract.LeaseSpec
}

func requirePG(t *testing.T) {
	t.Helper()
	if pgSetupErr != nil {
		if os.Getenv("TAILVAULT_TEST_PG_SKIP") == "1" {
			t.Skip(pgSetupErr)
		}
		t.Fatalf("no Postgres available (set TAILVAULT_TEST_PG_DSN or allow the embedded download): %v", pgSetupErr)
	}
}

func putAdmin(t *testing.T, store *fakes.Store, ring *fakes.Keyring, clock contract.Clock, path, dsn string) {
	t.Helper()
	id := "sec_" + strings.ReplaceAll(path, "/", "_")
	now := clock.Now().UTC()
	env, err := ring.Seal(contract.SecretAAD(id, 1, contract.SecretDBAdmin, now), []byte(dsn))
	if err != nil {
		t.Fatal(err)
	}
	err = store.CreateSecret(context.Background(),
		contract.Secret{ID: id, Path: path, Kind: contract.SecretDBAdmin, CurrentVersion: 1, CreatedAt: now},
		contract.SecretVersion{SecretID: id, Version: 1, Envelope: env, CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
}

// newEnv builds a provider. useFake selects the fake clock (for reaper time
// travel) or the system clock (for real VALID UNTIL).
func newEnv(t *testing.T, useFake bool, dsn string) *env {
	t.Helper()
	e := &env{store: fakes.NewStore(), fclk: fakes.NewClock(time.Now().UTC())}
	if useFake {
		e.clock = e.fclk
	} else {
		e.clock = contract.SystemClock{}
	}
	ring := fakes.NewKeyring()
	e.ring = ring
	putAdmin(t, e.store, ring, e.clock, "db/admin", dsn)
	e.p = leasepg.New(e.store, ring, e.clock, leasepg.Options{})
	e.mgr = lease.NewManager(e.store, e.clock, &fakes.AuditLog{Clock: e.clock}, e.p)
	e.agent = contract.Caller{Kind: contract.CallerAgent, AgentID: "agt1", NodeID: "n1", Profile: "p"}
	// The reaper finishes leases of non-active agents, so the agents exist.
	for _, id := range []string{"agt1", "agt2"} {
		if err := e.store.CreateAgent(context.Background(), contract.Agent{ID: id, Fingerprint: "fp-" + id, Status: contract.AgentActive}); err != nil {
			t.Fatal(err)
		}
	}
	e.spec = contract.LeaseSpec{Name: "pg-analytics", Mode: contract.LeaseDynamic, Secret: "db/admin", Role: "analytics_ro", TTL: contract.Duration(time.Minute)}
	return e
}

// resolverTo returns a provider over e's store whose admin secret for every
// lease resolves to path, so Revoke really goes through connect.
func (e *env) resolverTo(path string) *leasepg.Provider {
	return leasepg.New(e.store, e.ring, e.clock, leasepg.Options{
		ResolveSecret: func(context.Context, string) (string, bool) { return path, true },
	})
}

func deadDSN(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return fmt.Sprintf("postgres://postgres:***@127.0.0.1:%d/app?sslmode=disable", port)
}

func admin(t *testing.T) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(context.Background(), adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	return c
}

func ensureRole(t *testing.T, c *pgx.Conn, name, attrs string) {
	t.Helper()
	ctx := context.Background()
	_, _ = c.Exec(ctx, "DROP ROLE IF EXISTS "+name)
	if _, err := c.Exec(ctx, "CREATE ROLE "+name+" "+attrs); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = c.Exec(context.Background(), "DROP ROLE IF EXISTS "+name) })
}

func roleExists(t *testing.T, c *pgx.Conn, name string) bool {
	t.Helper()
	var n int
	err := c.QueryRow(context.Background(), `SELECT count(*) FROM pg_roles WHERE rolname=$1`, name).Scan(&n)
	if err != nil {
		t.Fatal(err)
	}
	return n == 1
}

func login(m contract.Material) (*pgx.Conn, error) {
	dsn := fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=%s", m.Env["PGUSER"], m.Env["PGPASSWORD"], m.Env["PGHOST"], m.Env["PGPORT"], m.Env["PGDATABASE"], m.Env["PGSSLMODE"])
	return pgx.Connect(context.Background(), dsn)
}

func issue(t *testing.T, e *env) (contract.Lease, contract.Material) {
	t.Helper()
	l, m, err := e.p.Issue(context.Background(), e.agent, e.spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.mgr.Record(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	return l, m
}

// Acceptance: role exists until TTL then dropped.
func TestRoleExistsUntilTTLThenDropped(t *testing.T) {
	requirePG(t)
	a := admin(t)
	ensureRole(t, a, "analytics_ro", "NOLOGIN")
	e := newEnv(t, true, adminDSN)
	l, m := issue(t, e)

	if !leasepg.RoleRE.MatchString(l.ExternalRef) || m.Env["PGUSER"] != l.ExternalRef {
		t.Fatalf("bad role ref %q / %q", l.ExternalRef, m.Env["PGUSER"])
	}
	if !roleExists(t, a, l.ExternalRef) {
		t.Fatal("role should exist after issue")
	}
	conn, err := login(m)
	if err != nil {
		t.Fatalf("lease login within TTL: %v", err)
	}
	defer conn.Close(context.Background())
	var inRole bool
	if err := conn.QueryRow(context.Background(), `SELECT pg_has_role(current_user, 'analytics_ro', 'member')`).Scan(&inRole); err != nil || !inRole {
		t.Fatalf("role should be IN ROLE analytics_ro: %v %v", inRole, err)
	}

	// Just before expiry: reaper must not touch it.
	e.fclk.Advance(59 * time.Second)
	if n, err := e.mgr.ReapOnce(context.Background()); err != nil || n != 0 {
		t.Fatalf("early reap: %d %v", n, err)
	}
	if !roleExists(t, a, l.ExternalRef) {
		t.Fatal("role dropped before TTL")
	}
	// Past TTL.
	e.fclk.Advance(2 * time.Second)
	if n, err := e.mgr.ReapOnce(context.Background()); err != nil || n != 1 {
		t.Fatalf("reap: %d %v", n, err)
	}
	if roleExists(t, a, l.ExternalRef) {
		t.Fatal("role still exists after TTL")
	}
	got, _ := e.store.GetLease(context.Background(), l.ID)
	if got.Status != contract.LeaseExpired {
		t.Fatalf("status = %s", got.Status)
	}
	// The live session was terminated by the drop.
	if _, err := conn.Exec(context.Background(), "SELECT 1"); err == nil {
		t.Fatal("live session survived role drop")
	}
	if _, err := login(m); err == nil {
		t.Fatal("login succeeded after expiry")
	}
}

// VALID UNTIL is enforced by Postgres itself even if the reaper never runs.
func TestValidUntilEnforcedByServer(t *testing.T) {
	requirePG(t)
	a := admin(t)
	ensureRole(t, a, "analytics_ro", "NOLOGIN")
	e := newEnv(t, false, adminDSN)
	e.spec.TTL = contract.Duration(2 * time.Second)
	l, m := issue(t, e)
	defer func() { _ = e.p.Revoke(context.Background(), l) }()
	c, err := login(m)
	if err != nil {
		t.Fatalf("login within TTL: %v", err)
	}
	c.Close(context.Background())
	time.Sleep(3 * time.Second)
	if _, err := login(m); err == nil {
		t.Fatal("login after VALID UNTIL succeeded")
	}
}

// Acceptance: revoke drops immediately.
func TestRevokeDropsImmediately(t *testing.T) {
	requirePG(t)
	a := admin(t)
	ensureRole(t, a, "analytics_ro", "NOLOGIN")
	e := newEnv(t, true, adminDSN)
	l, m := issue(t, e)
	conn, err := login(m)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())

	if err := e.mgr.Revoke(context.Background(), l.ID, e.agent); err != nil {
		t.Fatal(err)
	}
	if roleExists(t, a, l.ExternalRef) {
		t.Fatal("role exists after revoke")
	}
	if _, err := conn.Exec(context.Background(), "SELECT 1"); err == nil {
		t.Fatal("session survived revoke")
	}
	got, _ := e.store.GetLease(context.Background(), l.ID)
	if got.Status != contract.LeaseRevoked || got.RevokedAt == nil {
		t.Fatalf("lease row %+v", got)
	}
	// Idempotent: second revoke and direct provider revoke are fine.
	if err := e.mgr.Revoke(context.Background(), l.ID, e.agent); err != nil {
		t.Fatal(err)
	}
	if err := e.p.Revoke(context.Background(), l); err != nil {
		t.Fatalf("provider revoke not idempotent: %v", err)
	}
	// Another agent cannot revoke it.
	other := e.agent
	other.AgentID = "agt2"
	l2, _ := issue(t, e)
	if err := e.mgr.Revoke(context.Background(), l2.ID, other); !errors.Is(err, contract.ErrNotFound) {
		t.Fatalf("cross-agent revoke: %v", err)
	}
	if !roleExists(t, a, l2.ExternalRef) {
		t.Fatal("cross-agent revoke dropped the role")
	}
	_ = e.mgr.Revoke(context.Background(), l2.ID, e.agent)
}

// SEC-5 (AUTH-3): revoking an agent drops its live PG role through the
// provider, and the reaper finishes leases of a non-active agent.
func TestRevokeAgentDropsRoleAndReaperFinishesOrphans(t *testing.T) {
	requirePG(t)
	a := admin(t)
	ensureRole(t, a, "analytics_ro", "NOLOGIN")
	e := newEnv(t, true, adminDSN)
	ctx := context.Background()
	l, m := issue(t, e)
	conn, err := login(m)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)

	if n, err := e.mgr.ReapOnce(ctx); err != nil || n != 0 {
		t.Fatalf("reap with live agent: n=%d err=%v", n, err)
	}
	if !roleExists(t, a, l.ExternalRef) {
		t.Fatal("role dropped for a live agent")
	}

	if err := e.store.UpdateAgentStatus(ctx, e.agent.AgentID, contract.AgentRevoked, "op"); err != nil {
		t.Fatal(err)
	}
	if err := e.mgr.RevokeAgent(ctx, e.agent.AgentID, contract.Caller{Kind: contract.CallerOperator, OperatorID: "op"}); err != nil {
		t.Fatal(err)
	}
	if roleExists(t, a, l.ExternalRef) {
		t.Fatal("role exists after agent revoke")
	}
	if _, err := conn.Exec(ctx, "SELECT 1"); err == nil {
		t.Fatal("session survived agent revoke")
	}
	if got, _ := e.store.GetLease(ctx, l.ID); got.Status != contract.LeaseRevoked {
		t.Fatalf("lease %+v", got)
	}

	// A lease whose revoke was lost is finished by the reaper.
	l2, _ := issue(t, e)
	if n, err := e.mgr.ReapOnce(ctx); err != nil || n != 1 {
		t.Fatalf("reap orphan: n=%d err=%v", n, err)
	}
	if roleExists(t, a, l2.ExternalRef) {
		t.Fatal("reaper left the revoked agent's role alive")
	}
}

// A dropped role that still owns objects/privileges (DROP OWNED path).
func TestRevokeWithOwnedObjects(t *testing.T) {
	requirePG(t)
	a := admin(t)
	ensureRole(t, a, "analytics_ro", "NOLOGIN")
	e := newEnv(t, true, adminDSN)
	l, m := issue(t, e)
	_, _ = a.Exec(context.Background(), "DROP TABLE IF EXISTS tv_priv_probe")
	if _, err := a.Exec(context.Background(), "CREATE TABLE tv_priv_probe(x int)"); err != nil {
		t.Fatal(err)
	}
	defer a.Exec(context.Background(), "DROP TABLE IF EXISTS tv_priv_probe")
	if _, err := a.Exec(context.Background(), `GRANT SELECT ON tv_priv_probe TO "`+l.ExternalRef+`"`); err != nil {
		t.Fatal(err)
	}
	_ = m
	if err := e.p.Revoke(context.Background(), l); err != nil {
		t.Fatalf("revoke with grants: %v", err)
	}
	if roleExists(t, a, l.ExternalRef) {
		t.Fatal("role still exists")
	}
}

// Acceptance: DB unreachable -> lease_unavailable (Issue and Revoke).
func TestDBUnreachableLeaseUnavailable(t *testing.T) {
	// No server needed: a closed port.
	dsn := deadDSN(t)
	e := newEnv(t, true, dsn)

	_, _, err := e.p.Issue(context.Background(), e.agent, e.spec)
	if contract.CodeOf(err) != contract.CodeLeaseUnavailable {
		t.Fatalf("issue err = %v", err)
	}
	if strings.Contains(err.Error(), "postgres://") {
		t.Fatalf("error leaks DSN: %v", err)
	}
	// Revoke must really reach connect: the admin secret resolves, the
	// server is down.
	lease := contract.Lease{ID: "x", Name: e.spec.Name, Kind: contract.LeaseDynamic, ExternalRef: "tv_0123456789abcdef",
		Target: "127.0.0.1:1/app", Status: contract.LeaseActive}
	err = e.resolverTo("db/admin").Revoke(context.Background(), lease)
	if contract.CodeOf(err) != contract.CodeLeaseUnavailable || !strings.Contains(err.Error(), "unreachable") {
		t.Fatalf("revoke err = %v, want lease_unavailable from connect", err)
	}
}

// Reaper must keep a lease active (and retry) while the DB is unreachable.
func TestReaperRetriesWhenUnreachable(t *testing.T) {
	requirePG(t)
	a := admin(t)
	ensureRole(t, a, "analytics_ro", "NOLOGIN")
	e := newEnv(t, true, adminDSN)
	l, _ := issue(t, e)
	// Same store, but the admin secret now resolves to a dead server.
	putAdmin(t, e.store, e.ring, e.clock, "db/dead", deadDSN(t))
	m2 := lease.NewManager(e.store, e.fclk, nil, e.resolverTo("db/dead"))
	e.fclk.Advance(2 * time.Minute)
	if n, _ := m2.ReapOnce(context.Background()); n != 0 {
		t.Fatalf("reaped %d with DB down", n)
	}
	got, _ := e.store.GetLease(context.Background(), l.ID)
	if got.Status != contract.LeaseActive {
		t.Fatalf("status = %s, want active", got.Status)
	}
	if !roleExists(t, a, l.ExternalRef) {
		t.Fatal("role vanished")
	}
	// Manager.Revoke likewise leaves the lease active.
	if err := m2.Revoke(context.Background(), l.ID, e.agent); contract.CodeOf(err) != contract.CodeLeaseUnavailable {
		t.Fatalf("revoke err = %v", err)
	}
	if got, _ := e.store.GetLease(context.Background(), l.ID); got.Status != contract.LeaseActive || !roleExists(t, a, l.ExternalRef) {
		t.Fatal("lease marked revoked while backend down")
	}
	// DB back: real provider reaps it.
	if n, err := e.mgr.ReapOnce(context.Background()); err != nil || n != 1 {
		t.Fatalf("recovery reap: %d %v", n, err)
	}
	if roleExists(t, a, l.ExternalRef) {
		t.Fatal("role not dropped on retry")
	}
}

// If the admin secret is repointed at a different database, a missing role
// there must not be read as "already dropped": the lease stays active and the
// real role stays put.
func TestRevokeRefusesWhenAdminSecretRepointed(t *testing.T) {
	requirePG(t)
	a := admin(t)
	ensureRole(t, a, "analytics_ro", "NOLOGIN")
	other := strings.Replace(adminDSN, "/app?", "/tv_other?", 1)
	if other == adminDSN {
		t.Skip("cannot derive alternate DSN from TAILVAULT_TEST_PG_DSN")
	}
	_, _ = a.Exec(context.Background(), "DROP DATABASE IF EXISTS tv_other")
	if _, err := a.Exec(context.Background(), "CREATE DATABASE tv_other"); err != nil {
		t.Fatal(err)
	}
	defer a.Exec(context.Background(), "DROP DATABASE IF EXISTS tv_other WITH (FORCE)")
	e := newEnv(t, true, adminDSN)
	l, m := issue(t, e)
	putAdmin(t, e.store, e.ring, e.clock, "db/admin2", other)
	m2 := lease.NewManager(e.store, e.clock, nil, e.resolverTo("db/admin2"))
	err := m2.Revoke(context.Background(), l.ID, e.agent)
	if contract.CodeOf(err) != contract.CodeLeaseUnavailable {
		t.Fatalf("err = %v, want lease_unavailable", err)
	}
	if got, _ := e.store.GetLease(context.Background(), l.ID); got.Status != contract.LeaseActive {
		t.Fatalf("status = %s, want active", got.Status)
	}
	if !roleExists(t, a, l.ExternalRef) {
		t.Fatal("role dropped via wrong backend")
	}
	conn, err := login(m)
	if err != nil {
		t.Fatalf("role should still be usable: %v", err)
	}
	conn.Close(context.Background())
	// Correct backend still revokes.
	if err := e.mgr.Revoke(context.Background(), l.ID, e.agent); err != nil {
		t.Fatal(err)
	}
	if roleExists(t, a, l.ExternalRef) {
		t.Fatal("role not dropped by correct backend")
	}
}

func TestIssueValidation(t *testing.T) {
	e := newEnv(t, true, "postgres://x@127.0.0.1:1/app")
	ctx := context.Background()
	cases := map[string]func(*contract.LeaseSpec, *contract.Caller){
		"injection role": func(s *contract.LeaseSpec, _ *contract.Caller) { s.Role = `x"; DROP ROLE postgres; --` },
		"empty role":     func(s *contract.LeaseSpec, _ *contract.Caller) { s.Role = "" },
		"zero ttl":       func(s *contract.LeaseSpec, _ *contract.Caller) { s.TTL = 0 },
		"ttl over max": func(s *contract.LeaseSpec, _ *contract.Caller) {
			s.MaxTTL = contract.Duration(time.Minute)
			s.TTL = contract.Duration(time.Hour)
		},
		"ttl over global": func(s *contract.LeaseSpec, _ *contract.Caller) { s.TTL = contract.Duration(48 * time.Hour) },
		"wrong mode":      func(s *contract.LeaseSpec, _ *contract.Caller) { s.Mode = contract.LeaseStatic },
		"operator caller": func(_ *contract.LeaseSpec, c *contract.Caller) { c.Kind = contract.CallerOperator },
	}
	for name, mut := range cases {
		s, c := e.spec, e.agent
		mut(&s, &c)
		_, _, err := e.p.Issue(ctx, c, s)
		if contract.CodeOf(err) != contract.CodeInvalidRequest {
			t.Errorf("%s: err = %v, want invalid_request", name, err)
		}
	}
}

func TestPrivilegedRoleRefused(t *testing.T) {
	requirePG(t)
	a := admin(t)
	ensureRole(t, a, "tv_test_priv", "NOLOGIN CREATEROLE")
	e := newEnv(t, true, adminDSN)
	e.spec.Role = "tv_test_priv"
	_, _, err := e.p.Issue(context.Background(), e.agent, e.spec)
	if contract.CodeOf(err) != contract.CodeInvalidRequest {
		t.Fatalf("err = %v", err)
	}
	e.spec.Role = "postgres"
	_, _, err = e.p.Issue(context.Background(), e.agent, e.spec)
	if contract.CodeOf(err) != contract.CodeInvalidRequest {
		t.Fatalf("postgres superuser: err = %v", err)
	}
}

func TestRevokeRefusesForeignRoleNames(t *testing.T) {
	requirePG(t)
	a := admin(t)
	e := newEnv(t, true, adminDSN)
	e.p.Issue(context.Background(), e.agent, e.spec) // seed cache (fails on missing role; fine)
	for _, ref := range []string{"postgres", "analytics_ro", "tv_", `tv_0123456789abcdef"; DROP ROLE x; --`, "TV_0123456789ABCDEF", ""} {
		l := contract.Lease{Name: e.spec.Name, Kind: contract.LeaseDynamic, ExternalRef: ref}
		if err := e.p.Revoke(context.Background(), l); contract.CodeOf(err) != contract.CodeInvalidRequest {
			t.Errorf("ref %q: err = %v", ref, err)
		}
	}
	if !roleExists(t, a, "postgres") {
		t.Fatal("postgres role gone")
	}
}

func TestMaterialAndMetadataNeverLeakPassword(t *testing.T) {
	requirePG(t)
	a := admin(t)
	ensureRole(t, a, "analytics_ro", "NOLOGIN")
	e := newEnv(t, true, adminDSN)
	l, m := issue(t, e)
	defer func() { _ = e.p.Revoke(context.Background(), l) }()
	pw := m.Env["PGPASSWORD"]
	if len(pw) < 32 {
		t.Fatalf("weak password len %d", len(pw))
	}
	for _, s := range []string{l.Target, l.ExternalRef, l.Name} {
		if strings.Contains(s, pw) {
			t.Fatal("password in lease metadata")
		}
	}
	for _, ev := range e.mgr.Audit.(*fakes.AuditLog).Events {
		if strings.Contains(fmt.Sprint(ev), pw) {
			t.Fatal("password in audit")
		}
	}
	for _, k := range []string{"PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD"} {
		if m.Env[k] == "" {
			t.Errorf("missing %s", k)
		}
	}
	m.Zero()
	if len(m.Env) != 0 {
		t.Fatal("Zero did not clear env")
	}
}

// recNet counts what the provider asks of its Dialer and Resolver and
// forwards to the real network.
type recNet struct {
	mu      sync.Mutex
	lookups []string
	dials   []string
	ip      netip.Addr
}

func (r *recNet) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lookups = append(r.lookups, host)
	if host != "pg.example-tailnet.ts.net" {
		return nil, fmt.Errorf("unexpected lookup %q", host)
	}
	return []netip.Addr{r.ip}, nil
}

func (r *recNet) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	r.mu.Lock()
	r.dials = append(r.dials, addr)
	r.mu.Unlock()
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// tsnet mode hands the provider a Dialer and Resolver for the admin
// connection. The admin DSN names a tailnet host that only the Resolver can
// resolve; the lease must succeed through them, and the recorders must show
// the provider used both.
func TestIssueThroughDialerAndResolver(t *testing.T) {
	requirePG(t)
	u, err := url.Parse(adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		t.Skipf("admin DSN host %q is not an IP; cannot map the tailnet name to it", u.Hostname())
	}
	const name = "pg.example-tailnet.ts.net"
	u.Host = net.JoinHostPort(name, u.Port())
	a := admin(t)
	ensureRole(t, a, "analytics_ro", "NOLOGIN")
	e := newEnv(t, false, u.String())

	// Without the Resolver/Dialer the name cannot be reached: the control case
	// that makes the success below meaningful.
	if _, _, err := e.p.Issue(context.Background(), e.agent, e.spec); err == nil {
		t.Fatal("tailnet name resolved without the injected Resolver")
	}

	rn := &recNet{ip: ip}
	p := leasepg.New(e.store, e.ring, e.clock, leasepg.Options{Dialer: rn, Resolver: rn})
	l, m, err := p.Issue(context.Background(), e.agent, e.spec)
	if err != nil {
		t.Fatalf("issue through the injected network: %v", err)
	}
	if !roleExists(t, a, l.ExternalRef) || m.Env["PGUSER"] != l.ExternalRef {
		t.Fatal("lease role not created")
	}
	rn.mu.Lock()
	defer rn.mu.Unlock()
	if len(rn.lookups) == 0 || rn.lookups[0] != name {
		t.Fatalf("Resolver not used: %v", rn.lookups)
	}
	want := net.JoinHostPort(ip.String(), u.Port())
	if len(rn.dials) == 0 || rn.dials[0] != want {
		t.Fatalf("Dialer not used for %s: %v", want, rn.dials)
	}
	_, _ = a.Exec(context.Background(), "DROP ROLE IF EXISTS "+l.ExternalRef)
}

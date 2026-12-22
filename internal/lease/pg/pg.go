// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package pg implements the dynamic Postgres raw lease: a short-lived role
// tv_<rand> is created with the admin credential stored in a db_admin secret
// and dropped on revocation or expiry (the reaper in internal/lease drives
// expiry).
package pg

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
)

const (
	// RolePrefix prefixes every role this provider creates. Revoke refuses to
	// touch any role that does not match RoleRE.
	RolePrefix = "tv_"
	// DefaultMaxTTL is the ceiling when the lease definition sets no max_ttl.
	DefaultMaxTTL = 24 * time.Hour
	// ConnectTimeout bounds each admin connection attempt.
	ConnectTimeout = 5 * time.Second
	opTimeout      = 30 * time.Second
)

// RoleRE matches exactly the role names Issue generates.
var RoleRE = regexp.MustCompile(`^tv_[0-9a-f]{16}$`)

var identRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)

// Options configure a Provider.
type Options struct {
	// ResolveSecret maps a lease name to the admin-DSN secret path. Revoke
	// receives only the stored Lease, so after a restart this is the only way
	// to find the admin credential. If nil, only leases issued by this
	// process can be revoked.
	ResolveSecret func(ctx context.Context, leaseName string) (string, bool)
	// Host/Port, when set, override the PGHOST/PGPORT handed to agents (the
	// admin DSN may use an address agents cannot reach).
	Host string
	Port string
	// Dialer and Resolver, when set, replace the host network for the admin
	// connection (tsnet mode: tailnet Postgres hosts and MagicDNS names).
	Dialer interface {
		DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	}
	Resolver interface {
		LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	}
}

// Provider is the dynamic contract.LeaseProvider for Postgres.
type Provider struct {
	store contract.Store
	ring  contract.Keyring
	clock contract.Clock
	opts  Options

	mu     sync.Mutex
	cached map[string]string // lease name -> secret path, from Issue
}

var _ contract.LeaseProvider = (*Provider)(nil)

// New returns a Provider.
func New(store contract.Store, ring contract.Keyring, clock contract.Clock, opts Options) *Provider {
	return &Provider{store: store, ring: ring, clock: clock, opts: opts, cached: map[string]string{}}
}

// Kind implements contract.LeaseProvider.
func (p *Provider) Kind() string { return string(contract.LeaseDynamic) }

func unavailable(detail string) error {
	return contract.NewProblem(contract.CodeLeaseUnavailable, detail)
}

// adminConfig opens the db_admin secret and parses it as a Postgres DSN.
func (p *Provider) adminConfig(ctx context.Context, path string) (*pgx.ConnConfig, error) {
	if path == "" {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "dynamic lease has no admin secret")
	}
	sec, err := p.store.GetSecretByPath(ctx, path)
	if err != nil {
		return nil, unavailable("admin secret not found")
	}
	if sec.Kind != contract.SecretDBAdmin {
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "secret is not of kind db_admin")
	}
	v, err := p.store.GetSecretVersion(ctx, sec.ID, sec.CurrentVersion)
	if err != nil {
		return nil, unavailable("admin secret version unavailable")
	}
	pt, err := p.ring.Open(contract.VersionAAD(sec, v), v.Envelope)
	if err != nil {
		if pr := contract.AsProblem(err); pr.Code == contract.CodeSealed {
			return nil, pr
		}
		return nil, unavailable("admin secret could not be opened")
	}
	defer crypto.Zero(pt)
	cfg, err := pgx.ParseConfig(string(pt))
	if err != nil {
		// err text can echo the DSN; never propagate it.
		return nil, unavailable("admin DSN is malformed")
	}
	cfg.ConnectTimeout = ConnectTimeout
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	if d := p.opts.Dialer; d != nil {
		cfg.DialFunc = d.DialContext
	}
	if r := p.opts.Resolver; r != nil {
		cfg.LookupFunc = func(ctx context.Context, host string) ([]string, error) {
			ips, err := r.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			out := make([]string, 0, len(ips))
			for _, ip := range ips {
				out = append(out, ip.String())
			}
			return out, nil
		}
	}
	return cfg, nil
}

func (p *Provider) connect(ctx context.Context, path string) (*pgx.Conn, error) {
	cfg, err := p.adminConfig(ctx, path)
	if err != nil {
		return nil, err
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, unavailable("database unreachable")
	}
	return conn, nil
}

// Issue creates the role and returns PG* env material.
func (p *Provider) Issue(ctx context.Context, c contract.Caller, spec contract.LeaseSpec) (contract.Lease, contract.Material, error) {
	var zl contract.Lease
	var zm contract.Material
	bad := func(m string) (contract.Lease, contract.Material, error) {
		return zl, zm, contract.NewProblem(contract.CodeInvalidRequest, m)
	}
	if spec.Mode != contract.LeaseDynamic {
		return bad("lease mode is not dynamic")
	}
	if c.Kind != contract.CallerAgent || c.AgentID == "" {
		return bad("dynamic leases are issued to agents only")
	}
	if !identRE.MatchString(spec.Role) {
		return bad("lease role is not a valid role name")
	}
	ttl := spec.TTL.D()
	if ttl <= 0 {
		return bad("ttl must be positive")
	}
	max := spec.MaxTTL.D()
	if max <= 0 {
		max = DefaultMaxTTL
	}
	if ttl > max {
		return bad("ttl exceeds the lease maximum")
	}

	cctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	conn, err := p.connect(cctx, spec.Secret)
	if err != nil {
		return zl, zm, err
	}
	defer conn.Close(context.Background())

	var exists, super bool
	err = conn.QueryRow(cctx, `SELECT true, rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls FROM pg_roles WHERE rolname = $1`, spec.Role).Scan(&exists, &super)
	if err == pgx.ErrNoRows {
		return zl, zm, unavailable("lease role does not exist")
	}
	if err != nil {
		return zl, zm, unavailable("database error")
	}
	if super {
		return bad("lease role is privileged (superuser/createrole/createdb/replication/bypassrls)")
	}

	now := p.clock.Now().UTC()
	exp := now.Add(ttl)
	pw, err := randHex(24)
	if err != nil {
		return zl, zm, contract.NewProblem(contract.CodeInternal, "")
	}
	var role string
	for attempt := 0; ; attempt++ {
		suffix, err := randHex(8)
		if err != nil {
			return zl, zm, contract.NewProblem(contract.CodeInternal, "")
		}
		role = RolePrefix + suffix
		// DDL cannot take bind parameters. role and pw are hex generated here,
		// spec.Role matched identRE and is quoted; the timestamp is formatted.
		q := fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD '%s' VALID UNTIL '%s' IN ROLE %s`,
			pgx.Identifier{role}.Sanitize(), pw, exp.Format("2006-01-02 15:04:05")+"+00", pgx.Identifier{spec.Role}.Sanitize())
		if _, err = conn.Exec(cctx, q); err == nil {
			break
		}
		if attempt >= 2 {
			return zl, zm, unavailable("could not create role")
		}
	}

	host, port, db := p.target(conn.Config())
	env := map[string]string{"PGHOST": host, "PGPORT": port, "PGDATABASE": db, "PGUSER": role, "PGPASSWORD": pw}
	if m := sslModeOf(conn.Config()); m != "" {
		env["PGSSLMODE"] = m
	}
	leaseID, err := randHex(16)
	if err != nil {
		p.dropRole(conn, role)
		return zl, zm, contract.NewProblem(contract.CodeInternal, "")
	}
	p.mu.Lock()
	p.cached[spec.Name] = spec.Secret
	p.mu.Unlock()
	lease := contract.Lease{
		ID: leaseID, AgentID: c.AgentID, Name: spec.Name, Kind: contract.LeaseDynamic,
		Target: targetString(host, port, db), ExternalRef: role,
		Status: contract.LeaseActive, IssuedAt: now, ExpiresAt: exp,
	}
	return lease, contract.Material{Env: env}, nil
}

// Revoke makes the role unusable immediately and drops it. It is idempotent:
// an already-dropped role is success. An unreachable database returns
// lease_unavailable so the reaper retries.
func (p *Provider) Revoke(ctx context.Context, l contract.Lease) error {
	if l.Kind != contract.LeaseDynamic {
		return contract.NewProblem(contract.CodeInvalidRequest, "not a dynamic lease")
	}
	if !RoleRE.MatchString(l.ExternalRef) {
		// Never DROP a name this provider could not have generated.
		return contract.NewProblem(contract.CodeInvalidRequest, "lease has no valid role reference")
	}
	path := ""
	p.mu.Lock()
	path = p.cached[l.Name]
	p.mu.Unlock()
	if p.opts.ResolveSecret != nil {
		if s, ok := p.opts.ResolveSecret(ctx, l.Name); ok {
			path = s
		}
	}
	if path == "" {
		return unavailable("admin secret for lease is unknown")
	}
	cctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	conn, err := p.connect(cctx, path)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	// Bind revocation to the backend that issued the role: if the admin
	// secret now points elsewhere, "role not found" would otherwise be
	// misread as already dropped while the real role stays live.
	if got := targetString(p.target(conn.Config())); got != l.Target {
		return unavailable("admin secret no longer points at the database that issued the lease")
	}
	return p.dropRoleCtx(cctx, conn, l.ExternalRef)
}

// target computes the host, port and database recorded in Lease.Target.
func (p *Provider) target(c *pgx.ConnConfig) (host, port, db string) {
	host, port = cfgHostPort(c)
	if p.opts.Host != "" {
		host = p.opts.Host
	}
	if p.opts.Port != "" {
		port = p.opts.Port
	}
	return host, port, c.Database
}

func targetString(host, port, db string) string { return net.JoinHostPort(host, port) + "/" + db }

func (p *Provider) dropRole(conn *pgx.Conn, role string) {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	_ = p.dropRoleCtx(ctx, conn, role)
}

func (p *Provider) dropRoleCtx(ctx context.Context, conn *pgx.Conn, role string) error {
	var one int
	err := conn.QueryRow(ctx, `SELECT 1 FROM pg_roles WHERE rolname = $1`, role).Scan(&one)
	if err == pgx.ErrNoRows {
		return nil
	}
	if err != nil {
		return unavailable("database error")
	}
	id := pgx.Identifier{role}.Sanitize()
	// Block new logins first, then kill live sessions, then drop.
	if _, err := conn.Exec(ctx, "ALTER ROLE "+id+" NOLOGIN"); err != nil {
		return unavailable("could not disable role")
	}
	if _, err := conn.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1`, role); err != nil {
		return unavailable("could not terminate sessions")
	}
	if _, err := conn.Exec(ctx, "DROP OWNED BY "+id); err != nil {
		return unavailable("could not revoke role privileges")
	}
	if _, err := conn.Exec(ctx, "DROP ROLE IF EXISTS "+id); err != nil {
		return unavailable("could not drop role")
	}
	return nil
}

func cfgHostPort(c *pgx.ConnConfig) (string, string) {
	return c.Host, strconv.Itoa(int(c.Port))
}

// sslModeOf recovers sslmode from the parsed config: pgx drops it, keeping
// only TLSConfig, so nil TLSConfig means disable.
func sslModeOf(c *pgx.ConnConfig) string {
	if c.TLSConfig == nil {
		return "disable"
	}
	if len(c.Fallbacks) > 0 {
		return "prefer"
	}
	if c.TLSConfig.InsecureSkipVerify {
		return "require"
	}
	return "verify-full"
}

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

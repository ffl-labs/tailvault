// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package enrollment_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/policy"
)

const (
	authority = "vault.example.ts.net:8443"
	tag       = "tag:tailvault-agent"

	seedPolicy = `
version: 1
profiles:
  hermes:
    tailnet: { tags: [tag:hermes] }
    enrollment: approve
    services:
      github:
        allow:
          - { methods: [GET], paths: ["/repos/acme/**"] }
        approve:
          - { methods: [DELETE], paths: ["/repos/acme/**"] }
        rate: 600/h
      jira:
        allow: [{ methods: [GET], paths: ["/**"] }]
    leases:
      pg-analytics: { mode: dynamic, secret: db/admin, role: readonly, ttl: 2h, max_ttl: 8h }
      static-smtp:  { mode: static, secret: smtp/pass, ttl: 15m, approve: true }
    secrets:
      create: { paths: ["agents/hermes/**"], activate: approve }
  quiet:
    tailnet: { tags: [tag:agent-test] }
    enrollment: approve
    services: {}
services:
  github:
    upstream: https://api.example.com
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: github/pat
  jira:
    upstream: https://jira.example.com
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: jira/pat
`
)

// ---- fakes ----

// recAudit is a concurrency-safe audit log with failure injection.
type recAudit struct {
	mu     sync.Mutex
	events []contract.Event
	fail   bool
	// failAction, when set, fails only appends of that action.
	failAction string
}

func (a *recAudit) Append(_ context.Context, e contract.Event) (int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail || (a.failAction != "" && e.Action == a.failAction) {
		return 0, errors.New("audit down")
	}
	e.Seq = int64(len(a.events)) + 1
	a.events = append(a.events, e)
	return e.Seq, nil
}
func (a *recAudit) Verify(context.Context, int64, int64) error { return nil }
func (a *recAudit) Read(context.Context, int64, int) ([]contract.Event, error) {
	return a.all(), nil
}
func (a *recAudit) all() []contract.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]contract.Event(nil), a.events...)
}
func (a *recAudit) actions() []string {
	var out []string
	for _, e := range a.all() {
		out = append(out, e.Action+":"+e.Decision)
	}
	return out
}
func (a *recAudit) count(action, decision string) int {
	n := 0
	for _, e := range a.all() {
		if e.Action == action && (decision == "" || e.Decision == decision) {
			n++
		}
	}
	return n
}

// testHost is the policy writer the API layer provides in production.
type testHost struct {
	mu      sync.Mutex
	store   contract.Store
	engine  *policy.Engine
	loads   int
	loadErr error
}

func (h *testHost) Lock() func() { h.mu.Lock(); return h.mu.Unlock }

func (h *testHost) State(ctx context.Context) (enrollment.PolicyState, error) {
	d, err := h.store.LatestPolicyDoc(ctx)
	if errors.Is(err, contract.ErrNotFound) {
		return enrollment.PolicyState{Policy: contract.Policy{Version: 1, Profiles: map[string]contract.ProfileSpec{}, Services: map[string]contract.ServiceSpec{}}}, nil
	}
	if err != nil {
		return enrollment.PolicyState{}, err
	}
	p, _, errs := policy.ParseStored(d.YAML)
	if len(errs) > 0 {
		return enrollment.PolicyState{}, errors.New("stored policy does not parse")
	}
	return enrollment.PolicyState{Exists: true, Version: d.Version, SHA256: d.SHA256, Policy: p}, nil
}

func (h *testHost) Marshal(p contract.Policy) ([]byte, error) { return yaml.Marshal(p) }

func (h *testHost) SyncProfiles(ctx context.Context, tx contract.Store, doc []byte, version int) error {
	c, errs := policy.CompileDoc(doc)
	if len(errs) > 0 {
		return errors.New("does not compile")
	}
	for name := range c.Policy().Profiles {
		id := "prf_" + name
		if p, err := tx.GetProfileByName(ctx, name); err == nil {
			id = p.ID
		}
		if err := tx.UpsertProfile(ctx, contract.Profile{ID: id, Name: name, PolicyVersion: version}); err != nil {
			return err
		}
	}
	return nil
}

func (h *testHost) Load(ctx context.Context, doc []byte) error {
	h.loads++
	if h.loadErr != nil {
		return h.loadErr
	}
	_, err := h.engine.Load(ctx, doc)
	return err
}

// apply stores doc as the next policy version the way PUT /v1/policy does.
func (h *testHost) apply(t *testing.T, doc string) {
	t.Helper()
	ctx := context.Background()
	unlock := h.Lock()
	defer unlock()
	next := 1
	if d, err := h.store.LatestPolicyDoc(ctx); err == nil {
		next = d.Version + 1
	}
	sum := sha256Hex([]byte(doc))
	err := h.store.Tx(ctx, func(tx contract.Store) error {
		if err := tx.InsertPolicyDoc(ctx, contract.PolicyDoc{Version: next, YAML: []byte(doc), SHA256: sum, AppliedBy: "op_1", AppliedAt: time.Now()}); err != nil {
			return err
		}
		return h.SyncProfiles(ctx, tx, []byte(doc), next)
	})
	if err != nil {
		t.Fatalf("apply policy: %v", err)
	}
	if _, err := h.engine.Load(ctx, []byte(doc)); err != nil {
		t.Fatal(err)
	}
}

type fixture struct {
	t     *testing.T
	svc   *enrollment.Service
	store *fakes.Store
	audit *recAudit
	clock *fakes.Clock
	host  *testHost
	ops   []string
	// stepUpOK toggles the passkey freshness check.
	stepUpOK bool
	notified []string
	join     *fakeJoin
}

type fakeJoin struct {
	avail bool
	calls int
}

func (j *fakeJoin) Available() bool { return j.avail }
func (j *fakeJoin) Claim(_ context.Context, rec contract.EnrollmentRecord) (contract.EnrollmentJoin, error) {
	j.calls++
	return contract.EnrollmentJoin{SealedKey: "sealed-for-" + rec.ID, ExpiresAt: time.Now().Add(15 * time.Minute), Tags: []string{tag}}, nil
}

func newFixture(t *testing.T, mut ...func(*enrollment.Config)) *fixture {
	t.Helper()
	st := fakes.NewStore()
	clock := fakes.NewClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	f := &fixture{t: t, store: st, audit: &recAudit{}, clock: clock, ops: []string{"me@example.com"}, stepUpOK: true,
		host: &testHost{store: st, engine: policy.NewEngine()}, join: &fakeJoin{}}
	f.host.apply(t, seedPolicy)
	cfg := enrollment.Config{Store: st, Policy: f.host, Audit: f.audit, Clock: clock, EnrollTag: tag, VaultURL: "https://" + authority,
		Operators: func() []string { return f.ops },
		RequireStepUp: func(c contract.Caller) error {
			if !f.stepUpOK || c.StepUpAt == 0 || clock.Now().Sub(time.Unix(c.StepUpAt, 0)) > contract.StepUpTTL {
				return contract.NewProblem(contract.CodeStepUpRequired, "fresh passkey assertion needed")
			}
			return nil
		},
		Notify: func(event, node, summary, detail string) {
			f.notified = append(f.notified, event+"|"+summary+"|"+detail)
		},
	}
	for _, m := range mut {
		m(&cfg)
	}
	svc, err := enrollment.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	return f
}

type keypair struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newKey() keypair {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return keypair{pub, priv}
}

func enrollGrant() map[string][]json.RawMessage {
	b, _ := json.Marshal(contract.CapAgentGrant{Enroll: true})
	return map[string][]json.RawMessage{contract.CapAgent: {b}}
}

func profilesGrant(p ...string) map[string][]json.RawMessage {
	b, _ := json.Marshal(contract.CapAgentGrant{Profiles: p})
	return map[string][]json.RawMessage{contract.CapAgent: {b}}
}

// taggedNode is a path-A caller: carries the enrollment tag and the enroll grant.
func taggedNode(id string) contract.Caller {
	return contract.Caller{NodeID: id, NodeName: "devbox", Tags: []string{tag}, Caps: enrollGrant()}
}

func (f *fixture) operatorDevice(id string) contract.Caller {
	return contract.Caller{NodeID: id, NodeName: "laptop", Login: f.ops[0]}
}

func (f *fixture) op() contract.Caller {
	return contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1", NodeID: "nOp", StepUpAt: f.clock.Now().Unix()}
}

func (f *fixture) opStale() contract.Caller {
	c := f.op()
	c.StepUpAt = f.clock.Now().Add(-10 * time.Minute).Unix()
	return c
}

func tmpl(name string, p *contract.EnrollmentParams) contract.EnrollmentAccess {
	return contract.EnrollmentAccess{Kind: contract.AccessTemplate, Name: name, Params: p}
}
func sameAs(name string) contract.EnrollmentAccess {
	return contract.EnrollmentAccess{Kind: contract.AccessSameAs, Name: name}
}
func profileAcc(name string) contract.EnrollmentAccess {
	return contract.EnrollmentAccess{Kind: contract.AccessProfile, Name: name}
}

func (f *fixture) request(k keypair, name string, acc contract.EnrollmentAccess) contract.EnrollmentRequest {
	r := contract.EnrollmentRequest{Name: name, Host: "devbox", Reason: "Build and review PRs", Access: acc, PublicKey: k.pub,
		Join: &contract.EnrollJoin{Recipient: "age1throwawayrecipient"}, TS: f.clock.Now().Unix()}
	r.Signature = ed25519.Sign(k.priv, contract.EnrollRequestSigningString(authority, r))
	return r
}

// file creates a request from a fresh tagged node.
func (f *fixture) file(node, name string, acc contract.EnrollmentAccess) (keypair, contract.Enrollment) {
	f.t.Helper()
	k := newKey()
	e, created, err := f.svc.Create(context.Background(), taggedNode(node), authority, f.request(k, name, acc))
	if err != nil || !created {
		f.t.Fatalf("create %s: created=%v err=%v", name, created, err)
	}
	return k, e
}

func (f *fixture) plan(id string) contract.EnrollmentPlan {
	f.t.Helper()
	p, err := f.svc.Preview(context.Background(), f.op(), id, contract.EnrollmentPreviewOptions{})
	if err != nil {
		f.t.Fatalf("preview: %v", err)
	}
	return p
}

func approvalFor(p contract.EnrollmentPlan) contract.EnrollmentApproval {
	return contract.EnrollmentApproval{PlanDigest: p.PlanDigest, PolicyVersion: p.PolicyVersion, PolicySHA256: p.PolicySHA256,
		Mode: p.Mode, ExcludeServices: p.ExcludeServices, AccessOverride: p.AccessOverride}
}

func code(err error) contract.ErrorCode { return contract.CodeOf(err) }

func wantCode(t *testing.T, err error, want contract.ErrorCode) *contract.Problem {
	t.Helper()
	if err == nil {
		t.Fatalf("want %s, got success", want)
	}
	if got := code(err); got != want {
		t.Fatalf("code = %s (%v), want %s", got, err, want)
	}
	return contract.AsProblem(err)
}

func (f *fixture) agents() []contract.Agent {
	a, _ := f.store.ListAgents(context.Background(), contract.AgentFilter{})
	return a
}

func (f *fixture) policyVersion() int {
	d, _ := f.store.LatestPolicyDoc(context.Background())
	return d.Version
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// proof builds the Tailvault-Enroll-Proof header value.
func proof(k keypair, id, method, path string, ts int64) string {
	sig := ed25519.Sign(k.priv, contract.EnrollProofSigningString(authority, id, method, path, ts))
	return "v1 ts=" + strconv.FormatInt(ts, 10) + ",sig=" + base64.StdEncoding.EncodeToString(sig)
}

func (f *fixture) poll(c contract.Caller, k keypair, id string) (contract.Enrollment, error) {
	path := "/v1/enrollments/" + id
	return f.svc.Get(context.Background(), c, authority, id, "GET", path, proof(k, id, "GET", path, f.clock.Now().Unix()))
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func signRequest(k keypair, r contract.EnrollmentRequest) []byte {
	return ed25519.Sign(k.priv, contract.EnrollRequestSigningString(authority, r))
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// seededPolicy parses the seed policy without a store.
func (f *fixture) seededPolicy() contract.Policy {
	p, _, errs := policy.ParseStored([]byte(seedPolicy))
	if len(errs) > 0 {
		panic("seed policy does not parse")
	}
	return p
}

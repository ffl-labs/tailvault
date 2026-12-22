// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package authn_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/authn"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

// bindEnv is a path-B agent that was approved and whose join key was claimed: a node-less enrollment
// agent inside its bind window. The requester node is nReq.
type bindEnv struct {
	*env
	audit *fakes.AuditLog
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	rec   contract.EnrollmentRecord
	seq   atomic.Int64
}

func newBindEnv(t *testing.T, real bool) *bindEnv {
	t.Helper()
	e := newEnv(t, real)
	b := &bindEnv{env: e, audit: &fakes.AuditLog{}}
	aa, err := authn.NewAgentAuth(authn.AgentConfig{Store: e.st, Identity: e.id, Policy: e.pol, Clock: e.clock, Audit: b.audit,
		EnrollTag: enrollTag, VaultURL: "https://vault.example.ts.net:8443"})
	if err != nil {
		t.Fatal(err)
	}
	e.aa = aa
	b.pub, b.priv, _ = ed25519.GenerateKey(rand.Reader)
	now := e.clock.Now()
	bu := now.Add(contract.EnrollBindWindow)
	ctx := context.Background()
	if err := e.st.CreateAgent(ctx, contract.Agent{ID: "agt_b", Profile: "builder", Name: "x", PubKeyEd25519: b.pub, Tags: []string{enrollTag},
		Fingerprint: contract.KeyFingerprint(b.pub), Status: contract.AgentActive, Origin: contract.AgentOriginEnrollment, BindUntil: &bu, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	claimed := now
	b.rec = contract.EnrollmentRecord{ID: "enr_b", Status: contract.EnrollApproved, Requester: contract.EnrollmentRequester{NodeID: "nReq"}, Name: "x",
		PublicKey: b.pub, Fingerprint: contract.KeyFingerprint(b.pub), SigHash: "enr_b", CreatedAt: now, ExpiresAt: now.Add(time.Hour), UpdatedAt: now,
		AgentID: "agt_b", JoinRequired: true, JoinClaimedAt: &claimed}
	if err := e.st.CreateEnrollment(ctx, b.rec); err != nil {
		t.Fatal(err)
	}
	return b
}

// node registers a tagged node with the enroll grant behind addr.
func (b *bindEnv) node(addr, id string) {
	b.id.Set(netip.MustParseAddr(addr), contract.Caller{NodeID: id, NodeName: "host-" + id, Tags: []string{enrollTag}, Caps: enrollGrantCaps()})
}

func (b *bindEnv) session(addr string) (contract.SessionResponse, error) {
	return b.signedSession(b.priv, addr)
}

func (b *bindEnv) signedSession(k ed25519.PrivateKey, addr string) (contract.SessionResponse, error) {
	fp := contract.KeyFingerprint(b.pub)
	ts := b.clock.Now().Unix()
	nonce := fmt.Sprintf("%022d", b.seq.Add(1))
	return b.aa.CreateSession(context.Background(), netip.MustParseAddrPort(addr+":5000"),
		contract.SessionRequest{KeyFP: fp, TS: ts, Nonce: nonce, Signature: ed25519.Sign(k, contract.SessionSigningString(fp, ts, nonce))})
}

func (b *bindEnv) agent() contract.Agent {
	b.t.Helper()
	a, err := b.st.GetAgent(context.Background(), "agt_b")
	if err != nil {
		b.t.Fatal(err)
	}
	return a
}

func (b *bindEnv) request() contract.EnrollmentRecord {
	b.t.Helper()
	r, err := b.st.GetEnrollment(context.Background(), "enr_b")
	if err != nil {
		b.t.Fatal(err)
	}
	return r
}

// bindEvents returns the agent.bind audit events (decision, code).
func (b *bindEnv) bindEvents() (allow int, denyCodes []string) {
	evs, _ := b.audit.Read(context.Background(), 0, 1000)
	for _, ev := range evs {
		if ev.Action != "agent.bind" {
			continue
		}
		if ev.Decision == "allow" {
			allow++
			continue
		}
		c, _ := ev.Meta["code"].(string)
		denyCodes = append(denyCodes, ev.Decision+":"+c)
	}
	return
}

func (b *bindEnv) wantUnbound(err error, want contract.ErrorCode) {
	b.t.Helper()
	if err == nil {
		b.t.Fatal("bind succeeded, want refusal")
	}
	if got := contract.CodeOf(err); got != want {
		b.t.Fatalf("code %s (%v), want %s", got, err, want)
	}
	if a := b.agent(); a.NodeID != "" {
		b.t.Fatalf("a refused bind wrote node_id=%q", a.NodeID)
	}
	if r := b.request(); r.BoundAt != nil {
		b.t.Fatal("a refused bind set bound_at")
	}
	if allow, deny := b.bindEvents(); allow != 0 || len(deny) == 0 || deny[len(deny)-1] != "deny:"+string(want) {
		b.t.Fatalf("audit: allow=%d deny=%v, want a deny with code %s", allow, deny, want)
	}
}

// M8: the first signed session from a new tagged node binds the agent, once.
func TestBindFirstSession(t *testing.T) {
	eachBindStore(t, func(t *testing.T, b *bindEnv) {
		b.node("100.64.0.80", "nNew")
		sess, err := b.session("100.64.0.80")
		if err != nil || sess.Token == "" {
			t.Fatalf("bind: %v", err)
		}
		a := b.agent()
		if a.NodeID != "nNew" || a.NodeName != "host-nNew" {
			t.Fatalf("agent not bound: %+v", a)
		}
		if r := b.request(); r.BoundAt == nil || !r.BoundAt.Equal(b.clock.Now()) {
			t.Fatalf("bound_at: %v", r.BoundAt)
		}
		if allow, deny := b.bindEvents(); allow != 1 || len(deny) != 0 {
			t.Fatalf("audit allow=%d deny=%v", allow, deny)
		}
		// Later sessions work from the same node only.
		if _, err := b.session("100.64.0.80"); err != nil {
			t.Fatalf("second session from the bound node: %v", err)
		}
		b.node("100.64.0.81", "nOther")
		_, err = b.session("100.64.0.81")
		if contract.CodeOf(err) != contract.CodeNotGranted {
			t.Fatalf("a different node after the bind: %v", err)
		}
		if b.agent().NodeID != "nNew" {
			t.Fatal("bound node changed")
		}
	})
}

func eachBindStore(t *testing.T, fn func(t *testing.T, b *bindEnv)) {
	for _, real := range []bool{false, true} {
		name := "fake"
		if real {
			name = "sqlite"
		}
		t.Run(name, func(t *testing.T) { fn(t, newBindEnv(t, real)) })
	}
}

// T10: every bind condition refuses on its own, leaves the agent unbound and is audited as a deny.
func TestBindRefusals(t *testing.T) {
	type tc struct {
		name string
		prep func(b *bindEnv) (addr string) // returns the address the attempt comes from
		want contract.ErrorCode
	}
	ctx := context.Background()
	cases := []tc{
		{"node that already has a legacy agent", func(b *bindEnv) string {
			b.node("100.64.0.90", "nHas")
			if err := b.st.CreateAgent(ctx, contract.Agent{ID: "agt_other", Profile: "builder", Name: "o", NodeID: "nHas", Fingerprint: "SHA256:other",
				PubKeyEd25519: []byte{1}, Status: contract.AgentActive, Origin: contract.AgentOriginLegacy, CreatedAt: b.clock.Now()}); err != nil {
				t.Fatal(err)
			}
			return "100.64.0.90"
		}, contract.CodeNotGranted},
		{"node that already has an enrollment agent", func(b *bindEnv) string {
			b.node("100.64.0.90", "nHas")
			if err := b.st.CreateAgent(ctx, contract.Agent{ID: "agt_other", Profile: "builder", Name: "o", NodeID: "nHas", Fingerprint: "SHA256:other",
				PubKeyEd25519: []byte{1}, Status: contract.AgentRevoked, Origin: contract.AgentOriginEnrollment, CreatedAt: b.clock.Now()}); err != nil {
				t.Fatal(err)
			}
			return "100.64.0.90"
		}, contract.CodeNotGranted},
		{"node with a pending enrollment request", func(b *bindEnv) string {
			b.node("100.64.0.90", "nPend")
			now := b.clock.Now()
			if err := b.st.CreateEnrollment(ctx, contract.EnrollmentRecord{ID: "enr_p", Status: contract.EnrollPending, Requester: contract.EnrollmentRequester{NodeID: "nPend"},
				Name: "p", PublicKey: []byte{2}, Fingerprint: "SHA256:p", SigHash: "p", CreatedAt: now, ExpiresAt: now.Add(time.Hour), UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
			return "100.64.0.90"
		}, contract.CodeNotGranted},
		{"the requester node", func(b *bindEnv) string {
			b.node("100.64.0.90", "nReq")
			return "100.64.0.90"
		}, contract.CodeNotGranted},
		{"before the join key was claimed", func(b *bindEnv) string {
			r := b.request()
			r.JoinClaimedAt = nil
			if err := b.st.UpdateEnrollment(ctx, r, r.Status); err != nil {
				t.Fatal(err)
			}
			b.node("100.64.0.90", "nNew")
			return "100.64.0.90"
		}, contract.CodeNotGranted},
		{"after bind_until", func(b *bindEnv) string {
			b.node("100.64.0.90", "nNew")
			b.clock.Advance(contract.EnrollBindWindow + time.Second)
			return "100.64.0.90"
		}, contract.CodeNotEnrolled},
		{"exactly at bind_until", func(b *bindEnv) string {
			b.node("100.64.0.90", "nNew")
			b.clock.Advance(contract.EnrollBindWindow)
			return "100.64.0.90"
		}, contract.CodeNotEnrolled},
		{"caller without the enrollment tag", func(b *bindEnv) string {
			b.id.Set(netip.MustParseAddr("100.64.0.90"), contract.Caller{NodeID: "nNew", Tags: []string{"tag:other"}, Caps: enrollGrantCaps()})
			return "100.64.0.90"
		}, contract.CodeNotGranted},
		{"caller without the enroll grant", func(b *bindEnv) string {
			b.id.Set(netip.MustParseAddr("100.64.0.90"), contract.Caller{NodeID: "nNew", Tags: []string{enrollTag}, Caps: grant("builder")})
			return "100.64.0.90"
		}, contract.CodeNotGranted},
		{"untagged caller", func(b *bindEnv) string {
			b.id.Set(netip.MustParseAddr("100.64.0.90"), contract.Caller{NodeID: "nNew", Login: "me@example.com", Caps: enrollGrantCaps()})
			return "100.64.0.90"
		}, contract.CodeNotAgentNode},
		{"revoked agent", func(b *bindEnv) string {
			b.node("100.64.0.90", "nNew")
			if err := b.st.UpdateAgentStatus(ctx, "agt_b", contract.AgentRevoked, "op_1"); err != nil {
				t.Fatal(err)
			}
			return "100.64.0.90"
		}, contract.CodeNotGranted},
		{"signature by another key", func(b *bindEnv) string {
			b.node("100.64.0.90", "nNew")
			_, other, _ := ed25519.GenerateKey(rand.Reader)
			b.priv = other
			return "100.64.0.90"
		}, contract.CodeBadSignature},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			eachBindStore(t, func(t *testing.T, b *bindEnv) {
				addr := c.prep(b)
				_, err := b.session(addr)
				b.wantUnbound(err, c.want)
			})
		})
	}
}

// T6: many nodes holding the same key bind at the same time; exactly one wins, the rest get not_granted.
func TestBindConcurrentExactlyOneWins(t *testing.T) {
	eachBindStore(t, func(t *testing.T, b *bindEnv) {
		const n = 12
		for i := 0; i < n; i++ {
			b.node("100.64.1."+strconv.Itoa(i+1), "nC"+strconv.Itoa(i))
		}
		var wg sync.WaitGroup
		var ok atomic.Int32
		var denied atomic.Int32
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, err := b.session("100.64.1." + strconv.Itoa(i+1))
				switch {
				case err == nil:
					ok.Add(1)
				case contract.CodeOf(err) == contract.CodeNotGranted:
					denied.Add(1)
				default:
					t.Errorf("unexpected error: %v", err)
				}
			}()
		}
		close(start)
		wg.Wait()
		if ok.Load() != 1 || denied.Load() != n-1 {
			t.Fatalf("winners=%d denied=%d, want 1 and %d", ok.Load(), denied.Load(), n-1)
		}
		a := b.agent()
		if a.NodeID == "" {
			t.Fatal("nobody is bound")
		}
		if allow, _ := b.bindEvents(); allow != 1 {
			t.Fatalf("agent.bind allow events: %d", allow)
		}
	})
}

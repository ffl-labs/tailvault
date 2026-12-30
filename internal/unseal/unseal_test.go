// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package unseal

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

var nolog = slog.New(slog.NewTextHandler(io.Discard, nil))

// keydRig is a real keyd Server behind httptest, reached by the real Client.
type keydRig struct {
	hs    *httptest.Server
	srv   *keyd.Server
	clock *fakes.Clock
	id    *fakes.IdentityResolver
}

func newKeyd(t *testing.T) *keydRig {
	t.Helper()
	kek := make([]byte, keyd.KEKSize)
	rand.Read(kek)
	id := fakes.NewIdentityResolver()
	id.Set(netip.MustParseAddr("127.0.0.1"), contract.Caller{
		Kind: contract.CallerServer, NodeID: "n1", Tags: []string{contract.TagServer},
		Caps: map[string][]json.RawMessage{contract.CapKeyd: {json.RawMessage(`{"unwrap":true}`)}},
	})
	clock := fakes.NewClock(time.Time{})
	srv, err := keyd.New(keyd.Config{KEK: kek, Identity: id, Clock: clock, Log: nolog})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv)
	t.Cleanup(hs.Close)
	return &keydRig{hs, srv, clock, id}
}

func newManager(ks contract.KeyService, store SystemStore, ring *crypto.Keyring) *Manager {
	return New(Config{KeyService: ks, Store: store, Keyring: ring, Log: nolog, Version: "test"})
}

// bootedVault returns a store that Initialize has populated, plus the kit.
func bootedVault(t *testing.T, k *keydRig) (*fakes.Store, *crypto.RecoveryKit) {
	t.Helper()
	store := fakes.NewStore()
	m := newManager(keyd.NewClient(k.hs.URL, nil), store, crypto.NewKeyring())
	kit, err := m.Initialize(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return store, kit
}

// Acceptance: server boots sealed -> unsealed.
func TestBootsSealedThenUnseals(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)

	ring := crypto.NewKeyring() // a fresh process: sealed
	m := newManager(keyd.NewClient(k.hs.URL, nil), store, ring)
	if !m.Sealed() || !ring.Sealed() || m.Status().SealReason == "" {
		t.Fatalf("must boot sealed: %+v", m.Status())
	}
	if _, err := ring.Seal([]byte("a"), []byte("x")); contract.CodeOf(err) != contract.CodeSealed {
		t.Fatalf("sealed keyring sealed op: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	deadline := time.After(3 * time.Second)
	for m.Sealed() {
		select {
		case <-deadline:
			t.Fatal("never unsealed")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	<-done
	st := m.Status()
	if st.Sealed || ring.Sealed() || !st.KeydHealthy || st.SealReason != "" || st.Version != "test" {
		t.Fatalf("%+v", st)
	}
	env, err := ring.Seal([]byte("aad"), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := ring.Open([]byte("aad"), env); err != nil || string(pt) != "secret" {
		t.Fatalf("%q %v", pt, err)
	}
}

// The unsealed MK must be the one Initialize created: data sealed before the
// restart opens after it.
func TestRestartRecoversSameMasterKey(t *testing.T) {
	k := newKeyd(t)
	store := fakes.NewStore()
	ring1 := crypto.NewKeyring()
	m1 := newManager(keyd.NewClient(k.hs.URL, nil), store, ring1)
	if _, err := m1.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	env, _ := ring1.Seal([]byte("aad"), []byte("persisted"))

	ring2 := crypto.NewKeyring()
	m2 := newManager(keyd.NewClient(k.hs.URL, nil), store, ring2)
	if err := m2.TryKeyd(context.Background()); err != nil {
		t.Fatal(err)
	}
	if pt, err := ring2.Open([]byte("aad"), env); err != nil || string(pt) != "persisted" {
		t.Fatalf("%q %v", pt, err)
	}
	if _, err := m2.Initialize(context.Background()); err == nil {
		t.Fatal("re-initialize allowed")
	}
}

func routeMux(m *Manager) http.Handler {
	mux := http.NewServeMux()
	m.Register(mux)
	ok := func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("handler ran")) }
	for _, p := range []string{"/v1/whoami", "/v1/secrets", "/v1/policy", "/b/github/repos", "/mcp", "/llms.txt", "/openapi.json", "/v1/leases", "/v1/audit", "/v1/auth/session"} {
		mux.HandleFunc(p, ok)
	}
	mux.HandleFunc("/ui/", ok)
	return m.Gate(mux)
}

// Acceptance: keyd down -> `sealed` problem on all routes.
func TestKeydDownSealedProblemOnAllRoutes(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)
	k.hs.Close() // keyd is down

	m := newManager(keyd.NewClient(k.hs.URL, nil), store, crypto.NewKeyring())
	err := m.TryKeyd(context.Background())
	if contract.CodeOf(err) != contract.CodeSealed || !m.Sealed() {
		t.Fatalf("err=%v sealed=%v", err, m.Sealed())
	}
	h := routeMux(m)
	for _, route := range []struct{ method, path string }{
		{"GET", "/v1/whoami"}, {"POST", "/v1/secrets"}, {"GET", "/v1/policy"}, {"GET", "/b/github/repos"},
		{"POST", "/mcp"}, {"GET", "/llms.txt"}, {"GET", "/openapi.json"}, {"GET", "/v1/leases"},
		{"GET", "/v1/audit"}, {"POST", "/v1/auth/session"}, {"GET", "/v1/not-a-route"}, {"DELETE", "/v1/secrets/x"},
		{"GET", "/"}, {"GET", "/v1/system/status/../secrets"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(route.method, route.path, nil))
		var p contract.Problem
		if rec.Code != http.StatusServiceUnavailable || json.Unmarshal(rec.Body.Bytes(), &p) != nil || p.Code != contract.CodeSealed {
			t.Errorf("%s %s -> %d %s", route.method, route.path, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), "handler ran") {
			t.Errorf("%s %s reached the handler while sealed", route.method, route.path)
		}
	}
	// Status and UI stay up and report why.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", PathStatus, nil))
	var st contract.SystemStatus
	json.Unmarshal(rec.Body.Bytes(), &st)
	if rec.Code != 200 || !st.Sealed || st.KeydHealthy || st.SealReason != ReasonKeydUnreachable {
		t.Fatalf("%d %+v", rec.Code, st)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/ui/index.html", nil))
	if rec.Code != 200 {
		t.Fatalf("ui blocked while sealed: %d", rec.Code)
	}
}

func TestGateOpensWhenUnsealed(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)
	m := newManager(keyd.NewClient(k.hs.URL, nil), store, crypto.NewKeyring())
	h := routeMux(m)
	if err := m.TryKeyd(context.Background()); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/whoami", nil))
	if rec.Code != 200 || rec.Body.String() != "handler ran" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestRunRetriesUntilKeydReturns(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)
	rt := &flipTransport{down: true, next: http.DefaultTransport}
	m := newManager(keyd.NewClient(k.hs.URL, &http.Client{Transport: rt, Timeout: time.Second}), store, crypto.NewKeyring())
	m.minWait = 20 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go m.Run(ctx)
	time.Sleep(150 * time.Millisecond)
	if !m.Sealed() {
		t.Fatal("unsealed while keyd down")
	}
	rt.set(false)
	for end := time.Now().Add(3 * time.Second); m.Sealed(); {
		if time.Now().After(end) {
			t.Fatal("did not unseal after keyd returned")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// keyd's 429 must leave the vault sealed with a distinguishable reason.
func TestKeydRateLimitedStaysSealed(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)
	cl := keyd.NewClient(k.hs.URL, nil)
	wrapped, _ := store.GetSystem(context.Background(), SysMKWrappedKeyd)
	for i := 0; i < 10; i++ {
		cl.Unwrap(context.Background(), wrapped)
	}
	m := newManager(cl, store, crypto.NewKeyring())
	err := m.TryKeyd(context.Background())
	if contract.CodeOf(err) != contract.CodeRateLimited || !m.Sealed() {
		t.Fatalf("err=%v", err)
	}
	if r := m.Status().SealReason; !strings.Contains(r, "rate_limited") {
		t.Fatalf("reason %q", r)
	}
}

func TestUninitializedStaysSealed(t *testing.T) {
	k := newKeyd(t)
	m := newManager(keyd.NewClient(k.hs.URL, nil), fakes.NewStore(), crypto.NewKeyring())
	if err := m.TryKeyd(context.Background()); contract.CodeOf(err) != contract.CodeSealed {
		t.Fatal(err)
	}
	if m.Status().SealReason != ReasonNotInitialized {
		t.Fatal(m.Status())
	}
}

// Break-glass: keyd destroyed, recovery kit pasted into the HTTP route.
func TestBreakGlassRecoveryUnseal(t *testing.T) {
	k := newKeyd(t)
	store, kit := bootedVault(t, k)
	k.hs.Close()

	ring := crypto.NewKeyring()
	m := newManager(keyd.NewClient(k.hs.URL, nil), store, ring)
	m.TryKeyd(context.Background())
	h := routeMux(m)

	post := func(kitText string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(UnsealRequest{RecoveryKit: kitText})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", PathUnseal, bytes.NewReader(body)))
		return rec
	}
	other, _ := crypto.GenerateRecoveryKit()
	rec := post(other.Text())
	if rec.Code != http.StatusBadRequest || !m.Sealed() {
		t.Fatalf("wrong kit: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), other.Identity) {
		t.Fatal("response echoes the kit")
	}
	rec = post("not a kit")
	if rec.Code != http.StatusBadRequest || !m.Sealed() {
		t.Fatalf("garbage: %d", rec.Code)
	}
	rec = post(kit.Text())
	if rec.Code != 200 || m.Sealed() || ring.Sealed() {
		t.Fatalf("right kit: %d %s", rec.Code, rec.Body)
	}
	// Bare identity also works, but only while sealed.
	m.Seal()
	if !ring.Sealed() || !m.Sealed() {
		t.Fatal("Seal did not lock")
	}
	if err := m.UnsealWithRecovery(context.Background(), kit.Identity); err != nil || m.Sealed() {
		t.Fatalf("bare identity: %v", err)
	}
	if err := m.UnsealWithRecovery(context.Background(), kit.Identity); err == nil {
		t.Fatal("unseal while unsealed accepted")
	}
}

func TestBreakGlassRateLimited(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)
	m := newManager(keyd.NewClient(k.hs.URL, nil), store, crypto.NewKeyring())
	h := routeMux(m)
	bad, _ := crypto.GenerateRecoveryKit()
	body, _ := json.Marshal(UnsealRequest{RecoveryKit: bad.Identity})
	var last int
	for i := 0; i < breakGlassMax+1; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", PathUnseal, bytes.NewReader(body)))
		last = rec.Code
		if i < breakGlassMax && last != 400 {
			t.Fatalf("attempt %d: %d", i, last)
		}
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("6th attempt: %d", last)
	}
}

func TestBreakGlassLimitIsPerPeer(t *testing.T) {
	k := newKeyd(t)
	store, kit := bootedVault(t, k)
	k.hs.Close()
	m := newManager(keyd.NewClient(k.hs.URL, nil), store, crypto.NewKeyring())
	m.TryKeyd(context.Background())
	h := routeMux(m)
	send := func(remote, kitText string) int {
		body, _ := json.Marshal(UnsealRequest{RecoveryKit: kitText})
		req := httptest.NewRequest("POST", PathUnseal, bytes.NewReader(body))
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < breakGlassMax+3; i++ {
		send("100.64.0.66:4000", "junk")
	}
	if c := send("100.64.0.66:4001", "junk"); c != http.StatusTooManyRequests {
		t.Fatalf("attacker not limited: %d", c)
	}
	if c := send("100.64.0.1:5000", kit.Text()); c != 200 || m.Sealed() {
		t.Fatalf("operator locked out by another peer: %d sealed=%v", c, m.Sealed())
	}
}

func TestIsExempt(t *testing.T) {
	for p, want := range map[string]bool{
		"/v1/system/status": true, "/v1/system/unseal": true, "/ui/": true, "/ui/app.js": true,
		"/ui": false, "/ui/../v1/secrets": false, "/v1/system/status/../secrets": false, "//v1/system/status": false, "/v1/system/statusx": false, "/v1/system/status/x": false, "/v1/system/unseal/x": false, "/v1/system": false, "/v1/secrets": false, "/": false,
	} {
		if got := isExempt(p, DefaultExemptPrefixes); got != want {
			t.Errorf("%s = %v, want %v", p, got, want)
		}
	}
}

type flipTransport struct {
	mu   sync.Mutex
	down bool
	next http.RoundTripper
}

func (f *flipTransport) set(v bool) { f.mu.Lock(); f.down = v; f.mu.Unlock() }

func (f *flipTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	d := f.down
	f.mu.Unlock()
	if d {
		return nil, io.ErrUnexpectedEOF
	}
	return f.next.RoundTrip(r)
}

type recAudit struct {
	mu  sync.Mutex
	evs []contract.Event
	err error
}

func (a *recAudit) Append(_ context.Context, e contract.Event) (int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return 0, a.err
	}
	a.evs = append(a.evs, e)
	return int64(len(a.evs)), nil
}

// AUTH-9: break-glass unseal leaves exactly one system.unseal audit row with
// method and peer; rejected attempts leave none but are counted in status.
func TestBreakGlassUnsealIsAudited(t *testing.T) {
	k := newKeyd(t)
	store, kit := bootedVault(t, k)
	k.hs.Close()
	aud := &recAudit{}
	m := New(Config{KeyService: keyd.NewClient(k.hs.URL, nil), Store: store, Keyring: crypto.NewKeyring(), Log: nolog, Version: "test", Audit: aud})
	m.TryKeyd(context.Background())
	h := routeMux(m)
	post := func(kitText string) int {
		body, _ := json.Marshal(UnsealRequest{RecoveryKit: kitText})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", PathUnseal, bytes.NewReader(body))
		req.RemoteAddr = "100.64.0.9:4242"
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	other, _ := crypto.GenerateRecoveryKit()
	if c := post(other.Text()); c != http.StatusBadRequest {
		t.Fatalf("wrong kit: %d", c)
	}
	if c := post("garbage"); c != http.StatusBadRequest {
		t.Fatalf("garbage: %d", c)
	}
	if len(aud.evs) != 0 {
		t.Fatalf("rejected attempts must not write unseal rows: %+v", aud.evs)
	}
	if n := m.Status().BreakGlassRejected; n != 2 {
		t.Fatalf("rejected counter = %d, want 2", n)
	}
	if c := post(kit.Text()); c != 200 {
		t.Fatalf("right kit: %d", c)
	}
	if len(aud.evs) != 1 {
		t.Fatalf("want exactly one audit row, got %+v", aud.evs)
	}
	e := aud.evs[0]
	if e.Action != "system.unseal" || e.Meta["method"] != "recovery_kit" || e.Meta["peer"] != "100.64.0.9:4242" || e.ActorType != contract.ActorSystem {
		t.Fatalf("event = %+v", e)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", PathStatus, nil))
	if !strings.Contains(rec.Body.String(), `"breakglass_rejected":2`) {
		t.Fatalf("status body: %s", rec.Body)
	}
}

// The keyd path is audited too, and an audit failure is logged at error level
// without re-sealing the vault.
func TestKeydUnsealAuditedAndAppendFailureLogged(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)
	aud := &recAudit{}
	m := New(Config{KeyService: keyd.NewClient(k.hs.URL, nil), Store: store, Keyring: crypto.NewKeyring(), Log: nolog, Audit: aud})
	if err := m.TryKeyd(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(aud.evs) != 1 || aud.evs[0].Action != "system.unseal" || aud.evs[0].Meta["method"] != "keyd" {
		t.Fatalf("events = %+v", aud.evs)
	}

	var logs bytes.Buffer
	bad := &recAudit{err: io.ErrClosedPipe}
	m2 := New(Config{KeyService: keyd.NewClient(k.hs.URL, nil), Store: store, Keyring: crypto.NewKeyring(),
		Log: slog.New(slog.NewJSONHandler(&logs, nil)), Audit: bad})
	if err := m2.TryKeyd(context.Background()); err != nil || m2.Sealed() {
		t.Fatalf("audit failure must not block unseal: %v", err)
	}
	if !strings.Contains(logs.String(), `"level":"ERROR"`) || !strings.Contains(logs.String(), "system.unseal") {
		t.Fatalf("append failure not logged at error: %s", logs.String())
	}
}

// SEC-7: VerifyRecoveryKit proves a kit against the vault MK without changing
// seal state, and only while unsealed.
func TestVerifyRecoveryKit(t *testing.T) {
	k := newKeyd(t)
	store, kit := bootedVault(t, k)
	ring := crypto.NewKeyring()
	m := newManager(keyd.NewClient(k.hs.URL, nil), store, ring)
	ctx := context.Background()

	if p := contract.AsProblem(m.VerifyRecoveryKit(ctx, kit.Text())); p.Code != contract.CodeSealed {
		t.Fatalf("sealed vault must not answer: %v", p)
	}
	if err := m.TryKeyd(ctx); err != nil || m.Sealed() {
		t.Fatalf("unseal: %v", err)
	}
	if err := m.VerifyRecoveryKit(ctx, kit.Text()); err != nil {
		t.Fatalf("right kit: %v", err)
	}
	if err := m.VerifyRecoveryKit(ctx, kit.Identity); err != nil {
		t.Fatalf("bare identity: %v", err)
	}
	other, _ := crypto.GenerateRecoveryKit()
	for _, bad := range []string{other.Text(), "not a kit", ""} {
		err := m.VerifyRecoveryKit(ctx, bad)
		if contract.AsProblem(err).Code != contract.CodeInvalidRequest {
			t.Fatalf("bad kit %q: %v", bad, err)
		}
		if err != nil && strings.Contains(err.Error(), other.Identity) {
			t.Fatal("error echoes the kit")
		}
	}
	if m.Sealed() {
		t.Fatal("VerifyRecoveryKit changed the seal state")
	}
}

// The vault's status reports keyd's seal type and mode once keyd has been
// reached, so the UI can show the evaluation / software-seal downgrade.
func TestStatusCarriesKeydSealAndMode(t *testing.T) {
	for _, eval := range []bool{false, true} {
		kek := make([]byte, keyd.KEKSize)
		rand.Read(kek)
		id := fakes.NewIdentityResolver()
		id.Set(netip.MustParseAddr("127.0.0.1"), contract.Caller{
			Kind: contract.CallerServer, NodeID: "n1", Tags: []string{contract.TagServer},
			Caps: map[string][]json.RawMessage{contract.CapKeyd: {json.RawMessage(`{"unwrap":true}`)}},
		})
		srv, err := keyd.New(keyd.Config{KEK: kek, Identity: id, Log: nolog, Backend: "age-file", Eval: eval})
		if err != nil {
			t.Fatal(err)
		}
		hs := httptest.NewServer(srv)
		defer hs.Close()
		store := fakes.NewStore()
		if _, err := newManager(keyd.NewClient(hs.URL, nil), store, crypto.NewKeyring()).Initialize(context.Background()); err != nil {
			t.Fatal(err)
		}
		m := newManager(keyd.NewClient(hs.URL, nil), store, crypto.NewKeyring()) // fresh boot
		if st := m.Status(); st.KeydSeal != "" || st.KeydMode != "" {
			t.Fatalf("before contact: %+v", st)
		}
		if err := m.TryKeyd(context.Background()); err != nil {
			t.Fatal(err)
		}
		want := "production"
		if eval {
			want = "evaluation"
		}
		st := m.Status()
		if st.KeydSeal != "software" || st.KeydMode != want {
			t.Fatalf("eval=%v: %+v", eval, st)
		}
		b, _ := json.Marshal(st)
		if !strings.Contains(string(b), `"keyd_mode":"`+want+`"`) {
			t.Fatalf("json: %s", b)
		}
	}
}

// keyd binds the wrapped key to the wrapping node. A vault that rejoined as a
// different node is refused with invalid_request; the sealed reason must say
// the node may have changed and name the re-wrap route.
func TestSealedReasonNamesNodeChange(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)
	k.id.Set(netip.MustParseAddr("127.0.0.1"), contract.Caller{
		Kind: contract.CallerServer, NodeID: "n2", Tags: []string{contract.TagServer},
		Caps: map[string][]json.RawMessage{contract.CapKeyd: {json.RawMessage(`{"unwrap":true}`)}},
	})
	m := newManager(keyd.NewClient(k.hs.URL, nil), store, crypto.NewKeyring())
	if err := m.TryKeyd(context.Background()); err == nil {
		t.Fatal("different node must not unwrap")
	}
	r := m.Status().SealReason
	for _, want := range []string{"keyd refused unwrap: invalid_request", "different node", "/v1/system/keyd-rewrap"} {
		if !strings.Contains(r, want) {
			t.Fatalf("reason %q lacks %q", r, want)
		}
	}
	// Other refusals keep the short reason.
	m2 := newManager(&refusing{code: contract.CodeRateLimited}, store, crypto.NewKeyring())
	_ = m2.TryKeyd(context.Background())
	if r := m2.Status().SealReason; strings.Contains(r, "different node") {
		t.Fatalf("hint on unrelated refusal: %q", r)
	}
}

type refusing struct {
	contract.KeyService
	code contract.ErrorCode
}

func (r *refusing) Unwrap(context.Context, []byte) ([]byte, error) {
	return nil, contract.NewProblem(r.code, "x")
}

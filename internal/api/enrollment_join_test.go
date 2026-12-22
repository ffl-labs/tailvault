// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
)

// Obviously fake values. The canaries are what the output-channel tests hunt for.
const (
	tsClientID     = "k-client-canary-id"
	tsClientSecret = "tskey-client-CANARYSECRET-0123456789"
	tsAPIToken     = "tskey-api-CANARYTOKEN-0123456789"
	tsKeyPrefix    = "tskey-auth-CANARYKEY-"
)

// fakeTS is a fake Tailscale API: oauth/token, tailnet/-/keys (create, delete).
type fakeTS struct {
	srv *httptest.Server

	mu        sync.Mutex
	scope     string   // scopes reported for an un-narrowed token
	tagsOut   []string // when set, the key comes back with these tags instead of the requested ones
	keysCode  int      // when set, key creation answers this status
	tokenReqs []url.Values
	keyReqs   []map[string]any
	keys      map[string]*fakeKey
	next      int
}

type fakeKey struct {
	ID, Secret string
	Deleted    bool
}

func newFakeTS(t *testing.T) *fakeTS {
	t.Helper()
	f := &fakeTS{scope: "auth_keys", keys: map[string]*fakeKey{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v2/oauth/token", f.token)
	mux.HandleFunc("POST /api/v2/tailnet/-/keys", f.createKey)
	mux.HandleFunc("DELETE /api/v2/tailnet/-/keys/{id}", f.deleteKey)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeTS) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		http.Error(w, "bad", 400)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenReqs = append(f.tokenReqs, r.PostForm)
	if r.PostForm.Get("client_id") != tsClientID || r.PostForm.Get("client_secret") != tsClientSecret || r.PostForm.Get("grant_type") != "client_credentials" {
		http.Error(w, "invalid_client "+r.PostForm.Get("client_secret"), http.StatusUnauthorized) // echoes the secret on purpose: the vault must not relay it
		return
	}
	scope := f.scope
	if s := r.PostForm.Get("scope"); s != "" {
		scope = s
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tsAPIToken, "token_type": "Bearer", "expires_in": 3600, "scope": scope})
}

func (f *fakeTS) createKey(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+tsAPIToken {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad", 400)
		return
	}
	f.keyReqs = append(f.keyReqs, body)
	if f.keysCode != 0 {
		http.Error(w, "boom "+tsKeyPrefix, f.keysCode)
		return
	}
	f.next++
	k := &fakeKey{ID: fmt.Sprintf("kid%03d", f.next), Secret: fmt.Sprintf("%s%03d", tsKeyPrefix, f.next)}
	f.keys[k.ID] = k
	caps := body["capabilities"].(map[string]any)["devices"].(map[string]any)["create"].(map[string]any)
	if f.tagsOut != nil {
		caps["tags"] = f.tagsOut
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"id": k.ID, "key": k.Secret, "capabilities": map[string]any{"devices": map[string]any{"create": caps}}})
}

func (f *fakeTS) deleteKey(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if k, ok := f.keys[r.PathValue("id")]; ok && r.Header.Get("Authorization") == "Bearer "+tsAPIToken {
		k.Deleted = true
		return
	}
	http.Error(w, "not found", 404)
}

func (f *fakeTS) minted() []*fakeKey {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*fakeKey
	for i := 1; i <= f.next; i++ {
		out = append(out, f.keys[fmt.Sprintf("kid%03d", i)])
	}
	return out
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// tsEnv is the API env with a real TailscaleBroker pointed at the fake.
type tsEnv struct {
	*env
	ts     *fakeTS
	broker *enrollment.TailscaleBroker
	logs   *syncBuf

	mu     sync.Mutex
	notes  []string // every notification, flattened
	output []string // every HTTP response (status, headers, body)
}

func newTSEnv(t *testing.T, extra ...func(*api.Config)) *tsEnv {
	t.Helper()
	te := &tsEnv{ts: newFakeTS(t), logs: &syncBuf{}}
	log := slog.New(slog.NewTextHandler(te.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	te.env = newEnv(t, append([]func(*api.Config){func(c *api.Config) {
		b, err := enrollment.NewTailscaleBroker(enrollment.TailscaleBrokerConfig{
			Store: c.Store, Keyring: c.Keyring, Audit: c.Audit, Clock: c.Clock, Log: log,
			Do: te.ts.srv.Client().Do, BaseURL: te.ts.srv.URL, Tag: func() string { return contract.DefaultTagEnroll },
			Notify: func(event, nodeID, summary, detail string) {
				te.mu.Lock()
				te.notes = append(te.notes, strings.Join([]string{event, nodeID, summary, detail}, "|"))
				te.mu.Unlock()
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		te.broker = b
		c.Enroll.Join, c.Enroll.JoinAdmin = b, b
		c.Log = log
	}}, extra...)...)
	te.seed()
	return te
}

func joinEnv(t *testing.T) *env { return newTSEnv(t).env }

// call is e.do that also keeps everything the vault sent back.
func (te *tsEnv) call(method, target string, body io.Reader, opts ...reqOpt) *httptest.ResponseRecorder {
	te.t.Helper()
	rec := te.do(method, target, body, opts...)
	te.mu.Lock()
	te.output = append(te.output, fmt.Sprintf("%d %v %s", rec.Code, rec.Header(), rec.Body.String()))
	te.mu.Unlock()
	return rec
}

func (te *tsEnv) configure(who string) *httptest.ResponseRecorder {
	return te.call("PUT", "/v1/enrollment-join-credential",
		jsonBody(api.JoinCredentialBody{ClientID: tsClientID, ClientSecret: tsClientSecret}), asOp(who))
}

func (te *tsEnv) status() enrollment.JoinCredentialStatus {
	te.t.Helper()
	rec := te.call("GET", "/v1/enrollment-join-credential", nil, asOp("op-stale"))
	if rec.Code != 200 {
		te.t.Fatalf("status: %d %s", rec.Code, rec.Body)
	}
	return decode[enrollment.JoinCredentialStatus](te.t, rec)
}

func (te *tsEnv) auditEvents(action string) []contract.Event {
	te.t.Helper()
	evs, err := te.st.ListAuditEvents(context.Background(), contract.AuditFilter{Action: action})
	if err != nil {
		te.t.Fatal(err)
	}
	return evs
}

// pathB files a path-B request from the operator's own untagged device, with a real age
// recipient, approves it, and returns the request id, the enroller and the identity.
func (te *tsEnv) pathB(name string) (string, *enroller, *age.X25519Identity) {
	te.t.Helper()
	//lint:ignore SA1019 test recipient: the CLI sends an age X25519 join.recipient
	id, err := age.GenerateX25519Identity()
	if err != nil {
		te.t.Fatal(err)
	}
	a := newEnroller(nodeUserDev)
	req := a.request(name, acc("same_as", "builder"), time.Now())
	req.Join = &contract.EnrollJoin{Recipient: id.Recipient().String()}
	req.Signature = signEnrollRequest(a, req)
	rec := te.call("POST", "/v1/enrollments", jsonBody(req), from(nodeUserDev))
	if rec.Code != 201 {
		te.t.Fatalf("file: %d %s", rec.Code, rec.Body)
	}
	en := decode[contract.Enrollment](te.t, rec)
	if !en.JoinRequired || !en.JoinAvailable {
		te.t.Fatalf("path B not available: %+v", en)
	}
	return en.ID, a, id
}

func (te *tsEnv) approve(id string) {
	te.t.Helper()
	p := te.previewEnrollment(id, "")
	if rec := te.call("POST", "/v1/enrollments/"+id+"/approve", jsonBody(approvalBody(p)), asOp("op-fresh")); rec.Code != 200 {
		te.t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
}

func (te *tsEnv) claim(a *enroller, id string) *httptest.ResponseRecorder {
	path := "/v1/enrollments/" + id + "/join"
	return te.call("POST", path, nil, from(a.addr), withHeader(contract.HeaderEnrollProof, a.proofHeader(id, "POST", path, time.Now())))
}

func signEnrollRequest(a *enroller, r contract.EnrollmentRequest) []byte {
	return ed25519.Sign(a.priv, contract.EnrollRequestSigningString(enrollAuthority, r))
}

func openSealed(t *testing.T, id *age.X25519Identity, sealed string) string {
	t.Helper()
	r, err := age.Decrypt(armor.NewReader(strings.NewReader(sealed)), id)
	if err != nil {
		t.Fatalf("sealed key does not open with the request's identity: %v", err)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ---- configure: scope validation, step-up, sealed storage ----

func TestJoinCredentialConfigureValidatesScope(t *testing.T) {
	for _, tc := range []struct {
		name, scope string
		ok          bool
	}{
		{"auth_keys only", "auth_keys", true},
		{"auth_keys and read", "auth_keys auth_keys:read", true},
		{"all", "all", false},
		{"devices too", "auth_keys devices:core", false},
		{"policy file", "policy_file", false},
		{"read alone", "auth_keys:read", false},
		{"no scopes reported fails closed", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			te := newTSEnv(t)
			te.ts.scope = tc.scope
			rec := te.configure("op-fresh")
			if tc.ok {
				if rec.Code != 200 || !te.status().Configured {
					t.Fatalf("%d %s", rec.Code, rec.Body)
				}
				return
			}
			wantCode(t, rec, contract.CodeInvalidRequest)
			if te.status().Configured || te.broker.Available() {
				t.Fatal("a refused client was stored")
			}
			if raw, err := te.st.GetSystem(context.Background(), enrollment.JoinCredentialRecord); err == nil && len(raw) > 0 {
				t.Fatal("a refused client left a row behind")
			}
			evs := te.auditEvents("join.configure")
			if len(evs) != 1 || evs[0].Decision != "deny" {
				t.Fatalf("want one join.configure deny, got %+v", evs)
			}
		})
	}
}

func TestJoinCredentialConfigureAsksForAnUnnarrowedToken(t *testing.T) {
	te := newTSEnv(t)
	if rec := te.configure("op-fresh"); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(te.ts.tokenReqs) != 1 || te.ts.tokenReqs[0].Get("scope") != "" || te.ts.tokenReqs[0].Get("tags") != "" {
		t.Fatalf("configure must not narrow the scope, or the scope check proves nothing: %v", te.ts.tokenReqs)
	}
}

func TestJoinCredentialRoutesNeedStepUp(t *testing.T) {
	te := newTSEnv(t)
	wantCode(t, te.configure("op-stale"), contract.CodeStepUpRequired)
	rec := te.call("PUT", "/v1/enrollment-join-credential", jsonBody(api.JoinCredentialBody{ClientID: tsClientID, ClientSecret: tsClientSecret}))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous PUT: %d", rec.Code)
	}
	if rec := te.call("DELETE", "/v1/enrollment-join-credential", nil, asOp("op-stale")); rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale DELETE: %d", rec.Code)
	}
	if rec := te.call("GET", "/v1/enrollment-join-credential", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous GET: %d", rec.Code)
	}
	if len(te.ts.tokenReqs) != 0 || te.status().Configured {
		t.Fatal("a refused call reached Tailscale or stored something")
	}
}

func TestJoinCredentialBadClientAndUnreachable(t *testing.T) {
	te := newTSEnv(t)
	rec := te.call("PUT", "/v1/enrollment-join-credential", jsonBody(api.JoinCredentialBody{ClientID: tsClientID, ClientSecret: "tskey-client-WRONGSECRET"}), asOp("op-fresh"))
	wantCode(t, rec, contract.CodeInvalidRequest)
	if strings.Contains(rec.Body.String(), "WRONGSECRET") || strings.Contains(rec.Body.String(), "invalid_client") {
		t.Fatalf("the error relays what was pasted or what Tailscale said: %s", rec.Body)
	}
	for _, body := range []api.JoinCredentialBody{{}, {ClientID: "has space", ClientSecret: "x"}, {ClientID: "a", ClientSecret: strings.Repeat("x", 600)}} {
		wantCode(t, te.call("PUT", "/v1/enrollment-join-credential", jsonBody(body), asOp("op-fresh")), contract.CodeInvalidRequest)
	}
	te.ts.srv.Close()
	wantCode(t, te.configure("op-fresh"), contract.CodeUpstreamError)
	if te.status().Configured {
		t.Fatal("stored while Tailscale was unreachable")
	}
}

func TestJoinCredentialIsASealedSettingsRowNotASecret(t *testing.T) {
	te := newTSEnv(t)
	if rec := te.configure("op-fresh"); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	raw, err := te.st.GetSystem(context.Background(), enrollment.JoinCredentialRecord)
	if err != nil || len(raw) == 0 {
		t.Fatalf("no row: %v", err)
	}
	var env contract.Envelope
	if err := json.Unmarshal(raw, &env); err != nil || len(env.Ciphertext) == 0 {
		t.Fatalf("row is not a sealed envelope: %v", err)
	}
	if bytes.Contains(raw, []byte(tsClientSecret)) || bytes.Contains(raw, []byte(tsClientID)) {
		t.Fatal("row holds the credential in the clear")
	}
	// The AAD is bound to the record name: the same envelope does not open under a secret's AAD.
	if _, err := te.ring.Open([]byte("secret/github/pat"), env); err == nil {
		t.Fatal("envelope opens under another AAD")
	}
	if secrets, err := te.st.ListSecrets(context.Background(), ""); err != nil {
		t.Fatal(err)
	} else {
		for _, s := range secrets {
			if strings.Contains(s.Path, "join") || strings.Contains(s.Path, "tailscale") {
				t.Fatalf("the credential is a secret path: %s", s.Path)
			}
		}
	}
	st := te.status()
	if !st.Configured || st.ConfiguredAt == nil {
		t.Fatalf("%+v", st)
	}
	// Rotate, then clear.
	if rec := te.configure("op-fresh"); rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	if rec := te.call("DELETE", "/v1/enrollment-join-credential", nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatalf("%d", rec.Code)
	}
	if te.status().Configured || te.broker.Available() {
		t.Fatal("still configured after remove")
	}
	var acts []string
	for _, a := range []string{"join.configure", "join.remove"} {
		for _, e := range te.auditEvents(a) {
			acts = append(acts, a+":"+e.Decision)
			if e.ActorID != "op_1" {
				t.Fatalf("audit actor: %+v", e)
			}
		}
	}
	if strings.Join(acts, ",") != "join.configure:allow,join.configure:allow,join.remove:allow" {
		t.Fatalf("audit: %v", acts)
	}
	if !strings.Contains(strings.Join(te.notes, "\n"), "join.remove") {
		t.Fatalf("removal was not announced: %v", te.notes)
	}
}

// ---- mint: the whole path-B flow ----

func TestJoinMintFlowOverHTTP(t *testing.T) {
	te := newTSEnv(t)
	// Without a credential, the agent is told so.
	{
		a := newEnroller(nodeUserDev)
		_ = a
		wantCode(t, te.call("POST", "/v1/enrollments", jsonBody(newEnroller(nodeUserDev).request("x", acc("same_as", "builder"), time.Now())), from(nodeUserDev)), contract.CodeJoinUnavailable)
	}
	if rec := te.configure("op-fresh"); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	id, a, ident := te.pathB("claude-owner-host")

	// Nothing is minted before approval.
	wantCode(t, te.claim(a, id), contract.CodeEnrollmentPending)
	if len(te.ts.minted()) != 0 {
		t.Fatal("minted before approval")
	}
	te.approve(id)
	if len(te.ts.minted()) != 0 {
		t.Fatal("approval minted a key")
	}

	rec := te.claim(a, id)
	if rec.Code != 200 {
		t.Fatalf("claim: %d %s", rec.Code, rec.Body)
	}
	join := decode[contract.EnrollmentJoin](t, rec)
	keys := te.ts.minted()
	if len(keys) != 1 {
		t.Fatalf("%d keys", len(keys))
	}
	if strings.Contains(rec.Body.String(), keys[0].Secret) || !strings.HasPrefix(join.SealedKey, "-----BEGIN AGE ENCRYPTED FILE-----") {
		t.Fatalf("the key is not sealed: %s", rec.Body)
	}
	if got := openSealed(t, ident, join.SealedKey); got != keys[0].Secret {
		t.Fatalf("sealed key opens to %q", got)
	}
	// Another recipient cannot open it.
	//lint:ignore SA1019 test recipient: the CLI sends an age X25519 join.recipient
	other, _ := age.GenerateX25519Identity()
	if _, err := age.Decrypt(armor.NewReader(strings.NewReader(join.SealedKey)), other); err == nil {
		t.Fatal("sealed to the wrong recipient")
	}
	if len(join.Tags) != 1 || join.Tags[0] != contract.DefaultTagEnroll || time.Until(join.ExpiresAt) > 16*time.Minute || time.Until(join.ExpiresAt) < 14*time.Minute {
		t.Fatalf("join: %+v", join)
	}

	// What was asked of Tailscale: a narrowed token and a single-use, short-lived, tagged key.
	ts := te.ts
	if len(ts.tokenReqs) != 2 { // configure + mint
		t.Fatalf("token requests: %v", ts.tokenReqs)
	}
	if m := ts.tokenReqs[1]; m.Get("scope") != "auth_keys" || m.Get("tags") != contract.DefaultTagEnroll {
		t.Fatalf("mint token request must ask for exactly the enrollment tag: %v", m)
	}
	cr := ts.keyReqs[0]["capabilities"].(map[string]any)["devices"].(map[string]any)["create"].(map[string]any)
	if cr["reusable"] != false || cr["ephemeral"] != false || cr["preauthorized"] != true ||
		fmt.Sprint(cr["tags"]) != "["+contract.DefaultTagEnroll+"]" || ts.keyReqs[0]["expirySeconds"] != float64(900) {
		t.Fatalf("key request: %v", ts.keyReqs[0])
	}

	// Single use: a second claim neither mints nor leaks.
	wantCode(t, te.claim(a, id), contract.CodeConflict)
	if len(ts.minted()) != 1 {
		t.Fatal("a second claim minted again")
	}

	// Audit: by key id only.
	evs := te.auditEvents("enrollment.join")
	if len(evs) != 1 || evs[0].Decision != "allow" || evs[0].Target != id || evs[0].Meta["key_id"] != keys[0].ID || evs[0].Meta["tag"] != contract.DefaultTagEnroll {
		t.Fatalf("audit: %+v", evs)
	}
	for k := range evs[0].Meta {
		switch k {
		case "key_id", "tag", "expires_at":
		default:
			t.Fatalf("unexpected audit field %q", k)
		}
	}
	if !strings.Contains(strings.Join(te.notes, "\n"), "enrollment.join|nU|Tailnet join key minted|request "+id+" key "+keys[0].ID) {
		t.Fatalf("mint was not announced: %v", te.notes)
	}
}

func TestJoinMintRefusesWrongKeyShapeAndRevokesIt(t *testing.T) {
	for name, tags := range map[string][]string{
		"extra tag": {contract.DefaultTagEnroll, "tag:prod"},
		"other tag": {"tag:prod"},
		"no tags":   {},
	} {
		t.Run(name, func(t *testing.T) {
			te := newTSEnv(t)
			if rec := te.configure("op-fresh"); rec.Code != 200 {
				t.Fatal(rec.Body)
			}
			id, a, _ := te.pathB("claude-owner-host")
			te.approve(id)
			te.ts.mu.Lock()
			te.ts.tagsOut = tags
			te.ts.mu.Unlock()
			rec := te.claim(a, id)
			wantCode(t, rec, contract.CodeUpstreamError)
			keys := te.ts.minted()
			if len(keys) != 1 || !keys[0].Deleted {
				t.Fatalf("the wrong-shape key was not deleted: %+v", keys)
			}
			if strings.Contains(rec.Body.String(), keys[0].Secret) || strings.Contains(rec.Body.String(), "tag:prod") {
				t.Fatalf("leak: %s", rec.Body)
			}
			if evs := te.auditEvents("enrollment.join"); len(evs) != 1 || evs[0].Decision != "deny" || evs[0].Meta["stage"] != "key_shape" {
				t.Fatalf("audit: %+v", evs)
			}
			// A refused mint does not burn the claim: once Tailscale answers properly, it succeeds.
			te.ts.mu.Lock()
			te.ts.tagsOut = nil
			te.ts.mu.Unlock()
			if rec := te.claim(a, id); rec.Code != 200 {
				t.Fatalf("retry: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestJoinMintUpstreamFailureIsRetryable(t *testing.T) {
	te := newTSEnv(t)
	if rec := te.configure("op-fresh"); rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	id, a, _ := te.pathB("claude-owner-host")
	te.approve(id)
	te.ts.mu.Lock()
	te.ts.keysCode = 500
	te.ts.mu.Unlock()
	rec := te.claim(a, id)
	p := wantCode(t, rec, contract.CodeUpstreamError)
	if !p.Retryable || strings.Contains(rec.Body.String(), tsKeyPrefix) {
		t.Fatalf("%+v %s", p, rec.Body)
	}
	te.ts.mu.Lock()
	te.ts.keysCode = 0
	te.ts.mu.Unlock()
	if rec := te.claim(a, id); rec.Code != 200 {
		t.Fatalf("retry: %d %s", rec.Code, rec.Body)
	}
}

func TestJoinMintAfterRemoveIsUnavailable(t *testing.T) {
	te := newTSEnv(t)
	if rec := te.configure("op-fresh"); rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	id, a, _ := te.pathB("claude-owner-host")
	te.approve(id)
	if rec := te.call("DELETE", "/v1/enrollment-join-credential", nil, asOp("op-fresh")); rec.Code != 204 {
		t.Fatal(rec.Code)
	}
	wantCode(t, te.claim(a, id), contract.CodeJoinUnavailable)
	if len(te.ts.minted()) != 0 {
		t.Fatal("minted without a credential")
	}
}

func TestJoinMintCap(t *testing.T) {
	te := newTSEnv(t)
	if rec := te.configure("op-fresh"); rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	//lint:ignore SA1019 test recipient: the CLI sends an age X25519 join.recipient
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	rec := func(n int) contract.EnrollmentRecord {
		return contract.EnrollmentRecord{ID: fmt.Sprintf("enr_cap%03d", n), Requester: contract.EnrollmentRequester{NodeID: "nU"}, JoinRecip: id.Recipient().String(), JoinRequired: true}
	}
	ctx := context.Background()
	for i := 0; i < enrollment.JoinMintsPerHour; i++ {
		if _, err := te.broker.Claim(ctx, rec(i)); err != nil {
			t.Fatalf("mint %d: %v", i, err)
		}
	}
	_, err = te.broker.Claim(ctx, rec(99))
	p := contract.AsProblem(err)
	if p == nil || p.Code != contract.CodeRateLimited || p.RetryAfterS == 0 {
		t.Fatalf("21st mint: %v", err)
	}
	if n := len(te.ts.minted()); n != enrollment.JoinMintsPerHour {
		t.Fatalf("%d keys minted", n)
	}
	var allow, deny int
	for _, e := range te.auditEvents("enrollment.join") {
		switch e.Decision {
		case "allow":
			allow++
		case "deny":
			deny++
			if e.Meta["code"] != string(contract.CodeRateLimited) {
				t.Fatalf("deny audit: %+v", e)
			}
		}
	}
	if allow != enrollment.JoinMintsPerHour || deny != 1 {
		t.Fatalf("audit: %d allow, %d deny", allow, deny)
	}
	if !strings.Contains(strings.Join(te.notes, "\n"), "mint cap") {
		t.Fatal("the cap was not announced")
	}

	// A restart does not reset the cap: a fresh broker over the same store counts the audit chain.
	b2, err := enrollment.NewTailscaleBroker(enrollment.TailscaleBrokerConfig{Store: te.cfg.Store, Keyring: te.cfg.Keyring, Audit: te.cfg.Audit, Clock: te.cfg.Clock,
		Do: te.ts.srv.Client().Do, BaseURL: te.ts.srv.URL, Tag: func() string { return contract.DefaultTagEnroll }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b2.Claim(ctx, rec(100)); contract.AsProblem(err) == nil || contract.AsProblem(err).Code != contract.CodeRateLimited {
		t.Fatalf("after restart: %v", err)
	}
	// After the hour, minting resumes.
	te.clock.Advance(61 * time.Minute)
	if _, err := b2.Claim(ctx, rec(101)); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

func TestJoinMintConcurrentClaimsMintOnce(t *testing.T) {
	te := newTSEnv(t)
	if rec := te.configure("op-fresh"); rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	id, a, _ := te.pathB("claude-owner-host")
	te.approve(id)
	var wg sync.WaitGroup
	codes := make([]int, 6)
	for i := range codes {
		wg.Add(1)
		go func() { defer wg.Done(); codes[i] = te.claim(a, id).Code }()
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		if c == 200 {
			ok++
		}
	}
	if ok != 1 || len(te.ts.minted()) != 1 {
		t.Fatalf("codes %v, %d keys minted", codes, len(te.ts.minted()))
	}
}

// ---- canary: nothing leaks ----

func TestJoinCredentialAndKeyAbsentFromEveryOutputChannel(t *testing.T) {
	te := newTSEnv(t)
	if rec := te.configure("op-fresh"); rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	te.configure("op-stale")                                                                                                                                       // refused
	te.call("PUT", "/v1/enrollment-join-credential", jsonBody(api.JoinCredentialBody{ClientID: tsClientID, ClientSecret: tsClientSecret + "x"}), asOp("op-fresh")) // bad client
	te.status()
	id, a, ident := te.pathB("claude-owner-host")
	te.approve(id)
	te.ts.mu.Lock()
	te.ts.keysCode = 500 // a failed mint, then a good one
	te.ts.mu.Unlock()
	te.claim(a, id)
	te.ts.mu.Lock()
	te.ts.keysCode = 0
	te.ts.mu.Unlock()
	rec := te.claim(a, id)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	minted := openSealed(t, ident, decode[contract.EnrollmentJoin](t, rec).SealedKey)
	te.claim(a, id)                                          // conflict
	te.call("GET", "/v1/enrollments", nil, asOp("op-fresh")) // operator list
	te.call("GET", "/v1/enrollments/"+id, nil, from(a.addr), withHeader(contract.HeaderEnrollProof, a.proofHeader(id, "GET", "/v1/enrollments/"+id, time.Now())))
	te.call("GET", "/v1/audit", nil, asOp("op-fresh"))
	te.call("GET", "/v1/secrets", nil, asOp("op-fresh"))

	canaries := []string{tsClientSecret, tsClientID, tsAPIToken, minted, tsKeyPrefix}
	channels := map[string]string{}
	te.mu.Lock()
	channels["http responses"] = strings.Join(te.output, "\n")
	channels["notifications"] = strings.Join(te.notes, "\n")
	te.mu.Unlock()
	channels["logs"] = te.logs.String()

	evs, err := te.st.ListAuditEvents(context.Background(), contract.AuditFilter{Limit: 100000})
	if err != nil || len(evs) == 0 {
		t.Fatalf("audit: %v", err)
	}
	ab, _ := json.Marshal(evs)
	channels["audit log"] = string(ab)
	chain, _ := te.audit.Read(context.Background(), 0, 100000)
	cb, _ := json.Marshal(chain)
	channels["audit chain"] = string(cb)

	var disk []byte
	for _, p := range []string{te.dbPath, te.dbPath + "-wal"} {
		if b, err := os.ReadFile(p); err == nil {
			disk = append(disk, b...)
		}
	}
	channels["database file"] = string(disk)
	bk := t.TempDir() + "/backup.db"
	if err := te.st.Backup(context.Background(), bk); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(bk); err == nil {
		channels["backup snapshot"] = string(b)
	}
	if len(disk) == 0 {
		t.Fatal("empty database read")
	}
	for name, out := range channels {
		for _, c := range canaries {
			if strings.Contains(out, c) {
				t.Errorf("%s contains a canary (%d bytes of %q...)", name, len(c), c[:8])
			}
		}
	}
	// And the one thing that must be there: the key id.
	if !strings.Contains(channels["audit log"], te.ts.minted()[0].ID) {
		t.Error("audit log lacks the key id")
	}
}

// ---- real Tailscale API, opt in ----

// TestJoinBrokerRealTailscale configures a real OAuth client and mints then deletes one key.
// It needs a client with only the auth_keys scope, assigned tag:tailvault-agent, on a throwaway tailnet.
func TestJoinBrokerRealTailscale(t *testing.T) {
	if os.Getenv("TAILVAULT_E2E_TS_OAUTH") != "1" {
		t.Skip("set TAILVAULT_E2E_TS_OAUTH=1 with TAILVAULT_E2E_TS_CLIENT_ID and TAILVAULT_E2E_TS_CLIENT_SECRET (auth_keys-only OAuth client for tag:tailvault-agent) to run against the real Tailscale API")
	}
	id, secret := os.Getenv("TAILVAULT_E2E_TS_CLIENT_ID"), os.Getenv("TAILVAULT_E2E_TS_CLIENT_SECRET")
	if id == "" || secret == "" {
		t.Skip("TAILVAULT_E2E_TS_CLIENT_ID and TAILVAULT_E2E_TS_CLIENT_SECRET are not set")
	}
	te := newTSEnv(t)
	real := &http.Client{Timeout: 30 * time.Second}
	b, err := enrollment.NewTailscaleBroker(enrollment.TailscaleBrokerConfig{Store: te.cfg.Store, Keyring: te.cfg.Keyring, Audit: te.cfg.Audit, Clock: te.cfg.Clock,
		Do: real.Do, Tag: func() string { return contract.DefaultTagEnroll }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	op := contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1"}
	if err := b.Configure(ctx, op, id, secret); err != nil {
		t.Fatalf("configure against Tailscale: %v", err)
	}
	//lint:ignore SA1019 test recipient: the CLI sends an age X25519 join.recipient
	ident, _ := age.GenerateX25519Identity()
	j, err := b.Claim(ctx, contract.EnrollmentRecord{ID: "enr_e2e", Requester: contract.EnrollmentRequester{NodeID: "nE2E"}, JoinRecip: ident.Recipient().String(), JoinRequired: true})
	if err != nil {
		t.Fatalf("mint against Tailscale: %v", err)
	}
	key := openSealed(t, ident, j.SealedKey)
	if !strings.HasPrefix(key, "tskey-auth-") {
		t.Fatal("not a Tailscale auth key")
	}
	evs, _ := te.st.ListAuditEvents(ctx, contract.AuditFilter{Action: "enrollment.join"})
	if len(evs) != 1 {
		t.Fatalf("audit: %+v", evs)
	}
	t.Logf("minted key id %v; delete it in the Tailscale admin console (it expires in 15 minutes)", evs[0].Meta["key_id"])
}

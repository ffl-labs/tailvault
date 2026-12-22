// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package rotate_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/rotate"
)

// fakeTailscale answers the three calls the join broker makes.
func fakeTailscale(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v2/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("client_id") != "k-client-id" || r.PostForm.Get("client_secret") != "tskey-client-SECRET" {
			http.Error(w, "invalid_client", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tskey-api-TOKEN", "scope": "auth_keys"})
	})
	mux.HandleFunc("POST /api/v2/tailnet/-/keys", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		create := body["capabilities"].(map[string]any)["devices"].(map[string]any)["create"].(map[string]any)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "kid001", "key": "tskey-auth-MINTED",
			"capabilities": map[string]any{"devices": map[string]any{"create": create}}})
	})
	mux.HandleFunc("DELETE /api/v2/tailnet/-/keys/{id}", func(http.ResponseWriter, *http.Request) {})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// SEC-9 × path B: the join credential is a system row sealed under the master key. rotate mk must
// re-seal it in the same transaction, or every claim fails with `internal` after the rotation while
// Status still says configured.
func TestRotateMKResealsTheJoinCredential(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	ts := fakeTailscale(t)
	newBroker := func(t *testing.T, st contract.Store, ring contract.Keyring) *enrollment.TailscaleBroker {
		t.Helper()
		b, err := enrollment.NewTailscaleBroker(enrollment.TailscaleBrokerConfig{Store: st, Keyring: ring, Audit: &fakes.AuditLog{}, Clock: v.clk,
			Do: ts.Client().Do, BaseURL: ts.URL, Tag: func() string { return contract.DefaultTagEnroll }})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	op := contract.Caller{Kind: contract.CallerOperator, OperatorID: "op_1"}
	b := newBroker(t, v.st, v.ring)
	if err := b.Configure(ctx, op, "k-client-id", "tskey-client-SECRET"); err != nil {
		t.Fatalf("configure: %v", err)
	}
	//lint:ignore SA1019 test recipient: the CLI sends an age X25519 join.recipient
	ident, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	rec := contract.EnrollmentRecord{ID: "enr_1", Requester: contract.EnrollmentRequester{NodeID: "nU"}, JoinRecip: ident.Recipient().String(), JoinRequired: true}
	if _, err := b.Claim(ctx, rec); err != nil {
		t.Fatalf("claim before the rotation: %v", err)
	}
	before, _ := v.st.GetSystem(ctx, contract.JoinCredentialRecord)

	if _, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk}); err != nil {
		t.Fatalf("rotate mk with a join credential configured: %v", err)
	}

	// A restart: unseal under the new master key from the same database.
	ring, st, err := unsealVia(t, v.path, v.keyd, "")
	if err != nil {
		t.Fatal(err)
	}
	after, _ := st.GetSystem(ctx, contract.JoinCredentialRecord)
	if len(after) == 0 || string(after) == string(before) {
		t.Fatal("the join credential row was not re-sealed")
	}
	nb := newBroker(t, st, ring)
	if !nb.Status(ctx).Configured {
		t.Fatal("not configured after the rotation")
	}
	rec.ID = "enr_2"
	j, err := nb.Claim(ctx, rec)
	if err != nil {
		t.Fatalf("claim after the rotation: %v", err)
	}
	if !strings.HasPrefix(j.SealedKey, "-----BEGIN AGE ENCRYPTED FILE-----") || len(j.Tags) != 1 {
		t.Fatalf("join: %+v", j)
	}
	// The credential itself is intact: reconfiguration is not needed and the plaintext never moved.
	if strings.Contains(string(after), "tskey-client-SECRET") {
		t.Fatal("credential stored in the clear")
	}
}

// No credential configured, or one removed: rotation neither fails nor invents a row.
func TestRotateMKWithoutJoinCredential(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	if _, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk}); err != nil {
		t.Fatal(err)
	}
	if raw, err := v.st.GetSystem(ctx, contract.JoinCredentialRecord); err == nil && len(raw) > 0 {
		t.Fatalf("rotation created a join credential row: %d bytes", len(raw))
	}
	// A removed credential is an empty row (broker.Remove writes []byte{}).
	if err := v.st.PutSystem(ctx, contract.JoinCredentialRecord, []byte{}); err != nil {
		t.Fatal(err)
	}
	if _, err := rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk}); err != nil {
		t.Fatalf("rotate with a removed credential: %v", err)
	}
}

// A row that cannot be opened under the current key aborts the rotation like an unreadable secret
// version, and nothing changes (the transaction rolls back).
func TestRotateMKRefusesAnUnopenableJoinCredential(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	// Sealed under the wrong AAD: it can never be opened by the broker either.
	env, err := v.ring.Seal([]byte("something-else"), []byte(`{"client_id":"a","client_secret":"b"}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(env)
	if err := v.st.PutSystem(ctx, contract.JoinCredentialRecord, raw); err != nil {
		t.Fatal(err)
	}
	_, err = rotate.RotateMK(ctx, rotate.Options{Store: v.st, Keyd: v.keyd, Clock: v.clk})
	if contract.CodeOf(err) != contract.CodeConflict {
		t.Fatalf("want conflict, got %v", err)
	}
	ring, st, err := unsealVia(t, v.path, v.keyd, "")
	if err != nil {
		t.Fatalf("a refused rotation must leave the vault unsealable with the old key: %v", err)
	}
	assertSecrets(t, st, ring)
}

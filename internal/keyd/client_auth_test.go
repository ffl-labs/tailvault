// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientSPKIPin(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	good := hex.EncodeToString(sum[:])

	c, err := NewAuthenticatedClient(ClientConfig{URL: srv.URL, PinSPKI: "sha256:" + good})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Health(context.Background()); err != nil {
		t.Fatalf("matching pin refused: %v", err)
	}

	bad := sha256.Sum256([]byte("other"))
	c, err = NewAuthenticatedClient(ClientConfig{URL: srv.URL, PinSPKI: hex.EncodeToString(bad[:])})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Health(context.Background()); err == nil {
		t.Fatal("mismatching pin accepted")
	}

	if _, err := ParsePin("not-a-pin"); err == nil {
		t.Fatal("garbage pin accepted")
	}
}

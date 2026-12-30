// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"

	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/store"
)

type noLocalAPI struct{}

func (noLocalAPI) WhoIs(context.Context, string) (*apitype.WhoIsResponse, error) {
	return nil, context.Canceled
}
func (noLocalAPI) CertPair(context.Context, string) ([]byte, []byte, error) {
	return nil, nil, context.Canceled
}
func (noLocalAPI) StatusWithoutPeers(context.Context) (*ipnstate.Status, error) {
	return &ipnstate.Status{}, nil
}

// `server --init` prints a one-time setup code next to the recovery kit and
// stores only its hash.
func TestInitPrintsSetupCodeAndStoresOnlyHash(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "tv.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var out bytes.Buffer
	o := Options{Operators: []string{"me@example.com"}, Version: "init-test", Stdout: &out}
	w, err := Wire(ctx, Deps{Store: st, LocalAPI: noLocalAPI{}, Keyd: fakes.NewKeyService(),
		RPID: "vault.example.ts.net", Origins: []string{"https://vault.example.ts.net"}, BaseURL: "https://vault.example.ts.net"}, o)
	if err != nil {
		t.Fatal(err)
	}
	if err := initVault(ctx, w, st, o); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	m := regexp.MustCompile(`(?m)^\s+([A-Z2-7]{4}(?:-[A-Z2-7]{4}){7})$`).FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("no setup code in init output")
	}
	if strings.Index(text, "recovery kit") > strings.Index(text, m[1]) {
		t.Fatal("setup code printed before the kit")
	}
	h, err := st.GetSystem(ctx, "operator_setup_code")
	norm := sha256.Sum256([]byte(strings.ReplaceAll(m[1], "-", "")))
	if err != nil || len(h) != sha256.Size || !bytes.Equal(h, norm[:]) {
		t.Fatalf("stored value is not the code's hash: %v", err)
	}
	if bytes.Contains(h, []byte(m[1])) {
		t.Fatal("code stored in clear")
	}
	// A second init fails and must not replace the stored hash.
	if err := initVault(ctx, w, st, o); err == nil {
		t.Fatal("second init succeeded")
	}
	if h2, _ := st.GetSystem(ctx, "operator_setup_code"); !bytes.Equal(h, h2) {
		t.Fatal("a failed second init replaced the setup code")
	}
}

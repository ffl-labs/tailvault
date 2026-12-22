// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package rotate_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/keyd"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
	"github.com/ffl-labs/tailvault/internal/store"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

var nolog = slog.New(slog.NewTextHandler(io.Discard, nil))

// startKeyd serves a keyd with the given KEK (and retired KEKs) and returns
// its URL and a client. The fake identity resolver admits 127.0.0.1.
func startKeyd(t *testing.T, kek []byte, retired ...[]byte) (string, *keyd.Client) {
	t.Helper()
	id := fakes.NewIdentityResolver()
	id.Set(netip.MustParseAddr("127.0.0.1"), contract.Caller{
		Kind: contract.CallerServer, NodeID: "n1", Tags: []string{contract.TagServer},
		Caps: map[string][]json.RawMessage{contract.CapKeyd: {json.RawMessage(`{"unwrap":true}`)}},
	})
	srv, err := keyd.New(keyd.Config{KEK: kek, Retired: retired, Identity: id, Log: nolog})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv)
	t.Cleanup(hs.Close)
	return hs.URL, keyd.NewClient(hs.URL, nil)
}

func newKEK(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, keyd.KEKSize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

type vault struct {
	st      *store.Store
	path    string
	kit     *crypto.RecoveryKit
	keyd    *keyd.Client
	keydURL string
	clk     *fakes.Clock
	ring    *crypto.Keyring
	kek     []byte
}

const (
	secretA = "hunter2-secret-A"
	secretB = "second-secret-B-v1"
	secretC = "second-secret-B-v2"
)

// newVault initialises a real vault: store, keyd, kit, three secret versions
// (two secrets, one rotated), keyed fingerprints and a checkpointed audit chain.
func newVault(t *testing.T) *vault {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vault.db")
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	kek := newKEK(t)
	url, kc := startKeyd(t, kek)
	ring := crypto.NewKeyring()
	m := unseal.New(unseal.Config{KeyService: kc, Store: st, Keyring: ring, Log: nolog})
	kit, err := m.Initialize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	clk := fakes.NewClock(fakes.FixedEpoch)
	v := &vault{st: st, path: path, kit: kit, keyd: kc, keydURL: url, clk: clk, ring: ring, kek: kek}

	put := func(id, p string, ver int, val string, create bool) {
		t.Helper()
		now := clk.Now()
		aad := contract.SecretAAD(id, ver, contract.SecretGeneric, now)
		env, err := ring.Seal(aad, []byte(val))
		if err != nil {
			t.Fatal(err)
		}
		fp, err := secretwrite.FingerprintWith(ring, id, 0, []byte(val))
		if err != nil {
			t.Fatal(err)
		}
		sv := contract.SecretVersion{SecretID: id, Version: ver, Envelope: env, AADHash: []byte("h"), CreatedBy: "op", CreatedAt: now, Fingerprint: fp}
		if create {
			err = st.CreateSecret(ctx, contract.Secret{ID: id, Path: p, Kind: contract.SecretGeneric, CreatedAt: now}, sv)
		} else {
			err = st.AddSecretVersion(ctx, sv)
		}
		if err != nil {
			t.Fatal(err)
		}
		clk.Advance(time.Second)
	}
	put("sec_a", "apps/a", 1, secretA, true)
	put("sec_b", "apps/b", 1, secretB, true)
	put("sec_b", "apps/b", 2, secretC, false)

	al := audit.New(st, ring, kc, clk)
	for i := 0; i < 5; i++ {
		clk.Advance(time.Second)
		if _, err := al.Append(ctx, contract.Event{ActorType: contract.ActorAgent, ActorID: "a1", Action: "broker.request", Meta: map[string]any{"i": i}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := al.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	return v
}

// unsealVia reopens the database from disk and unseals it with keyd (client
// kc, when non-nil) or the kit; it returns the live keyring and store.
func unsealVia(t *testing.T, path string, kc contract.KeyService, kit string) (*crypto.Keyring, *store.Store, error) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ring := crypto.NewKeyring()
	m := unseal.New(unseal.Config{KeyService: kc, Store: st, Keyring: ring, Log: nolog})
	if kc != nil {
		return ring, st, m.TryKeyd(ctx)
	}
	return ring, st, m.UnsealWithRecovery(ctx, kit)
}

// assertSecrets proves every stored version opens under ring with its
// original plaintext and a fingerprint computed under ring's MK.
func assertSecrets(t *testing.T, st contract.Store, ring *crypto.Keyring) {
	t.Helper()
	ctx := context.Background()
	want := map[string]string{"sec_a/1": secretA, "sec_b/1": secretB, "sec_b/2": secretC}
	got := 0
	for _, id := range []string{"sec_a", "sec_b"} {
		sec, err := st.GetSecret(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		vs, err := st.ListSecretVersions(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range vs {
			pt, err := ring.Open(contract.SecretAAD(id, v.Version, sec.Kind, v.CreatedAt), v.Envelope)
			if err != nil {
				t.Fatalf("%s v%d does not open: %v", id, v.Version, err)
			}
			if w := want[id+"/"+itoa(v.Version)]; string(pt) != w {
				t.Fatalf("%s v%d plaintext = %q, want %q", id, v.Version, pt, w)
			}
			fp, _ := secretwrite.FingerprintWith(ring, id, 0, pt)
			if v.Fingerprint != fp {
				t.Fatalf("%s v%d fingerprint %q not under the current MK (%q)", id, v.Version, v.Fingerprint, fp)
			}
			got++
		}
	}
	if got != 3 {
		t.Fatalf("checked %d versions, want 3", got)
	}
}

func itoa(i int) string { return string(rune('0' + i)) }

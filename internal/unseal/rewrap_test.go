// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package unseal

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/crypto"
	"github.com/ffl-labs/tailvault/internal/keyd"
)

type swapKeyd struct {
	contract.KeyService
	mu      sync.Mutex
	wrapErr error
	badBack bool
	unwraps int
}

func (s *swapKeyd) Wrap(ctx context.Context, b []byte) ([]byte, error) {
	if s.wrapErr != nil {
		return nil, s.wrapErr
	}
	return s.KeyService.Wrap(ctx, b)
}

func (s *swapKeyd) Unwrap(ctx context.Context, b []byte) ([]byte, error) {
	out, err := s.KeyService.Unwrap(ctx, b)
	s.mu.Lock()
	s.unwraps++
	bad := s.badBack
	s.mu.Unlock()
	if err == nil && bad {
		out[0] ^= 0xff
	}
	return out, err
}

func unsealedByKit(t *testing.T) (*Manager, *swapKeyd, *keydRig, contract.Store, []byte, *bytes.Buffer) {
	t.Helper()
	k := newKeyd(t)
	store, kit := bootedVault(t, k)
	sk := &swapKeyd{KeyService: keyd.NewClient(k.hs.URL, nil)}
	var logs bytes.Buffer
	ring := crypto.NewKeyring()
	m := New(Config{KeyService: sk, Store: store, Keyring: ring, Log: slog.New(slog.NewTextHandler(io.MultiWriter(&logs), nil))})
	if err := m.UnsealWithRecovery(context.Background(), kit.Text()); err != nil {
		t.Fatal(err)
	}
	blob, err := store.GetSystem(context.Background(), SysMKWrappedKeyd)
	if err != nil {
		t.Fatal(err)
	}
	return m, sk, k, store, blob, &logs
}

// keyd must unwrap the new blob to the same key BEFORE it replaces the stored
// one; every failure leaves the stored blob byte-for-byte unchanged.
func TestRewrapKeydNeverReplacesTheBlobOnFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*swapKeyd)
		want string
	}{
		{"keyd refuses to wrap", func(s *swapKeyd) { s.wrapErr = contract.NewProblem(contract.CodeNotGranted, "no") }, "not_granted"},
		{"keyd unwraps to a different key", func(s *swapKeyd) { s.badBack = true }, "different key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, sk, _, store, before, logs := unsealedByKit(t)
			tc.set(sk)
			err := m.RewrapKeyd(context.Background())
			if err == nil || !strings.Contains(err.Error()+string(contract.CodeOf(err)), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			after, _ := store.GetSystem(context.Background(), SysMKWrappedKeyd)
			if !bytes.Equal(before, after) {
				t.Fatal("stored wrapped key changed although verification failed")
			}
			if strings.Contains(logs.String(), string(before)) {
				t.Fatal("blob in log")
			}
		})
	}
}

func TestRewrapKeydSealedAndSuccessLogsNoKey(t *testing.T) {
	m, sk, _, store, before, logs := unsealedByKit(t)
	if err := m.RewrapKeyd(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sk.unwraps < 1 {
		t.Fatal("the new blob was not verified through keyd")
	}
	after, _ := store.GetSystem(context.Background(), SysMKWrappedKeyd)
	if len(after) == 0 || bytes.Equal(before, after) {
		t.Fatal("stored blob not replaced")
	}
	var mk []byte
	_ = m.ring.(masterKeyHolder).WithMasterKey(func(b []byte) error { mk = append(mk, b...); return nil })
	for _, secret := range [][]byte{mk, after} {
		if bytes.Contains(logs.Bytes(), secret) {
			t.Fatal("key material in the log")
		}
	}
	m.Seal()
	if err := m.RewrapKeyd(context.Background()); contract.CodeOf(err) != contract.CodeSealed {
		t.Fatalf("sealed: %v", err)
	}
}

type backupStub struct{ st contract.BackupStatus }

func (b backupStub) Status() contract.BackupStatus { return b.st }

func TestStatusReportsScheduledBackup(t *testing.T) {
	k := newKeyd(t)
	store, _ := bootedVault(t, k)
	ts := time.Now().UTC()
	stub := &backupStub{st: contract.BackupStatus{Enabled: true, Every: "1h0m0s", LastSuccess: &ts}}
	m := New(Config{KeyService: keyd.NewClient(k.hs.URL, nil), Store: store, Keyring: crypto.NewKeyring(), Log: nolog, Backup: stub})
	if err := m.TryKeyd(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := m.Status()
	if st.Backup == nil || !st.Backup.Enabled || st.Backup.LastSuccess == nil || strings.Contains(strings.Join(st.Warnings, "|"), "backup") {
		t.Fatalf("healthy: %+v", st)
	}
	stub.st.LastError = "snapshot: upload failed"
	st = m.Status()
	if !st.Degraded || !strings.Contains(strings.Join(st.Warnings, "|"), "scheduled backup is failing: snapshot: upload failed") {
		t.Fatalf("failing: %+v", st)
	}
	// Off: no backup block at all.
	m2 := newManager(keyd.NewClient(k.hs.URL, nil), store, crypto.NewKeyring())
	if m2.Status().Backup != nil {
		t.Fatal("backup block present while off")
	}
}

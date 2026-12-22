// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"bytes"
	"context"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func bufLog() (*slog.Logger, *bytes.Buffer) {
	var b bytes.Buffer
	return slog.New(slog.NewTextHandler(&b, nil)), &b
}

func TestModeSelection(t *testing.T) {
	const noTPM = "/nonexistent/tpmrm0"
	tests := []struct {
		name    string
		o       Options
		stdin   string
		kind    string
		wantErr string
	}{
		{"auto without TPM falls back to software", Options{Backend: "auto", TPMDevice: noTPM}, "pw\n", "age-file", ""},
		{"explicit age", Options{Backend: "age"}, "pw\n", "age-file", ""},
		{"software is an alias for age", Options{Backend: "software"}, "pw\n", "age-file", ""},
		{"tpm2", Options{Backend: "tpm2"}, "", "tpm2", ""},
		{"eval selects software", Options{Backend: "auto", Eval: true, Listen: "127.0.0.1:8443", TPMDevice: noTPM}, "", "age-file", ""},
		{"eval with software", Options{Backend: "software", Eval: true, Listen: "localhost:8443"}, "", "age-file", ""},
		{"eval refuses tpm2", Options{Backend: "tpm2", Eval: true, Listen: "127.0.0.1:8443"}, "", "", "cannot be combined"},
		{"eval refuses non-loopback listen", Options{Backend: "auto", Eval: true, Listen: "0.0.0.0:8443"}, "", "", "loopback"},
		{"eval refuses default all-interfaces listen", Options{Backend: "auto", Eval: true, Listen: contract.DefaultListen}, "", "", "loopback"},
		{"unknown backend", Options{Backend: "bogus"}, "", "", "unknown"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.o.DataDir = t.TempDir()
			st, err := tc.o.OpenStore(strings.NewReader(tc.stdin))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || st.Kind() != tc.kind {
				t.Fatalf("kind = %v, err = %v; want %s", st, err, tc.kind)
			}
		})
	}
}

func TestEvalIgnoresTPMEvenWhenPresent(t *testing.T) {
	dev := filepath.Join(t.TempDir(), "tpmrm0")
	if err := os.WriteFile(dev, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	o := Options{Backend: "auto", Eval: true, Listen: "127.0.0.1:1", DataDir: t.TempDir(), TPMDevice: dev}
	st, err := o.OpenStore(nil)
	if err != nil || st.Kind() != "age-file" {
		t.Fatalf("eval must not use the TPM: %v %v", st, err)
	}
	o.Eval, o.Listen = false, ""
	if st, err = o.OpenStore(nil); err != nil || st.Kind() != "tpm2" {
		t.Fatalf("production auto must still pick the TPM: %v %v", st, err)
	}
}

func TestEvalGeneratedPassphraseRoundTrip(t *testing.T) {
	dir := t.TempDir()
	o := Options{Backend: "auto", Eval: true, Listen: "127.0.0.1:8443", DataDir: dir, TPMDevice: "/nonexistent"}
	st, err := o.OpenStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Provision(); err != nil {
		t.Fatal(err)
	}
	kek, err := st.Load()
	if err != nil || len(kek) != KEKSize {
		t.Fatalf("load: %v", err)
	}
	fi, err := os.Stat(filepath.Join(dir, evalPassphraseFile))
	if err != nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("passphrase file: %v %v", fi, err)
	}
	// A second start reuses the same passphrase and loads the same KEK.
	st2, _ := o.OpenStore(nil)
	kek2, err := st2.Load()
	if err != nil || !bytes.Equal(kek, kek2) {
		t.Fatalf("second start: %v", err)
	}
}

func TestStartupAnnouncements(t *testing.T) {
	t.Run("eval prints the banner on every start", func(t *testing.T) {
		for range 2 {
			log, buf := bufLog()
			announce(log, Options{Eval: true}, "age-file")
			out := buf.String()
			if n := strings.Count(out, "level=WARN"); n != len(EvalBanner()) || n < 5 {
				t.Fatalf("banner lines = %d, want %d (multi-line)", n, len(EvalBanner()))
			}
			for _, want := range []string{"EVALUATION MODE", "NOT FOR PRODUCTION"} {
				if !strings.Contains(out, want) {
					t.Fatalf("banner lacks %q:\n%s", want, out)
				}
			}
		}
	})
	t.Run("software seal outside eval warns", func(t *testing.T) {
		log, buf := bufLog()
		announce(log, Options{DataDir: "/data"}, "age-file")
		out := buf.String()
		if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "software-sealed") || strings.Contains(out, "EVALUATION MODE") {
			t.Fatalf("got:\n%s", out)
		}
	})
	t.Run("tpm logs nothing extra", func(t *testing.T) {
		log, buf := bufLog()
		announce(log, Options{}, "tpm2")
		if buf.Len() != 0 {
			t.Fatalf("TPM path logged: %s", buf.String())
		}
	})
}

func TestServeLogsWarningsAtStartup(t *testing.T) {
	for _, tc := range []struct {
		eval bool
		want string
	}{{true, "EVALUATION MODE"}, {false, "software-sealed"}} {
		dir := t.TempDir()
		o := Options{Backend: "age", Eval: tc.eval, Listen: "127.0.0.1:0", DataDir: dir}
		if tc.eval {
			o.Listen = "127.0.0.1:0"
		}
		st := &AgeFileStore{Path: filepath.Join(dir, "kek.age"), Passphrase: []byte("pw"), WorkFactor: 10}
		if err := st.Provision(); err != nil {
			t.Fatal(err)
		}
		log, buf := bufLog()
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // serve returns right after startup
		_ = Serve(ctx, o, st, evalResolver{}, log)
		if !strings.Contains(buf.String(), tc.want) {
			t.Fatalf("eval=%v: startup log lacks %q:\n%s", tc.eval, tc.want, buf.String())
		}
	}
}

func TestHealthReportsSealAndMode(t *testing.T) {
	for _, tc := range []struct {
		name, backend string
		eval          bool
		seal, mode    string
	}{
		{"tpm production", "tpm2", false, "tpm2", "production"},
		{"software production", "age-file", false, "software", "production"},
		{"software evaluation", "age-file", true, "software", "evaluation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kek := make([]byte, KEKSize)
			srv, err := New(Config{KEK: kek, Identity: evalResolver{}, Log: nopLog(), Backend: tc.backend, Eval: tc.eval})
			if err != nil {
				t.Fatal(err)
			}
			hs := httptest.NewServer(srv)
			defer hs.Close()
			info, err := NewClient(hs.URL, nil).Info(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if info.Seal != tc.seal || info.Mode != tc.mode {
				t.Fatalf("info = %+v, want %s/%s", info, tc.seal, tc.mode)
			}
		})
	}
}

func TestEvalResolverLoopbackOnly(t *testing.T) {
	r := evalResolver{}
	c, err := r.Resolve(context.Background(), netip.MustParseAddrPort("127.0.0.1:5000"))
	if err != nil || !c.HasTag(contract.TagServer) {
		t.Fatalf("loopback: %+v %v", c, err)
	}
	g, err := contract.CapValues[contract.CapKeydGrant](c, contract.CapKeyd)
	if err != nil || len(g) != 1 || !g[0].Unwrap {
		t.Fatalf("grant: %+v %v", g, err)
	}
	if _, err := r.Resolve(context.Background(), netip.MustParseAddrPort("203.0.113.9:5000")); err == nil {
		t.Fatal("non-loopback caller accepted in eval mode")
	}
}

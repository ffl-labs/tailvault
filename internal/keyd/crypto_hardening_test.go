// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// CRYPTO-6 PoC (docs/security/findings-crypto-storage.md): the wrap AAD used
// to be a constant, so any tag:tailvault node with an unwrap grant could
// unwrap a blob another vault node wrapped (or one copied out of a backup
// header). It must now be bound to the wrapping node.
func TestSecurityAudit_CRYPTO6_UnwrapNotBoundToWrappingNode(t *testing.T) {
	a := caller([]string{contract.TagServer}, grant(true))
	r := newRig(t, &a)
	mk := []byte("vault-A-master-key-0123456789abc")
	w, err := r.cl.Wrap(context.Background(), mk)
	if err != nil {
		t.Fatal(err)
	}
	b := caller([]string{contract.TagServer}, grant(true))
	b.NodeID, b.NodeName = "nodeid-other-vault", "staging-vault"
	r.id.Set(loopback, b)
	got, err := r.cl.Unwrap(context.Background(), w)
	if err == nil && bytes.Equal(got, mk) {
		t.Fatal("CRYPTO-6: a different tag:tailvault node unwrapped vault A's MK (wrap AAD binds no caller identity)")
	}
	if err == nil {
		t.Fatal("other node's unwrap must fail")
	}
	if contract.CodeOf(err) != contract.CodeInvalidRequest {
		t.Fatalf("want invalid_request, got %v", err)
	}
	// The wrapping node itself still unwraps.
	r.id.Set(loopback, a)
	if got, err := r.cl.Unwrap(context.Background(), w); err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("owner unwrap: %v", err)
	}
}

func TestWrapRefusesCallerWithoutNodeID(t *testing.T) {
	c := caller([]string{contract.TagServer}, grant(true))
	c.NodeID = ""
	r := newRig(t, &c)
	_, err := r.cl.Wrap(context.Background(), []byte("0123456789abcdef0123456789abcdef"))
	if contract.CodeOf(err) != contract.CodeNotGranted {
		t.Fatalf("want not_granted, got %v", err)
	}
}

// legacyBlob builds a v1 blob exactly as the pre-SEC-11 keyd did.
func legacyBlob(t *testing.T, s *Server, pt []byte) []byte {
	t.Helper()
	nonce := bytes.Repeat([]byte{7}, s.aead.NonceSize())
	out := append([]byte{legacyWrapVersion}, nonce...)
	return s.aead.Seal(out, nonce, pt, []byte(wrapAAD))
}

func TestLegacyWrapV1(t *testing.T) {
	c := caller([]string{contract.TagServer}, grant(true))
	r := newRig(t, &c)
	mk := []byte("0123456789abcdef0123456789abcdef")
	old := legacyBlob(t, r.srv, mk)
	if !r.cl.IsLegacyWrap(old) {
		t.Fatal("IsLegacyWrap(v1) = false")
	}
	got, err := r.cl.Unwrap(context.Background(), old)
	if err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("v1 blob must still unwrap for upgrades: %v", err)
	}
	nw, err := r.cl.Wrap(context.Background(), mk)
	if err != nil || r.cl.IsLegacyWrap(nw) || nw[0] != wrapVersion {
		t.Fatalf("new blobs must be v2: %v", err)
	}
	// With RejectLegacyWrap the v1 blob is refused.
	r.srv.rejectLegacy = true
	if _, err := r.cl.Unwrap(context.Background(), old); contract.CodeOf(err) != contract.CodeInvalidRequest {
		t.Fatalf("legacy must be refused when rejectLegacy: %v", err)
	}
	if _, err := r.cl.Unwrap(context.Background(), nw); err != nil {
		t.Fatalf("v2 must still unwrap: %v", err)
	}
}

// SUPPLY-7 server side.
func TestValidateListen(t *testing.T) {
	// tailscaled's view of this node. 100.64.9.9 is CGNAT-range but NOT ours
	// (think ISP CGNAT on the WAN interface).
	ts := []netip.Addr{netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("fd7a:115c:a1e0::1")}
	for _, bad := range []string{"0.0.0.0:8443", ":8443", "[::]:8443", "0.0.0.0:0", "192.168.1.5:8443", "10.0.0.1:8443",
		"8.8.8.8:8443", "keyd.example.com:8443", "localhost:8443", "100.64.0.7", "100.64.0.7:99999", "100.128.0.1:8443", "[2001:db8::1]:8443", "",
		"100.64.9.9:8443", "[fd7a:115c:a1e0::2]:8443"} {
		if err := ValidateListen(bad, ts); err == nil {
			t.Errorf("ValidateListen(%q) accepted", bad)
		}
	}
	for _, ok := range []string{"100.64.0.7:8443", "[fd7a:115c:a1e0::1]:8443", "127.0.0.1:8443", "[::1]:8443"} {
		if err := ValidateListen(ok, ts); err != nil {
			t.Errorf("ValidateListen(%q): %v", ok, err)
		}
	}
	// With no tailscaled addresses nothing but loopback is acceptable.
	if err := ValidateListen("100.64.0.7:8443", nil); err == nil {
		t.Error("CGNAT address accepted without tailscaled vouching for it")
	}
}

func fakeTailnet(ips ...string) TailnetIPsFunc {
	return func(context.Context) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, s := range ips {
			out = append(out, netip.MustParseAddr(s))
		}
		return out, nil
	}
}

func TestResolveListenUsesTailscaledAddresses(t *testing.T) {
	ctx := context.Background()
	// Default: tailscaled's single IPv4, never an interface scan.
	got, err := ResolveListen(ctx, "", fakeTailnet("100.64.0.7", "fd7a:115c:a1e0::1"))
	if err != nil || got != "100.64.0.7:"+DefaultPort {
		t.Fatalf("default listen = %q, %v", got, err)
	}
	if _, err := ResolveListen(ctx, "", fakeTailnet()); err == nil {
		t.Error("default listen with no tailnet IPv4 must fail")
	}
	// A CGNAT address tailscaled does not own is refused.
	if _, err := ResolveListen(ctx, "100.64.9.9:8443", fakeTailnet("100.64.0.7")); err == nil {
		t.Error("foreign CGNAT address accepted")
	}
	if got, err := ResolveListen(ctx, "100.64.0.7:9000", fakeTailnet("100.64.0.7")); err != nil || got != "100.64.0.7:9000" {
		t.Errorf("own tailnet address refused: %q %v", got, err)
	}
	// tailscaled unreachable: fail closed, with the reason.
	down := func(context.Context) ([]netip.Addr, error) { return nil, errors.New("dial unix: no such file") }
	if _, err := ResolveListen(ctx, "100.64.0.7:8443", down); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("tailscaled down must fail closed with a reason: %v", err)
	}
	// Wildcards are refused without consulting tailscaled at all.
	boom := func(context.Context) ([]netip.Addr, error) {
		t.Error("tailscaled consulted for a wildcard")
		return nil, nil
	}
	for _, w := range []string{"0.0.0.0:8443", ":8443", "[::]:8443"} {
		if _, err := ResolveListen(ctx, w, boom); err == nil {
			t.Errorf("%s accepted", w)
		}
	}
}

// Review round 1 #2: KEK load failures must reach the operator as a typed,
// non-retryable Problem that keeps the message, not a bare "internal".
func TestRunCLIKEKLoadFailureIsTypedWithMessage(t *testing.T) {
	dir := t.TempDir()
	args := []string{"--kek-backend", "age", "--data", dir, "--listen", "127.0.0.1:18444"}
	if err := RunCLI(append([]string{"init"}, args[:4]...), bytes.NewBufferString("pw\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	err := RunCLI(args, bytes.NewBufferString("wrong-passphrase\n"), io.Discard, io.Discard)
	var p *contract.Problem
	if !errors.As(err, &p) {
		t.Fatalf("want *contract.Problem, got %T %v", err, err)
	}
	if p.Code == contract.CodeInternal || p.Retryable || p.Detail == "" || p.Detail == "internal" {
		t.Fatalf("want non-retryable typed Problem with message, got %+v", p)
	}
}

func TestKEKProblemKeepsMessage(t *testing.T) {
	err := kekProblem(errors.New("keyd: TPM authValue: read /x/kek.tpm.auth: no such file; restore it or pass --tpm-auth-file"))
	p := contract.AsProblem(err)
	if p.Code != contract.CodeInvalidRequest || !strings.Contains(p.Detail, "restore it") {
		t.Fatalf("%+v", p)
	}
	if kekProblem(nil) != nil {
		t.Fatal("nil must stay nil")
	}
}

func TestRunCLIRefusesWildcardListen(t *testing.T) {
	dir := t.TempDir()
	args := []string{"--kek-backend", "age", "--data", dir}
	if err := RunCLI(append([]string{"init"}, args...), bytes.NewBufferString("pw\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{"0.0.0.0:18443", ":18443", "[::]:18443"} {
		var stderr bytes.Buffer
		err := RunCLI(append([]string{"--listen", l}, args...), bytes.NewBufferString("pw\n"), io.Discard, &stderr)
		if err == nil || contract.CodeOf(err) != contract.CodeInvalidRequest ||
			!strings.Contains(err.Error(), "--listen") {
			t.Errorf("--listen %s: want refusal naming --listen, got %v", l, err)
		}
	}
}

func TestServeRefusesWildcardListen(t *testing.T) {
	st := &AgeFileStore{Path: filepath.Join(t.TempDir(), "kek.age"), Passphrase: []byte("pw"), WorkFactor: 10}
	if err := st.Provision(); err != nil {
		t.Fatal(err)
	}
	err := Serve(context.Background(), Options{Listen: "0.0.0.0:18443", DataDir: t.TempDir()}, st, nil, nopLog())
	if err == nil || !strings.Contains(err.Error(), "wildcard") {
		t.Fatalf("Serve accepted a wildcard listener: %v", err)
	}
}

func TestPlainHTTPOnlyWithoutTLSOptions(t *testing.T) {
	_, on, err := Options{}.tlsConfig(context.Background())
	if err != nil || on {
		t.Fatalf("TLS must be opt-in: on=%v err=%v", on, err)
	}
	if _, _, err := (Options{TLSCert: "/nonexistent", TLSKey: "/nonexistent"}).tlsConfig(context.Background()); err == nil {
		t.Fatal("bad --tls-cert accepted")
	}
}

func TestParsePCRs(t *testing.T) {
	got, err := ParsePCRs("7, 0,2,7")
	if err != nil || len(got) != 3 || got[0] != 0 || got[1] != 2 || got[2] != 7 {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"", "x", "24", "-1", ","} {
		if _, err := ParsePCRs(bad); err == nil {
			t.Errorf("ParsePCRs(%q) accepted", bad)
		}
	}
}

func TestKekPolicyDependsOnPCRValue(t *testing.T) {
	a := sha256.Sum256([]byte("a"))
	b := sha256.Sum256([]byte("b"))
	pa, err := kekPolicy([]int{0, 7}, a[:])
	if err != nil {
		t.Fatal(err)
	}
	pb, _ := kekPolicy([]int{0, 7}, b[:])
	pc, _ := kekPolicy([]int{0, 2, 7}, a[:])
	if len(pa) != 32 || bytes.Equal(pa, pb) || bytes.Equal(pa, pc) {
		t.Fatal("policy digest must change with PCR values and PCR set")
	}
}

// --- gated: need a TPM2 (swtpm socket via e2e/tpm/swtpm-live.sh) ---

func tpmDevice(t *testing.T) string {
	t.Helper()
	if os.Getenv("TAILVAULT_E2E_TPM") != "1" {
		t.Skip("set TAILVAULT_E2E_TPM=1 and TAILVAULT_TPM_DEVICE (swtpm socket works; see e2e/tpm/swtpm-live.sh)")
	}
	return os.Getenv("TAILVAULT_TPM_DEVICE")
}

// CRYPTO-2 PoC: the sealed KEK object used to have an empty authValue and no
// authPolicy (no PCR binding). It must now be policy-only.
func TestSecurityAudit_CRYPTO2_TPMSealedKEKHasNoPolicy(t *testing.T) {
	dev := tpmDevice(t)
	path := filepath.Join(t.TempDir(), "kek.tpm.json")
	if err := (&TPMStore{Path: path, Device: dev}).Provision(); err != nil {
		t.Fatal(err)
	}
	// A completely separate store value for the same blob path: Load works
	// only because the sibling authValue file is present.
	k, err := (&TPMStore{Path: path, Device: dev}).Load()
	if err != nil {
		t.Fatal(err)
	}
	zero(k)
	raw, _ := os.ReadFile(path)
	var b tpmBlob
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	pub2b, err := tpm2.Unmarshal[tpm2.TPM2BPublic](b.Public)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := pub2b.Contents()
	if err != nil {
		t.Fatal(err)
	}
	if len(pub.AuthPolicy.Buffer) == 0 || pub.ObjectAttributes.UserWithAuth {
		t.Fatalf("CRYPTO-2: KEK sealed with empty authValue, no authPolicy (no PCRs), userWithAuth=%v noDA=%v; "+
			"any process with TPM access + the blob file unseals it",
			pub.ObjectAttributes.UserWithAuth, pub.ObjectAttributes.NoDA)
	}
	if len(b.PCRs) == 0 || b.V != tpmBlobVersion {
		t.Fatalf("blob does not record a PCR policy: %+v", b)
	}
	fi, err := os.Stat(filepath.Join(filepath.Dir(path), TPMAuthName))
	if err != nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("generated authValue file: %v %v", fi, err)
	}
	if bytes.Contains(raw, []byte(strings.TrimSpace(readFile(t, filepath.Join(filepath.Dir(path), TPMAuthName))))) {
		t.Fatal("authValue source leaked into the blob")
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A PCR that changed since sealing must make the TPM refuse the unseal with
// a policy failure (not a file, dial or auth error).
func TestTPMStoreWrongPCRUnsealFails(t *testing.T) {
	dev := tpmDevice(t)
	const pcr = 16 // debug PCR: extendable and resettable without privilege
	s := &TPMStore{Path: filepath.Join(t.TempDir(), "kek.tpm.json"), Device: dev, PCRs: []int{pcr}}
	if err := s.Provision(); err != nil {
		t.Fatal(err)
	}
	if k, err := s.Load(); err != nil {
		t.Fatalf("unseal with unchanged PCRs: %v", err)
	} else {
		zero(k)
	}
	tp, err := s.dial()
	if err != nil {
		t.Fatal(err)
	}
	defer tp.Close()
	handle := tpm2.AuthHandle{Handle: tpm2.TPMHandle(pcr), Name: tpm2.HandleName(tpm2.TPMHandle(pcr)), Auth: tpm2.PasswordAuth(nil)}
	t.Cleanup(func() { _, _ = tpm2.PCRReset{PCRHandle: handle}.Execute(tp) })
	d := sha256.Sum256([]byte("another os booted"))
	if _, err := (tpm2.PCRExtend{PCRHandle: handle, Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{
		{HashAlg: tpm2.TPMAlgSHA256, Digest: d[:]}}}}).Execute(tp); err != nil {
		t.Fatalf("extend PCR %d: %v", pcr, err)
	}
	k, err := s.Load()
	if err == nil {
		zero(k)
		t.Fatal("CRYPTO-2: KEK unsealed after a PCR changed")
	}
	if !errors.Is(err, tpm2.TPMRCPolicyFail) {
		t.Fatalf("want the TPM's TPM_RC_POLICY_FAIL, got: %v", err)
	}
	if !strings.Contains(err.Error(), "tpm unseal KEK") {
		t.Fatalf("refusal must come from the Unseal step: %v", err)
	}
	t.Logf("expected refusal: %v", err)
	// Restoring the PCR restores access (policy, not a one-way lock).
	if _, err := (tpm2.PCRReset{PCRHandle: handle}).Execute(tp); err != nil {
		t.Fatal(err)
	}
	if k, err := s.Load(); err != nil {
		t.Fatalf("unseal after PCR restored: %v", err)
	} else {
		zero(k)
	}
}

// The TPM must reject a wrong or missing authValue even when PCRs match.
func TestTPMStoreWrongAuthValueFails(t *testing.T) {
	dev := tpmDevice(t)
	dir := t.TempDir()
	s := &TPMStore{Path: filepath.Join(dir, "kek.tpm.json"), Device: dev}
	if err := s.Provision(); err != nil {
		t.Fatal(err)
	}
	// Missing auth file: refused before the TPM is even asked.
	good := readFile(t, s.authPath())
	if err := os.Remove(s.authPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil || !strings.Contains(err.Error(), "authValue") {
		t.Fatalf("missing auth file: %v", err)
	}
	// Wrong content: the TPM refuses.
	bad := filepath.Join(dir, "other.auth")
	if err := os.WriteFile(bad, []byte("not the authValue\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	w := &TPMStore{Path: s.Path, Device: dev, AuthFile: bad}
	k, err := w.Load()
	if err == nil {
		zero(k)
		t.Fatal("CRYPTO-2: KEK unsealed with a wrong authValue")
	}
	if !errors.Is(err, tpm2.TPMRCAuthFail) && !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("want the TPM's auth failure, got: %v", err)
	}
	// Operator-supplied AuthFile equal to the generated source works.
	ok := filepath.Join(dir, "good.auth")
	if err := os.WriteFile(ok, []byte(good), 0o400); err != nil {
		t.Fatal(err)
	}
	if k, err := (&TPMStore{Path: s.Path, Device: dev, AuthFile: ok}).Load(); err != nil {
		t.Fatalf("correct authValue: %v", err)
	} else {
		zero(k)
	}
}

// Operator-supplied AuthFile at Provision: nothing is generated beside the blob.
func TestTPMStoreOperatorAuthFile(t *testing.T) {
	dev := tpmDevice(t)
	dir := t.TempDir()
	af := filepath.Join(dir, "cred")
	if err := os.WriteFile(af, []byte("operator supplied secret\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	s := &TPMStore{Path: filepath.Join(dir, "kek.tpm.json"), Device: dev, AuthFile: af}
	if err := s.Provision(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(s.Path), TPMAuthName)); !os.IsNotExist(err) {
		t.Fatal("a sibling auth file was generated despite --tpm-auth-file")
	}
	k, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	zero(k)
}

// provisionLegacyV1 writes a blob exactly as the pre-SEC-11 keyd did: empty
// authValue, no authPolicy, userWithAuth.
func provisionLegacyV1(t *testing.T, s *TPMStore, kek []byte) {
	t.Helper()
	tp, err := s.dial()
	if err != nil {
		t.Fatal(err)
	}
	defer tp.Close()
	pri, pub, err := srk(tp)
	if err != nil {
		t.Fatal(err)
	}
	defer flush(tp, pri.ObjectHandle)
	rsp, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: pri.ObjectHandle, Name: pri.Name,
			Auth: tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptIn), tpm2.Salted(pri.ObjectHandle, *pub))},
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: kek})}},
		InPublic: tpm2.New2B(tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash, NameAlg: tpm2.TPMAlgSHA256,
			ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, UserWithAuth: true, NoDA: true}}),
	}.Execute(tp)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(tpmBlob{V: 1, Private: tpm2.Marshal(rsp.OutPrivate), Public: tpm2.Marshal(rsp.OutPublic)})
	if err := writeNew(s.Path, b, 0o400); err != nil {
		t.Fatal(err)
	}
}

// `keyd reseal` upgrades a v1 blob in place and keeps the same KEK, so no
// vault re-wrap is needed.
func TestTPMStoreResealUpgradesV1KeepingKEK(t *testing.T) {
	dev := tpmDevice(t)
	s := &TPMStore{Path: filepath.Join(t.TempDir(), "kek.tpm.json"), Device: dev}
	kek := bytes.Repeat([]byte{0x5a}, KEKSize)
	provisionLegacyV1(t, s, kek)
	if got, err := s.Load(); err != nil || !bytes.Equal(got, kek) {
		t.Fatalf("v1 blob must still load: %v", err)
	}
	if err := s.Reseal(); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil || !bytes.Equal(got, kek) {
		t.Fatalf("KEK changed or lost by reseal: %v", err)
	}
	var b tpmBlob
	raw, _ := os.ReadFile(s.Path)
	if err := json.Unmarshal(raw, &b); err != nil || b.V != tpmBlobVersion || len(b.PCRs) == 0 {
		t.Fatalf("not upgraded: %+v %v", b, err)
	}
	if _, err := os.Stat(s.Path + ".reseal"); !os.IsNotExist(err) {
		t.Fatal("temp blob left behind")
	}
	// Changing the PCR set also works while the current policy holds.
	s.PCRs = []int{23}
	if err := s.Reseal(); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Load(); err != nil || !bytes.Equal(got, kek) {
		t.Fatalf("after PCR-set change: %v", err)
	}
}

// The documented way through a planned boot change: reseal without the PCR that
// will move, make the change, reseal to the full set. Resealing to the same
// set beforehand does not survive the change.
func TestTPMStoreResealAroundPlannedPCRChange(t *testing.T) {
	dev := tpmDevice(t)
	const moving, steady = 16, 23
	full := []int{moving, steady}
	s := &TPMStore{Path: filepath.Join(t.TempDir(), "kek.tpm.json"), Device: dev, PCRs: full}
	if err := s.Provision(); err != nil {
		t.Fatal(err)
	}
	kek, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	change := func() {
		t.Helper()
		tp, err := s.dial()
		if err != nil {
			t.Fatal(err)
		}
		defer tp.Close()
		h := tpm2.AuthHandle{Handle: tpm2.TPMHandle(moving), Name: tpm2.HandleName(tpm2.TPMHandle(moving)), Auth: tpm2.PasswordAuth(nil)}
		d := sha256.Sum256([]byte("new boot loader"))
		if _, err := (tpm2.PCRExtend{PCRHandle: h, Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{
			{HashAlg: tpm2.TPMAlgSHA256, Digest: d[:]}}}}).Execute(tp); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if tp, err := s.dial(); err == nil {
			h := tpm2.AuthHandle{Handle: tpm2.TPMHandle(moving), Name: tpm2.HandleName(tpm2.TPMHandle(moving)), Auth: tpm2.PasswordAuth(nil)}
			_, _ = tpm2.PCRReset{PCRHandle: h}.Execute(tp)
			tp.Close()
		}
	})

	s.PCRs = []int{steady}
	if err := s.Reseal(); err != nil {
		t.Fatal(err)
	}
	change()
	s.PCRs = full // keyd's configuration keeps the full set; Load follows the blob
	if got, err := s.Load(); err != nil || !bytes.Equal(got, kek) {
		t.Fatalf("temporary seal must survive the change: %v", err)
	}
	if err := s.Reseal(); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Load(); err != nil || !bytes.Equal(got, kek) {
		t.Fatalf("full seal after the change: %v", err)
	}

	if err := s.Reseal(); err != nil { // same set, just before another change
		t.Fatal(err)
	}
	change()
	if _, err := s.Load(); !errors.Is(err, tpm2.TPMRCPolicyFail) {
		t.Fatalf("want TPM_RC_POLICY_FAIL, got: %v", err)
	}
}

// go-tpm truncates the session HMAC key at the first 0x00 of the authValue
// while the TPM strips only trailing zeros, so the derived authValue must
// never contain a zero byte (it would fail ~12% of the time with BAD_AUTH).
func TestDerivedTPMAuthValueHasNoZeroBytes(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 2000; i++ {
		f := filepath.Join(dir, "a")
		if err := os.WriteFile(f, []byte(strings.Repeat("x", 1+i%7)+string(rune('a'+i%26))+strings.Repeat("y", i%13)+string(rune(0x100+i))), 0o600); err != nil {
			t.Fatal(err)
		}
		v, err := (&TPMStore{AuthFile: f}).authValue()
		if err != nil || len(v) != 32 || bytes.IndexByte(v, 0) >= 0 {
			t.Fatalf("authValue %x err=%v", v, err)
		}
	}
}

// Review round 1 #2 against a real TPM: a missing authValue file must reach
// the operator as a typed, non-retryable Problem with the restore hint.
func TestRunCLIMissingTPMAuthFileIsTypedWithMessage(t *testing.T) {
	dev := tpmDevice(t)
	dir := t.TempDir()
	args := []string{"--kek-backend", "tpm2", "--tpm-device", dev, "--data", dir}
	if err := RunCLI(append([]string{"init"}, args...), nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "kek.tpm.auth")); err != nil {
		t.Fatal(err)
	}
	err := RunCLI(append([]string{"--listen", "127.0.0.1:18445"}, args...), nil, io.Discard, io.Discard)
	var p *contract.Problem
	if !errors.As(err, &p) || p.Retryable || !strings.Contains(p.Detail, "kek.tpm.auth") {
		t.Fatalf("want non-retryable Problem naming kek.tpm.auth, got %T %v", err, err)
	}
}

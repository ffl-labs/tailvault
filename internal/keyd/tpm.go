// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// DefaultTPMDevice is the kernel resource-managed TPM2 node.
const DefaultTPMDevice = "/dev/tpmrm0"

// TPMAvailable reports whether a TPM2 resource manager device exists.
func TPMAvailable(dev string) bool {
	if dev == "" {
		dev = DefaultTPMDevice
	}
	_, err := os.Stat(dev)
	return err == nil
}

// DefaultTPMPCRs is the PCR set the KEK is bound to when --tpm-pcrs is not
// given: 0 (platform firmware), 2 (option-ROM/driver code), 4 (boot manager
// code) and 7 (Secure Boot state and authorities). PCR 7 alone records which
// authority signed what booted, not the image, so 0/2/7 do not stop another
// image signed under the same chain; PCR 4 narrows that to the same boot
// manager. Kernel/initrd (PCR 9/11) are left out so routine kernel updates
// never need a re-seal; a shim/GRUB update does.
var DefaultTPMPCRs = []int{0, 2, 4, 7}

// ParsePCRs parses a comma-separated PCR list such as "0,2,7".
func ParsePCRs(s string) ([]int, error) {
	var out []int
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 || n > 23 {
			return nil, fmt.Errorf("keyd: bad PCR index %q (want 0..23)", f)
		}
		out = append(out, n)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 {
		return nil, errors.New("keyd: --tpm-pcrs needs at least one PCR")
	}
	return out, nil
}

// TPMStore seals the KEK as a keyed-hash data object under an ECC SRK in the
// owner hierarchy (CRYPTO-2). The object has no userWithAuth: it can only be
// unsealed through a policy session that satisfies
//
//	PolicyPCR(PCRs, value at seal time) AND PolicyAuthValue
//
// so (a) another OS or firmware on the host sees different PCRs and gets a
// TPM_RC_POLICY_FAIL, and (b) a process that merely opens the TPM device
// and reads the blob still needs the authValue. The authValue never enters
// the blob: it is derived from AuthFile (e.g. a systemd credential) or, when
// that is empty, from the file TPMAuthName next to the blob (mode 0400) that
// Provision generates. It is one file per data directory, not per blob, so
// a replacement blob (re-seal, `keyd rotate`) keeps using it. Parameters travel in a salted, AES-encrypted session
// so neither the KEK nor the authValue crosses the bus in clear.
//
// TPMStore is exercised against swtpm by e2e/tpm/swtpm-live.sh
// (TAILVAULT_E2E_TPM=1).
type TPMStore struct {
	Path   string // blob file, mode 0400
	Device string // default DefaultTPMDevice
	// PCRs to bind at Provision (default DefaultTPMPCRs). Load uses the
	// set recorded in the blob.
	PCRs []int
	// AuthFile is the operator-supplied authValue source (any non-empty
	// content, hashed to the TPM auth). Empty: <dir of Path>/TPMAuthName is
	// generated at Provision (kept if it already exists) and read at Load.
	AuthFile string

	// open is replaced in tests.
	open func() (transport.TPMCloser, error)
}

const tpmBlobVersion = 2

// TPMAuthName is the generated authValue file, next to the sealed blob.
const TPMAuthName = "kek.tpm.auth"

type tpmBlob struct {
	V       int    `json:"v"`
	Private []byte `json:"private"`
	Public  []byte `json:"public"`
	// PCRs/Bank record the policy so Load can rebuild it (v2). v1 blobs
	// (pre CRYPTO-2 fix) have neither and are unprotected.
	PCRs []int  `json:"pcrs,omitempty"`
	Bank string `json:"bank,omitempty"`
}

func (s *TPMStore) Kind() string { return "tpm2" }

func (s *TPMStore) Exists() bool {
	_, err := os.Stat(s.Path)
	return err == nil
}

func (s *TPMStore) authPath() string {
	if s.AuthFile != "" {
		return s.AuthFile
	}
	return filepath.Join(filepath.Dir(s.Path), TPMAuthName)
}

// authValue returns the 32-byte TPM authValue derived from the auth file.
//
// It is the lowercase hex of the first 16 bytes of a domain-separated
// SHA-256 (128 bits of entropy) instead of the raw digest because go-tpm
// v0.9.8's hmacKeyFromAuthValue truncates the HMAC key at the first 0x00
// byte, while the TPM only strips TRAILING zeros: a raw digest with an
// interior zero (about 12% of them) would fail with TPM_RC_BAD_AUTH. ASCII
// hex never contains a zero byte, so both sides compute the same key.
func (s *TPMStore) authValue() ([]byte, error) {
	raw, err := os.ReadFile(s.authPath())
	if err != nil {
		return nil, fmt.Errorf("keyd: TPM authValue: %w (the KEK is sealed with an authValue; restore %s or pass --tpm-auth-file)", err, s.authPath())
	}
	defer zero(raw)
	src := []byte(strings.TrimRight(string(raw), "\r\n"))
	defer zero(src)
	if len(src) == 0 {
		return nil, fmt.Errorf("keyd: TPM auth file %s is empty", s.authPath())
	}
	sum := sha256.Sum256(append([]byte("tailvault/keyd/tpm-auth/v1\x00"), src...))
	return []byte(hex.EncodeToString(sum[:16])), nil
}

func (s *TPMStore) dial() (transport.TPMCloser, error) {
	if s.open != nil {
		return s.open()
	}
	dev := s.Device
	if dev == "" {
		dev = DefaultTPMDevice
	}
	return openTPMDevice(dev)
}

// srk creates the transient ECC SRK; the caller flushes the handle.
func srk(t transport.TPM) (*tpm2.CreatePrimaryResponse, *tpm2.TPMTPublic, error) {
	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(t)
	if err != nil {
		return nil, nil, fmt.Errorf("keyd: tpm create SRK: %w", err)
	}
	pub, err := rsp.OutPublic.Contents()
	if err != nil {
		return nil, nil, err
	}
	return rsp, pub, nil
}

func flush(t transport.TPM, h tpm2.TPMHandle) {
	_, _ = tpm2.FlushContext{FlushHandle: h}.Execute(t)
}

func pcrSelection(pcrs []int) tpm2.TPMLPCRSelection {
	u := make([]uint, len(pcrs))
	for i, p := range pcrs {
		u[i] = uint(p)
	}
	return tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
		Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm2.PCClientCompatible.PCRs(u...),
	}}}
}

// pcrDigest reads the current SHA-256 values of pcrs (sorted, unique) and
// returns the digest PolicyPCR commits to:
// SHA-256(value(pcr[0]) || value(pcr[1]) || ...).
func pcrDigest(t transport.TPM, pcrs []int) ([]byte, error) {
	vals := map[int][]byte{}
	for len(vals) < len(pcrs) {
		var want []int
		for _, p := range pcrs {
			if _, ok := vals[p]; !ok {
				want = append(want, p)
			}
		}
		rsp, err := tpm2.PCRRead{PCRSelectionIn: pcrSelection(want)}.Execute(t)
		if err != nil {
			return nil, fmt.Errorf("keyd: tpm read PCRs: %w", err)
		}
		got := 0
		for _, sel := range rsp.PCRSelectionOut.PCRSelections {
			if sel.Hash != tpm2.TPMAlgSHA256 {
				continue
			}
			k := 0
			for _, p := range want {
				if len(sel.PCRSelect) > p/8 && sel.PCRSelect[p/8]&(1<<(p%8)) != 0 {
					if k >= len(rsp.PCRValues.Digests) {
						return nil, errors.New("keyd: tpm PCR read returned a short digest list")
					}
					vals[p] = rsp.PCRValues.Digests[k].Buffer
					k++
					got++
				}
			}
		}
		if got == 0 {
			return nil, errors.New("keyd: TPM has no SHA-256 PCR bank (or the PCRs are not allocated); cannot bind a PCR policy")
		}
	}
	h := sha256.New()
	for _, p := range pcrs {
		h.Write(vals[p])
	}
	return h.Sum(nil), nil
}

// kekPolicy returns the authPolicy digest for PolicyPCR(pcrs, digest) AND
// PolicyAuthValue, computed locally.
func kekPolicy(pcrs []int, digest []byte) ([]byte, error) {
	pc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err != nil {
		return nil, err
	}
	if err := (tpm2.PolicyPCR{Pcrs: pcrSelection(pcrs), PcrDigest: tpm2.TPM2BDigest{Buffer: digest}}).Update(pc); err != nil {
		return nil, err
	}
	if err := (tpm2.PolicyAuthValue{}).Update(pc); err != nil {
		return nil, err
	}
	return pc.Hash().Digest, nil
}

func (s *TPMStore) pcrSet() []int {
	pcrs := slices.Clone(s.PCRs)
	if len(pcrs) == 0 {
		pcrs = slices.Clone(DefaultTPMPCRs)
	}
	slices.Sort(pcrs)
	return slices.Compact(pcrs)
}

// ensureAuth creates the generated authValue source next to the blob (0400,
// never in the blob) unless an operator-supplied AuthFile is configured. An
// existing file is kept: it is just a secret, and a replacement blob
// (re-seal, rotation) shares it.
func (s *TPMStore) ensureAuth() error {
	if s.AuthFile != "" {
		return nil
	}
	src := make([]byte, 32)
	if _, err := rand.Read(src); err != nil {
		return err
	}
	werr := writeNew(s.authPath(), []byte(hex.EncodeToString(src)+"\n"), 0o400)
	zero(src)
	if werr != nil && !errors.Is(werr, os.ErrExist) {
		return fmt.Errorf("keyd: write TPM auth file: %w", werr)
	}
	return nil
}

func (s *TPMStore) Provision() error {
	if s.Exists() {
		return fmt.Errorf("keyd: TPM blob %s already exists", s.Path)
	}
	if err := s.ensureAuth(); err != nil {
		return err
	}
	kek := make([]byte, KEKSize)
	if _, err := rand.Read(kek); err != nil {
		return err
	}
	defer zero(kek)
	b, err := s.sealBlob(kek)
	if err != nil {
		return err
	}
	return writeNew(s.Path, b, 0o400)
}

// Reseal seals the SAME KEK again under the current policy (s.PCRs and the
// authValue) and atomically replaces the blob. The existing blob must still
// unseal, so this upgrades a v1 (unprotected) blob or changes the PCR set;
// it cannot rescue a KEK whose PCRs already changed (that needs a new KEK
// and a re-wrap of the vault's master key, see deploy/KEYD-INSTALL.md).
func (s *TPMStore) Reseal() error {
	kek, err := s.Load()
	if err != nil {
		return fmt.Errorf("keyd: reseal needs the current blob to unseal first: %w", err)
	}
	defer zero(kek)
	if err := s.ensureAuth(); err != nil {
		return err
	}
	b, err := s.sealBlob(kek)
	if err != nil {
		return err
	}
	tmp := s.Path + ".reseal"
	_ = os.Remove(tmp)
	if err := writeNew(tmp, b, 0o400); err != nil {
		return err
	}
	// Prove the new blob returns the same KEK before it replaces the old.
	chk := *s
	chk.Path = tmp
	got, err := chk.Load()
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("keyd: resealed blob does not unseal: %w", err)
	}
	same := string(got) == string(kek)
	zero(got)
	if !same {
		_ = os.Remove(tmp)
		return errors.New("keyd: resealed blob returned a different KEK; old blob kept")
	}
	return os.Rename(tmp, s.Path)
}

// sealBlob seals kek under PolicyPCR(s.pcrSet(), current values) AND
// PolicyAuthValue and returns the marshalled blob file contents.
func (s *TPMStore) sealBlob(kek []byte) ([]byte, error) {
	pcrs := s.pcrSet()
	auth, err := s.authValue()
	if err != nil {
		return nil, err
	}
	defer zero(auth)
	t, err := s.dial()
	if err != nil {
		return nil, fmt.Errorf("keyd: open TPM: %w", err)
	}
	defer t.Close()
	dig, err := pcrDigest(t, pcrs)
	if err != nil {
		return nil, err
	}
	policy, err := kekPolicy(pcrs, dig)
	if err != nil {
		return nil, err
	}
	pri, pub, err := srk(t)
	if err != nil {
		return nil, err
	}
	defer flush(t, pri.ObjectHandle)

	rsp, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{
			Handle: pri.ObjectHandle,
			Name:   pri.Name,
			Auth: tpm2.HMAC(tpm2.TPMAlgSHA256, 16,
				tpm2.AESEncryption(128, tpm2.EncryptIn),
				tpm2.Salted(pri.ObjectHandle, *pub)),
		},
		InSensitive: tpm2.TPM2BSensitiveCreate{
			Sensitive: &tpm2.TPMSSensitiveCreate{
				UserAuth: tpm2.TPM2BAuth{Buffer: auth},
				Data:     tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: kek}),
			},
		},
		InPublic: tpm2.New2B(tpm2.TPMTPublic{
			Type:    tpm2.TPMAlgKeyedHash,
			NameAlg: tpm2.TPMAlgSHA256,
			// No UserWithAuth: the policy is the only way in. NoDA: a
			// PolicyPCR mismatch is not a DA event (only a failed authValue
			// HMAC is), and the authValue is 128-bit random so lockout adds
			// nothing against guessing; NoDA keeps a Restart=always loop with
			// a stale auth file from locking the TPM out for everyone.
			ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, NoDA: true},
			AuthPolicy:       tpm2.TPM2BDigest{Buffer: policy},
		}),
	}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("keyd: tpm seal KEK: %w", err)
	}
	return json.Marshal(tpmBlob{V: tpmBlobVersion, Private: tpm2.Marshal(rsp.OutPrivate), Public: tpm2.Marshal(rsp.OutPublic),
		PCRs: pcrs, Bank: "sha256"})
}

func (s *TPMStore) Load() ([]byte, error) {
	raw, err := os.ReadFile(s.Path)
	if err != nil {
		return nil, fmt.Errorf("keyd: TPM blob: %w", err)
	}
	var b tpmBlob
	if err := json.Unmarshal(raw, &b); err != nil || (b.V != 1 && b.V != tpmBlobVersion) {
		return nil, errors.New("keyd: corrupt TPM blob")
	}
	priv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](b.Private)
	if err != nil {
		return nil, fmt.Errorf("keyd: corrupt TPM blob: %w", err)
	}
	pubB, err := tpm2.Unmarshal[tpm2.TPM2BPublic](b.Public)
	if err != nil {
		return nil, fmt.Errorf("keyd: corrupt TPM blob: %w", err)
	}
	var auth []byte
	if b.V >= 2 {
		if len(b.PCRs) == 0 || b.Bank != "sha256" {
			return nil, errors.New("keyd: corrupt TPM blob (no PCR policy recorded)")
		}
		if auth, err = s.authValue(); err != nil {
			return nil, err
		}
		defer zero(auth)
	}
	t, err := s.dial()
	if err != nil {
		return nil, fmt.Errorf("keyd: open TPM: %w", err)
	}
	defer t.Close()
	pri, pub, err := srk(t)
	if err != nil {
		return nil, err
	}
	defer flush(t, pri.ObjectHandle)
	parent := tpm2.NamedHandle{Handle: pri.ObjectHandle, Name: pri.Name}
	ld, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{Handle: parent.Handle, Name: parent.Name, Auth: tpm2.PasswordAuth(nil)},
		InPrivate:    *priv,
		InPublic:     *pubB,
	}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("keyd: tpm load KEK (different TPM?): %w", err)
	}
	defer flush(t, ld.ObjectHandle)

	var itemAuth tpm2.Session
	if b.V >= 2 {
		sess, closeSess, err := tpm2.PolicySession(t, tpm2.TPMAlgSHA256, 16,
			tpm2.AESEncryption(128, tpm2.EncryptOut),
			tpm2.Salted(pri.ObjectHandle, *pub),
			tpm2.Auth(auth))
		if err != nil {
			return nil, fmt.Errorf("keyd: tpm start policy session: %w", err)
		}
		defer closeSess()
		// PcrDigest is left empty: the TPM folds the CURRENT PCR values
		// into the session digest, so a changed PCR yields a different
		// policy digest and Unseal fails with TPM_RC_POLICY_FAIL.
		if _, err := (tpm2.PolicyPCR{PolicySession: sess.Handle(), Pcrs: pcrSelection(b.PCRs)}).Execute(t); err != nil {
			return nil, fmt.Errorf("keyd: tpm policy PCR: %w", err)
		}
		if _, err := (tpm2.PolicyAuthValue{PolicySession: sess.Handle()}).Execute(t); err != nil {
			return nil, fmt.Errorf("keyd: tpm policy authValue: %w", err)
		}
		itemAuth = sess
	} else {
		slog.Warn("keyd: TPM blob is v1: sealed with an empty authValue and no PCR policy (CRYPTO-2); " +
			"re-provision it (deploy/KEYD-INSTALL.md, \"Re-sealing the TPM KEK\")")
		itemAuth = tpm2.HMAC(tpm2.TPMAlgSHA256, 16,
			tpm2.AESEncryption(128, tpm2.EncryptOut),
			tpm2.Salted(pri.ObjectHandle, *pub))
	}
	us, err := tpm2.Unseal{ItemHandle: tpm2.AuthHandle{
		Handle: ld.ObjectHandle, Name: ld.Name, Auth: itemAuth,
	}}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("keyd: tpm unseal KEK (PCR policy or authValue not satisfied): %w", err)
	}
	if len(us.OutData.Buffer) != KEKSize {
		zero(us.OutData.Buffer)
		return nil, errors.New("keyd: TPM KEK has wrong length")
	}
	return us.OutData.Buffer, nil
}

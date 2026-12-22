// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package bitwarden imports from Bitwarden and Vaultwarden: an unencrypted or
// password-protected (encrypted) JSON export, or the live vault through the
// API with an API key, decrypted locally with the master password.
//
// Crypto is Go stdlib + golang.org/x/crypto only. Every EncString's HMAC is
// verified, in constant time, before anything is decrypted.
package bitwarden

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
)

// KDF types.
const (
	KDFPBKDF2  = 0
	KDFArgon2i = 1 // Argon2id
)

// Limits on attacker-controlled KDF parameters (a hostile export must not be
// able to burn minutes of CPU or gigabytes of RAM before the MAC check).
const (
	minPBKDF2Iter = 1000 // Bitwarden's own floor is 5000; 1000 admits old test exports
	maxPBKDF2Iter = 10_000_000
	maxArgonMemMB = 1024
	maxArgonIter  = 100
	maxArgonPar   = 16
	maxArgonWork  = 4096 // memory(MB) × iterations
)

// KDF holds the key-derivation parameters of an account or export.
type KDF struct {
	Type        int
	Iterations  int
	MemoryMB    int
	Parallelism int
}

// ErrWrongPassword is returned when a MAC does not verify: the password is
// wrong or the data was tampered with (indistinguishable by design).
var ErrWrongPassword = errors.New("wrong password, or the data is corrupted")

func (k KDF) validate() error {
	switch k.Type {
	case KDFPBKDF2:
		if k.Iterations < minPBKDF2Iter || k.Iterations > maxPBKDF2Iter {
			return fmt.Errorf("unsupported PBKDF2 iteration count %d", k.Iterations)
		}
	case KDFArgon2i:
		if k.Iterations < 1 || k.Iterations > maxArgonIter ||
			k.MemoryMB < 1 || k.MemoryMB > maxArgonMemMB ||
			k.Parallelism < 1 || k.Parallelism > maxArgonPar ||
			k.MemoryMB*k.Iterations > maxArgonWork {
			return errors.New("unsupported Argon2id parameters")
		}
	default:
		return fmt.Errorf("unsupported KDF type %d", k.Type)
	}
	return nil
}

// MasterKey derives the 32-byte master key. salt is the account e-mail
// (lower-cased, trimmed) for a vault, or the export's salt for an export.
func MasterKey(password string, salt []byte, k KDF) ([]byte, error) {
	if err := k.validate(); err != nil {
		return nil, err
	}
	switch k.Type {
	case KDFArgon2i:
		h := sha256.Sum256(salt) // Bitwarden hashes the salt for Argon2id
		return argon2.IDKey([]byte(password), h[:], uint32(k.Iterations), uint32(k.MemoryMB)*1024, uint8(k.Parallelism), 32), nil
	default:
		return pbkdf2.Key([]byte(password), salt, k.Iterations, 32, sha256.New), nil
	}
}

// Key is an encryption key plus MAC key (64 bytes in Bitwarden's encoding).
type Key struct{ Enc, MAC []byte }

// Stretch expands a 32-byte master key into an enc/mac pair (HKDF-Expand,
// SHA-256, info "enc" / "mac").
func Stretch(master []byte) (Key, error) {
	if len(master) != 32 {
		return Key{}, errors.New("master key must be 32 bytes")
	}
	enc := make([]byte, 32)
	mac := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, master, []byte("enc")), enc); err != nil {
		return Key{}, err
	}
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, master, []byte("mac")), mac); err != nil {
		return Key{}, err
	}
	return Key{Enc: enc, MAC: mac}, nil
}

// KeyFromBytes splits a 64-byte user/cipher key.
func KeyFromBytes(b []byte) (Key, error) {
	if len(b) != 64 {
		return Key{}, fmt.Errorf("unsupported key length %d (only 64-byte AES-CBC/HMAC keys are supported)", len(b))
	}
	return Key{Enc: append([]byte(nil), b[:32]...), MAC: append([]byte(nil), b[32:]...)}, nil
}

// Bytes is the 64-byte encoding.
func (k Key) Bytes() []byte { return append(append([]byte(nil), k.Enc...), k.MAC...) }

const maxEncString = 64 << 20

// Decrypt decrypts an EncString of type 2 ("2.iv|ct|mac", AES-256-CBC with
// HMAC-SHA256 over iv‖ct). The MAC is verified in constant time before the
// ciphertext is touched. Any other type is refused rather than guessed at.
func Decrypt(s string, k Key) ([]byte, error) {
	if len(s) > maxEncString {
		return nil, errors.New("encrypted string too large")
	}
	typ, rest, ok := strings.Cut(s, ".")
	if !ok || typ != "2" {
		return nil, errors.New("unsupported encrypted-string type (only AES-CBC-256 + HMAC-SHA256, type 2, is supported)")
	}
	parts := strings.Split(rest, "|")
	if len(parts) != 3 {
		return nil, errors.New("malformed encrypted string")
	}
	iv, err1 := base64.StdEncoding.DecodeString(parts[0])
	ct, err2 := base64.StdEncoding.DecodeString(parts[1])
	mac, err3 := base64.StdEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(iv) != aes.BlockSize || len(mac) != sha256.Size ||
		len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("malformed encrypted string")
	}
	if len(k.Enc) != 32 || len(k.MAC) != 32 {
		return nil, errors.New("bad key length")
	}
	h := hmac.New(sha256.New, k.MAC)
	h.Write(iv)
	h.Write(ct)
	if subtle.ConstantTimeCompare(h.Sum(nil), mac) != 1 {
		return nil, ErrWrongPassword
	}
	block, err := aes.NewCipher(k.Enc)
	if err != nil {
		return nil, err
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)
	return unpad(pt)
}

func unpad(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("bad padding")
	}
	n := int(b[len(b)-1])
	if n == 0 || n > aes.BlockSize || n > len(b) {
		return nil, errors.New("bad padding")
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil, errors.New("bad padding")
		}
	}
	return b[:len(b)-n], nil
}

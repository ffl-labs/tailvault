// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package bitwarden

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
)

// Encrypt produces a type-2 EncString. The importer never needs it; it exists
// so tests and the live-check seeder can build vaults and encrypted exports
// (the decrypt side is verified against exports made by the real clients).
func Encrypt(plain []byte, k Key) (string, error) {
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}
	return encryptIV(plain, k, iv)
}

func encryptIV(plain []byte, k Key, iv []byte) (string, error) {
	block, err := aes.NewCipher(k.Enc)
	if err != nil {
		return "", err
	}
	n := aes.BlockSize - len(plain)%aes.BlockSize
	pt := append(append([]byte(nil), plain...), make([]byte, n)...)
	for i := len(plain); i < len(pt); i++ {
		pt[i] = byte(n)
	}
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, pt)
	h := hmac.New(sha256.New, k.MAC)
	h.Write(iv)
	h.Write(ct)
	e := base64.StdEncoding
	return "2." + e.EncodeToString(iv) + "|" + e.EncodeToString(ct) + "|" + e.EncodeToString(h.Sum(nil)), nil
}

// BuildPasswordProtectedExport encrypts a vault JSON body the way the
// Bitwarden clients do for "Password protected" JSON exports (test helper).
func BuildPasswordProtectedExport(body []byte, password, salt string, k KDF) ([]byte, error) {
	mk, err := MasterKey(password, []byte(salt), k)
	if err != nil {
		return nil, err
	}
	key, err := Stretch(mk)
	if err != nil {
		return nil, err
	}
	val, err := Encrypt([]byte("tailvault-validation"), key)
	if err != nil {
		return nil, err
	}
	data, err := Encrypt(body, key)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(encExport{
		Encrypted: true, PasswordProtected: true, Salt: salt, KDFType: k.Type,
		KDFIterations: k.Iterations, KDFMemory: k.MemoryMB, KDFParallelism: k.Parallelism,
		KeyValidation: val, Data: data,
	}, "", "  ")
}

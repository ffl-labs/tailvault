// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package human

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// softKey is a software ES256 WebAuthn authenticator (UV, discoverable).
type softKey struct {
	t      *testing.T
	rpID   string
	origin string
	credID []byte
	priv   *ecdsa.PrivateKey
	count  uint32
	noUV   bool // authenticator reports user-presence only (no UV flag)
}

func (k *softKey) flags(f byte) byte {
	if !k.noUV {
		f |= 0x04
	}
	return f
}

func newSoftKey(t *testing.T, rpID, origin string) *softKey {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &softKey{t: t, rpID: rpID, origin: origin, credID: id, priv: priv}
}

var b64 = base64.RawURLEncoding

func (k *softKey) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": k.origin, "crossOrigin": false})
	return b
}

// create answers PublicKeyCredentialCreationOptions (JSON) with an attestation.
func (k *softKey) create(opts map[string]any) json.RawMessage {
	pk := opts["publicKey"].(map[string]any)
	cd := k.clientData("webauthn.create", pk["challenge"].(string))
	rp := sha256.Sum256([]byte(k.rpID))
	pub, err := k.priv.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		k.t.Fatal(err)
	}
	x, y := pub[1:33], pub[33:65]
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		k.t.Fatal(err)
	}
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, k.flags(0x01|0x40|0x08|0x10)) // UP|AT|BE|BS (+UV): a synced passkey
	ad = binary.BigEndian.AppendUint32(ad, k.count)
	ad = append(ad, make([]byte, 16)...) // AAGUID
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(k.credID)))
	ad = append(ad, k.credID...)
	ad = append(ad, cose...)
	att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	if err != nil {
		k.t.Fatal(err)
	}
	return k.wrap(map[string]any{"clientDataJSON": b64.EncodeToString(cd), "attestationObject": b64.EncodeToString(att)})
}

// get answers PublicKeyCredentialRequestOptions with an assertion.
func (k *softKey) get(opts map[string]any, userHandle []byte) json.RawMessage {
	pk := opts["publicKey"].(map[string]any)
	cd := k.clientData("webauthn.get", pk["challenge"].(string))
	rp := sha256.Sum256([]byte(k.rpID))
	k.count++
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, k.flags(0x01|0x08|0x10))
	ad = binary.BigEndian.AppendUint32(ad, k.count)
	h := sha256.Sum256(cd)
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, sha256Sum(append(append([]byte{}, ad...), h[:]...)))
	if err != nil {
		k.t.Fatal(err)
	}
	resp := map[string]any{
		"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
		"signature": b64.EncodeToString(sig),
	}
	if userHandle != nil {
		resp["userHandle"] = b64.EncodeToString(userHandle)
	}
	return k.wrap(resp)
}

func sha256Sum(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

func (k *softKey) wrap(resp map[string]any) json.RawMessage {
	id := b64.EncodeToString(k.credID)
	b, _ := json.Marshal(map[string]any{"id": id, "rawId": id, "type": "public-key", "response": resp})
	return b
}

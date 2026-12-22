// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Wire formats shared by the server (S5) and the CLI/SDK (S16). Both sides
// MUST build signing strings with these functions.

const (
	SessionTTL       = 10 * time.Minute // agent session token lifetime
	SignatureMaxSkew = 60 * time.Second // |now - t| allowed on signatures
	StepUpTTL        = 5 * time.Minute  // operator step-up freshness

	OperatorCookie = "__Host-tailvault_session"
)

// KeyFingerprint is "SHA256:" + unpadded std base64 of SHA-256(pub),
// matching OpenSSH's fingerprint style.
func KeyFingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// EnrollSigningString is signed by the agent key in POST /v1/enroll to prove
// possession of the private key.
func EnrollSigningString(profile, keyFP string, ts int64) []byte {
	return []byte("tailvault-enroll-v1\n" + profile + "\n" + keyFP + "\n" + strconv.FormatInt(ts, 10))
}

// SessionSigningString is signed by the agent key in POST /v1/auth/session.
func SessionSigningString(keyFP string, ts int64, nonce string) []byte {
	return []byte("tailvault-session-v1\n" + keyFP + "\n" + strconv.FormatInt(ts, 10) + "\n" + nonce)
}

// RequestSigningString is what Tailvault-Signature signs on every
// authenticated request:
//
//	tailvault-req-v1\n METHOD\n request-target\n hex(sha256(body))\n hex(sha256(token))\n t\n nonce
//
// request-target is the path plus "?query" exactly as sent (r.URL.RequestURI()).
// An empty body hashes the empty string.
func RequestSigningString(method, requestTarget string, body []byte, token string, ts int64, nonce string) []byte {
	bh := sha256.Sum256(body)
	th := sha256.Sum256([]byte(token))
	return []byte(strings.Join([]string{
		"tailvault-req-v1",
		strings.ToUpper(method),
		requestTarget,
		hex.EncodeToString(bh[:]),
		hex.EncodeToString(th[:]),
		strconv.FormatInt(ts, 10),
		nonce,
	}, "\n"))
}

// SignatureHeader is the parsed Tailvault-Signature header:
//
//	Tailvault-Signature: t=1733270400,n=<nonce>,s=<base64url(sig)>
type SignatureHeader struct {
	TS    int64
	Nonce string // 16+ random bytes, base64url, unique per request
	Sig   []byte
}

// Format renders the header value.
func (h SignatureHeader) Format() string {
	return "t=" + strconv.FormatInt(h.TS, 10) + ",n=" + h.Nonce + ",s=" + base64.RawURLEncoding.EncodeToString(h.Sig)
}

// ParseSignatureHeader parses a Tailvault-Signature value.
func ParseSignatureHeader(v string) (SignatureHeader, error) {
	var h SignatureHeader
	var haveT, haveN, haveS bool
	for part := range strings.SplitSeq(v, ",") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return h, errors.New("signature header: malformed member")
		}
		switch k {
		case "t":
			ts, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				return h, errors.New("signature header: bad t")
			}
			h.TS, haveT = ts, true
		case "n":
			if val == "" {
				return h, errors.New("signature header: empty n")
			}
			h.Nonce, haveN = val, true
		case "s":
			sig, err := base64.RawURLEncoding.DecodeString(val)
			if err != nil || len(sig) != ed25519.SignatureSize {
				return h, errors.New("signature header: bad s")
			}
			h.Sig, haveS = sig, true
		}
	}
	if !haveT || !haveN || !haveS {
		return h, errors.New("signature header: t, n and s are required")
	}
	return h, nil
}

// ParseAuthorization extracts the token from "Authorization: Tailvault <token>".
func ParseAuthorization(v string) (token string, ok bool) {
	scheme, tok, found := strings.Cut(v, " ")
	if !found || !strings.EqualFold(scheme, AuthScheme) || strings.TrimSpace(tok) == "" {
		return "", false
	}
	return strings.TrimSpace(tok), true
}

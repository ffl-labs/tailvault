// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package crypto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
	"rsc.io/qr"
)

// RecoveryKit is shown once at init: the age X25519 identity (secret) that can
// unwrap MK_wrapped_recovery. The recipient (public) is kept by the server.
type RecoveryKit struct {
	Identity  string // AGE-SECRET-KEY-1...
	Recipient string // age1...
}

// GenerateRecoveryKit creates a fresh age X25519 recovery identity.
func GenerateRecoveryKit() (*RecoveryKit, error) {
	//lint:ignore SA1019 SPEC §3 mandates an age X25519 recovery identity
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, err
	}
	return &RecoveryKit{Identity: id.String(), Recipient: id.Recipient().String()}, nil
}

// Text renders the printable recovery kit.
func (r *RecoveryKit) Text() string {
	return "TAILVAULT RECOVERY KIT\n" +
		"Store offline. Anyone holding this can decrypt the vault master key.\n" +
		"Recipient: " + r.Recipient + "\n" +
		"Identity:  " + r.Identity + "\n"
}

// QR renders the identity as a terminal QR code (Unicode half blocks).
func (r *RecoveryKit) QR() (string, error) {
	c, err := qr.Encode(r.Identity, qr.M)
	if err != nil {
		return "", err
	}
	const q = 2 // quiet zone
	at := func(x, y int) bool {
		return x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.Black(x, y)
	}
	var sb strings.Builder
	for y := -q; y < c.Size+q; y += 2 {
		for x := -q; x < c.Size+q; x++ {
			t, b := at(x, y), at(x, y+1)
			switch {
			case t && b:
				sb.WriteString("█")
			case t:
				sb.WriteString("▀")
			case b:
				sb.WriteString("▄")
			default:
				sb.WriteString(" ")
			}
		}
		sb.WriteByte('\n')
	}
	return sb.String(), nil
}

// ParseIdentity extracts the AGE-SECRET-KEY from a pasted kit (full Text() output
// or the bare identity line).
func ParseIdentity(s string) (string, error) {
	for _, f := range strings.Fields(s) {
		if strings.HasPrefix(strings.ToUpper(f), "AGE-SECRET-KEY-1") {
			if _, err := age.ParseX25519Identity(f); err != nil {
				return "", fmt.Errorf("crypto: invalid recovery identity: %w", err)
			}
			return f, nil
		}
	}
	return "", errors.New("crypto: no recovery identity found")
}

// WrapRecovery seals mk to the age X25519 recipient.
func WrapRecovery(mk []byte, recipient string) ([]byte, error) {
	if len(mk) != KeySize {
		return nil, fmt.Errorf("crypto: master key must be %d bytes", KeySize)
	}
	//lint:ignore SA1019 SPEC §3 mandates an age X25519 recovery identity
	rcpt, err := age.ParseX25519Recipient(recipient)
	if err != nil {
		return nil, fmt.Errorf("crypto: invalid recipient: %w", err)
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, rcpt)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(mk); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// UnwrapRecovery recovers MK from wrapped using the kit identity (bare identity
// or full kit text). Caller should Zero the result.
func UnwrapRecovery(wrapped []byte, kit string) ([]byte, error) {
	ids, err := ParseIdentity(kit)
	if err != nil {
		return nil, err
	}
	id, err := age.ParseX25519Identity(ids)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(bytes.NewReader(wrapped), id)
	if err != nil {
		return nil, fmt.Errorf("crypto: recovery unwrap failed: %w", err)
	}
	mk, err := io.ReadAll(io.LimitReader(r, KeySize+1))
	if err != nil {
		return nil, fmt.Errorf("crypto: recovery unwrap failed: %w", err)
	}
	if len(mk) != KeySize {
		Zero(mk)
		return nil, errors.New("crypto: recovered key has wrong length")
	}
	return mk, nil
}

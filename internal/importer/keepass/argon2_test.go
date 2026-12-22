// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keepass

import (
	"bytes"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/argon2"
)

// RFC 9106 §5 test vectors: password 32×0x01, salt 16×0x02, secret 8×0x03,
// associated data 12×0x04, t=3, m=32 KiB, p=4, tag length 32.
func TestArgon2RFC9106Vectors(t *testing.T) {
	for _, c := range []struct {
		name string
		typ  argonType
		tag  string
	}{
		{"argon2d", argon2d, "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"},
		{"argon2i", argon2i, "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"},
		{"argon2id", argon2id, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"},
	} {
		got, err := argon2Key(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 16), argonParams{
			typ: c.typ, version: 0x13, time: 3, memKiB: 32, threads: 4, keyLen: 32,
			secret: bytes.Repeat([]byte{3}, 8), adata: bytes.Repeat([]byte{4}, 12),
		})
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(got) != c.tag {
			t.Errorf("%s: got %x want %s", c.name, got, c.tag)
		}
	}
}

// The d implementation shares every line with i/id except the addressing mode,
// so matching x/crypto for i and id across parameter shapes is the second leg.
func TestArgon2MatchesXCrypto(t *testing.T) {
	pw, salt := []byte("password"), []byte("somesaltsomesalt")
	for _, c := range []struct{ t, m, p, n uint32 }{
		{1, 8, 1, 32}, {2, 64, 1, 32}, {3, 64, 2, 32}, {2, 256, 4, 64}, {4, 1024, 3, 16}, {1, 100, 2, 100}, {2, 2048, 8, 24},
	} {
		wantID := argon2.IDKey(pw, salt, c.t, c.m, uint8(c.p), c.n)
		wantI := argon2.Key(pw, salt, c.t, c.m, uint8(c.p), c.n)
		gotID, err := argon2Key(pw, salt, argonParams{typ: argon2id, version: 0x13, time: c.t, memKiB: c.m, threads: c.p, keyLen: c.n})
		if err != nil || !bytes.Equal(gotID, wantID) {
			t.Errorf("id %+v: %x vs %x (%v)", c, gotID, wantID, err)
		}
		gotI, err := argon2Key(pw, salt, argonParams{typ: argon2i, version: 0x13, time: c.t, memKiB: c.m, threads: c.p, keyLen: c.n})
		if err != nil || !bytes.Equal(gotI, wantI) {
			t.Errorf("i %+v: %x vs %x (%v)", c, gotI, wantI, err)
		}
	}
}

func TestArgon2RejectsBadParams(t *testing.T) {
	for _, p := range []argonParams{
		{typ: argon2d, version: 0x13, time: 0, memKiB: 64, threads: 1, keyLen: 32},
		{typ: argon2d, version: 0x13, time: 1, memKiB: 7, threads: 1, keyLen: 32},
		{typ: argon2d, version: 0x13, time: 1, memKiB: 64, threads: 0, keyLen: 32},
		{typ: argon2d, version: 0x99, time: 1, memKiB: 64, threads: 1, keyLen: 32},
		{typ: 7, version: 0x13, time: 1, memKiB: 64, threads: 1, keyLen: 32},
		{typ: argon2d, version: 0x13, time: 1, memKiB: 64, threads: 1, keyLen: 2},
	} {
		if _, err := argon2Key([]byte("x"), []byte("saltsalt"), p); err == nil {
			t.Errorf("accepted %+v", p)
		}
	}
}

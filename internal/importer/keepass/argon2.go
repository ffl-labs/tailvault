// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keepass

// Argon2 (RFC 9106) with all three variants, secret and associated data.
//
// golang.org/x/crypto/argon2 only exports Argon2i and Argon2id, but KeePass
// and KeePassXC default to Argon2d, so the KDF is implemented here on top of
// x/crypto/blake2b. It is a straightforward sequential implementation: the
// tests check it against the RFC 9106 test vectors for d, i and id and against
// x/crypto/argon2 for i and id.

import (
	"encoding/binary"
	"errors"
	"math/bits"

	"golang.org/x/crypto/blake2b"
)

type argonType uint32

const (
	argon2d  argonType = 0
	argon2i  argonType = 1
	argon2id argonType = 2
)

const (
	argonBlockWords = 128 // 1024 bytes
	argonSyncPoints = 4
)

type argonParams struct {
	typ     argonType
	version uint32 // 0x10 or 0x13
	time    uint32
	memKiB  uint32
	threads uint32
	keyLen  uint32
	secret  []byte
	adata   []byte
}

type block [argonBlockWords]uint64

func argon2Key(password, salt []byte, p argonParams) ([]byte, error) {
	if p.threads < 1 || p.time < 1 || p.keyLen < 4 || p.memKiB < 8*p.threads {
		return nil, errors.New("invalid Argon2 parameters")
	}
	if p.version != 0x10 && p.version != 0x13 {
		return nil, errors.New("unsupported Argon2 version")
	}
	if p.typ > argon2id {
		return nil, errors.New("unsupported Argon2 type")
	}
	h0, err := argonH0(password, salt, p)
	if err != nil {
		return nil, err
	}
	memory := p.memKiB / (argonSyncPoints * p.threads) * (argonSyncPoints * p.threads)
	laneLen := memory / p.threads
	segLen := laneLen / argonSyncPoints
	B := make([]block, memory)

	var seed [72]byte
	copy(seed[:64], h0)
	for lane := uint32(0); lane < p.threads; lane++ {
		binary.LittleEndian.PutUint32(seed[68:], lane)
		for i := uint32(0); i < 2; i++ {
			binary.LittleEndian.PutUint32(seed[64:], i)
			buf, err := blake2bLong(1024, seed[:])
			if err != nil {
				return nil, err
			}
			readBlock(&B[lane*laneLen+i], buf)
		}
	}

	for pass := uint32(0); pass < p.time; pass++ {
		for slice := uint32(0); slice < argonSyncPoints; slice++ {
			for lane := uint32(0); lane < p.threads; lane++ {
				fillSegment(B, p, pass, slice, lane, laneLen, segLen, memory)
			}
		}
	}

	var final block
	for lane := uint32(0); lane < p.threads; lane++ {
		last := &B[lane*laneLen+laneLen-1]
		for i := range final {
			final[i] ^= last[i]
		}
	}
	var raw [1024]byte
	for i, w := range final {
		binary.LittleEndian.PutUint64(raw[i*8:], w)
	}
	return blake2bLong(p.keyLen, raw[:])
}

func argonH0(password, salt []byte, p argonParams) ([]byte, error) {
	h, err := blake2b.New512(nil)
	if err != nil {
		return nil, err
	}
	var w [4]byte
	put := func(v uint32) {
		binary.LittleEndian.PutUint32(w[:], v)
		h.Write(w[:])
	}
	put(p.threads)
	put(p.keyLen)
	put(p.memKiB)
	put(p.time)
	put(p.version)
	put(uint32(p.typ))
	put(uint32(len(password)))
	h.Write(password)
	put(uint32(len(salt)))
	h.Write(salt)
	put(uint32(len(p.secret)))
	h.Write(p.secret)
	put(uint32(len(p.adata)))
	h.Write(p.adata)
	return h.Sum(nil), nil
}

// blake2bLong is H' of RFC 9106 §3.3 (variable-length hash).
func blake2bLong(n uint32, in []byte) ([]byte, error) {
	var l [4]byte
	binary.LittleEndian.PutUint32(l[:], n)
	if n <= 64 {
		h, err := blake2b.New(int(n), nil)
		if err != nil {
			return nil, err
		}
		h.Write(l[:])
		h.Write(in)
		return h.Sum(nil), nil
	}
	out := make([]byte, 0, n)
	h, _ := blake2b.New512(nil)
	h.Write(l[:])
	h.Write(in)
	v := h.Sum(nil)
	out = append(out, v[:32]...)
	rem := int(n) - 32
	for rem > 64 {
		h, _ = blake2b.New512(nil)
		h.Write(v)
		v = h.Sum(nil)
		out = append(out, v[:32]...)
		rem -= 32
	}
	h, err := blake2b.New(rem, nil)
	if err != nil {
		return nil, err
	}
	h.Write(v)
	return append(out, h.Sum(nil)...), nil
}

func readBlock(b *block, buf []byte) {
	for i := range b {
		b[i] = binary.LittleEndian.Uint64(buf[i*8:])
	}
}

func fillSegment(B []block, p argonParams, pass, slice, lane, laneLen, segLen, memory uint32) {
	dataIndependent := p.typ == argon2i || (p.typ == argon2id && pass == 0 && slice < argonSyncPoints/2)
	var addr, input, zero block
	if dataIndependent {
		input[0] = uint64(pass)
		input[1] = uint64(lane)
		input[2] = uint64(slice)
		input[3] = uint64(memory)
		input[4] = uint64(p.time)
		input[5] = uint64(p.typ)
	}
	start := uint32(0)
	if pass == 0 && slice == 0 {
		start = 2
		if dataIndependent {
			nextAddresses(&addr, &input, &zero)
		}
	}
	cur := lane*laneLen + slice*segLen + start
	var prev uint32
	if cur%laneLen == 0 {
		prev = cur + laneLen - 1
	} else {
		prev = cur - 1
	}
	for i := start; i < segLen; i++ {
		if cur%laneLen == 1 {
			prev = cur - 1
		}
		var rnd uint64
		if dataIndependent {
			if i%argonBlockWords == 0 {
				nextAddresses(&addr, &input, &zero)
			}
			rnd = addr[i%argonBlockWords]
		} else {
			rnd = B[prev][0]
		}
		refLane := uint32(rnd>>32) % p.threads
		if pass == 0 && slice == 0 {
			refLane = lane
		}
		refIdx := indexAlpha(pass, slice, i, laneLen, segLen, p.threads, uint32(rnd&0xffffffff), refLane == lane)
		ref := &B[refLane*laneLen+refIdx]
		withXOR := p.version != 0x10 && pass > 0
		fillBlock(&B[prev], ref, &B[cur], withXOR)
		cur++
		prev = cur - 1
	}
}

func indexAlpha(pass, slice, idx, laneLen, segLen, lanes, j1 uint32, sameLane bool) uint32 {
	var area uint32
	switch {
	case pass == 0:
		if slice == 0 {
			area = idx - 1
		} else if sameLane {
			area = slice*segLen + idx - 1
		} else if idx == 0 {
			area = slice*segLen - 1
		} else {
			area = slice * segLen
		}
	default:
		if sameLane {
			area = laneLen - segLen + idx - 1
		} else if idx == 0 {
			area = laneLen - segLen - 1
		} else {
			area = laneLen - segLen
		}
	}
	rel := uint64(j1)
	rel = rel * rel >> 32
	rel = uint64(area) - 1 - (uint64(area) * rel >> 32)
	var startPos uint32
	if pass != 0 && slice != argonSyncPoints-1 {
		startPos = (slice + 1) * segLen
	}
	return (startPos + uint32(rel)) % laneLen
}

func nextAddresses(addr, input, zero *block) {
	input[6]++
	fillBlock(zero, input, addr, false)
	fillBlock(zero, addr, addr, false)
}

// fillBlock computes next = G(x, y) (^ next when xor).
func fillBlock(x, y, next *block, xor bool) {
	var r, t block
	for i := range r {
		r[i] = x[i] ^ y[i]
	}
	t = r
	if xor {
		for i := range next {
			t[i] ^= next[i]
		}
	}
	// rows
	for i := 0; i < 8; i++ {
		perm(&r, 16*i, 16*i+1, 16*i+2, 16*i+3, 16*i+4, 16*i+5, 16*i+6, 16*i+7,
			16*i+8, 16*i+9, 16*i+10, 16*i+11, 16*i+12, 16*i+13, 16*i+14, 16*i+15)
	}
	// columns
	for i := 0; i < 8; i++ {
		perm(&r, 2*i, 2*i+1, 2*i+16, 2*i+17, 2*i+32, 2*i+33, 2*i+48, 2*i+49,
			2*i+64, 2*i+65, 2*i+80, 2*i+81, 2*i+96, 2*i+97, 2*i+112, 2*i+113)
	}
	for i := range next {
		next[i] = t[i] ^ r[i]
	}
}

func gb(a, b, c, d uint64) (uint64, uint64, uint64, uint64) {
	a = a + b + 2*uint64(uint32(a))*uint64(uint32(b))
	d = bits.RotateLeft64(d^a, -32)
	c = c + d + 2*uint64(uint32(c))*uint64(uint32(d))
	b = bits.RotateLeft64(b^c, -24)
	a = a + b + 2*uint64(uint32(a))*uint64(uint32(b))
	d = bits.RotateLeft64(d^a, -16)
	c = c + d + 2*uint64(uint32(c))*uint64(uint32(d))
	b = bits.RotateLeft64(b^c, -63)
	return a, b, c, d
}

func perm(v *block, i0, i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13, i14, i15 int) {
	v[i0], v[i4], v[i8], v[i12] = gb(v[i0], v[i4], v[i8], v[i12])
	v[i1], v[i5], v[i9], v[i13] = gb(v[i1], v[i5], v[i9], v[i13])
	v[i2], v[i6], v[i10], v[i14] = gb(v[i2], v[i6], v[i10], v[i14])
	v[i3], v[i7], v[i11], v[i15] = gb(v[i3], v[i7], v[i11], v[i15])
	v[i0], v[i5], v[i10], v[i15] = gb(v[i0], v[i5], v[i10], v[i15])
	v[i1], v[i6], v[i11], v[i12] = gb(v[i1], v[i6], v[i11], v[i12])
	v[i2], v[i7], v[i8], v[i13] = gb(v[i2], v[i7], v[i8], v[i13])
	v[i3], v[i4], v[i9], v[i14] = gb(v[i3], v[i4], v[i9], v[i14])
}

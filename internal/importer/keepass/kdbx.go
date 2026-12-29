// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package keepass imports from KeePass databases (.kdbx, format version 4).
//
// Supported: AES-KDF and Argon2d/Argon2id key derivation, AES-256-CBC and
// ChaCha20 payload ciphers, gzip or no compression, Salsa20 and ChaCha20 inner
// stream, password and/or key file. Crypto is Go stdlib + golang.org/x/crypto.
//
// Order of operations on an untrusted file: bounded header parse → SHA-256 of
// the header → key derivation (parameters capped) → header HMAC (constant
// time) → every block's HMAC (constant time) before that block is decrypted
// → bounded decompression → bounded XML parse. A wrong password therefore
// fails at the header HMAC, before anything is decrypted.
package keepass

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/salsa20"
)

// Limits on a hostile file. Variables so tests can lower them.
var (
	maxFileBytes     int64  = 512 << 20
	maxPayloadBytes  int64  = 256 << 20 // decrypted + inflated size
	maxBlockBytes    uint32 = 64 << 20
	maxHeaderBytes          = 4 << 20
	maxAESRounds     uint64 = 500_000_000
	maxArgonMemKiB   uint64 = 1 << 20 // 1 GiB
	maxArgonWork     uint64 = 8 << 20 // KiB × passes
	maxArgonThreads  uint64 = 64
	maxInnerBinaries        = 100000
)

// ErrWrongCredentials means the header HMAC did not verify: wrong password or
// key file (or a tampered header).
var ErrWrongCredentials = errors.New("wrong password or key file (nothing was imported)")

var (
	sig1 = uint32(0x9AA2D903)
	sig2 = uint32(0xB54BFB67)

	uuidAES      = [16]byte{0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff}
	uuidChaCha20 = [16]byte{0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a}
	uuidKDFAES   = [16]byte{0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea}
	uuidArgon2d  = [16]byte{0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c}
	uuidArgon2id = [16]byte{0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6}
)

// Creds are the database credentials. Password is used when HavePassword.
type Creds struct {
	Password     string
	HavePassword bool
	KeyFile      []byte // contents; nil = none
}

func (c Creds) composite() ([]byte, error) {
	var parts []byte
	if c.HavePassword {
		// KDBX mandates SHA-256 of the password as the first composite-key
		// component; the slow KDF (Argon2/AES-KDF) is applied afterwards. Not a
		// choice we can change without breaking the file format.
		h := sha256.Sum256([]byte(c.Password))
		parts = append(parts, h[:]...)
	}
	if c.KeyFile != nil {
		k, err := parseKeyFile(c.KeyFile)
		if err != nil {
			return nil, err
		}
		parts = append(parts, k...)
	}
	if len(parts) == 0 {
		return nil, errors.New("no password or key file")
	}
	h := sha256.Sum256(parts)
	return h[:], nil
}

type header struct {
	cipher      [16]byte
	compression uint32
	masterSeed  []byte
	iv          []byte
	kdf         map[string]any
	raw         []byte
}

type reader struct {
	b   []byte
	pos int
}

func (r *reader) take(n int) ([]byte, error) {
	if n < 0 || n > len(r.b)-r.pos {
		return nil, errTruncated
	}
	out := r.b[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

var errTruncated = errors.New("truncated or corrupt KDBX file")

func (r *reader) u8() (byte, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *reader) u32() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func parseHeader(data []byte) (*header, int, error) {
	r := &reader{b: data}
	s1, err := r.u32()
	if err != nil {
		return nil, 0, errNotKDBX
	}
	s2, err := r.u32()
	if err != nil || s1 != sig1 || s2 != sig2 {
		return nil, 0, errNotKDBX
	}
	ver, err := r.u32()
	if err != nil {
		return nil, 0, errTruncated
	}
	major := ver >> 16
	if major != 4 {
		if major == 3 || major == 2 {
			return nil, 0, fmt.Errorf("KDBX %d is not supported (only KDBX 4): open the database in KeePass/KeePassXC and save it as KDBX 4", major)
		}
		return nil, 0, fmt.Errorf("unsupported KDBX version %d.%d", major, ver&0xffff)
	}
	h := &header{}
	seen := map[byte]bool{}
	for {
		id, err := r.u8()
		if err != nil {
			return nil, 0, errTruncated
		}
		n, err := r.u32()
		if err != nil {
			return nil, 0, errTruncated
		}
		if n > uint32(maxHeaderBytes) {
			return nil, 0, errors.New("KDBX header field too large")
		}
		val, err := r.take(int(n))
		if err != nil {
			return nil, 0, err
		}
		if r.pos > maxHeaderBytes {
			return nil, 0, errors.New("KDBX header too large")
		}
		if seen[id] && id != 0 {
			return nil, 0, errors.New("duplicate KDBX header field")
		}
		seen[id] = true
		switch id {
		case 0:
			h.raw = data[:r.pos]
			return h, r.pos, h.check()
		case 2:
			if len(val) != 16 {
				return nil, 0, errors.New("bad cipher id")
			}
			copy(h.cipher[:], val)
		case 3:
			if len(val) != 4 {
				return nil, 0, errors.New("bad compression flag")
			}
			h.compression = binary.LittleEndian.Uint32(val)
		case 4:
			h.masterSeed = append([]byte(nil), val...)
		case 7:
			h.iv = append([]byte(nil), val...)
		case 11:
			if h.kdf, err = parseVariantDict(val); err != nil {
				return nil, 0, err
			}
		}
	}
}

var errNotKDBX = errors.New("not a KDBX file")

func (h *header) check() error {
	switch {
	case h.cipher == [16]byte{}, h.masterSeed == nil, h.iv == nil, h.kdf == nil:
		return errors.New("incomplete KDBX header")
	case len(h.masterSeed) != 32:
		return errors.New("bad master seed length")
	case h.compression > 1:
		return errors.New("unsupported compression")
	}
	switch h.cipher {
	case uuidAES:
		if len(h.iv) != 16 {
			return errors.New("bad IV length")
		}
	case uuidChaCha20:
		if len(h.iv) != 12 {
			return errors.New("bad IV length")
		}
	default:
		return errors.New("unsupported payload cipher (only AES-256 and ChaCha20)")
	}
	return nil
}

func parseVariantDict(b []byte) (map[string]any, error) {
	r := &reader{b: b}
	v, err := r.take(2)
	if err != nil || v[1] != 1 {
		return nil, errors.New("unsupported KDF parameter format")
	}
	out := map[string]any{}
	for n := 0; ; n++ {
		if n > 64 {
			return nil, errors.New("too many KDF parameters")
		}
		t, err := r.u8()
		if err != nil {
			return nil, errTruncated
		}
		if t == 0 {
			return out, nil
		}
		kl, err := r.u32()
		if err != nil || kl > 256 {
			return nil, errors.New("bad KDF parameter name")
		}
		k, err := r.take(int(kl))
		if err != nil {
			return nil, err
		}
		vl, err := r.u32()
		if err != nil || vl > 1<<20 {
			return nil, errors.New("bad KDF parameter value")
		}
		val, err := r.take(int(vl))
		if err != nil {
			return nil, err
		}
		switch t {
		case 0x04, 0x0C:
			if len(val) != 4 {
				return nil, errors.New("bad KDF parameter")
			}
			out[string(k)] = uint64(binary.LittleEndian.Uint32(val))
		case 0x05, 0x0D:
			if len(val) != 8 {
				return nil, errors.New("bad KDF parameter")
			}
			out[string(k)] = binary.LittleEndian.Uint64(val)
		case 0x08:
			out[string(k)] = len(val) == 1 && val[0] != 0
		case 0x18:
			out[string(k)] = string(val)
		case 0x42:
			out[string(k)] = append([]byte(nil), val...)
		default:
			return nil, errors.New("unknown KDF parameter type")
		}
	}
}

func dictUint(d map[string]any, k string) (uint64, bool) {
	v, ok := d[k].(uint64)
	return v, ok
}

func dictBytes(d map[string]any, k string) ([]byte, bool) {
	v, ok := d[k].([]byte)
	return v, ok
}

// transformKey runs the database KDF over the composite key. Every parameter
// that costs memory or time is capped before work starts.
func (h *header) transformKey(ctx context.Context, composite []byte) ([]byte, error) {
	uid, ok := dictBytes(h.kdf, "$UUID")
	if !ok || len(uid) != 16 {
		return nil, errors.New("missing KDF id")
	}
	var id [16]byte
	copy(id[:], uid)
	switch id {
	case uuidKDFAES:
		seed, ok1 := dictBytes(h.kdf, "S")
		rounds, ok2 := dictUint(h.kdf, "R")
		if !ok1 || !ok2 || len(seed) != 32 || rounds == 0 {
			return nil, errors.New("bad AES-KDF parameters")
		}
		if rounds > maxAESRounds {
			return nil, fmt.Errorf("AES-KDF rounds %d exceed the importer limit (%d)", rounds, maxAESRounds)
		}
		blk, err := aes.NewCipher(seed)
		if err != nil {
			return nil, err
		}
		k := append([]byte(nil), composite...)
		for i := uint64(0); i < rounds; i++ {
			blk.Encrypt(k[:16], k[:16])
			blk.Encrypt(k[16:], k[16:])
			if i&0xfffff == 0 && ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		out := sha256.Sum256(k)
		return out[:], nil
	case uuidArgon2d, uuidArgon2id:
		salt, ok1 := dictBytes(h.kdf, "S")
		par, ok2 := dictUint(h.kdf, "P")
		mem, ok3 := dictUint(h.kdf, "M")
		iter, ok4 := dictUint(h.kdf, "I")
		if !ok1 || !ok2 || !ok3 || !ok4 || len(salt) < 8 || len(salt) > 1024 || par == 0 || iter == 0 {
			return nil, errors.New("bad Argon2 parameters")
		}
		ver := uint64(0x13)
		if v, ok := dictUint(h.kdf, "V"); ok {
			ver = v
		}
		memKiB := mem / 1024
		if par > maxArgonThreads || memKiB > maxArgonMemKiB || memKiB < 8*par ||
			iter > 1<<20 || memKiB*iter > maxArgonWork {
			return nil, fmt.Errorf("Argon2 parameters (memory %d MiB, %d iterations, %d threads) exceed the importer limits", mem>>20, iter, par)
		}
		key, _ := dictBytes(h.kdf, "K")
		ad, _ := dictBytes(h.kdf, "A")
		typ := argon2d
		if id == uuidArgon2id {
			typ = argon2id
		}
		return argon2Key(composite, salt, argonParams{
			typ: typ, version: uint32(ver), time: uint32(iter), memKiB: uint32(memKiB), threads: uint32(par),
			keyLen: 32, secret: key, adata: ad,
		})
	}
	return nil, errors.New("unsupported KDF (only AES-KDF, Argon2d and Argon2id)")
}

// Open decrypts a KDBX 4 file and returns its XML document and the inner
// random-stream parameters.
func decryptKDBX(ctx context.Context, data []byte, creds Creds) ([]byte, error) {
	if int64(len(data)) > maxFileBytes {
		return nil, fmt.Errorf("database is larger than %d MiB", maxFileBytes>>20)
	}
	h, pos, err := parseHeader(data)
	if err != nil {
		return nil, err
	}
	if len(data) < pos+64 {
		return nil, errTruncated
	}
	wantSHA, wantMAC := data[pos:pos+32], data[pos+32:pos+64]
	if sum := sha256.Sum256(h.raw); !hmac.Equal(sum[:], wantSHA) {
		return nil, errors.New("KDBX header is corrupt (checksum mismatch)")
	}
	composite, err := creds.composite()
	if err != nil {
		return nil, err
	}
	transformed, err := h.transformKey(ctx, composite)
	if err != nil {
		return nil, err
	}
	cipherKey := sha256Sum(h.masterSeed, transformed)
	hmacKey := sha512Sum(h.masterSeed, transformed, []byte{1})
	mac := hmac.New(sha256.New, blockKey(hmacKey, ^uint64(0)))
	mac.Write(h.raw)
	if !hmac.Equal(mac.Sum(nil), wantMAC) {
		return nil, ErrWrongCredentials
	}

	// HMAC-protected blocks: verify each block before any decryption.
	rd := &reader{b: data, pos: pos + 64}
	var ct []byte
	for idx := uint64(0); ; idx++ {
		bm, err := rd.take(32)
		if err != nil {
			return nil, err
		}
		size, err := rd.u32()
		if err != nil {
			return nil, err
		}
		if size > maxBlockBytes || int64(len(ct))+int64(size) > maxPayloadBytes {
			return nil, errors.New("KDBX payload is larger than the importer limit")
		}
		blk, err := rd.take(int(size))
		if err != nil {
			return nil, err
		}
		m := hmac.New(sha256.New, blockKey(hmacKey, idx))
		var hdr [12]byte
		binary.LittleEndian.PutUint64(hdr[:8], idx)
		binary.LittleEndian.PutUint32(hdr[8:], size)
		m.Write(hdr[:])
		m.Write(blk)
		if !hmac.Equal(m.Sum(nil), bm) {
			return nil, errors.New("KDBX block authentication failed (file is corrupt or tampered with)")
		}
		if size == 0 {
			break
		}
		ct = append(ct, blk...)
	}

	var pt []byte
	switch h.cipher {
	case uuidAES:
		if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
			return nil, errors.New("bad payload length")
		}
		b, err := aes.NewCipher(cipherKey)
		if err != nil {
			return nil, err
		}
		pt = make([]byte, len(ct))
		cipher.NewCBCDecrypter(b, h.iv).CryptBlocks(pt, ct)
		n := int(pt[len(pt)-1])
		if n == 0 || n > aes.BlockSize || n > len(pt) {
			return nil, errors.New("bad payload padding")
		}
		pt = pt[:len(pt)-n]
	case uuidChaCha20:
		c, err := chacha20.NewUnauthenticatedCipher(cipherKey, h.iv)
		if err != nil {
			return nil, err
		}
		pt = make([]byte, len(ct))
		c.XORKeyStream(pt, ct)
	}
	if h.compression == 1 {
		zr, err := gzip.NewReader(bytes.NewReader(pt))
		if err != nil {
			return nil, errors.New("payload is not valid gzip")
		}
		out, err := io.ReadAll(io.LimitReader(zr, maxPayloadBytes+1))
		if err != nil {
			return nil, errors.New("payload is not valid gzip")
		}
		if int64(len(out)) > maxPayloadBytes {
			return nil, errors.New("decompressed payload is larger than the importer limit")
		}
		pt = out
	}
	return pt, nil
}

func blockKey(hmacKey []byte, idx uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], idx)
	return sha512Sum(b[:], hmacKey)
}

func sha256Sum(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func sha512Sum(parts ...[]byte) []byte {
	h := sha512.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// innerHeader parses the KDBX 4 inner header at the start of the decrypted
// payload and returns the inner stream keystream function plus the XML.
type innerStream struct {
	id  uint32
	key []byte
}

func parseInner(pt []byte) (innerStream, []byte, error) {
	r := &reader{b: pt}
	var st innerStream
	bins := 0
	for {
		id, err := r.u8()
		if err != nil {
			return st, nil, errTruncated
		}
		n, err := r.u32()
		if err != nil {
			return st, nil, errTruncated
		}
		val, err := r.take(int(min(n, uint32(len(pt))+1)))
		if err != nil {
			return st, nil, err
		}
		switch id {
		case 0:
			if st.key == nil {
				return st, nil, errors.New("missing inner stream key")
			}
			return st, pt[r.pos:], nil
		case 1:
			if len(val) != 4 {
				return st, nil, errors.New("bad inner stream id")
			}
			st.id = binary.LittleEndian.Uint32(val)
		case 2:
			st.key = append([]byte(nil), val...)
		case 3:
			if bins++; bins > maxInnerBinaries {
				return st, nil, errors.New("too many attachments")
			}
		}
	}
}

// keystream returns n bytes of the inner random stream (protected values are
// XORed with consecutive slices of it, in document order).
func (s innerStream) keystream(n int) ([]byte, error) {
	out := make([]byte, n)
	switch s.id {
	case 3: // ChaCha20
		h := sha512.Sum512(s.key)
		c, err := chacha20.NewUnauthenticatedCipher(h[:32], h[32:44])
		if err != nil {
			return nil, err
		}
		c.XORKeyStream(out, out)
	case 2: // Salsa20
		k := sha256.Sum256(s.key)
		nonce := []byte{0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A}
		var key [32]byte
		copy(key[:], k[:])
		salsa20.XORKeyStream(out, out, nonce, &key)
	default:
		return nil, errors.New("unsupported inner stream cipher")
	}
	return out, nil
}

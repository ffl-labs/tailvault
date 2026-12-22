// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keepass

// A minimal KDBX 4 writer used only to build test databases (including
// hostile ones). It is an independent encoder of the format as documented in
// the KeePass source; the reader is additionally checked against databases
// produced by KeePassXC (see testdata/README.md).

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"html"
	"strings"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/salsa20"
)

type genField struct {
	key, val  string
	protected bool
}

type genEntry struct {
	uuid    byte // first byte of the UUID (rest zero)
	fields  []genField
	history [][]genField
}

type genGroup struct {
	name    string
	uuid    byte
	entries []genEntry
	groups  []genGroup
}

type genOpts struct {
	cipher     [16]byte // uuidAES | uuidChaCha20
	kdf        string   // "aes" | "argon2d" | "argon2id"
	argonMemKB uint64
	argonIter  uint64
	argonPar   uint64
	aesRounds  uint64
	gzip       bool
	inner      uint32 // 2 salsa20, 3 chacha20
	password   string
	keyFile    []byte
	noPassword bool
	version    uint32 // header version, default 4.0
	recycle    byte   // RecycleBinUUID first byte (0 = none)
	// hostile / corruption switches
	skipKDF     bool   // do not run the KDF (parameters are only declared)
	xmlOverride []byte // use this document instead of the generated one
	blockSize   int
	rawPayload  []byte // replace the inner payload (pre-compression)
}

func uuidB64(b byte) string {
	var u [16]byte
	u[0] = b
	return base64.StdEncoding.EncodeToString(u[:])
}

func emitField(sb *strings.Builder, f genField, enc func(string) string) {
	sb.WriteString("<String><Key>" + html.EscapeString(f.key) + "</Key>")
	if f.protected {
		sb.WriteString(`<Value Protected="True">` + enc(f.val) + "</Value>")
	} else {
		sb.WriteString("<Value>" + html.EscapeString(f.val) + "</Value>")
	}
	sb.WriteString("</String>")
}

func emitGroup(sb *strings.Builder, g genGroup, enc func(string) string) {
	sb.WriteString("<Group><UUID>" + uuidB64(g.uuid) + "</UUID><Name>" + html.EscapeString(g.name) + "</Name>")
	for _, e := range g.entries {
		sb.WriteString("<Entry><UUID>" + uuidB64(e.uuid) + "</UUID>")
		for _, f := range e.fields {
			emitField(sb, f, enc)
		}
		if len(e.history) > 0 {
			sb.WriteString("<History>")
			for _, h := range e.history {
				sb.WriteString("<Entry><UUID>" + uuidB64(e.uuid) + "</UUID>")
				for _, f := range h {
					emitField(sb, f, enc)
				}
				sb.WriteString("</Entry>")
			}
			sb.WriteString("</History>")
		}
		sb.WriteString("</Entry>")
	}
	for _, c := range g.groups {
		emitGroup(sb, c, enc)
	}
	sb.WriteString("</Group>")
}

func buildXML(root genGroup, recycle byte, enc func(string) string) string {
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8" standalone="yes"?><KeePassFile><Meta><Generator>tailvault-test</Generator>`)
	if recycle != 0 {
		sb.WriteString("<RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>" + uuidB64(recycle) + "</RecycleBinUUID>")
	}
	sb.WriteString("</Meta><Root>")
	emitGroup(&sb, root, enc)
	sb.WriteString("</Root></KeePassFile>")
	return sb.String()
}

func le32(v uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); return b }
func le64(v uint64) []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, v); return b }

func vdEntry(sb *bytes.Buffer, typ byte, key string, val []byte) {
	sb.WriteByte(typ)
	sb.Write(le32(uint32(len(key))))
	sb.WriteString(key)
	sb.Write(le32(uint32(len(val))))
	sb.Write(val)
}

func genKDBX(root genGroup, o genOpts) []byte {
	if o.cipher == ([16]byte{}) {
		o.cipher = uuidAES
	}
	if o.inner == 0 {
		o.inner = 3
	}
	seed := sha256.Sum256([]byte("master-seed-" + o.password))
	iv := sha256.Sum256([]byte("iv"))
	ivLen := 16
	if o.cipher == uuidChaCha20 {
		ivLen = 12
	}
	salt := sha256.Sum256([]byte("kdf-salt"))

	var vd bytes.Buffer
	vd.Write([]byte{0, 1})
	switch o.kdf {
	case "aes":
		vdEntry(&vd, 0x42, "$UUID", uuidKDFAES[:])
		vdEntry(&vd, 0x05, "R", le64(o.aesRounds))
		vdEntry(&vd, 0x42, "S", salt[:])
	default:
		id := uuidArgon2d
		if o.kdf == "argon2id" {
			id = uuidArgon2id
		}
		vdEntry(&vd, 0x42, "$UUID", id[:])
		vdEntry(&vd, 0x42, "S", salt[:])
		vdEntry(&vd, 0x04, "P", le32(uint32(o.argonPar)))
		vdEntry(&vd, 0x05, "M", le64(o.argonMemKB*1024))
		vdEntry(&vd, 0x05, "I", le64(o.argonIter))
		vdEntry(&vd, 0x04, "V", le32(0x13))
	}
	vd.WriteByte(0)

	var hdr bytes.Buffer
	hdr.Write(le32(sig1))
	hdr.Write(le32(sig2))
	ver := o.version
	if ver == 0 {
		ver = 4 << 16
	}
	hdr.Write(le32(ver))
	field := func(id byte, v []byte) {
		hdr.WriteByte(id)
		hdr.Write(le32(uint32(len(v))))
		hdr.Write(v)
	}
	field(2, o.cipher[:])
	comp := uint32(0)
	if o.gzip {
		comp = 1
	}
	field(3, le32(comp))
	field(4, seed[:])
	field(7, iv[:ivLen])
	field(11, vd.Bytes())
	field(0, []byte{0x0d, 0x0a, 0x0d, 0x0a})
	hdrBytes := hdr.Bytes()

	var composite []byte
	if !o.noPassword {
		h := sha256.Sum256([]byte(o.password))
		composite = append(composite, h[:]...)
	}
	if o.keyFile != nil {
		k, err := parseKeyFile(o.keyFile)
		if err != nil {
			panic(err)
		}
		composite = append(composite, k...)
	}
	comp32 := sha256.Sum256(composite)
	transformed := make([]byte, 32)
	if !o.skipKDF {
		_ = 0
		pv, err := parseVariantDict(vd.Bytes())
		if err != nil {
			panic(err)
		}
		h := &header{kdf: pv}
		t, err := h.transformKey(context.Background(), comp32[:])
		if err != nil {
			panic(err)
		}
		transformed = t
	}
	cipherKey := sha256Sum(seed[:], transformed)
	hmacKey := sha512Sum(seed[:], transformed, []byte{1})

	// inner payload
	innerKey := sha256.Sum256([]byte("inner-stream-key"))
	var enc func(string) string
	var xmlDoc string
	ksFor := func(n int) []byte {
		out := make([]byte, n)
		st := innerStream{id: o.inner, key: innerKey[:]}
		ks, _ := st.keystream(n)
		copy(out, ks)
		return out
	}
	if o.xmlOverride == nil {
		total := 0
		_ = buildXML(root, o.recycle, func(s string) string { total += len(s); return "" })
		ks := ksFor(total)
		off := 0
		enc = func(s string) string {
			b := []byte(s)
			for i := range b {
				b[i] ^= ks[off+i]
			}
			off += len(b)
			return base64.StdEncoding.EncodeToString(b)
		}
		xmlDoc = buildXML(root, o.recycle, enc)
	} else {
		xmlDoc = string(o.xmlOverride)
	}
	var inner bytes.Buffer
	inner.WriteByte(1)
	inner.Write(le32(4))
	inner.Write(le32(o.inner))
	inner.WriteByte(2)
	inner.Write(le32(uint32(len(innerKey))))
	inner.Write(innerKey[:])
	inner.WriteByte(0)
	inner.Write(le32(0))
	if o.rawPayload != nil {
		inner.Reset()
		inner.Write(o.rawPayload)
	} else {
		inner.WriteString(xmlDoc)
	}
	payload := inner.Bytes()
	if o.gzip {
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		_, _ = zw.Write(payload)
		_ = zw.Close()
		payload = gz.Bytes()
	}
	var ct []byte
	switch o.cipher {
	case uuidAES:
		n := aes.BlockSize - len(payload)%aes.BlockSize
		padded := append(append([]byte(nil), payload...), bytes.Repeat([]byte{byte(n)}, n)...)
		b, _ := aes.NewCipher(cipherKey)
		ct = make([]byte, len(padded))
		cipher.NewCBCEncrypter(b, iv[:16]).CryptBlocks(ct, padded)
	case uuidChaCha20:
		c, _ := chacha20.NewUnauthenticatedCipher(cipherKey, iv[:12])
		ct = make([]byte, len(payload))
		c.XORKeyStream(ct, payload)
	}

	var out bytes.Buffer
	out.Write(hdrBytes)
	hs := sha256.Sum256(hdrBytes)
	out.Write(hs[:])
	hm := hmac.New(sha256.New, blockKey(hmacKey, ^uint64(0)))
	hm.Write(hdrBytes)
	out.Write(hm.Sum(nil))
	bs := o.blockSize
	if bs == 0 {
		bs = 1 << 20
	}
	idx := uint64(0)
	for len(ct) > 0 {
		n := min(bs, len(ct))
		writeBlock(&out, hmacKey, idx, ct[:n])
		ct = ct[n:]
		idx++
	}
	writeBlock(&out, hmacKey, idx, nil)
	return out.Bytes()
}

func writeBlock(out *bytes.Buffer, hmacKey []byte, idx uint64, data []byte) {
	m := hmac.New(sha256.New, blockKey(hmacKey, idx))
	m.Write(le64(idx))
	m.Write(le32(uint32(len(data))))
	m.Write(data)
	out.Write(m.Sum(nil))
	out.Write(le32(uint32(len(data))))
	out.Write(data)
}

var _ = fmt.Sprint
var _ = salsa20.XORKeyStream

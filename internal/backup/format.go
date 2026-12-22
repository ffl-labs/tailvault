// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// BackupKeyLabel is the HKDF label for the snapshot key derived from MK.
const BackupKeyLabel = "tailvault/backup/v1"

const (
	magic        = "TVBK1\n"
	chunkSize    = 1 << 20
	maxHeader    = 1 << 20
	formatVer    = 1
	saltSize     = 16
	tagSize      = 16
	fileKeyLabel = "tailvault/backup/file/v1"
)

// ErrFormat is returned for any malformed, truncated, tampered or wrong-key
// snapshot. Callers must not distinguish causes (no oracle).
var ErrFormat = errors.New("backup: snapshot is corrupt, tampered or encrypted under a different key")

// FormatVersion is the snapshot format version this binary writes.
// MinReadVersion is the oldest version it still restores (N and N-1; see
// docs/backup-format.md). Version 1 is the first, so the floor is 1 for now.
const (
	FormatVersion  = formatVer
	MinReadVersion = 1
)

// UnsupportedVersionError is returned by ReadHeader when the header is
// well-formed but declares a format version this binary cannot restore. The
// version is plaintext header metadata, so reporting it is not an oracle.
type UnsupportedVersionError struct {
	Got, Min, Max int
}

func (e *UnsupportedVersionError) Error() string {
	switch {
	case e.Got > e.Max:
		return fmt.Sprintf("backup: snapshot format version %d is newer than this tailvault supports (%d..%d); upgrade tailvault to restore it", e.Got, e.Min, e.Max)
	case e.Got < 1:
		return fmt.Sprintf("backup: snapshot has an unknown or invalid format version %d (this tailvault supports %d..%d); the file is not a valid tailvault snapshot", e.Got, e.Min, e.Max)
	}
	return fmt.Sprintf("backup: snapshot format version %d is no longer supported by this tailvault (supports %d..%d); restore it with an older release", e.Got, e.Min, e.Max)
}

// As lets contract.AsProblem classify the rejection as a non-retryable
// invalid_request problem (not internal/retryable) while errors.As on
// *UnsupportedVersionError still works.
func (e *UnsupportedVersionError) As(target any) bool {
	if pp, ok := target.(**contract.Problem); ok {
		*pp = contract.NewProblem(contract.CodeInvalidRequest, e.Error())
		return true
	}
	return false
}

// Header is the plaintext, authenticated (as AAD) snapshot header. It holds
// only wrapped key material.
type Header struct {
	Version           int       `json:"v"`
	CreatedAt         time.Time `json:"created_at"`
	Salt              []byte    `json:"salt"`
	MKWrappedKeyd     []byte    `json:"mk_wrapped_keyd"`
	MKWrappedRecovery []byte    `json:"mk_wrapped_recovery"`
}

func fileKey(backupKey, salt []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, backupKey, salt, fileKeyLabel, 32)
}

func nonce(idx uint64, final bool) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n, idx)
	if final {
		n[8] = 1
	}
	return n
}

func frameAAD(hdr []byte) []byte {
	h := sha256.Sum256(hdr)
	return h[:]
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func fileAEAD(d contract.KeyDeriver, salt []byte) (cipher.AEAD, error) {
	bk, err := d.Derive(BackupKeyLabel, 32)
	if err != nil {
		return nil, err
	}
	defer clear(bk)
	fk, err := fileKey(bk, salt)
	if err != nil {
		return nil, err
	}
	defer clear(fk)
	return newAEAD(fk)
}

// Encrypt writes the encrypted snapshot of src to dst. A fresh random salt
// makes the per-file key unique even though the backup key is stable, so
// counter nonces never repeat under one key. The last frame is flagged final
// in its nonce, so truncation is detected.
func Encrypt(dst io.Writer, src io.Reader, d contract.KeyDeriver, h Header) error {
	h.Version = formatVer
	h.Salt = make([]byte, saltSize)
	if _, err := rand.Read(h.Salt); err != nil {
		return err
	}
	hb, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if len(hb) > maxHeader {
		return errors.New("backup: header too large")
	}
	aead, err := fileAEAD(d, h.Salt)
	if err != nil {
		return err
	}
	var pre bytes.Buffer
	pre.WriteString(magic)
	_ = binary.Write(&pre, binary.BigEndian, uint32(len(hb)))
	pre.Write(hb)
	if _, err := dst.Write(pre.Bytes()); err != nil {
		return err
	}
	aad := frameAAD(hb)
	cur := make([]byte, chunkSize)
	next := make([]byte, chunkSize)
	n, err := io.ReadFull(src, cur)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return err
	}
	var idx uint64
	for {
		// Look ahead one chunk so the last frame is flagged final.
		m := 0
		if n == chunkSize {
			m, err = io.ReadFull(src, next)
			if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
				return err
			}
		}
		final := m == 0
		ct := aead.Seal(nil, nonce(idx, final), cur[:n], aad)
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(ct)))
		if _, err := dst.Write(l[:]); err != nil {
			return err
		}
		if _, err := dst.Write(ct); err != nil {
			return err
		}
		if final {
			return nil
		}
		cur, next = next, cur
		n = m
		idx++
	}
}

// ReadHeader parses the header and returns it with its raw bytes (the AAD
// input for DecryptBody). Nothing is authenticated yet: use the wrapped keys
// inside only to attempt an unwrap; DecryptBody authenticates the header.
func ReadHeader(r io.Reader) (Header, []byte, error) {
	var h Header
	m := make([]byte, len(magic))
	if _, err := io.ReadFull(r, m); err != nil || string(m) != magic {
		return h, nil, ErrFormat
	}
	var l uint32
	if err := binary.Read(r, binary.BigEndian, &l); err != nil || l == 0 || l > maxHeader {
		return h, nil, ErrFormat
	}
	hb := make([]byte, l)
	if _, err := io.ReadFull(r, hb); err != nil {
		return h, nil, ErrFormat
	}
	if err := json.Unmarshal(hb, &h); err != nil {
		return h, nil, ErrFormat
	}
	if h.Version < MinReadVersion || h.Version > FormatVersion {
		return h, nil, &UnsupportedVersionError{Got: h.Version, Min: MinReadVersion, Max: FormatVersion}
	}
	if len(h.Salt) != saltSize {
		return h, nil, ErrFormat
	}
	return h, hb, nil
}

// DecryptBody authenticates and decrypts the frames following the header.
// Truncation, reordering, extension and bit flips all yield ErrFormat. Frames
// are verified one at a time before being written, but on error dst holds a
// partial plaintext and the caller must discard it.
func DecryptBody(dst io.Writer, r io.Reader, hdrRaw []byte, h Header, d contract.KeyDeriver) error {
	aead, err := fileAEAD(d, h.Salt)
	if err != nil {
		return err
	}
	aad := frameAAD(hdrRaw)
	var idx uint64
	for {
		var l uint32
		if err := binary.Read(r, binary.BigEndian, &l); err != nil {
			return ErrFormat // EOF before the final frame == truncation
		}
		if l < tagSize || l > chunkSize+tagSize {
			return ErrFormat
		}
		ct := make([]byte, l)
		if _, err := io.ReadFull(r, ct); err != nil {
			return ErrFormat
		}
		final := false
		pt, err := aead.Open(nil, nonce(idx, false), ct, aad)
		if err != nil {
			if pt, err = aead.Open(nil, nonce(idx, true), ct, aad); err != nil {
				return ErrFormat
			}
			final = true
		}
		if _, err := dst.Write(pt); err != nil {
			return err
		}
		if final {
			var one [1]byte
			if n, _ := io.ReadFull(r, one[:]); n != 0 {
				return ErrFormat // trailing data
			}
			return nil
		}
		idx++
	}
}

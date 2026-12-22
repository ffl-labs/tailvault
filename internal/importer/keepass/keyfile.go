// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keepass

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"strings"
)

// parseKeyFile derives the 32-byte key-file hash the way KeePass does:
// XML key file v1 (base64 data) or v2 (hex data with a checked hash), a raw
// 32-byte file, a 64-character hex file, otherwise the SHA-256 of the file.
func parseKeyFile(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("key file is empty")
	}
	if len(b) > 8<<20 {
		return nil, errors.New("key file is larger than 8 MiB")
	}
	t := bytes.TrimSpace(b)
	if len(t) > 0 && t[0] == '<' {
		if k, ok, err := parseXMLKeyFile(t); err != nil {
			return nil, err
		} else if ok {
			return k, nil
		}
	}
	if len(b) == 32 {
		return append([]byte(nil), b...), nil
	}
	if len(t) == 64 {
		if k, err := hex.DecodeString(string(t)); err == nil {
			return k, nil
		}
	}
	h := sha256.Sum256(b)
	return h[:], nil
}

func parseXMLKeyFile(b []byte) ([]byte, bool, error) {
	var kf struct {
		Meta struct {
			Version string `xml:"Version"`
		} `xml:"Meta"`
		Key struct {
			Data struct {
				Hash string `xml:"Hash,attr"`
				Text string `xml:",chardata"`
			} `xml:"Data"`
		} `xml:"Key"`
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = true
	if err := d.Decode(&kf); err != nil {
		return nil, false, nil // not an XML key file: treat as an opaque file
	}
	data := strings.Join(strings.Fields(kf.Key.Data.Text), "")
	if data == "" {
		return nil, false, nil
	}
	ver := strings.TrimSpace(kf.Meta.Version)
	if strings.HasPrefix(ver, "2") {
		k, err := hex.DecodeString(data)
		if err != nil || len(k) != 32 {
			return nil, false, errors.New("malformed key file (v2)")
		}
		if kf.Key.Data.Hash != "" {
			want, err := hex.DecodeString(strings.ReplaceAll(kf.Key.Data.Hash, " ", ""))
			sum := sha256.Sum256(k)
			if err != nil || len(want) != 4 || subtle.ConstantTimeCompare(want, sum[:4]) != 1 {
				return nil, false, errors.New("key file checksum mismatch (corrupt key file)")
			}
		}
		return k, true, nil
	}
	k, err := base64.StdEncoding.DecodeString(data)
	if err != nil || len(k) != 32 {
		return nil, false, errors.New("malformed key file (v1)")
	}
	return k, true, nil
}

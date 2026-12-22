// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package bitwarden

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/ffl-labs/tailvault/internal/importer"
)

const maxExportBytes = 128 << 20

// vaultJSON is the (decrypted) body shared by the unencrypted export and the
// payload of an encrypted one.
type vaultJSON struct {
	Folders []folderJSON `json:"folders"`
	Items   []cipherJSON `json:"items"`
}

type folderJSON struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type fieldJSON struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Type  int    `json:"type"` // 0 text, 1 hidden, 2 boolean, 3 linked
}

type cipherJSON struct {
	ID       string `json:"id"`
	FolderID string `json:"folderId"`
	Type     int    `json:"type"` // 1 login, 2 secure note, 3 card, 4 identity, 5 ssh key
	Name     string `json:"name"`
	Notes    string `json:"notes"`
	Login    *struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	} `json:"login"`
	Fields []fieldJSON `json:"fields"`
}

// encExport is the envelope of a password-protected JSON export.
type encExport struct {
	Encrypted         bool   `json:"encrypted"`
	PasswordProtected bool   `json:"passwordProtected"`
	Salt              string `json:"salt"`
	KDFType           int    `json:"kdfType"`
	KDFIterations     int    `json:"kdfIterations"`
	KDFMemory         int    `json:"kdfMemory"`
	KDFParallelism    int    `json:"kdfParallelism"`
	KeyValidation     string `json:"encKeyValidation_DO_NOT_EDIT"`
	Data              string `json:"data"`
}

// ReadExport parses a Bitwarden JSON export. When the file is encrypted,
// password is called (an unencrypted file never asks). Nothing is returned on
// a wrong password.
func ReadExport(path string, password func() (string, error)) (*vaultJSON, error) {
	f, err := importer.OpenRegular(path, 0)
	if err != nil {
		return nil, fmt.Errorf("open export: %s", errMsg(err))
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxExportBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read export: %s", errMsg(err))
	}
	if len(b) > maxExportBytes {
		return nil, fmt.Errorf("export is larger than %d MiB", maxExportBytes>>20)
	}
	return ParseExport(b, password)
}

func errMsg(err error) string {
	if u := errors.Unwrap(err); u != nil {
		return u.Error()
	}
	return err.Error()
}

// ParseExport parses export bytes (see ReadExport).
func ParseExport(b []byte, password func() (string, error)) (*vaultJSON, error) {
	var env encExport
	if err := json.Unmarshal(b, &env); err != nil {
		return nil, errors.New("not a Bitwarden JSON export")
	}
	if !env.Encrypted {
		var v vaultJSON
		if err := json.Unmarshal(b, &v); err != nil {
			return nil, errors.New("not a Bitwarden JSON export")
		}
		if v.Items == nil && v.Folders == nil {
			return nil, errors.New("not a Bitwarden JSON export (no items)")
		}
		return &v, nil
	}
	if !env.PasswordProtected {
		return nil, errors.New("this export is encrypted with the account key, not a password; re-export with “.json (Encrypted)” and “Password protect”, or use the live API import")
	}
	if env.Salt == "" || env.Data == "" || env.KeyValidation == "" {
		return nil, errors.New("malformed encrypted export")
	}
	kdf := KDF{Type: env.KDFType, Iterations: env.KDFIterations, MemoryMB: env.KDFMemory, Parallelism: env.KDFParallelism}
	if err := kdf.validate(); err != nil { // before asking for a password or burning CPU
		return nil, err
	}
	pw, err := password()
	if err != nil {
		return nil, err
	}
	mk, err := MasterKey(pw, []byte(env.Salt), kdf)
	if err != nil {
		return nil, err
	}
	key, err := Stretch(mk)
	if err != nil {
		return nil, err
	}
	// The validation blob is a cheap, authenticated wrong-password check.
	if _, err := Decrypt(env.KeyValidation, key); err != nil {
		return nil, wrongPassword(err)
	}
	pt, err := Decrypt(env.Data, key)
	if err != nil {
		return nil, wrongPassword(err)
	}
	var v vaultJSON
	if err := json.NewDecoder(bytes.NewReader(pt)).Decode(&v); err != nil {
		return nil, errors.New("decrypted export is not valid JSON")
	}
	return &v, nil
}

func wrongPassword(err error) error {
	if errors.Is(err, ErrWrongPassword) {
		return errors.New("wrong export password (nothing was imported)")
	}
	return err
}

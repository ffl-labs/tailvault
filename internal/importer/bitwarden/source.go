// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package bitwarden

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/importer"
)

// Root is the first path segment of everything this source produces.
const Root = "bitwarden"

// Source maps a decrypted Bitwarden vault to import items:
//
//	login   → bitwarden/<folder>/<item>/password, …/totp
//	hidden custom field → bitwarden/<folder>/<item>/<field name>
//	notes   → bitwarden/<folder>/<item>/notes   (only with Notes)
type Source struct {
	// Load reads and decrypts the vault (called once, by Items).
	Load  func(ctx context.Context) (*vaultJSON, int, error)
	Notes bool
	Label string // audit origin label
}

func (Source) Format() string { return "bitwarden" }

func (s Source) Items(ctx context.Context) ([]importer.Item, error) {
	v, orgSkipped, err := s.Load(ctx)
	if err != nil {
		return nil, err
	}
	items := mapVault(v, s.Notes, "import:bitwarden:"+s.Label)
	if orgSkipped > 0 {
		items = append(items, importer.Item{
			Path: Root, Name: "organization-items", Origin: "import:bitwarden:" + s.Label,
			Skip: fmt.Sprintf("%d organisation-owned item(s) not imported (organisation keys are not supported; move them to a personal vault or use an export)", orgSkipped),
		})
	}
	return items, nil
}

func mapVault(v *vaultJSON, notes bool, origin string) []importer.Item {
	folders := map[string]string{}
	for _, f := range v.Folders {
		folders[f.ID] = f.Name
	}
	type key struct{ folder, name string }
	taken := map[key]int{}
	for _, c := range v.Items {
		taken[key{folderOf(folders, c), importer.Segment(c.Name)}]++
	}
	var out []importer.Item
	for _, c := range v.Items {
		folder := folderOf(folders, c)
		name := importer.Segment(c.Name)
		if taken[key{folder, name}] > 1 {
			// Same-named items in one folder would collide; the id keeps
			// the mapping deterministic across re-runs.
			name += "-" + shortID(c.ID)
		}
		base := importer.JoinPath(Root, importer.FolderPath(folder), name)
		add := func(leaf, val string, kind contract.SecretKind) {
			out = append(out, importer.Item{
				Path: base, Name: importer.Segment(leaf), Value: val, Kind: kind,
				Origin:   origin,
				Metadata: map[string]any{"bitwarden_item_type": itemType(c.Type)},
			})
		}
		switch c.Type {
		case 1:
			if c.Login != nil {
				if c.Login.Password != "" {
					add("password", c.Login.Password, contract.SecretPassword)
				}
				if c.Login.TOTP != "" {
					add("totp", c.Login.TOTP, contract.SecretGeneric)
				}
			}
		case 2:
		default:
			out = append(out, importer.Item{Path: base, Name: "item", Origin: origin,
				Skip: itemType(c.Type) + " items are not imported"})
		}
		if c.Type == 1 || c.Type == 2 {
			for _, f := range c.Fields {
				if f.Type == 1 && f.Value != "" { // hidden fields only
					add(f.Name, f.Value, "")
				}
			}
			if notes && c.Notes != "" {
				add("notes", c.Notes, contract.SecretGeneric)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path+"/"+out[i].Name < out[j].Path+"/"+out[j].Name })
	return out
}

func folderOf(folders map[string]string, c cipherJSON) string {
	if n, ok := folders[c.FolderID]; ok && strings.TrimSpace(n) != "" {
		return n
	}
	return "no-folder"
}

func shortID(id string) string {
	id = strings.ReplaceAll(id, "-", "")
	if len(id) > 8 {
		id = id[:8]
	}
	if id == "" {
		return "dup"
	}
	return id
}

func itemType(t int) string {
	switch t {
	case 1:
		return "login"
	case 2:
		return "note"
	case 3:
		return "card"
	case 4:
		return "identity"
	case 5:
		return "ssh-key"
	}
	return "unknown"
}

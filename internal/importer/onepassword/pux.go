// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package onepassword imports from 1Password: a .1pux export (zip + JSON) or
// the live vault through the `op` CLI run as a subprocess.
//
// Mapping: 1password/<vault>/<item>/<field>. Imported by default: the login
// password, the item password, every concealed field and every one-time-
// password field. Plain text fields (--all-fields) and notes (--notes) are
// opt-in.
package onepassword

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/importer"
)

// Root is the first path segment of everything this source produces.
const Root = "1password"

// Limits on a hostile .1pux.
var (
	maxZipEntries        = 200_000
	maxDataBytes   int64 = 256 << 20 // uncompressed size of export.data
	maxLiveBytes         = 64 << 20  // one `op` invocation's stdout
	maxLiveItems         = 100_000
	maxFieldsInDoc       = 5_000_000
)

type pux struct {
	Accounts []struct {
		Vaults []struct {
			Attrs struct {
				UUID string `json:"uuid"`
				Name string `json:"name"`
			} `json:"attrs"`
			Items []puxItem `json:"items"`
		} `json:"vaults"`
	} `json:"accounts"`
}

type puxItem struct {
	Item struct {
		UUID    string `json:"uuid"`
		State   string `json:"state"`
		Details struct {
			LoginFields []struct {
				Value       string `json:"value"`
				Name        string `json:"name"`
				Designation string `json:"designation"`
				FieldType   string `json:"fieldType"`
			} `json:"loginFields"`
			NotesPlain string `json:"notesPlain"`
			Password   string `json:"password"`
			Sections   []struct {
				Title  string `json:"title"`
				Fields []struct {
					Title string          `json:"title"`
					ID    string          `json:"id"`
					Value json.RawMessage `json:"value"`
				} `json:"fields"`
			} `json:"sections"`
		} `json:"details"`
		Overview struct {
			Title string `json:"title"`
		} `json:"overview"`
	} `json:"item"`
}

// field is one candidate secret of an item.
type field struct {
	name   string
	value  string
	secret bool // concealed / password / otp
	notes  bool
	kind   contract.SecretKind
}

type item struct {
	vault, id, title string
	fields           []field
	skip             string
}

// ReadPUX parses a .1pux archive. Only export.data is ever read; attachments
// (files/…) are never decompressed.
func ReadPUX(path string) ([]item, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			return nil, fmt.Errorf("open export: %s", errMsg(err))
		}
		return nil, errors.New("not a .1pux file (not a zip archive)")
	}
	defer zr.Close()
	if len(zr.File) > maxZipEntries {
		return nil, fmt.Errorf("archive has more than %d entries", maxZipEntries)
	}
	var data *zip.File
	for _, f := range zr.File {
		if f.Name == "export.data" {
			data = f
			break
		}
	}
	if data == nil {
		return nil, errors.New("not a .1pux file (no export.data)")
	}
	if data.UncompressedSize64 > uint64(maxDataBytes) {
		return nil, fmt.Errorf("export.data is larger than %d MiB", maxDataBytes>>20)
	}
	rc, err := data.Open()
	if err != nil {
		return nil, errors.New("unreadable export.data")
	}
	defer rc.Close()
	// The declared size can lie; the limit reader is the real bound.
	b, err := io.ReadAll(io.LimitReader(rc, maxDataBytes+1))
	if err != nil {
		return nil, errors.New("unreadable export.data")
	}
	if int64(len(b)) > maxDataBytes {
		return nil, fmt.Errorf("export.data is larger than %d MiB", maxDataBytes>>20)
	}
	return parsePUX(b)
}

func errMsg(err error) string {
	if u := errors.Unwrap(err); u != nil {
		return u.Error()
	}
	return err.Error()
}

func parsePUX(b []byte) ([]item, error) {
	var p pux
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, errors.New("export.data is not valid 1Password JSON")
	}
	var out []item
	nfields := 0
	for _, a := range p.Accounts {
		for _, v := range a.Vaults {
			for _, pi := range v.Items {
				it := item{vault: v.Attrs.Name, id: pi.Item.UUID, title: pi.Item.Overview.Title}
				if st := pi.Item.State; st != "" && st != "active" {
					it.skip = "item is " + st
					out = append(out, it)
					continue
				}
				d := pi.Item.Details
				for _, lf := range d.LoginFields {
					if lf.Designation == "username" && lf.Value != "" {
						it.fields = append(it.fields, field{name: "username", value: lf.Value})
						continue
					}
					if lf.Designation == "password" || lf.FieldType == "P" {
						it.fields = append(it.fields, field{name: "password", value: lf.Value, secret: true, kind: contract.SecretPassword})
					}
				}
				if d.Password != "" {
					it.fields = append(it.fields, field{name: "password", value: d.Password, secret: true, kind: contract.SecretPassword})
				}
				for _, s := range d.Sections {
					for _, f := range s.Fields {
						if nfields++; nfields > maxFieldsInDoc {
							return nil, errors.New("export has too many fields")
						}
						name := f.Title
						if name == "" {
							name = f.ID
						}
						var val map[string]json.RawMessage
						if json.Unmarshal(f.Value, &val) != nil {
							continue
						}
						for typ, raw := range val {
							var sv string
							if json.Unmarshal(raw, &sv) != nil || sv == "" {
								continue
							}
							switch typ {
							case "concealed":
								it.fields = append(it.fields, field{name: name, value: sv, secret: true})
							case "totp":
								it.fields = append(it.fields, field{name: "totp", value: sv, secret: true, kind: contract.SecretGeneric})
							case "string", "email", "url", "phone":
								it.fields = append(it.fields, field{name: name, value: sv})
							}
						}
					}
				}
				if d.NotesPlain != "" {
					it.fields = append(it.fields, field{name: "notes", value: d.NotesPlain, notes: true, kind: contract.SecretGeneric})
				}
				out = append(out, it)
			}
		}
	}
	return out, nil
}

// Options select what is imported.
type Options struct {
	Notes     bool // import notes
	AllFields bool // import plain text fields too
}

// Items maps parsed items to import items.
func (o Options) Items(its []item, origin string) []importer.Item {
	type key struct{ vault, title string }
	taken := map[key]int{}
	for _, it := range its {
		taken[key{it.vault, importer.Segment(it.title)}]++
	}
	var out []importer.Item
	for _, it := range its {
		name := importer.Segment(it.title)
		if taken[key{it.vault, name}] > 1 {
			name += "-" + shortID(it.id)
		}
		base := importer.JoinPath(Root, importer.Segment(it.vault), name)
		if it.skip != "" {
			out = append(out, importer.Item{Path: base, Name: "item", Origin: origin, Skip: it.skip})
			continue
		}
		used := map[string]int{}
		for _, f := range it.fields {
			if f.notes && !o.Notes {
				continue
			}
			if !f.secret && !f.notes && !o.AllFields {
				continue
			}
			leaf := importer.Segment(f.name)
			if n := used[leaf]; n > 0 {
				used[leaf]++
				leaf = fmt.Sprintf("%s_%d", leaf, n+1)
			} else {
				used[leaf] = 1
			}
			out = append(out, importer.Item{Path: base, Name: leaf, Value: f.value, Kind: f.kind, Origin: origin})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path+"/"+out[i].Name < out[j].Path+"/"+out[j].Name })
	return out
}

func shortID(id string) string {
	if len(id) > 8 {
		id = id[:8]
	}
	if id == "" {
		return "dup"
	}
	return strings.ToLower(id)
}

// Source is a 1Password source (export file or live `op`).
type Source struct {
	Opts  Options
	File  string // .1pux path (file mode)
	Live  *Live  // op CLI (live mode)
	Label string
}

func (Source) Format() string { return "1password" }

func (s Source) Items(ctx context.Context) ([]importer.Item, error) {
	var its []item
	var err error
	if s.Live != nil {
		its, err = s.Live.Fetch(ctx)
	} else {
		its, err = ReadPUX(s.File)
	}
	if err != nil {
		return nil, importer.Wrap("%v", err)
	}
	return s.Opts.Items(its, "import:1password:"+s.Label), nil
}

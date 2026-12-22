// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keepass

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/importer"
)

// Root is the first path segment of everything this source produces.
const Root = "keepass"

var (
	maxXMLDepth = 128
	maxXMLNodes = 10_000_000
)

type node struct {
	name      string
	protected bool
	text      string
	tb        []byte // text accumulator while the element is open
	children  []*node
}

func (n *node) child(name string) *node {
	for _, c := range n.children {
		if c.name == name {
			return c
		}
	}
	return nil
}

func (n *node) childText(name string) string {
	if c := n.child(name); c != nil {
		return c.text
	}
	return ""
}

// parseXML builds a tree and decrypts every protected value in document
// order with the inner random stream.
func parseXML(ctx context.Context, doc []byte, st innerStream) (*node, error) {
	d := xml.NewDecoder(bytes.NewReader(doc))
	d.Strict = true
	var stack []*node
	var root *node
	var prot []*node
	nodes, textBytes := 0, 0
	for {
		tok, err := d.Token()
		if err == nil {
			if cerr := ctx.Err(); cerr != nil {
				return nil, cerr
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New("database XML is malformed")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if nodes++; nodes > maxXMLNodes {
				return nil, errors.New("database XML has too many elements")
			}
			if len(stack) >= maxXMLDepth {
				return nil, errors.New("database XML is nested too deeply")
			}
			n := &node{name: t.Name.Local}
			if n.name == "Value" {
				for _, a := range t.Attr {
					if a.Name.Local == "Protected" && strings.EqualFold(a.Value, "true") {
						n.protected = true
						prot = append(prot, n)
					}
				}
			}
			if len(stack) > 0 {
				p := stack[len(stack)-1]
				p.children = append(p.children, n)
			} else if root == nil {
				root = n
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				if top.tb != nil {
					top.text, top.tb = string(top.tb), nil
				}
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				if textBytes += len(t); int64(textBytes) > maxPayloadBytes {
					return nil, errors.New("database XML text is too large")
				}
				top.tb = append(top.tb, t...)
			}
		}
	}
	if root == nil || root.name != "KeePassFile" {
		return nil, errors.New("database XML is not a KeePass file")
	}
	total := 0
	raws := make([][]byte, len(prot))
	for i, n := range prot {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(n.text))
		if err != nil {
			return nil, errors.New("malformed protected value")
		}
		raws[i] = b
		total += len(b)
	}
	if total > 0 {
		ks, err := st.keystream(total)
		if err != nil {
			return nil, err
		}
		off := 0
		for i, n := range prot {
			b := raws[i]
			for j := range b {
				b[j] ^= ks[off+j]
			}
			off += len(b)
			n.text = string(b)
		}
	} else if len(prot) > 0 && st.id != 2 && st.id != 3 {
		return nil, errors.New("unsupported inner stream cipher")
	}
	return root, nil
}

// Open decrypts and parses a database held in memory.
func Open(ctx context.Context, data []byte, creds Creds) (*node, error) {
	pt, err := decryptKDBX(ctx, data, creds)
	if err != nil {
		return nil, err
	}
	st, doc, err := parseInner(pt)
	if err != nil {
		return nil, err
	}
	return parseXML(ctx, doc, st)
}

// Options select what is imported.
type Options struct {
	Notes     bool // import notes as …/notes
	AllFields bool // also plain custom fields, UserName and URL
}

func (o Options) items(root *node, origin string) []importer.Item {
	var recycle string
	if meta := root.child("Meta"); meta != nil {
		recycle = strings.TrimSpace(meta.childText("RecycleBinUUID"))
	}
	var out []importer.Item
	if r := root.child("Root"); r != nil {
		for _, g := range r.children {
			if g.name == "Group" {
				o.walkGroup(g, nil, true, recycle, origin, &out)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Path+"/"+out[i].Name < out[j].Path+"/"+out[j].Name })
	return out
}

func (o Options) walkGroup(g *node, path []string, isRoot bool, recycle, origin string, out *[]importer.Item) {
	if u := strings.TrimSpace(g.childText("UUID")); recycle != "" && u == recycle {
		return // the recycle bin
	}
	// The root group is the container, not part of the path.
	here := append([]string{}, path...)
	if !isRoot {
		here = append(here, importer.Segment(g.childText("Name")))
	}
	var entries []*node
	for _, c := range g.children {
		if c.name == "Entry" {
			entries = append(entries, c)
		}
	}
	taken := map[string]int{}
	for _, e := range entries {
		taken[importer.Segment(entryTitle(e))]++
	}
	for _, e := range entries {
		name := importer.Segment(entryTitle(e))
		if taken[name] > 1 {
			name += "-" + shortUUID(e.childText("UUID"))
		}
		base := importer.JoinPath(append([]string{Root}, append(here, name)...)...)
		o.entryItems(e, base, origin, out)
	}
	for _, c := range g.children {
		if c.name == "Group" {
			o.walkGroup(c, here, false, recycle, origin, out)
		}
	}
}

func entryTitle(e *node) string {
	for _, s := range e.children {
		if s.name == "String" && s.childText("Key") == "Title" {
			if t := s.childText("Value"); strings.TrimSpace(t) != "" {
				return t
			}
		}
	}
	return "untitled"
}

func (o Options) entryItems(e *node, base, origin string, out *[]importer.Item) {
	used := map[string]int{}
	for _, s := range e.children {
		if s.name != "String" {
			continue
		}
		key := s.childText("Key")
		var val string
		var protected bool
		if v := s.child("Value"); v != nil {
			val, protected = v.text, v.protected
		}
		if val == "" {
			continue
		}
		var name string
		var kind contract.SecretKind
		switch key {
		case "Title":
			continue
		case "Password":
			name, kind = "password", contract.SecretPassword
		case "Notes":
			if !o.Notes {
				continue
			}
			name, kind = "notes", contract.SecretGeneric
		case "UserName":
			if !o.AllFields {
				continue
			}
			name = "username"
		case "URL":
			if !o.AllFields {
				continue
			}
			name = "url"
		default:
			if !protected && !o.AllFields {
				continue
			}
			name = key
		}
		leaf := importer.Segment(name)
		if n := used[leaf]; n > 0 {
			used[leaf]++
			leaf = fmt.Sprintf("%s_%d", leaf, n+1)
		} else {
			used[leaf] = 1
		}
		*out = append(*out, importer.Item{Path: base, Name: leaf, Value: val, Kind: kind, Origin: origin})
	}
}

func shortUUID(b64 string) string {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(b) < 4 {
		return "dup"
	}
	return hex.EncodeToString(b[:4])
}

// Source reads one .kdbx.
type Source struct {
	Opts  Options
	File  string
	Creds func() (Creds, error) // resolved lazily so a missing file fails first
	Label string
}

func (Source) Format() string { return "keepass" }

func (s Source) Items(ctx context.Context) ([]importer.Item, error) {
	f, err := importer.OpenRegular(s.File, 0)
	if err != nil {
		return nil, importer.Wrap("open database: %s", errMsg(err))
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, importer.Wrap("read database: %s", errMsg(err))
	}
	if int64(len(data)) > maxFileBytes {
		return nil, importer.Wrap("database is larger than %d MiB", maxFileBytes>>20)
	}
	// Reject non-KDBX input before asking for a password.
	if _, _, err := parseHeader(data); err != nil {
		return nil, importer.Wrap("%v", err)
	}
	creds, err := s.Creds()
	if err != nil {
		return nil, err
	}
	root, err := Open(ctx, data, creds)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, importer.Wrap("%v", err)
	}
	return s.Opts.items(root, "import:keepass:"+s.Label), nil
}

func errMsg(err error) string {
	if u := errors.Unwrap(err); u != nil {
		return u.Error()
	}
	return err.Error()
}

var _ = filepath.Base

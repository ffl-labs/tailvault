// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"

	"go.yaml.in/yaml/v3"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Before the schema version was enforced, `version` was a free-form revision
// counter and documents with `version: 2` or `version: 8` were common. Such a
// document that is otherwise a valid schema-1 document must keep working when
// it is already stored, so the stored-document load paths (server boot and the
// structured policy routes) accept it with a warning instead of going
// deny-all. New writes (validate/apply) never take this path.

// legacyNormalize returns doc with a top-level integer `version` greater than
// SchemaVersion rewritten to SchemaVersion, and the original value. ok is
// false when doc has no such version or the rewrite is not possible.
func legacyNormalize(doc []byte) (norm []byte, orig int, ok bool) {
	var root yaml.Node
	if yaml.NewDecoder(bytes.NewReader(doc)).Decode(&root) != nil {
		return nil, 0, false
	}
	top := &root
	if top.Kind == yaml.DocumentNode && len(top.Content) == 1 {
		top = top.Content[0]
	}
	if top.Kind != yaml.MappingNode {
		return nil, 0, false
	}
	for i := 0; i+1 < len(top.Content); i += 2 {
		k, v := top.Content[i], top.Content[i+1]
		if k.Value != "version" || v.Kind != yaml.ScalarNode || v.Tag != "!!int" {
			continue
		}
		n, err := strconv.Atoi(v.Value)
		if err != nil || n <= SchemaVersion {
			return nil, 0, false
		}
		lines := bytes.SplitAfter(doc, []byte("\n"))
		if v.Line < 1 || v.Line > len(lines) || v.Column < 1 {
			return nil, 0, false
		}
		ln := lines[v.Line-1]
		start, end := v.Column-1, v.Column-1+len(v.Value)
		if end > len(ln) || string(ln[start:end]) != v.Value {
			return nil, 0, false
		}
		var out []byte
		for j, l := range lines {
			if j == v.Line-1 {
				l = append(append(append([]byte{}, ln[:start]...), strconv.Itoa(SchemaVersion)...), ln[end:]...)
			}
			out = append(out, l...)
		}
		return out, n, true
	}
	return nil, 0, false
}

// ParseStored is Parse for a document already in the store. A pre-schema
// document whose only fault is a `version` above SchemaVersion (it validates
// as schema 1 with that number replaced) is accepted: the returned Policy has
// Version normalised to SchemaVersion and legacy holds the stored number.
// legacy is 0 for an ordinary document.
func ParseStored(doc []byte) (p contract.Policy, legacy int, errs []contract.ValidationError) {
	p, errs = Parse(doc)
	if len(errs) == 0 {
		return p, 0, nil
	}
	norm, orig, ok := legacyNormalize(doc)
	if !ok {
		return p, 0, errs
	}
	if _, nerrs := CompileDoc(norm); len(nerrs) > 0 {
		return contract.Policy{}, 0, errs // a genuine newer-schema document
	}
	p, nerrs := Parse(norm)
	if len(nerrs) > 0 {
		return contract.Policy{}, 0, errs
	}
	sum := sha256.Sum256(doc)
	p.SHA256 = hex.EncodeToString(sum[:])
	return p, orig, nil
}

// LoadStored is Load for a document already in the store; see ParseStored. It
// returns the legacy version number (0 for an ordinary document) so the caller
// can log a warning.
func (e *Engine) LoadStored(ctx context.Context, doc []byte) (contract.Policy, int, error) {
	p, err := e.Load(ctx, doc)
	if err == nil {
		return p, 0, nil
	}
	norm, orig, ok := legacyNormalize(doc)
	if !ok {
		return p, 0, err
	}
	p, nerr := e.Load(ctx, norm)
	if nerr != nil {
		return contract.Policy{}, 0, err
	}
	return p, orig, nil
}

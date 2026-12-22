// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// MaxDocBytes bounds the policy document size.
const MaxDocBytes = 1 << 20

type lineMap map[string]int // JSON pointer -> 1-based source line

var (
	lineRe        = regexp.MustCompile(`^(?:yaml: )?line (\d+): (.*)$`)
	textUnmarshal = reflect.TypeFor[encoding.TextUnmarshaler]()
)

// Parse decodes a policy YAML document strictly: unknown fields, duplicate
// keys, anchors/aliases, multiple documents and type mismatches are all
// reported as ValidationErrors with a JSON-pointer path and source line. It
// does not apply semantic checks; see Compile.
func Parse(doc []byte) (contract.Policy, []contract.ValidationError) {
	p, _, errs := parse(doc)
	return p, errs
}

func parse(doc []byte) (contract.Policy, lineMap, []contract.ValidationError) {
	var zero contract.Policy
	if len(doc) > MaxDocBytes {
		return zero, nil, ve("", 0, "policy document exceeds %d bytes", MaxDocBytes)
	}
	if len(bytes.TrimSpace(doc)) == 0 {
		return zero, nil, ve("", 0, "policy document is empty")
	}
	dec := yaml.NewDecoder(bytes.NewReader(doc))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		return zero, nil, yamlErrs(err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return zero, nil, ve("", extra.Line, "policy must be a single YAML document")
	}
	top := &root
	if top.Kind == yaml.DocumentNode && len(top.Content) == 1 {
		top = top.Content[0]
	}
	if top.Kind != yaml.MappingNode {
		return zero, nil, ve("", top.Line, "policy must be a YAML mapping")
	}

	// A document from a newer schema may legitimately carry keys this build does
	// not know; report the version, not a pile of unknown-field errors.
	if errs := checkFutureVersion(top); errs != nil {
		return zero, nil, errs
	}

	lines := lineMap{}
	var errs []contract.ValidationError
	walk(top, reflect.TypeFor[contract.Policy](), "", lines, &errs)
	if len(errs) > 0 {
		return zero, lines, errs
	}

	var p contract.Policy
	if err := top.Decode(&p); err != nil {
		return zero, lines, yamlErrs(err)
	}
	sum := sha256.Sum256(doc)
	p.SHA256 = hex.EncodeToString(sum[:])
	return p, lines, nil
}

// checkFutureVersion rejects a top-level `version` integer greater than
// SchemaVersion before the strict field walk.
func checkFutureVersion(top *yaml.Node) []contract.ValidationError {
	for i := 0; i+1 < len(top.Content); i += 2 {
		k, v := top.Content[i], top.Content[i+1]
		if k.Value != "version" || v.Kind != yaml.ScalarNode || v.Tag != "!!int" {
			continue
		}
		n, err := strconv.Atoi(v.Value)
		if err == nil && n > SchemaVersion {
			return ve("/version", v.Line, "%s", versionProblem(n))
		}
	}
	return nil
}

func ve(path string, line int, format string, a ...any) []contract.ValidationError {
	return []contract.ValidationError{{Path: path, Line: line, Message: fmt.Sprintf(format, a...)}}
}

func yamlErrs(err error) []contract.ValidationError {
	var te *yaml.TypeError
	var msgs []string
	if errors.As(err, &te) {
		msgs = te.Errors
	} else {
		msgs = []string{err.Error()}
	}
	var out []contract.ValidationError
	for _, m := range msgs {
		v := contract.ValidationError{Message: m}
		if sm := lineRe.FindStringSubmatch(m); sm != nil {
			v.Line, _ = strconv.Atoi(sm[1])
			v.Message = sm[2]
		}
		out = append(out, v)
	}
	return out
}

func ptr(path, key string) string {
	key = strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
	return path + "/" + key
}

// fieldNames returns the YAML key set of a struct type.
func fieldNames(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := range t.NumField() {
		f := t.Field(i)
		tag, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if tag == "-" || !f.IsExported() {
			continue
		}
		if tag == "" {
			tag = strings.ToLower(f.Name)
		}
		out[tag] = f.Type
	}
	return out
}

func isMergeKey(k *yaml.Node) bool {
	return k.Tag == "!!merge" || (k.Kind == yaml.ScalarNode && k.Value == "<<")
}

func kindName(k yaml.Kind) string {
	switch k {
	case yaml.MappingNode:
		return "a mapping"
	case yaml.SequenceNode:
		return "a list"
	default:
		return "a scalar"
	}
}

// walk checks n against Go type t: structure, unknown fields, aliases and
// text-unmarshaled scalars (Rate, Duration), recording source lines by path.
func walk(n *yaml.Node, t reflect.Type, path string, lines lineMap, errs *[]contract.ValidationError) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if _, seen := lines[path]; !seen {
		lines[path] = n.Line
	}
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		*errs = append(*errs, ve(path, n.Line, "YAML anchors and aliases are not allowed")...)
		return
	}
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return
	}
	if reflect.PointerTo(t).Implements(textUnmarshal) {
		if n.Kind != yaml.ScalarNode {
			*errs = append(*errs, ve(path, n.Line, "expected a scalar value, got %s", kindName(n.Kind))...)
			return
		}
		v := reflect.New(t)
		if err := v.Interface().(encoding.TextUnmarshaler).UnmarshalText([]byte(n.Value)); err != nil {
			*errs = append(*errs, ve(path, n.Line, "invalid value %q: %v", n.Value, err)...)
		}
		return
	}
	switch t.Kind() {
	case reflect.Struct:
		if n.Kind != yaml.MappingNode {
			*errs = append(*errs, ve(path, n.Line, "expected a mapping, got %s", kindName(n.Kind))...)
			return
		}
		fields := fieldNames(t)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if isMergeKey(k) {
				*errs = append(*errs, ve(ptr(path, k.Value), k.Line, "YAML merge keys (<<) are not allowed")...)
				continue
			}
			ft, ok := fields[k.Value]
			if !ok {
				*errs = append(*errs, ve(ptr(path, k.Value), k.Line, "unknown field %q", k.Value)...)
				continue
			}
			lines[ptr(path, k.Value)] = k.Line
			walk(v, ft, ptr(path, k.Value), lines, errs)
		}
	case reflect.Map:
		if n.Kind != yaml.MappingNode {
			*errs = append(*errs, ve(path, n.Line, "expected a mapping, got %s", kindName(n.Kind))...)
			return
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if isMergeKey(k) {
				*errs = append(*errs, ve(ptr(path, k.Value), k.Line, "YAML merge keys (<<) are not allowed")...)
				continue
			}
			lines[ptr(path, k.Value)] = k.Line
			walk(v, t.Elem(), ptr(path, k.Value), lines, errs)
		}
	case reflect.Slice:
		if n.Kind != yaml.SequenceNode {
			*errs = append(*errs, ve(path, n.Line, "expected a list, got %s", kindName(n.Kind))...)
			return
		}
		for i, c := range n.Content {
			if c.Kind == yaml.ScalarNode && c.Tag == "!!null" {
				*errs = append(*errs, ve(ptr(path, strconv.Itoa(i)), c.Line, "list items must not be null")...)
				continue
			}
			walk(c, t.Elem(), ptr(path, strconv.Itoa(i)), lines, errs)
		}
	default:
		if n.Kind != yaml.ScalarNode {
			*errs = append(*errs, ve(path, n.Line, "expected a scalar value, got %s", kindName(n.Kind))...)
		}
	}
}

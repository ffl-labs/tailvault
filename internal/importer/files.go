// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Format names accepted by --format.
const (
	FormatAuto    = "auto"
	FormatDotenv  = "dotenv"
	FormatJSON    = "json"
	FormatYAML    = "yaml"
	FormatCompose = "compose"
	FormatK8s     = "k8s"
	FormatTFVars  = "tfvars"
	FormatGeneric = "generic"
)

// Formats lists the concrete formats.
var Formats = []string{FormatDotenv, FormatJSON, FormatYAML, FormatCompose, FormatK8s, FormatTFVars, FormatGeneric}

const (
	maxDepth = 32
	maxNodes = 50000 // walked nodes + emitted items per file (alias amplification budget)
)

// FileSource reads one file in a known format.
type FileSource struct {
	Path      string // file path
	Fmt       string // concrete format or auto
	All       bool   // compose: import every variable, not just secret-looking ones
	Data      []byte // when non-nil, used instead of reading Path
	Label     string // origin file label; default base name of Path
	format    string
	noEnvFile bool // scan: env_file entries are scanned as files of their own
}

func (s *FileSource) Format() string {
	if s.format != "" {
		return s.format
	}
	return s.Fmt
}

func (s *FileSource) label() string {
	if s.Label != "" {
		return s.Label
	}
	return filepath.Base(s.Path)
}

// ReadFile reads a regular file of bounded size. It follows a symlink given
// as path (an operator naming a file explicitly), never blocks opening a FIFO
// or device (O_NONBLOCK), refuses anything that is not a regular file after
// fstat on the opened descriptor, and honours ctx.
func ReadFile(ctx context.Context, path string) ([]byte, error) {
	return readFile(ctx, path, 0)
}

// readFileNoFollow is ReadFile for paths that were already resolved and
// contained (compose env_file): a symlink in the last component is refused.
func readFileNoFollow(ctx context.Context, path string) ([]byte, error) {
	return readFile(ctx, path, oNoFollow)
}

// ErrNotRegular is wrapped by OpenRegular for a FIFO, device, socket or directory.
var ErrNotRegular = errors.New("not a regular file")

// OpenRegular opens path read-only for a one-shot read of operator-supplied
// input. It never blocks opening a FIFO or device (O_NONBLOCK), and refuses
// anything that is not a regular file after fstat on the opened descriptor
// (a FIFO held open by a writer would otherwise block the read forever, out
// of reach of ctx). A symlink as path is followed; pass syscall.O_NOFOLLOW in
// extra where one is not intended. An open failure is returned as the raw
// *PathError; a refusal wraps ErrNotRegular.
func OpenRegular(path string, extra int) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|oNonBlock|extra, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s is %w", path, ErrNotRegular)
	}
	return f, nil
}

func readFile(ctx context.Context, path string, extra int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := OpenRegular(path, extra)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			return nil, fmt.Errorf("open %s: %w", path, errors.Unwrap(err))
		}
		return nil, err
	}
	defer f.Close()
	var b []byte
	buf := make([]byte, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := f.Read(buf)
		b = append(b, buf[:n]...)
		if len(b) > maxInput {
			return nil, fmt.Errorf("%s is larger than %d bytes", path, maxInput)
		}
		if err == io.EOF {
			return b, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func (s *FileSource) Items(ctx context.Context) ([]Item, error) {
	data := s.Data
	if data == nil {
		var err error
		if data, err = ReadFile(ctx, s.Path); err != nil {
			return nil, contract.NewProblem(contract.CodeInvalidRequest, err.Error())
		}
	}
	f := s.Fmt
	if f == "" || f == FormatAuto {
		var err error
		if f, err = Sniff(filepath.Base(s.Path), data); err != nil {
			return nil, err
		}
	}
	s.format = f
	origin := "import:" + f + ":" + s.label()
	var items []Item
	var err error
	switch f {
	case FormatDotenv, FormatGeneric:
		items, err = pairsToItems(ParseDotenv(data))
	case FormatTFVars:
		items, err = pairsToItems(ParseTFVars(data))
	case FormatJSON:
		items, err = parseJSONItems(data)
	case FormatYAML:
		items, err = parseYAMLItems(data)
	case FormatK8s:
		items, err = parseK8sItems(data)
	case FormatCompose:
		items, err = s.parseCompose(ctx, data)
	default:
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "unknown --format "+strconv.Quote(Clean(f)))
	}
	if err != nil {
		var pe *ParseError
		if errors.As(err, &pe) {
			return nil, contract.NewProblem(contract.CodeInvalidRequest, "cannot parse "+s.label()+" as "+f+": "+pe.Error())
		}
		return nil, contract.NewProblem(contract.CodeInvalidRequest, "cannot parse "+s.label()+" as "+f+": "+Clean(err.Error()))
	}
	for i := range items {
		items[i].Origin = origin
		items[i].Tag = i
	}
	return items, nil
}

func pairsToItems(ps []Pair, err error) ([]Item, error) {
	if err != nil {
		return nil, err
	}
	out := make([]Item, 0, len(ps))
	for _, p := range ps {
		out = append(out, Item{Name: p.Key, Value: p.Value, Line: p.Line})
	}
	return out, nil
}

// ---- sniffing ----

var (
	reK8sKind  = regexp.MustCompile(`(?m)^\s*"?kind"?\s*:\s*"?Secret"?\s*,?\s*$`)
	reCompose  = regexp.MustCompile(`(?m)^services\s*:`)
	reKeyValue = regexp.MustCompile(`(?m)^\s*(export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*=`)
)

// Sniff decides the format from the file name, then the content.
func Sniff(name string, data []byte) (string, error) {
	lower := strings.ToLower(name)
	ext := filepath.Ext(lower)
	switch {
	case lower == ".env" || strings.HasPrefix(lower, ".env.") || ext == ".env":
		return FormatDotenv, nil
	case strings.HasSuffix(lower, ".tfvars"):
		return FormatTFVars, nil
	case strings.HasSuffix(lower, ".tfvars.json"):
		return FormatJSON, nil
	}
	switch ext {
	case ".yaml", ".yml", ".json":
		isJSON := ext == ".json"
		switch {
		case reK8sKind.Match(data) && (bytes.Contains(data, []byte("data")) || bytes.Contains(data, []byte("stringData"))) && bytes.Contains(data, []byte("apiVersion")):
			return FormatK8s, nil
		case !isJSON && (reCompose.Match(data) || strings.HasPrefix(lower, "docker-compose") || strings.HasPrefix(lower, "compose.")):
			return FormatCompose, nil
		case isJSON:
			return FormatJSON, nil
		}
		return FormatYAML, nil
	}
	// unknown name: content
	t := bytes.TrimSpace(data)
	if len(t) > 0 && (t[0] == '{') && json.Valid(t) {
		return FormatJSON, nil
	}
	if reK8sKind.Match(data) && bytes.Contains(data, []byte("apiVersion")) {
		return FormatK8s, nil
	}
	if reKeyValue.Match(data) {
		return FormatGeneric, nil
	}
	return "", contract.NewProblem(contract.CodeInvalidRequest, "cannot detect the format of "+strconv.Quote(Clean(name))+"; pass --format "+strings.Join(Formats, "|"))
}

// ---- JSON / YAML flattening ----

type flattener struct {
	items []Item
	nodes int
}

func keySeg(k string) string { return strings.ReplaceAll(k, "/", "_") }

func joinPath(parent []string) string { return strings.Join(parent, "/") }

var errTooMany = errors.New("too many values")

func (f *flattener) leaf(parent []string, name, value string, line int) error {
	if f.nodes++; f.nodes > maxNodes {
		return errTooMany
	}
	f.items = append(f.items, Item{Path: joinPath(parent), Name: keySeg(name), Value: value, Line: line})
	return nil
}

func parseJSONItems(data []byte) ([]Item, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		var se *json.SyntaxError
		if errors.As(err, &se) {
			return nil, &ParseError{lineAt(data, int(se.Offset)), "invalid JSON"}
		}
		return nil, errors.New("invalid JSON")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("top level must be an object")
	}
	f := &flattener{}
	if err := f.jsonWalk(nil, m, 0); err != nil {
		return nil, err
	}
	return f.items, nil
}

func lineAt(data []byte, off int) int {
	if off > len(data) {
		off = len(data)
	}
	return bytes.Count(data[:off], []byte{'\n'}) + 1
}

func (f *flattener) jsonWalk(parent []string, v any, depth int) error {
	if depth > maxDepth {
		return errors.New("nesting too deep")
	}
	if f.nodes++; f.nodes > maxNodes {
		return errors.New("too many values")
	}
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := t[k]
			switch c := child.(type) {
			case map[string]any, []any:
				if err := f.jsonWalk(append(append([]string{}, parent...), keySeg(k)), c, depth+1); err != nil {
					return err
				}
			default:
				if s, ok := scalarString(c); ok {
					if err := f.leaf(parent, k, s, 0); err != nil {
						return err
					}
				}
			}
		}
	case []any:
		for i, c := range t {
			switch c.(type) {
			case map[string]any, []any:
				if err := f.jsonWalk(append(append([]string{}, parent...), strconv.Itoa(i)), c, depth+1); err != nil {
					return err
				}
			default:
				if s, ok := scalarString(c); ok {
					if err := f.leaf(parent, strconv.Itoa(i), s, 0); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func scalarString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case json.Number:
		return t.String(), true
	case bool:
		return strconv.FormatBool(t), true
	}
	return "", false // null
}

func decodeYAMLDocs(data []byte) ([]*yaml.Node, error) {
	if len(data) > maxInput {
		return nil, errors.New("input too large")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var docs []*yaml.Node
	for {
		var n yaml.Node
		err := dec.Decode(&n)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// yaml errors name a line but may quote content; keep position only
			return nil, &ParseError{yamlErrLine(err), "invalid YAML"}
		}
		docs = append(docs, &n)
		if len(docs) > 1000 {
			return nil, errors.New("too many documents")
		}
	}
	return docs, nil
}

var reYAMLLine = regexp.MustCompile(`line (\d+)`)

func yamlErrLine(err error) int {
	if m := reYAMLLine.FindStringSubmatch(err.Error()); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 1
}

func parseYAMLItems(data []byte) ([]Item, error) {
	docs, err := decodeYAMLDocs(data)
	if err != nil {
		return nil, err
	}
	f := &flattener{}
	for _, d := range docs {
		root := docRoot(d)
		if root == nil {
			continue
		}
		if root.Kind != yaml.MappingNode {
			return nil, errors.New("top level must be a mapping")
		}
		if err := f.yamlWalk(nil, root, 0); err != nil {
			return nil, err
		}
	}
	return f.items, nil
}

func docRoot(d *yaml.Node) *yaml.Node {
	if d.Kind == yaml.DocumentNode {
		if len(d.Content) == 0 {
			return nil
		}
		return resolve(d.Content[0])
	}
	return resolve(d)
}

func resolve(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode && i < 8; i++ {
		n = n.Alias
	}
	if n != nil && n.Kind == yaml.AliasNode {
		return nil
	}
	return n
}

func yamlScalar(n *yaml.Node) (string, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		return "", false
	}
	return n.Value, true
}

func (f *flattener) yamlWalk(parent []string, n *yaml.Node, depth int) error {
	n = resolve(n)
	if n == nil {
		return nil
	}
	if depth > maxDepth {
		return errors.New("nesting too deep")
	}
	if f.nodes++; f.nodes > maxNodes {
		return errors.New("too many values")
	}
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			kn, vn := resolve(n.Content[i]), resolve(n.Content[i+1])
			if kn == nil || vn == nil || kn.Kind != yaml.ScalarNode {
				continue
			}
			if kn.Value == "<<" { // merge key: descend into the merged mapping(s) in place
				if err := f.yamlWalk(parent, vn, depth+1); err != nil {
					return err
				}
				continue
			}
			switch vn.Kind {
			case yaml.MappingNode, yaml.SequenceNode:
				if err := f.yamlWalk(append(append([]string{}, parent...), keySeg(kn.Value)), vn, depth+1); err != nil {
					return err
				}
			default:
				if s, ok := yamlScalar(vn); ok {
					if err := f.leaf(parent, kn.Value, s, vn.Line); err != nil {
						return err
					}
				}
			}
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			c = resolve(c)
			if c == nil {
				continue
			}
			switch c.Kind {
			case yaml.MappingNode, yaml.SequenceNode:
				if err := f.yamlWalk(append(append([]string{}, parent...), strconv.Itoa(i)), c, depth+1); err != nil {
					return err
				}
			default:
				if s, ok := yamlScalar(c); ok {
					if err := f.leaf(parent, strconv.Itoa(i), s, c.Line); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// ---- Kubernetes Secret ----

func mapGet(n *yaml.Node, key string) *yaml.Node {
	n = resolve(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if k := resolve(n.Content[i]); k != nil && k.Kind == yaml.ScalarNode && k.Value == key {
			return resolve(n.Content[i+1])
		}
	}
	return nil
}

func scalarOf(n *yaml.Node) string {
	if s, ok := yamlScalar(n); ok {
		return s
	}
	return ""
}

func parseK8sItems(data []byte) ([]Item, error) {
	docs, err := decodeYAMLDocs(data)
	if err != nil {
		return nil, err
	}
	var items []Item
	budget := 0
	var visit func(n *yaml.Node, depth int) error
	visit = func(n *yaml.Node, depth int) error {
		n = resolve(n)
		if n == nil || depth > 4 {
			return nil
		}
		if budget++; budget > maxNodes {
			return errTooMany
		}
		kind := scalarOf(mapGet(n, "kind"))
		if kind == "List" {
			if its := mapGet(n, "items"); its != nil && its.Kind == yaml.SequenceNode {
				for _, c := range its.Content {
					if err := visit(c, depth+1); err != nil {
						return err
					}
				}
			}
			return nil
		}
		if kind != "Secret" {
			return nil
		}
		meta := mapGet(n, "metadata")
		name := scalarOf(mapGet(meta, "name"))
		ns := scalarOf(mapGet(meta, "namespace"))
		if ns == "" {
			ns = "default"
		}
		if name == "" {
			return errors.New("secret manifest without metadata.name")
		}
		base := Item{Path: keySeg(ns) + "/" + keySeg(name), Vars: map[string]string{"namespace": ns, "secret": name},
			Metadata: map[string]any{"k8s_namespace": ns, "k8s_secret": name}}
		got := map[string]bool{}
		// stringData wins over data (Kubernetes semantics).
		if sd := mapGet(n, "stringData"); sd != nil && sd.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(sd.Content); i += 2 {
				k, v := resolve(sd.Content[i]), resolve(sd.Content[i+1])
				val, ok := yamlScalar(v)
				if k == nil || !ok {
					continue
				}
				if budget++; budget > maxNodes {
					return errTooMany
				}
				it := base
				it.Name, it.Value, it.Line = keySeg(k.Value), val, v.Line
				items = append(items, it)
				got[k.Value] = true
			}
		}
		if d := mapGet(n, "data"); d != nil && d.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(d.Content); i += 2 {
				k, v := resolve(d.Content[i]), resolve(d.Content[i+1])
				val, ok := yamlScalar(v)
				if k == nil || !ok || got[k.Value] {
					continue
				}
				if budget++; budget > maxNodes {
					return errTooMany
				}
				it := base
				it.Name, it.Line = keySeg(k.Value), v.Line
				raw, derr := decodeB64(val)
				switch {
				case derr != nil:
					it.Skip = "data value is not valid base64"
				case !utf8.Valid(raw):
					it.Skip = "binary (non-UTF-8) value"
				default:
					it.Value = string(raw)
				}
				items = append(items, it)
			}
		}
		return nil
	}
	for _, d := range docs {
		if err := visit(docRoot(d), 0); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func decodeB64(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
}

// ---- docker compose ----

var reVarRef = regexp.MustCompile(`^\$(\{[A-Za-z_][A-Za-z0-9_]*(:?[-?+][^}]*)?\}|[A-Za-z_][A-Za-z0-9_]*)$`)

func (s *FileSource) parseCompose(ctx context.Context, data []byte) ([]Item, error) {
	docs, err := decodeYAMLDocs(data)
	if err != nil {
		return nil, err
	}
	var items []Item
	budget := 0
	var budgetErr error
	charge := func() bool {
		if budget++; budget > maxNodes {
			budgetErr = errTooMany
			return false
		}
		return true
	}
	type envRead struct {
		pairs []Pair
		why   string
	}
	envCache := map[string]envRead{}
	add := func(svc, key, val string, line int) {
		if !charge() {
			return
		}
		it := Item{Path: keySeg(svc), Name: key, Value: val, Line: line}
		switch {
		case reVarRef.MatchString(strings.TrimSpace(val)):
			it.Skip = "value is a reference to another variable"
		case !s.All && !LooksSecret(key, val):
			it.Skip = "not secret-looking (use --all to import every variable)"
		}
		items = append(items, it)
	}
	dir := filepath.Dir(s.Path)
	for _, d := range docs {
		root := docRoot(d)
		svcs := mapGet(root, "services")
		if svcs == nil || svcs.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(svcs.Content); i += 2 {
			if budgetErr != nil {
				return nil, budgetErr
			}
			sn := resolve(svcs.Content[i])
			sv := resolve(svcs.Content[i+1])
			if sn == nil || sv == nil {
				continue
			}
			svc := sn.Value
			if env := mapGet(sv, "environment"); env != nil {
				switch env.Kind {
				case yaml.MappingNode:
					for j := 0; j+1 < len(env.Content); j += 2 {
						k, v := resolve(env.Content[j]), resolve(env.Content[j+1])
						if k == nil || v == nil {
							continue
						}
						if val, ok := yamlScalar(v); ok {
							add(svc, k.Value, val, v.Line)
						}
					}
				case yaml.SequenceNode:
					for _, e := range env.Content {
						e = resolve(e)
						if e == nil || e.Kind != yaml.ScalarNode {
							continue
						}
						k, v, ok := strings.Cut(e.Value, "=")
						if ok && validKey(k) {
							add(svc, k, v, e.Line)
						}
					}
				}
			}
			if ef := mapGet(sv, "env_file"); ef != nil && !s.noEnvFile {
				var files []string
				switch ef.Kind {
				case yaml.ScalarNode:
					files = append(files, ef.Value)
				case yaml.SequenceNode:
					for _, e := range ef.Content {
						e = resolve(e)
						if e == nil {
							continue
						}
						if e.Kind == yaml.ScalarNode {
							files = append(files, e.Value)
						} else if p := scalarOf(mapGet(e, "path")); p != "" {
							files = append(files, p)
						}
					}
				}
				for _, f := range files {
					if !charge() {
						return nil, budgetErr
					}
					r, ok := envCache[f]
					if !ok {
						r.pairs, r.why = readEnvFile(ctx, dir, f)
						envCache[f] = r
					}
					pairs, why := r.pairs, r.why
					if why != "" {
						items = append(items, Item{Path: keySeg(svc), Name: "env_file", Skip: "env_file " + Clean(f) + ": " + why})
						continue
					}
					for _, p := range pairs {
						add(svc, p.Key, p.Value, 0)
						if budgetErr != nil {
							return nil, budgetErr
						}
					}
				}
			}
		}
	}
	if budgetErr != nil {
		return nil, budgetErr
	}
	return items, nil
}

// readEnvFile reads an env_file that must live inside dir (after resolving
// symlinks), so a compose file cannot make the importer read /etc/shadow.
func readEnvFile(ctx context.Context, dir, name string) ([]Pair, string) {
	if filepath.IsAbs(name) {
		return nil, "absolute paths are not followed"
	}
	full := filepath.Join(dir, name)
	rd, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, "cannot resolve project directory"
	}
	rf, err := filepath.EvalSymlinks(full)
	if err != nil {
		return nil, "not found"
	}
	rel, err := filepath.Rel(rd, rf)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, "outside the project directory; import it directly with `tailvault import file`"
	}
	b, err := readFileNoFollow(ctx, rf)
	if err != nil {
		return nil, "unreadable"
	}
	ps, err := ParseDotenv(b)
	if err != nil {
		return nil, "cannot be parsed"
	}
	return ps, ""
}

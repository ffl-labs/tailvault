// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ffl-labs/tailvault/internal/contract"
)

const (
	maxScanFile  = 1 << 20
	maxScanDepth = 40
	maxScanFiles = 200000
)

// Candidate is a possible secret found by Scan. Its value is held only for
// --import/--rewrite and is redacted from every rendering (String, %v, %#v,
// JSON).
type Candidate struct {
	File        string `json:"file"` // slash-separated, relative to the scan root
	Line        int    `json:"line"`
	Detector    string `json:"detector"`
	Confidence  string `json:"confidence"`
	Name        string `json:"name,omitempty"`
	Masked      string `json:"value"`
	Fingerprint string `json:"-"` // internal dedup key only; never printed (unsalted hash = guessing oracle)
	Rewritable  bool   `json:"rewritable"`

	value      string
	dir        string // folder part inside the file (nested JSON/YAML keys)
	leaf       string // item name
	start, end int    // raw span in the file, -1 when unknown
	raw        string // the bytes at [start,end) when scanned
	rank       int
	generated  bool // leaf is a synthetic name (token patterns), not a variable name
}

func (c Candidate) String() string {
	return fmt.Sprintf("Candidate{%s:%d %s}", c.File, c.Line, c.Detector)
}
func (c Candidate) GoString() string { return c.String() }
func (c Candidate) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprint(f, c.String())
}

// ScanResult is the outcome of Scan.
type ScanResult struct {
	Candidates []Candidate `json:"candidates"`
	Files      int         `json:"files_scanned"`
	Ignored    int         `json:"ignored"`
	Binary     int         `json:"skipped_binary"`
	Large      int         `json:"skipped_large"`
	Symlinks   int         `json:"skipped_symlinks"`
	Backups    int         `json:"backups_skipped"` // *.tailvault-bak* files left by --rewrite
}

// ScanOptions configure Scan.
type ScanOptions struct {
	MinConfidence string // low|medium|high, default medium
	NoGitignore   bool   // do not honour .gitignore files
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, ".hg": true, ".svn": true}

var skipFiles = map[string]bool{"package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true, "go.sum": true, "cargo.lock": true, "composer.lock": true, "poetry.lock": true}

// Scan walks root (a directory or one file) and reports candidate secrets.
// Symbolic links are never followed or read. Values are never returned in
// rendered form.
func Scan(ctx context.Context, root string, o ScanOptions) (ScanResult, error) {
	var res ScanResult
	if o.MinConfidence == "" {
		o.MinConfidence = ConfMedium
	}
	if confRank(o.MinConfidence) == 0 {
		return res, contract.NewProblem(contract.CodeInvalidRequest, "--min-confidence must be low, medium or high")
	}
	st, err := os.Stat(root) // the root itself may be given through a symlink
	if err != nil {
		return res, contract.NewProblem(contract.CodeInvalidRequest, "cannot read "+Clean(root))
	}
	min := confRank(o.MinConfidence)
	add := func(rel string, data []byte) {
		for _, c := range scanFile(rel, data) {
			if c.rank >= min {
				res.Candidates = append(res.Candidates, c)
			}
		}
	}
	if !st.IsDir() {
		data, skip := readScanFile(root)
		switch skip {
		case "":
			res.Files++
			add(filepath.Base(root), data)
		case "binary":
			res.Binary++
		case "large":
			res.Large++
		case "symlink":
			res.Symlinks++
		}
		sortCands(res.Candidates)
		return res, nil
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return res, contract.NewProblem(contract.CodeInvalidRequest, "cannot resolve "+Clean(root))
	}
	w := &walker{root: realRoot, o: o, res: &res, add: add}
	if err := w.dir(ctx, "", nil, 0); err != nil {
		return res, err
	}
	sortCands(res.Candidates)
	return res, nil
}

func sortCands(cs []Candidate) {
	sort.SliceStable(cs, func(i, j int) bool {
		a, b := cs[i], cs[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Detector < b.Detector
	})
}

type walker struct {
	root string
	o    ScanOptions
	res  *ScanResult
	add  func(rel string, data []byte)
	n    int
}

func (w *walker) dir(ctx context.Context, rel string, rules []ignoreSet, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxScanDepth {
		return nil
	}
	abs := filepath.Join(w.root, filepath.FromSlash(rel))
	ents, err := os.ReadDir(abs)
	if err != nil {
		return nil // unreadable directory: skip
	}
	if !w.o.NoGitignore {
		if b, skip := readScanFile(filepath.Join(abs, ".gitignore")); skip == "" {
			rules = append(append([]ignoreSet{}, rules...), parseIgnore(rel, b))
		}
	}
	for _, e := range ents {
		name := e.Name()
		r := name
		if rel != "" {
			r = rel + "/" + name
		}
		switch {
		case e.Type()&os.ModeSymlink != 0:
			w.res.Symlinks++
		case e.IsDir():
			if skipDirs[name] {
				continue
			}
			if ignored(rules, r, true) {
				w.res.Ignored++
				continue
			}
			if err := w.dir(ctx, r, rules, depth+1); err != nil {
				return err
			}
		case e.Type().IsRegular():
			if strings.Contains(name, ".tailvault-bak") {
				w.res.Backups++
				continue
			}
			if skipFiles[strings.ToLower(name)] {
				continue
			}
			if ignored(rules, r, false) {
				w.res.Ignored++
				continue
			}
			if w.n++; w.n > maxScanFiles {
				return contract.NewProblem(contract.CodeInvalidRequest, "too many files; scan a narrower directory")
			}
			data, skip := readScanFile(filepath.Join(abs, name))
			switch skip {
			case "":
				w.res.Files++
				w.add(r, data)
			case "binary":
				w.res.Binary++
			case "large":
				w.res.Large++
			case "symlink":
				w.res.Symlinks++
			}
		}
	}
	return nil
}

// readScanFile opens without following symlinks and refuses non-regular,
// large and binary files. skip is "" on success.
func readScanFile(path string) ([]byte, string) {
	f, err := os.OpenFile(path, os.O_RDONLY|oNoFollow|oNonBlock, 0)
	if err != nil {
		if errorsIsELOOP(err) {
			return nil, "symlink"
		}
		return nil, "unreadable"
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, "unreadable"
	}
	if st.Size() > maxScanFile {
		return nil, "large"
	}
	b, err := io.ReadAll(io.LimitReader(f, maxScanFile+1))
	if err != nil {
		return nil, "unreadable"
	}
	if len(b) > maxScanFile {
		return nil, "large"
	}
	head := b
	if len(head) > 8000 {
		head = head[:8000]
	}
	if bytes.IndexByte(head, 0) >= 0 || !utf8.Valid(head[:len(head)-partialRune(head)]) {
		return nil, "binary"
	}
	return b, ""
}

func errorsIsELOOP(err error) bool {
	return strings.Contains(err.Error(), "too many levels of symbolic links")
}

// partialRune returns how many trailing bytes of b are an incomplete UTF-8
// sequence (a cut at the 8000-byte boundary must not make text look binary).
func partialRune(b []byte) int {
	for i := 1; i <= 3 && i <= len(b); i++ {
		c := b[len(b)-i]
		if c&0xC0 == 0x80 {
			continue
		}
		if c >= 0xC0 {
			return i
		}
		break
	}
	return 0
}

// ---- per-file detection ----

var (
	reAssignQuoted   = regexp.MustCompile(`(?i)["']?([A-Za-z0-9_.-]*(?:secret|token|passw(?:or)?d|passphrase|api[_-]?key|private[_-]?key|access[_-]?key|[_-]key)[A-Za-z0-9_.-]*)["']?\s*[:=]\s*(?:"([^"\s]{8,})"|'([^'\s]{8,})')`)
	reAssignUnquoted = regexp.MustCompile(`(?im)^[ \t]*(?:export[ \t]+)?([A-Za-z0-9_.-]*(?:secret|token|passw(?:or)?d|passphrase|api[_-]?key|private[_-]?key|access[_-]?key|[_-]key)[A-Za-z0-9_.-]*)[ \t]*=[ \t]*([^\s"'#]{8,})`)
)

func scanFile(rel string, data []byte) []Candidate {
	base := strings.ToLower(filepath.Base(rel))
	var cands []Candidate
	structured := false
	switch {
	case base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env"):
		if ps, err := ParseDotenv(data); err == nil {
			structured = true
			cands = append(cands, pairCands(rel, "dotenv", data, ps)...)
		}
	case strings.HasSuffix(base, ".tfvars"):
		if ps, err := ParseTFVars(data); err == nil {
			structured = true
			cands = append(cands, pairCands(rel, "tfvars", data, ps)...)
		}
	case strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".json"):
		f, _ := Sniff(base, data)
		src := &FileSource{Path: rel, Fmt: f, Data: data, noEnvFile: true}
		if f != "" {
			if items, err := src.Items(context.Background()); err == nil {
				structured = true
				cands = append(cands, itemCands(rel, f, data, items)...)
			}
		}
	}
	if !structured {
		cands = append(cands, assignCands(rel, data)...)
	}
	cands = append(cands, tokenCands(rel, data)...)
	return dedupe(cands)
}

func mk(rel string, line int, detector, conf, dir, leaf, value string, start, end int, data []byte) Candidate {
	c := Candidate{File: rel, Line: line, Detector: detector, Confidence: conf, rank: confRank(conf),
		Name: leaf, dir: dir, leaf: leaf, Masked: Mask(value), Fingerprint: Fingerprint("", value),
		value: value, start: start, end: end}
	if dir != "" {
		c.Name = strings.ReplaceAll(dir, "/", ".") + "." + leaf
	}
	if start >= 0 && end >= start && end <= len(data) {
		c.raw = string(data[start:end])
		c.Rewritable = true
	} else {
		c.start, c.end = -1, -1
	}
	return c
}

func pairCands(rel, det string, data []byte, ps []Pair) []Candidate {
	var out []Candidate
	for _, p := range ps {
		if p.Value == "" || len(p.Value) > maxValueBytes {
			continue
		}
		conf := ""
		switch {
		case isPlaceholder(p.Value):
		case reNameSecret.MatchString(p.Key) && !reNameBenign.MatchString(p.Key):
			conf = entropyConfidence(p.Value)
		case urlWithPassword(p.Value):
			conf = ConfMedium
		}
		if conf == "" {
			continue
		}
		out = append(out, mk(rel, p.Line, det, conf, "", p.Key, p.Value, p.Start, p.End, data))
	}
	return out
}

func itemCands(rel, format string, data []byte, items []Item) []Candidate {
	var out []Candidate
	for _, it := range items {
		if it.Skip != "" || it.Value == "" || len(it.Value) > maxValueBytes || isPlaceholder(it.Value) {
			continue
		}
		conf := ""
		switch {
		case reNameSecret.MatchString(it.Name) && !reNameBenign.MatchString(it.Name):
			conf = entropyConfidence(it.Value)
		case urlWithPassword(it.Value):
			conf = ConfMedium
		}
		if format == FormatK8s && conf == "" && it.Value != "" {
			// every value in a Secret manifest is a secret by definition
			if !isPlaceholder(it.Value) && len(it.Value) >= 6 {
				conf = ConfMedium
			}
		}
		if conf == "" {
			continue
		}
		line := it.Line
		if line == 0 {
			line = findLine(data, it.Name)
		}
		out = append(out, mk(rel, line, format, conf, it.Path, it.Name, it.Value, -1, -1, data))
	}
	return out
}

func findLine(data []byte, key string) int {
	i := bytes.Index(data, []byte(`"`+key+`"`))
	if i < 0 {
		return 0
	}
	return lineAt(data, i)
}

func assignCands(rel string, data []byte) []Candidate {
	var out []Candidate
	add := func(name, val string, off int) {
		if isPlaceholder(val) || strings.Contains(val, "${") || strings.Contains(val, "$(") {
			return
		}
		conf := entropyConfidence(val)
		if conf == "" {
			return
		}
		out = append(out, mk(rel, lineAt(data, off), "entropy", conf, "", name, val, off, off+len(val), data))
	}
	for _, m := range reAssignQuoted.FindAllSubmatchIndex(data, -1) {
		name := string(data[m[2]:m[3]])
		if m[4] >= 0 {
			add(name, string(data[m[4]:m[5]]), m[4])
		} else if m[6] >= 0 {
			add(name, string(data[m[6]:m[7]]), m[6])
		}
	}
	for _, m := range reAssignUnquoted.FindAllSubmatchIndex(data, -1) {
		add(string(data[m[2]:m[3]]), string(data[m[4]:m[5]]), m[4])
	}
	return out
}

func tokenCands(rel string, data []byte) []Candidate {
	var out []Candidate
	for _, d := range tokenDetectors {
		for _, m := range d.re.FindAllIndex(data, -1) {
			v := string(data[m[0]:m[1]])
			if isPlaceholder(v) {
				continue
			}
			out = append(out, mk(rel, lineAt(data, m[0]), d.name, ConfHigh, "", d.name+"_L"+strconv.Itoa(lineAt(data, m[0])), v, m[0], m[1], data))
			out[len(out)-1].generated = true
		}
	}
	for _, m := range rePEMBegin.FindAllSubmatchIndex(data, -1) {
		endMark := []byte("-----END " + string(data[m[2]:m[3]]) + "-----")
		j := bytes.Index(data[m[1]:], endMark)
		if j < 0 {
			continue
		}
		body := data[m[1] : m[1]+j]
		if countB64(body) < 64 {
			continue // a marker quoted in docs or code, not a key
		}
		end := m[1] + j + len(endMark)
		out = append(out, mk(rel, lineAt(data, m[0]), "pem-private-key", ConfHigh, "", "private_key_L"+strconv.Itoa(lineAt(data, m[0])), string(data[m[0]:end]), m[0], end, data))
		out[len(out)-1].generated = true
	}
	return out
}

func countB64(b []byte) int {
	n := 0
	for _, c := range b {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=' {
			n++
		}
	}
	return n
}

// dedupe merges candidates for the same value on the same line: the highest
// rank wins; a candidate with a rewrite span is preferred on ties.
func dedupe(cs []Candidate) []Candidate {
	type key struct {
		line int
		fp   string
	}
	best := map[key]int{}
	var out []Candidate
	for _, c := range cs {
		k := key{c.Line, c.Fingerprint}
		if c.Line == 0 {
			out = append(out, c)
			continue
		}
		if i, ok := best[k]; ok {
			o := out[i]
			if c.Detector == o.Detector {
				continue
			}
			w, l := o, c // winner (kept detector/confidence) and loser
			if c.rank > o.rank || (c.rank == o.rank && c.Rewritable && !o.Rewritable) {
				w, l = c, o
			}
			if w.generated && !l.generated { // keep the real variable name
				w.Name, w.leaf, w.dir, w.generated = l.Name, l.leaf, l.dir, false
			}
			if !w.Rewritable && l.Rewritable {
				w.start, w.end, w.raw, w.Rewritable = l.start, l.end, l.raw, true
			}
			out[i] = w
			continue
		}
		best[k] = len(out)
		out = append(out, c)
	}
	return out
}

// Items turns candidates into importable items. Tag is the candidate index.
func CandidateItems(cs []Candidate) []Item {
	items := make([]Item, 0, len(cs))
	for i, c := range cs {
		path := c.File
		if c.dir != "" {
			path += "/" + c.dir
		}
		items = append(items, Item{
			Path: path, Name: c.leaf, Value: c.value, Line: c.Line, Tag: i,
			Origin:   "import:scan:" + c.File,
			Metadata: map[string]any{"detector": c.Detector, "confidence": c.Confidence},
		})
	}
	return items
}

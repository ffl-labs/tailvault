// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package importer is the shared core of every `tailvault import …` command
// (SPEC §15). A Source yields Items; Plan/Run map them to Tailvault paths,
// infer kinds, diff against the vault (by fingerprint, never by value), and
// apply the result under one of three conflict modes.
//
// Invariants:
//   - a value only ever travels Source → Sink.Create/Rotate over the operator
//     API; it never reaches argv, logs, errors, reports or audit metadata.
//     Item, CreateRequest and Candidate redact themselves under %v/%+v/%#v and
//     JSON;
//   - re-runs are idempotent: a target whose current value has the item's
//     fingerprint is left alone in every conflict mode;
//   - mapping can only produce paths made of [A-Za-z0-9._-] segments below the
//     prefix: "." and ".." segments are rejected, never normalised away.
package importer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/ffl-labs/tailvault/internal/contract"
)

const (
	maxValueBytes = 65536 // OpenAPI SecretCreate.value maxLength
	maxPathLen    = 200
	// FingerprintLen is the number of hex characters of the SHA-256 shown.
	FingerprintLen = 12
)

// Item is one secret found by a Source.
type Item struct {
	Path     string              // folder part, "/"-separated, may be empty (e.g. "web/db")
	Name     string              // leaf name, e.g. DATABASE_URL
	Value    string              // never printed
	Kind     contract.SecretKind // "" = infer
	Metadata map[string]any      // merged into the secret's metadata
	Origin   string              // import:<format>:<file>
	Vars     map[string]string   // extra template variables (e.g. namespace)
	Line     int                 // 1-based source line, 0 = unknown
	Skip     string              // non-empty: report as skipped with this reason
	Tag      int                 // caller's correlation id, copied to ReportItem.Tag
}

func (i Item) String() string   { return "importer.Item{" + i.Path + " " + i.Name + "}" }
func (i Item) GoString() string { return i.String() }
func (i Item) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprint(f, i.String())
}
func (i Item) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Path, Name, Origin string
		Line               int `json:",omitempty"`
	}{i.Path, i.Name, i.Origin, i.Line})
}

// Source yields the items of one import.
type Source interface {
	// Format is the short format name used in origin metadata ("dotenv", …).
	Format() string
	Items(ctx context.Context) ([]Item, error)
}

// ConflictMode says what to do when the target path already holds a different
// value.
type ConflictMode string

const (
	ConflictSkip       ConflictMode = "skip"
	ConflictNewVersion ConflictMode = "new-version"
	ConflictFail       ConflictMode = "fail"
)

// Actions in a Report.
const (
	ActionCreate     = "create"
	ActionNewVersion = "new-version"
	ActionSkip       = "skip"
	ActionConflict   = "conflict" // ConflictFail only: nothing was written
	ActionFailed     = "failed"
)

// Options configure Run.
type Options struct {
	Prefix      string            // path prefix
	Template    string            // default DefaultTemplate
	Vars        map[string]string // template variables ({project}, {env}, …)
	Mode        ConflictMode      // default skip
	DryRun      bool
	DefaultKind contract.SecretKind // "" = infer per item
	NoNormalize bool                // reject instead of rewriting characters outside [A-Za-z0-9._-]
	Format      string              // filled from Source.Format when empty
	File        string              // for the audit summary
}

// DefaultTemplate maps folder + name below the prefix.
const DefaultTemplate = "{path}/{NAME}"

func (o Options) withDefaults() Options {
	if o.Template == "" {
		o.Template = DefaultTemplate
	}
	if o.Mode == "" {
		o.Mode = ConflictSkip
	}
	return o
}

// Validate checks the options (no I/O).
func (o Options) Validate() error {
	switch o.Mode {
	case "", ConflictSkip, ConflictNewVersion, ConflictFail:
	default:
		return contract.NewProblem(contract.CodeInvalidRequest, "--conflict must be skip, new-version or fail")
	}
	switch o.DefaultKind {
	case "", contract.SecretAPIKey, contract.SecretPassword, contract.SecretGeneric:
	default:
		return contract.NewProblem(contract.CodeInvalidRequest, "--kind must be api_key, password or generic")
	}
	if o.Prefix != "" {
		if _, why := o.segments(o.Prefix); why != "" {
			return contract.NewProblem(contract.CodeInvalidRequest, "invalid --prefix: "+why)
		}
	}
	for k, v := range o.Vars {
		if k == "" || strings.ContainsAny(k, "{}/ ") {
			return contract.NewProblem(contract.CodeInvalidRequest, "invalid template variable name")
		}
		if _, why := o.segments(v); why != "" {
			return contract.NewProblem(contract.CodeInvalidRequest, fmt.Sprintf("invalid value for template variable %q: %s", k, why))
		}
	}
	return nil
}

// ReportItem is one line of the diff. It never carries a value.
type ReportItem struct {
	Source string `json:"source"` // origin + line, e.g. import:dotenv:.env:3
	Target string `json:"target"` // Tailvault path ("" when it could not be mapped)
	Action string `json:"action"`
	Reason string `json:"reason,omitempty"`
	Kind   string `json:"kind,omitempty"`
	// Fingerprint is the unkeyed sha256(target NUL value)[:12] used only for the
	// step-up-gated /v1/imports/check. It is never marshalled or printed (STORE-2):
	// in a log it would be an offline guessing oracle for low-entropy values.
	Fingerprint string `json:"-"`
	Masked      string `json:"value"` // always "****(<len>)"
	Tag         int    `json:"-"`
}

// Report is the outcome of a Run.
type Report struct {
	DryRun   bool           `json:"dry_run"`
	Mode     ConflictMode   `json:"conflict"`
	Items    []ReportItem   `json:"items"`
	Counts   map[string]int `json:"counts"`
	Warnings []string       `json:"warnings,omitempty"`
}

// Failed reports whether any write failed.
func (r Report) Failed() bool { return r.Counts[ActionFailed] > 0 }

// Mask is the only representation of a value that is ever shown.
func Mask(v string) string { return fmt.Sprintf("****(%d)", len(v)) }

// Fingerprint binds a value to its target path so equal values at different
// paths do not correlate and tables of common passwords do not apply. The
// server computes the same function (internal/api importFingerprint).
func Fingerprint(target, value string) string {
	// SHA-256 is deliberate: this is a truncated change-detection tag (never
	// stored as a credential verifier, never reversible to the value), and the
	// server must compute the identical function per item.
	h := sha256.Sum256([]byte(target + "\x00" + value))
	return hex.EncodeToString(h[:])[:FingerprintLen]
}

// ---- mapping ----

func validSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-'
		if !ok {
			return false
		}
	}
	return true
}

// normSegment rewrites every character outside [A-Za-z0-9._-] to "_".
func normSegment(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, s)
}

// segments splits a "/"-separated string into valid path segments. Empty
// segments are dropped; "." and ".." are rejected outright.
func (o Options) segments(s string) ([]string, string) {
	var out []string
	for _, seg := range strings.Split(s, "/") {
		if seg == "" {
			continue
		}
		if seg == "." || seg == ".." {
			return nil, "path segment " + strconvQuote(seg) + " is not allowed"
		}
		if !o.NoNormalize {
			seg = normSegment(seg)
		}
		if !validSegment(seg) {
			return nil, "segment has characters outside [A-Za-z0-9._-] (drop --no-normalize to rewrite them)"
		}
		out = append(out, seg)
	}
	return out, ""
}

func strconvQuote(s string) string { return "\"" + s + "\"" }

// Expand maps an item to its target path.
func (o Options) Expand(it Item, file string) (string, string) {
	o = o.withDefaults()
	// A "/" inside a name would add a path level; names are leaves.
	name := strings.ReplaceAll(it.Name, "/", "_")
	vars := map[string]string{
		"NAME": name, "name": strings.ToLower(name), "path": it.Path,
		"file": file, "format": o.Format,
	}
	for k, v := range it.Vars {
		vars[k] = v
	}
	for k, v := range o.Vars {
		vars[k] = v
	}
	var segs []string
	if o.Prefix != "" {
		s, why := o.segments(o.Prefix)
		if why != "" {
			return "", why
		}
		segs = append(segs, s...)
	}
	tmpl := o.Template
	var lit strings.Builder
	flush := func() string {
		s, why := o.segments(lit.String())
		lit.Reset()
		if why != "" {
			return why
		}
		segs = append(segs, s...)
		return ""
	}
	// Split the template on "/" first so a variable's value can never merge
	// with neighbouring text into a different segment.
	for _, part := range strings.Split(tmpl, "/") {
		var buf strings.Builder
		rest := part
		for rest != "" {
			i := strings.IndexByte(rest, '{')
			if i < 0 {
				buf.WriteString(rest)
				break
			}
			j := strings.IndexByte(rest[i:], '}')
			if j < 0 {
				return "", "unterminated { in --template"
			}
			buf.WriteString(rest[:i])
			key := rest[i+1 : i+j]
			v, ok := vars[key]
			if !ok {
				return "", "unknown variable {" + key + "} in --template"
			}
			if strings.Contains(v, "/") && (buf.Len() > 0 || i+j+1 < len(rest)) {
				// {path} (which holds "/") must stand alone in its segment.
				return "", "variable {" + key + "} contains \"/\" and must be a whole template segment"
			}
			buf.WriteString(v)
			rest = rest[i+j+1:]
		}
		lit.WriteString(buf.String())
		if why := flush(); why != "" {
			return "", why
		}
	}
	if len(segs) == 0 {
		return "", "empty path"
	}
	p := strings.Join(segs, "/")
	if len(p) > maxPathLen {
		return "", fmt.Sprintf("path longer than %d characters", maxPathLen)
	}
	return p, ""
}

// ---- kind inference ----

// InferKind guesses a secret kind from its name (and, for well-known token
// shapes, its value).
func InferKind(name, value string) contract.SecretKind {
	u := strings.ToUpper(name)
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(u, s) {
				return true
			}
		}
		return false
	}
	switch {
	case has("PASSWORD", "PASSWD", "PASSPHRASE") || strings.HasSuffix(u, "_PASS") || strings.HasSuffix(u, "_PWD") || u == "PASS" || u == "PWD":
		return contract.SecretPassword
	case has("API_KEY", "APIKEY", "TOKEN", "SECRET", "ACCESS_KEY", "PRIVATE_KEY", "CREDENTIAL") || strings.HasSuffix(u, "_KEY") || u == "KEY":
		return contract.SecretAPIKey
	}
	for _, d := range tokenDetectors {
		if d.re.MatchString(value) {
			return contract.SecretAPIKey
		}
	}
	return contract.SecretGeneric
}

// ---- planning and applying ----

// CreateRequest is a new Tailvault secret.
type CreateRequest struct {
	Path     string
	Kind     contract.SecretKind
	Value    string
	Metadata map[string]any
}

func (c CreateRequest) String() string   { return "CreateRequest{" + c.Path + "}" }
func (c CreateRequest) GoString() string { return c.String() }
func (c CreateRequest) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprint(f, c.String())
}

// CheckItem asks whether the vault's current value at Path has Fingerprint.
type CheckItem struct {
	Path        string `json:"path"`
	Fingerprint string `json:"fingerprint"`
}

// Check states.
const (
	StateSame      = "same"
	StateDifferent = "different"
)

// EventItem is one per-secret audit record.
type EventItem struct {
	Path   string `json:"path"`
	Action string `json:"action"`
}

// EventBatch is the audit record of one import: the server appends one
// import.summary event and one import.secret event per item.
type EventBatch struct {
	Format string         `json:"format"`
	Origin string         `json:"origin"`
	Mode   ConflictMode   `json:"conflict,omitempty"`
	Counts map[string]int `json:"counts,omitempty"`
	Items  []EventItem    `json:"items"`
}

// Sink is the Tailvault side (operator API).
type Sink interface {
	List(ctx context.Context, prefix string) ([]contract.Secret, error)
	Create(ctx context.Context, r CreateRequest) error
	Rotate(ctx context.Context, id, value string) error
	// Check compares the current value of existing secrets to fingerprints
	// without revealing anything; the result maps path → StateSame|StateDifferent.
	Check(ctx context.Context, items []CheckItem) (map[string]string, error)
	Events(ctx context.Context, b EventBatch) error
}

type planned struct {
	it     Item
	target string
	fp     string
	kind   contract.SecretKind
	rep    ReportItem
	id     string // existing secret id (new-version)
}

// Run reads src, diffs against the vault and (unless DryRun) applies the
// plan. The report is returned even when some writes failed.
func Run(ctx context.Context, src Source, sink Sink, o Options) (Report, error) {
	if o.Format == "" {
		o.Format = src.Format()
	}
	o = o.withDefaults()
	if err := o.Validate(); err != nil {
		return Report{}, err
	}
	items, err := src.Items(ctx)
	if err != nil {
		return Report{}, err
	}
	rep, plan, err := plan(ctx, items, sink, o)
	if err != nil {
		return rep, err
	}
	if o.DryRun {
		return rep, nil
	}
	for i := range plan {
		p := &plan[i]
		if p.rep.Action != ActionCreate && p.rep.Action != ActionNewVersion {
			continue
		}
		var werr error
		if p.rep.Action == ActionCreate {
			meta := map[string]any{}
			for k, v := range p.it.Metadata {
				meta[k] = v
			}
			meta["source"] = "import"
			meta["import_origin"] = p.it.Origin
			werr = sink.Create(ctx, CreateRequest{Path: p.target, Kind: p.kind, Value: p.it.Value, Metadata: meta})
			if w, ok := sink.(interface{ TakeWarnings() []string }); ok && werr == nil {
				rep.Warnings = append(rep.Warnings, w.TakeWarnings()...)
			}
		} else {
			werr = sink.Rotate(ctx, p.id, p.it.Value)
		}
		if werr != nil {
			rep.Counts[p.rep.Action]--
			p.rep.Action, p.rep.Reason = ActionFailed, errText(werr)
			rep.Counts[ActionFailed]++
			if ctx.Err() != nil {
				rep.Items = collect(plan)
				return rep, ctx.Err()
			}
		}
	}
	rep.Items = collect(plan)
	// Audit: one summary + one event per secret. A failure here is reported
	// but does not undo writes (each write already has its own audit event).
	b := EventBatch{Format: o.Format, Origin: originOf(o), Mode: o.Mode, Counts: rep.Counts}
	for _, p := range plan {
		if p.rep.Target != "" {
			b.Items = append(b.Items, EventItem{Path: p.rep.Target, Action: p.rep.Action})
		}
	}
	if err := sink.Events(ctx, b); err != nil {
		rep.Warnings = append(rep.Warnings, "import audit summary was not recorded: "+errText(err))
	}
	return rep, nil
}

func originOf(o Options) string {
	if o.File == "" {
		return "import:" + o.Format
	}
	return "import:" + o.Format + ":" + o.File
}

func collect(plan []planned) []ReportItem {
	out := make([]ReportItem, len(plan))
	for i, p := range plan {
		out[i] = p.rep
	}
	return out
}

// Plan computes the diff only (no writes) — used by Run and dry-run.
func Plan(ctx context.Context, items []Item, sink Sink, o Options) (Report, error) {
	o = o.withDefaults()
	if err := o.Validate(); err != nil {
		return Report{}, err
	}
	rep, _, err := plan(ctx, items, sink, o)
	return rep, err
}

func plan(ctx context.Context, items []Item, sink Sink, o Options) (Report, []planned, error) {
	rep := Report{DryRun: o.DryRun, Mode: o.Mode, Counts: map[string]int{}}
	file := fileVar(o.File)
	ps := make([]planned, 0, len(items))
	for _, it := range items {
		p := planned{it: it}
		p.rep = ReportItem{Source: srcLabel(it), Masked: Mask(it.Value), Tag: it.Tag}
		target, why := o.Expand(it, file)
		p.target, p.rep.Target = target, target
		p.kind = it.Kind
		if o.DefaultKind != "" {
			p.kind = o.DefaultKind
		}
		if p.kind == "" {
			p.kind = InferKind(it.Name, it.Value)
		}
		p.rep.Kind = string(p.kind)
		switch {
		case it.Skip != "":
			p.rep.Action, p.rep.Reason = ActionSkip, it.Skip
		case why != "":
			p.rep.Action, p.rep.Reason = ActionSkip, "invalid path: "+why
		case it.Value == "":
			p.rep.Action, p.rep.Reason = ActionSkip, "empty value"
		case len(it.Value) > maxValueBytes:
			p.rep.Action, p.rep.Reason = ActionSkip, fmt.Sprintf("value larger than %d bytes", maxValueBytes)
		default:
			p.fp = Fingerprint(target, it.Value)
			p.rep.Fingerprint = p.fp
		}
		ps = append(ps, p)
	}
	// Stable order, independent of source order and map iteration.
	sort.SliceStable(ps, func(i, j int) bool {
		a, b := ps[i], ps[j]
		if a.target != b.target {
			return a.target < b.target
		}
		if a.it.Origin != b.it.Origin {
			return a.it.Origin < b.it.Origin
		}
		return a.it.Line < b.it.Line
	})

	// Within-batch duplicates: first wins; the rest are skipped.
	claimed := map[string]string{} // target → fp
	var live []int
	for i := range ps {
		p := &ps[i]
		if p.rep.Action != "" {
			continue
		}
		if fp, dup := claimed[p.target]; dup {
			p.rep.Action = ActionSkip
			if fp == p.fp {
				p.rep.Reason = "duplicate of an earlier item with the same value"
			} else {
				p.rep.Reason = "duplicate target with a different value; the first one wins"
				if o.Mode == ConflictFail {
					p.rep.Action = ActionConflict
				}
			}
			continue
		}
		claimed[p.target] = p.fp
		live = append(live, i)
	}

	if len(live) > 0 {
		existing, err := sink.List(ctx, commonPrefix(ps, live))
		if err != nil {
			return rep, nil, err
		}
		byPath := make(map[string]contract.Secret, len(existing))
		for _, s := range existing {
			byPath[s.Path] = s
		}
		var ask []CheckItem
		for _, i := range live {
			p := &ps[i]
			cur, ok := byPath[p.target]
			if !ok {
				p.rep.Action = ActionCreate
				continue
			}
			p.id = cur.ID
			// No value-derived fingerprint is persisted anywhere; sameness is
			// always decided by the step-up Check endpoint.
			ask = append(ask, CheckItem{Path: p.target, Fingerprint: p.fp})
		}
		if len(ask) > 0 {
			states, err := sink.Check(ctx, ask)
			if err != nil {
				return rep, nil, err
			}
			for _, i := range live {
				p := &ps[i]
				if p.rep.Action != "" {
					continue
				}
				switch states[p.target] {
				case StateSame:
					p.rep.Action, p.rep.Reason = ActionSkip, "unchanged"
				default: // different, or unknown: never overwrite on doubt
					switch o.Mode {
					case ConflictNewVersion:
						p.rep.Action, p.rep.Reason = ActionNewVersion, "target exists with a different value"
					case ConflictFail:
						p.rep.Action, p.rep.Reason = ActionConflict, "target exists with a different value"
					default:
						p.rep.Action, p.rep.Reason = ActionSkip, "target exists with a different value (use --conflict new-version to add a version)"
					}
				}
			}
		}
	}

	for _, p := range ps {
		rep.Counts[p.rep.Action]++
	}
	rep.Items = collect(ps)
	if n := rep.Counts[ActionConflict]; n > 0 {
		return rep, ps, contract.NewProblem(contract.CodeInvalidRequest,
			fmt.Sprintf("%d secret(s) conflict with existing values (--conflict fail); nothing was imported", n))
	}
	return rep, ps, nil
}

func srcLabel(it Item) string {
	s := it.Origin
	if it.Line > 0 {
		s += fmt.Sprintf(":%d", it.Line)
	}
	if it.Name != "" {
		s += " " + Clean(it.Name)
	}
	return s
}

func fileVar(file string) string {
	if file == "" {
		return ""
	}
	b := file
	if i := strings.LastIndexAny(b, `/\`); i >= 0 {
		b = b[i+1:]
	}
	b = strings.TrimLeft(b, ".")
	if i := strings.IndexByte(b, '.'); i > 0 {
		b = b[:i]
	}
	return b
}

func commonPrefix(ps []planned, idx []int) string {
	var segs []string
	for n, i := range idx {
		s := strings.Split(ps[i].target, "/")
		s = s[:len(s)-1] // the leaf may be an exact match; the folder is the prefix
		if n == 0 {
			segs = s
			continue
		}
		k := 0
		for k < len(segs) && k < len(s) && segs[k] == s[k] {
			k++
		}
		segs = segs[:k]
	}
	if len(segs) == 0 {
		return ""
	}
	return strings.Join(segs, "/") + "/"
}

// errText renders an error for output without server-controlled escapes.
func errText(err error) string {
	var p *contract.Problem
	if errors.As(err, &p) {
		return Clean(p.Error())
	}
	return Clean(contract.AsProblem(err).Error())
}

// Clean makes server- or file-supplied text safe for a terminal.
func Clean(s string) string {
	if len(s) > 300 {
		s = s[:300]
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return '?'
		}
		return r
	}, s)
}

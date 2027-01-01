// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/transfer"
)

// Encrypted folder transfer between two vaults, end to end: two real vaults
// (store, audit chain, policy engine, keyring), the real CLI commands talking
// to each over the operator session, fake secrets with canary values.

const xfCanary = "XFCANARY"

// handlerRT serves the CLI's requests from an in-process handler, as a tailnet node.
type handlerRT struct {
	h    http.Handler
	addr string
	// drop, when it returns true for a request, serves it and then loses the
	// reply (the connection dropped after the commit).
	drop func(*http.Request) bool
}

func (rt handlerRT) RoundTrip(req *http.Request) (*http.Response, error) {
	r2 := req.Clone(req.Context())
	r2.RemoteAddr = rt.addr + ":5000"
	r2.RequestURI = req.URL.RequestURI()
	rec := httptest.NewRecorder()
	rt.h.ServeHTTP(rec, r2)
	if rt.drop != nil && rt.drop(req) {
		return nil, errors.New("connection reset by peer")
	}
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// xfRun is one CLI run against a vault.
type xfRun struct {
	out, err string
	e        error
}

// all is every output channel of the run (for the canary scan).
func (r xfRun) all() string {
	s := r.out + "\n" + r.err
	if r.e != nil {
		s += "\n" + r.e.Error()
	}
	return s
}

var xfOutputs struct {
	sync.Mutex
	b map[*testing.T]*strings.Builder
}

// record keeps every output of a test for the final canary scan.
func record(t *testing.T, s string) {
	xfOutputs.Lock()
	defer xfOutputs.Unlock()
	if xfOutputs.b == nil {
		xfOutputs.b = map[*testing.T]*strings.Builder{}
	}
	b := xfOutputs.b[t]
	if b == nil {
		b = &strings.Builder{}
		xfOutputs.b[t] = b
		t.Cleanup(func() { xfOutputs.Lock(); delete(xfOutputs.b, t); xfOutputs.Unlock() })
	}
	b.WriteString(s)
	b.WriteString("\n")
}

func recorded(t *testing.T) string {
	xfOutputs.Lock()
	defer xfOutputs.Unlock()
	if b := xfOutputs.b[t]; b != nil {
		return b.String()
	}
	return ""
}

type xfOpts struct {
	now   func() time.Time
	drop  func(*http.Request) bool
	json  bool
	local bool // a command that takes no --url or --cookie-file
}

func (e *senv) run(fn func(*cli.Env, []string) error, o xfOpts, args ...string) xfRun {
	e.t.Helper()
	dir := e.t.TempDir()
	cookie := filepath.Join(dir, "cookie")
	if err := os.WriteFile(cookie, []byte("op-fresh"), 0o600); err != nil {
		e.t.Fatal(err)
	}
	var out, errb bytes.Buffer
	ce := &cli.Env{Ctx: context.Background(), Stdout: &out, Stderr: &errb, JSON: o.json,
		HTTP: &http.Client{Transport: handlerRT{h: e.h, addr: nodeBuilder, drop: o.drop}},
		Getenv: func(k string) string {
			if k == "XDG_CONFIG_HOME" || k == "HOME" {
				return dir
			}
			return ""
		},
		Now: o.now}
	if !o.local {
		args = append(args, "--url", "https://vault.example.ts.net", "--cookie-file", cookie)
	}
	err := fn(ce, args)
	r := xfRun{out: out.String(), err: errb.String(), e: err}
	record(e.t, r.all())
	return r
}

// mk creates an operator secret in the vault.
func (e *senv) mk(path, kind, value string, md map[string]any) contract.Secret {
	e.t.Helper()
	body := map[string]any{"path": path, "kind": kind, "value": value}
	if md != nil {
		body["metadata"] = md
	}
	rec := e.do("POST", "/v1/secrets", jsonBody(body), asOp("op-fresh"))
	if rec.Code != 201 {
		e.t.Fatalf("create %s: %d %s", path, rec.Code, rec.Body)
	}
	return decode[contract.Secret](e.t, rec)
}

// snapshot is everything about the secrets of a vault that a transfer must not change.
func (e *senv) snapshot() string {
	e.t.Helper()
	secs, err := e.st.ListSecrets(context.Background(), "")
	if err != nil {
		e.t.Fatal(err)
	}
	var b strings.Builder
	for _, s := range secs {
		vs, _ := e.st.ListSecretVersions(context.Background(), s.ID)
		j, _ := json.Marshal(s)
		b.Write(j)
		for _, v := range vs {
			j, _ := json.Marshal(v)
			b.Write(j)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (e *senv) auditActions() []string {
	var out []string
	for _, ev := range e.auditEvents("") {
		out = append(out, ev.Action)
	}
	return out
}

func countAction(evs []string, action string) int {
	n := 0
	for _, a := range evs {
		if a == action {
			n++
		}
	}
	return n
}

// auditText is the audit log of the vault as one string.
func (e *senv) auditText() string {
	b, _ := json.Marshal(e.auditEvents(""))
	return string(b)
}

// xfPair is a source and a destination vault and the files of one transfer.
type xfPair struct {
	t        *testing.T
	src, dst *senv
	dir      string
	idFile   string
	recip    string
	file     string
	sha      string
	values   map[string]string
}

func newXfPair(t *testing.T, mutateSrc, mutateDst []func(*api.Config)) *xfPair {
	t.Helper()
	p := &xfPair{t: t, src: moveEnv(t, mutateSrc...), dst: moveEnv(t, mutateDst...), dir: t.TempDir(), values: map[string]string{}}
	p.idFile = filepath.Join(p.dir, "transfer-id.txt")
	p.file = filepath.Join(p.dir, "folder.tvxf")
	return p
}

// seedFolder creates five secrets (two kinds of subfolder, three kinds, metadata).
func (p *xfPair) seedFolder() {
	mk := func(path, kind, md string) {
		v := xfCanary + "-" + strings.ReplaceAll(path, "/", "-")
		p.values[path] = v
		var m map[string]any
		if md != "" {
			m = map[string]any{"owner": md}
		}
		p.src.mk(path, kind, v, m)
	}
	mk("old/tools/alpha/TOKEN", "api_key", "alice")
	mk("old/tools/alpha/KEY", "api_key", "")
	mk("old/tools/beta/PASS", "password", "bob")
	mk("old/docs/NOTE", "generic", "carol")
	mk("old/ROOT", "generic", "")
}

func (p *xfPair) keygen() {
	p.t.Helper()
	r := p.dst.run(cli.RunTransferKeygen, xfOpts{local: true}, "--out", p.idFile)
	if r.e != nil {
		p.t.Fatalf("keygen: %v", r.e)
	}
	b, err := os.ReadFile(p.idFile)
	if err != nil {
		p.t.Fatal(err)
	}
	id, err := transfer.ParseIdentity(b)
	if err != nil {
		p.t.Fatal(err)
	}
	p.recip = id.Recipient().String()
	if !strings.Contains(r.out, p.recip) {
		p.t.Fatalf("keygen did not print the public key: %s", r.out)
	}
}

func (p *xfPair) export(prefix string, extra ...string) xfRun {
	p.t.Helper()
	args := append([]string{prefix, "--to", p.recip, "--out", p.file}, extra...)
	return p.src.run(cli.RunSecretExportFolder, xfOpts{}, args...)
}

// exportOK makes the file and records its SHA-256 from the source screen.
func (p *xfPair) exportOK(prefix string, extra ...string) {
	p.t.Helper()
	r := p.export(prefix, append([]string{"--apply"}, extra...)...)
	if r.e != nil {
		p.t.Fatalf("export: %v\n%s", r.e, r.out)
	}
	for _, l := range strings.Split(r.out, "\n") {
		if s, ok := strings.CutPrefix(l, "SHA-256: "); ok {
			p.sha = strings.TrimSpace(s)
		}
	}
	if !transfer.ValidDigest(p.sha) {
		p.t.Fatalf("export printed no SHA-256: %s", r.out)
	}
}

func (p *xfPair) importer(o xfOpts, strip string, extra ...string) xfRun {
	p.t.Helper()
	args := append([]string{p.file, "--identity-file", p.idFile, "--strip", strip}, extra...)
	return p.dst.run(cli.RunImportTransfer, o, args...)
}

func (p *xfPair) importApply(strip string, extra ...string) xfRun {
	return p.importer(xfOpts{}, strip, append([]string{"--apply", "--sha256", p.sha}, extra...)...)
}

// scan asserts no canary value is in any output channel of the test or in either
// vault's logs and audit log.
func (p *xfPair) scan() {
	p.t.Helper()
	for name, s := range map[string]string{"cli output": recorded(p.t), "source log": p.src.log.String(), "destination log": p.dst.log.String(),
		"source audit": p.src.auditText(), "destination audit": p.dst.auditText()} {
		if strings.Contains(s, xfCanary) {
			p.t.Fatalf("a secret value leaked into the %s", name)
		}
	}
	if b, err := os.ReadFile(p.file); err == nil && bytes.Contains(b, []byte(xfCanary)) {
		p.t.Fatal("the transfer file holds a value in clear")
	}
}

func (p *xfPair) wantValue(e *senv, path, want string) contract.Secret {
	p.t.Helper()
	s, err := e.st.GetSecretByPath(context.Background(), path)
	if err != nil {
		p.t.Fatalf("no secret at %s: %v", path, err)
	}
	if got := e.reveal(s.ID); got != want {
		p.t.Fatalf("value at %s differs from the source", path)
	}
	return s
}

// Acceptance 1, 11, 12: the folder arrives with the prefix removed, kinds and
// metadata intact, version 1, equal values, origin import; the source is
// unchanged; no value is in any output or audit entry.
func TestTransferHappyPath(t *testing.T) {
	p := newXfPair(t, nil, nil)
	p.seedFolder()
	p.keygen()
	before := p.src.snapshot()
	beforeAudit := len(p.src.auditEvents(""))

	// The dry run reads no value, writes no file and no audit entry.
	dry := p.export("old/")
	if dry.e != nil || !strings.Contains(dry.out, "old/tools/alpha/TOKEN") || !strings.Contains(dry.out, "dry run") {
		t.Fatalf("dry run: %v\n%s", dry.e, dry.out)
	}
	if _, err := os.Stat(p.file); err == nil {
		t.Fatal("a dry run made a file")
	}
	if len(p.src.auditEvents("")) != beforeAudit {
		t.Fatal("a dry run wrote an audit entry")
	}

	p.exportOK("old/")
	if st, err := os.Stat(p.file); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("transfer file: %v %v", st, err)
	}
	if got := p.src.snapshot(); got != before {
		t.Fatal("the source changed by an export")
	}
	acts := p.src.auditActions()[beforeAudit:]
	if len(acts) != 2 || acts[0] != "secret.export" || acts[1] != "secret.export.sealed" {
		t.Fatalf("source audit after export: %v", acts)
	}
	ev := p.src.auditEvents("secret.export")[0]
	if ev.Meta["count"] != float64(5) || ev.Meta["prefix"] != "old/" || ev.Meta["recipient_fingerprint"] != transfer.RecipientFingerprint(p.recip) {
		t.Fatalf("export audit meta: %+v", ev.Meta)
	}
	if sealed := p.src.auditEvents("secret.export.sealed")[0]; sealed.Meta["file_sha256"] != p.sha || sealed.Meta["transfer_id"] != ev.Meta["transfer_id"] {
		t.Fatalf("sealed audit meta: %+v", sealed.Meta)
	}

	dstBefore := p.dst.snapshot()
	dry = p.importer(xfOpts{}, "old/")
	if dry.e != nil || !strings.Contains(dry.out, "old/tools/alpha/TOKEN -> tools/alpha/TOKEN") || !strings.Contains(dry.out, p.sha) {
		t.Fatalf("import dry run: %v\n%s", dry.e, dry.out)
	}
	if p.dst.snapshot() != dstBefore {
		t.Fatal("an import dry run wrote")
	}

	r := p.importApply("old/")
	if r.e != nil {
		t.Fatalf("import: %v\n%s", r.e, r.out)
	}
	md := map[string]string{"old/tools/alpha/TOKEN": "alice", "old/tools/beta/PASS": "bob", "old/docs/NOTE": "carol"}
	for path, v := range p.values {
		newPath := strings.TrimPrefix(path, "old/")
		s := p.wantValue(p.dst, newPath, v)
		if s.Origin != contract.OriginImport || s.CurrentVersion != 1 {
			t.Fatalf("%s: origin %q version %d", newPath, s.Origin, s.CurrentVersion)
		}
		src, _ := p.src.st.GetSecretByPath(context.Background(), path)
		if s.Kind != src.Kind {
			t.Fatalf("%s: kind %q, want %q", newPath, s.Kind, src.Kind)
		}
		if s.Metadata["source"] != "transfer" || s.Metadata["transfer_id"] != ev.Meta["transfer_id"] || s.Metadata["import_origin"] != "transfer:"+ev.Meta["transfer_id"].(string) {
			t.Fatalf("%s: metadata %+v", newPath, s.Metadata)
		}
		if want, ok := md[path]; ok && s.Metadata["owner"] != want {
			t.Fatalf("%s: metadata owner %v, want %s", newPath, s.Metadata["owner"], want)
		}
	}
	imp := p.dst.auditEvents("secret.transfer_import")
	if len(imp) != 1 || imp[0].Meta["count"] != float64(5) || imp[0].Meta["strip"] != "old/" {
		t.Fatalf("destination audit: %+v", imp)
	}
	if len(p.dst.auditEvents("secret.transfer_import.failed")) != 0 {
		t.Fatal("a good import left a failure entry")
	}
	// Both files are gone after a confirmed success.
	for _, f := range []string{p.file, p.idFile} {
		if _, err := os.Stat(f); err == nil {
			t.Fatalf("%s was not deleted after the import", f)
		}
	}
	// Origin import: console list output, operator rotate and reveal (AAD).
	rec := p.dst.do("GET", "/v1/secrets?prefix=tools/", nil, asOp("op-fresh"))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"origin":"import"`) || strings.Contains(rec.Body.String(), `"agent_written":true`) {
		t.Fatalf("list output: %d %s", rec.Code, rec.Body)
	}
	s, _ := p.dst.st.GetSecretByPath(context.Background(), "tools/alpha/KEY")
	if rec := p.dst.do("POST", "/v1/secrets/"+s.ID+"/versions", jsonBody(map[string]any{"value": "rotated-by-operator"}), asOp("op-fresh")); rec.Code != 200 {
		t.Fatalf("rotate an imported secret: %d %s", rec.Code, rec.Body)
	}
	if got := p.dst.reveal(s.ID); got != "rotated-by-operator" {
		t.Fatal("rotated imported secret does not reveal the new value")
	}
	p.scan()
}

// An imported secret is an operator-class secret: a use.operator_paths rule
// releases it to the agent, and use.paths does not.
func TestTransferImportedSecretFollowsOperatorRules(t *testing.T) {
	p := newXfPair(t, nil, nil)
	if code := p.dst.withOperatorPaths(t, `["tools/alpha/TOKEN"]`); code != 200 {
		t.Fatalf("policy: %d", code)
	}
	p.src.mk("old/tools/alpha/TOKEN", "api_key", xfCanary+"-one", nil)
	p.src.mk("old/tools/alpha/OTHER", "api_key", xfCanary+"-two", nil)
	p.keygen()
	p.exportOK("old/")
	if r := p.importApply("old/"); r.e != nil {
		t.Fatalf("import: %v\n%s", r.e, r.out)
	}
	if code, body := p.dst.useSecret("tools/alpha/TOKEN"); code != 200 || !strings.Contains(body, xfCanary+"-one") {
		t.Fatalf("operator_paths did not release the imported secret: %d", code)
	}
	if code, _ := p.dst.useSecret("tools/alpha/OTHER"); code < 400 {
		t.Fatal("an imported secret outside operator_paths was released")
	}
	p.scan()
}

// Acceptance 2: another identity fails with a generic error, writes nothing, leaks nothing.
func TestTransferWrongIdentity(t *testing.T) {
	p := newXfPair(t, nil, nil)
	p.seedFolder()
	p.keygen()
	p.exportOK("old/")
	other := filepath.Join(p.dir, "other-id.txt")
	if r := p.dst.run(cli.RunTransferKeygen, xfOpts{local: true}, "--out", other); r.e != nil {
		t.Fatal(r.e)
	}
	before := p.dst.snapshot()
	r := p.dst.run(cli.RunImportTransfer, xfOpts{}, p.file, "--identity-file", other, "--strip", "old/", "--apply", "--sha256", p.sha)
	if r.e == nil || !strings.Contains(r.e.Error(), "cannot decrypt") {
		t.Fatalf("wrong identity: %v", r.e)
	}
	if p.dst.snapshot() != before || len(p.dst.auditEvents("secret.transfer_import")) != 0 {
		t.Fatal("a failed decrypt changed the destination")
	}
	p.scan()
}

// Acceptance 3: one flipped byte in the header, the middle or the tail fails.
func TestTransferTamperedFile(t *testing.T) {
	p := newXfPair(t, nil, nil)
	p.seedFolder()
	p.keygen()
	p.exportOK("old/")
	orig, err := os.ReadFile(p.file)
	if err != nil {
		t.Fatal(err)
	}
	before := p.dst.snapshot()
	for name, at := range map[string]int{"header": 40, "middle": len(orig) / 2, "tail": len(orig) - 3} {
		b := bytes.Clone(orig)
		b[at] ^= 0x01
		if err := os.WriteFile(p.file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		// The digest the operator typed is the one of the file as it is now, so only
		// the decryption can refuse it.
		r := p.importer(xfOpts{}, "old/", "--apply", "--sha256", transfer.Digest(b))
		if r.e == nil || !strings.Contains(r.e.Error(), "cannot decrypt") {
			t.Fatalf("%s flip: %v", name, r.e)
		}
		if p.dst.snapshot() != before {
			t.Fatalf("%s flip changed the destination", name)
		}
	}
	// Truncated and extended files too.
	for name, b := range map[string][]byte{"truncated": orig[:len(orig)-20], "extended": append(bytes.Clone(orig), 0)} {
		if err := os.WriteFile(p.file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if r := p.importer(xfOpts{}, "old/", "--apply", "--sha256", transfer.Digest(b)); r.e == nil {
			t.Fatalf("%s file imported", name)
		}
	}
	if len(p.dst.auditEvents("secret.transfer_import")) != 0 {
		t.Fatal("a tampered file reached the server")
	}
	p.scan()
}

// A valid file made by anyone who knows the public key is refused when its
// digest differs from the one the source printed.
func TestTransferForgedFileWrongDigest(t *testing.T) {
	p := newXfPair(t, nil, nil)
	p.seedFolder()
	p.keygen()
	p.exportOK("old/")
	real := p.sha
	forged, err := transfer.Encrypt(transfer.Payload{Format: 1, TransferID: strings.Repeat("ab", 16), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		SourcePrefix: "old/", Items: []transfer.Item{{Path: "old/tools/alpha/TOKEN", Kind: "api_key", Value: xfCanary + "-forged"}}}, p.recip)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.file, forged, 0o600); err != nil {
		t.Fatal(err)
	}
	before := p.dst.snapshot()
	r := p.importer(xfOpts{}, "old/", "--apply", "--sha256", real)
	if r.e == nil || !strings.Contains(r.e.Error(), "SHA-256") {
		t.Fatalf("forged file: %v", r.e)
	}
	if p.dst.snapshot() != before {
		t.Fatal("a forged file was imported")
	}
	// The dry run shows the digest of the file in hand, which is not the source's.
	dry := p.importer(xfOpts{}, "old/")
	if dry.e != nil || strings.Contains(dry.out, real) || !strings.Contains(dry.out, transfer.Digest(forged)) {
		t.Fatalf("dry run of the forged file: %v\n%s", dry.e, dry.out)
	}
	// --apply without --sha256 is a usage error.
	if r := p.importer(xfOpts{}, "old/", "--apply"); r.e == nil || !strings.Contains(r.e.Error(), "--sha256") {
		t.Fatalf("apply without a digest: %v", r.e)
	}
	p.scan()
}

// Acceptance 4: a collision refuses dry run and apply and changes nothing; the same
// for a live grace alias, which only the server can see.
func TestTransferCollisionAndLiveAlias(t *testing.T) {
	p := newXfPair(t, nil, nil)
	p.seedFolder()
	p.keygen()
	p.exportOK("old/")
	p.dst.mk("tools/beta/PASS", "password", "existing-value", nil)
	before := p.dst.snapshot()
	dry := p.importer(xfOpts{}, "old/")
	if dry.e == nil || !strings.Contains(dry.out, "[exists]") {
		t.Fatalf("collision dry run: %v\n%s", dry.e, dry.out)
	}
	r := p.importApply("old/")
	if r.e == nil {
		t.Fatal("import over an existing secret succeeded")
	}
	if p.dst.snapshot() != before {
		t.Fatal("a refused import changed the destination")
	}
	if got := p.dst.reveal(func() string { s, _ := p.dst.st.GetSecretByPath(context.Background(), "tools/beta/PASS"); return s.ID }()); got != "existing-value" {
		t.Fatal("the existing secret changed")
	}
	if len(p.dst.auditEvents("secret.transfer_import")) != 0 {
		t.Fatal("a refused plan was audited as an import")
	}
	// --json --apply prints the plan with its problems when it stops there.
	js := p.importer(xfOpts{json: true}, "old/", "--apply", "--sha256", p.sha)
	var jr api.SecretImportBatchResult
	if js.e == nil || json.Unmarshal([]byte(js.out), &jr) != nil || len(jr.Problems) == 0 || jr.Problems[0].Code != "exists" {
		t.Fatalf("--json --apply on a collision: %v\n%s", js.e, js.out)
	}

	p.scan()
}

// A secret with a version waiting for activation is refused, even with
// --include-agent-written; nothing is opened or audited as an export.
func TestTransferPendingVersionRefused(t *testing.T) {
	src := newSecretsEnv(t, spo{})
	if code, _, body := src.create("agents/builder/p", map[string]any{"kind": "api_key", "value": xfCanary + "-v1"}); code != 201 {
		t.Fatalf("create: %d %s", code, body)
	}
	if code, _, body := src.rotate("agents/builder/p", map[string]any{"value": xfCanary + "-v2"}); code != 202 {
		t.Fatalf("approve-mode rotate: %d %s", code, body)
	}
	p := &xfPair{t: t, src: src, dst: moveEnv(t), dir: t.TempDir(), values: map[string]string{}}
	p.idFile, p.file = filepath.Join(p.dir, "id.txt"), filepath.Join(p.dir, "f.tvxf")
	p.keygen()
	dry := p.export("agents/builder/", "--include-agent-written")
	if dry.e == nil || !strings.Contains(dry.out, "[pending_version] agents/builder/p") {
		t.Fatalf("dry run with a pending version: %v\n%s", dry.e, dry.out)
	}
	if r := p.export("agents/builder/", "--include-agent-written", "--apply"); r.e == nil {
		t.Fatal("an export with a pending version succeeded")
	}
	if _, err := os.Stat(p.file); err == nil {
		t.Fatal("a refused export made a file")
	}
	if n := len(src.auditEvents("secret.export")); n != 0 {
		t.Fatalf("%d secret.export entries for a refused export", n)
	}
	p.scan()
}

// --json --apply prints the plan when the transfer is already imported.
func TestTransferJSONApplyAlreadyImported(t *testing.T) {
	p := newXfPair(t, nil, nil)
	p.seedFolder()
	p.keygen()
	p.exportOK("old/")
	if r := p.importApply("old/", "--keep-files"); r.e != nil {
		t.Fatalf("apply: %v\n%s", r.e, r.out)
	}
	js := p.importer(xfOpts{json: true}, "old/", "--apply", "--sha256", p.sha)
	var jr api.SecretImportBatchResult
	if js.e != nil || json.Unmarshal([]byte(js.out), &jr) != nil || !jr.AlreadyImported || jr.Count != 5 {
		t.Fatalf("--json --apply when already imported: %v\n%q", js.e, js.out)
	}
	p.scan()
}

// A live grace alias at a target: VaultClient.List shows secrets only, so a local
// plan would pass; the server plans it and refuses.
func TestTransferLiveAliasAtTarget(t *testing.T) {
	p := newXfPair(t, nil, nil)
	p.seedFolder()
	p.dst.mk("ROOT", "generic", "moved-away", nil)
	moves := []moveSpec{mvSpec("ROOT", "elsewhere/ROOT")}
	if rec := p.dst.applyMove(moves, nil, p.dst.preview(moves, nil)); rec.Code != 200 {
		t.Fatalf("move: %d %s", rec.Code, rec.Body)
	}
	if _, err := p.dst.st.GetSecretByPath(context.Background(), "ROOT"); err == nil {
		t.Fatal("the moved secret is still at its old path")
	}
	p.keygen()
	p.exportOK("old/")
	before := p.dst.snapshot()
	dry := p.importer(xfOpts{}, "old/")
	if dry.e == nil || !strings.Contains(dry.out, "[alias_conflict] old/ROOT -> ROOT") {
		t.Fatalf("alias dry run: %v\n%s", dry.e, dry.out)
	}
	if r := p.importApply("old/"); r.e == nil {
		t.Fatal("import onto a live alias succeeded")
	}
	if p.dst.snapshot() != before {
		t.Fatal("a refused import changed the destination")
	}
	p.scan()
}

// failNthCreate fails the n-th CreateSecret inside a transaction (1-based) once armed.
type failNthCreate struct {
	contract.Store
	n     atomic.Int32
	armed atomic.Bool
	at    int32
}

func (f *failNthCreate) Tx(ctx context.Context, fn func(tx contract.Store) error) error {
	return f.Store.Tx(ctx, func(tx contract.Store) error { return fn(&txFailNth{Store: tx, f: f}) })
}

type txFailNth struct {
	contract.Store
	f *failNthCreate
}

func (t *txFailNth) CreateSecret(ctx context.Context, s contract.Secret, v contract.SecretVersion) error {
	if t.f.armed.Load() && t.f.n.Add(1) == t.f.at {
		return errors.New("disk on fire")
	}
	return t.Store.CreateSecret(ctx, s, v)
}

// Acceptance 5 and 6: a create that fails in the middle leaves the destination
// byte-identical and is audited as a failure; the same apply then succeeds; after
// that a re-run answers "already imported" and a second file of the same folder
// refuses on collision.
func TestTransferInterruptedThenRerun(t *testing.T) {
	var fs failNthCreate
	p := newXfPair(t, nil, []func(*api.Config){func(c *api.Config) { fs.Store = c.Store; c.Store = &fs }})
	p.seedFolder()
	p.keygen()
	p.exportOK("old/")
	before := p.dst.snapshot()
	fs.at = 3
	fs.armed.Store(true)
	r := p.importApply("old/")
	if r.e == nil {
		t.Fatalf("import with a failing create succeeded:\n%s", r.out)
	}
	fs.armed.Store(false)
	if p.dst.snapshot() != before {
		t.Fatal("a failed import left a partial state")
	}
	if len(p.dst.auditEvents("secret.transfer_import.failed")) != 1 {
		t.Fatalf("no failure entry: %v", p.dst.auditActions())
	}
	if _, err := os.Stat(p.file); err != nil {
		t.Fatal("the transfer file was deleted after a failed import")
	}
	if _, err := os.Stat(p.idFile); err != nil {
		t.Fatal("the identity file was deleted after a failed import")
	}
	if r := p.importApply("old/", "--keep-files"); r.e != nil {
		t.Fatalf("re-run after the failure: %v\n%s", r.e, r.out)
	}
	if s, err := p.dst.st.GetSecretByPath(context.Background(), "tools/alpha/TOKEN"); err != nil || s.CurrentVersion != 1 {
		t.Fatalf("after the re-run: %v", err)
	}
	snap := p.dst.snapshot()
	// Again after success: "already imported", nothing is written.
	r = p.importApply("old/", "--keep-files")
	if r.e != nil || !strings.Contains(r.out, "already imported") {
		t.Fatalf("second run: %v\n%s", r.e, r.out)
	}
	if p.dst.snapshot() != snap || len(p.dst.auditEvents("secret.transfer_import")) != 2 {
		t.Fatal("the repeat wrote something")
	}
	// A new export of the same folder is another transfer: it collides.
	p.exportFile2()
	if r := p.importApply("old/", "--keep-files"); r.e == nil {
		t.Fatal("a second transfer over the imported secrets succeeded")
	}
	p.scan()
}

// exportFile2 makes a second file of the same folder (another transfer id).
func (p *xfPair) exportFile2() {
	p.t.Helper()
	p.file = filepath.Join(p.dir, "second.tvxf")
	p.exportOK("old/")
}

// A reply lost after the commit: the re-run reports "already imported", and the local
// files are deleted only after that confirmed success.
func TestTransferLostReply(t *testing.T) {
	p := newXfPair(t, nil, nil)
	p.seedFolder()
	p.keygen()
	p.exportOK("old/")
	drop := func(r *http.Request) bool {
		return r.Method == "POST" && r.URL.Path == "/v1/secrets/import-batch" && r.URL.Query().Get("dry_run") == ""
	}
	r := p.importer(xfOpts{drop: drop}, "old/", "--apply", "--sha256", p.sha)
	if r.e == nil {
		t.Fatal("the lost reply was not an error")
	}
	for _, f := range []string{p.file, p.idFile} {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("%s was deleted although the import was not confirmed", f)
		}
	}
	if _, err := p.dst.st.GetSecretByPath(context.Background(), "tools/alpha/TOKEN"); err != nil {
		t.Fatal("the commit did not happen")
	}
	snap := p.dst.snapshot()
	r = p.importApply("old/")
	if r.e != nil || !strings.Contains(r.out, "already imported") {
		t.Fatalf("re-run: %v\n%s", r.e, r.out)
	}
	if p.dst.snapshot() != snap || len(p.dst.auditEvents("secret.transfer_import")) != 1 {
		t.Fatal("the re-run wrote")
	}
	for _, f := range []string{p.file, p.idFile} {
		if _, err := os.Stat(f); err == nil {
			t.Fatalf("%s was not deleted after the confirmed success", f)
		}
	}
	p.scan()
}

// Acceptance 7: an expired file and a newer format version are refused.
func TestTransferExpiredAndNewerFormat(t *testing.T) {
	p := newXfPair(t, nil, nil)
	p.seedFolder()
	p.keygen()
	p.exportOK("old/", "--expires", "1h")
	later := func() time.Time { return time.Now().Add(2 * time.Hour) }
	before := p.dst.snapshot()
	r := p.importer(xfOpts{now: later}, "old/", "--apply", "--sha256", p.sha)
	if r.e == nil || !strings.Contains(r.e.Error(), "expired") {
		t.Fatalf("expired file: %v", r.e)
	}
	// 72 h is the longest validity: 73 h is refused at export.
	if r := p.export("old/", "--apply", "--expires", "73h"); r.e == nil {
		t.Fatal("a 73 hour validity was accepted")
	}
	b, _ := os.ReadFile(p.idFile)
	id, _ := transfer.ParseIdentity(b)
	newer, err := transfer.Encrypt(transfer.Payload{Format: 2, TransferID: strings.Repeat("ab", 16), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		SourcePrefix: "old/", Items: []transfer.Item{{Path: "old/x", Kind: "generic", Value: "v"}}}, id.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.file, newer, 0o600); err != nil {
		t.Fatal(err)
	}
	r = p.importer(xfOpts{}, "old/", "--apply", "--sha256", transfer.Digest(newer))
	if r.e == nil || !strings.Contains(r.e.Error(), "newer than this tailvault supports") {
		t.Fatalf("newer format: %v", r.e)
	}
	if p.dst.snapshot() != before {
		t.Fatal("a refused file changed the destination")
	}
	p.scan()
}

func (e *senv) agentSecret(path, value string) {
	e.t.Helper()
	code, _, body := e.create(path, map[string]any{"kind": "api_key", "value": value})
	if code != 201 {
		e.t.Fatalf("agent create %s: %d %s", path, code, body)
	}
}

// Acceptance 8: an agent-written secret is refused and listed; with the flag it
// transfers, is marked everywhere, and arrives owned by the operator so the
// agent that wrote it has no access. restricted/ is refused on export and import.
func TestTransferAgentWrittenAndRestricted(t *testing.T) {
	p := newXfPair(t, nil, nil)
	p.src.mk("agents/builder/op-made", "api_key", xfCanary+"-op", nil)
	p.src.agentSecret("agents/builder/by-agent", xfCanary+"-agent")
	p.keygen()

	r := p.export("agents/builder/", "--apply")
	if r.e == nil || !strings.Contains(r.out, "[agent_origin] agents/builder/by-agent") {
		t.Fatalf("agent-written secret not refused and listed: %v\n%s", r.e, r.out)
	}
	if _, err := os.Stat(p.file); err == nil {
		t.Fatal("a refused export made a file")
	}
	if len(p.src.auditEvents("secret.export")) != 0 {
		t.Fatal("a refused export was audited as an export")
	}
	p.exportOK("agents/builder/", "--include-agent-written")
	ev := p.src.auditEvents("secret.export")[0]
	ap, _ := ev.Meta["agent_written_paths"].([]any)
	if len(ap) != 1 || ap[0] != "agents/builder/by-agent" {
		t.Fatalf("export audit does not mark the agent-written path: %+v", ev.Meta)
	}
	// Import under a path the writer's profile has a use.paths rule for.
	dry := p.importer(xfOpts{}, "agents/")
	if dry.e != nil || !strings.Contains(dry.out, "(agent-written at the source)") {
		t.Fatalf("dry run: %v\n%s", dry.e, dry.out)
	}
	if r := p.importApply("agents/"); r.e != nil {
		t.Fatalf("import: %v\n%s", r.e, r.out)
	}
	s := p.wantValue(p.dst, "builder/by-agent", xfCanary+"-agent")
	if s.Origin != contract.OriginImport || s.CreatedBy == "" || strings.HasPrefix(s.CreatedBy, "agt_") {
		t.Fatalf("origin %q created_by %q", s.Origin, s.CreatedBy)
	}
	imp := p.dst.auditEvents("secret.transfer_import")[0]
	if ap, _ := imp.Meta["agent_written_paths"].([]any); len(ap) != 1 || ap[0] != "builder/by-agent" {
		t.Fatalf("import audit does not mark the agent-written path: %+v", imp.Meta)
	}

	// At a path the writer's profile can use (use.paths agents/builder/**), an
	// imported secret is still not released: the origin is not agent.
	q := newXfPair(t, nil, nil)
	q.src.agentSecret("agents/builder/q-key", xfCanary+"-q")
	q.keygen()
	q.exportOK("agents/builder/", "--include-agent-written")
	q.src.mk("pre/agents/builder/other", "api_key", xfCanary+"-o", nil)
	q.exportFile2Prefix("agents/builder/")
	if r := q.importApply("agents/builder/"); r.e != nil {
		t.Fatalf("import: %v\n%s", r.e, r.out)
	}
	raw := q.dst.rawImport("pre/", []api.TransferImportItem{{Path: "pre/agents/builder/k", Kind: "api_key", Value: xfCanary + "-k"}})
	if raw.Code != 200 {
		t.Fatalf("raw import: %d %s", raw.Code, raw.Body)
	}
	if code, body := q.dst.useSecret("agents/builder/k"); code < 400 || strings.Contains(body, xfCanary) {
		t.Fatalf("the writer's rule released an imported secret: %d", code)
	}

	// restricted/: refused on export ...
	p.src.mk("restricted/a", "generic", xfCanary+"-r", nil)
	if r := p.export("restricted/", "--apply"); r.e == nil || !strings.Contains(r.out, "[restricted]") {
		t.Fatalf("restricted export: %v\n%s", r.e, r.out)
	}
	// ... and the import refuses a path that lands under restricted/.
	p.src.mk("old/restricted/b", "generic", xfCanary+"-rb", nil)
	p.file = filepath.Join(p.dir, "old.tvxf")
	p.keygen2()
	p.exportOK("old/")
	dry = p.importer(xfOpts{}, "old/")
	if dry.e == nil || !strings.Contains(dry.out, "[restricted]") {
		t.Fatalf("restricted import: %v\n%s", dry.e, dry.out)
	}
	p.scan()
	q.scan()
}

func (p *xfPair) keygen2() {
	p.t.Helper()
	p.idFile = filepath.Join(p.dir, "id2.txt")
	p.keygen()
}

func (p *xfPair) exportFile2Prefix(prefix string) {
	p.t.Helper()
	p.file = filepath.Join(p.dir, "again.tvxf")
	p.exportOK(prefix, "--include-agent-written")
}

// rawImport posts an apply-less import-batch request body as an operator.
func (e *senv) rawImport(strip string, items []api.TransferImportItem) *httptest.ResponseRecorder {
	e.t.Helper()
	body := api.SecretImportBatchRequest{TransferID: strings.Repeat("12", 16), Strip: strip, FileSHA256: strings.Repeat("34", 32), Items: plainItems(items)}
	dry := body
	dry.Items = nil
	for _, it := range items {
		dry.Items = append(dry.Items, api.TransferImportItem{Path: it.Path, Kind: it.Kind})
	}
	rec := e.do("POST", "/v1/secrets/import-batch?dry_run=true", jsonBody(dry), asOp("op-fresh"))
	if rec.Code != 200 {
		return rec
	}
	res := decode[api.SecretImportBatchResult](e.t, rec)
	if !res.OK {
		return rec
	}
	body.PlanDigest = res.PlanDigest
	return e.do("POST", "/v1/secrets/import-batch", jsonBody(body), asOp("op-fresh"))
}

func plainItems(in []api.TransferImportItem) []api.TransferImportItem { return in }

// Acceptance 9: an invalid path, a duplicate target and an empty path after the
// strip are refused with named codes.
func TestTransferPathProblems(t *testing.T) {
	e := moveEnv(t)
	plan := func(strip string, paths ...string) api.SecretImportBatchResult {
		var items []api.TransferImportItem
		for _, p := range paths {
			items = append(items, api.TransferImportItem{Path: p, Kind: "generic"})
		}
		rec := e.do("POST", "/v1/secrets/import-batch?dry_run=true", jsonBody(api.SecretImportBatchRequest{TransferID: strings.Repeat("ab", 16), Strip: strip,
			FileSHA256: strings.Repeat("cd", 32), Items: items}), asOp("op-stale"))
		if rec.Code != 200 {
			t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
		}
		return decode[api.SecretImportBatchResult](t, rec)
	}
	has := func(res api.SecretImportBatchResult, code, from string) bool {
		for _, p := range res.Problems {
			if p.Code == code && p.From == from {
				return true
			}
		}
		return false
	}
	res := plan("old/", "old/ok", "old/bad path", "elsewhere/x", "old/a//b", "old/../up")
	if res.OK || res.PlanDigest != "" {
		t.Fatalf("a bad batch is ok: %+v", res)
	}
	for _, from := range []string{"old/bad path", "elsewhere/x", "old/a//b", "old/../up"} {
		if !has(res, "invalid_path", from) {
			t.Fatalf("no invalid_path for %q: %+v", from, res.Problems)
		}
	}
	// A duplicate target: two paths that collapse to one after the strip are not
	// possible with one strip, so the duplicate is a path listed twice.
	if res := plan("old/", "old/x", "old/x"); res.OK || !has(res, "duplicate", "old/x") {
		t.Fatalf("duplicate: %+v", res)
	}
	// Nothing left after the strip.
	if res := plan("old/", "old/"); res.OK || !has(res, "invalid_path", "old/") {
		t.Fatalf("empty after strip: %+v", res)
	}
	// The strip itself must be a folder.
	rec := e.do("POST", "/v1/secrets/import-batch?dry_run=true", jsonBody(api.SecretImportBatchRequest{TransferID: strings.Repeat("ab", 16), Strip: "old",
		FileSHA256: strings.Repeat("cd", 32), Items: []api.TransferImportItem{{Path: "old/x", Kind: "generic"}}}), asOp("op-stale"))
	if rec.Code != 400 {
		t.Fatalf("a strip that is not a folder: %d", rec.Code)
	}
	// Too many secrets.
	var many []string
	for i := 0; i < 1001; i++ {
		many = append(many, "old/s"+strconv.Itoa(i))
	}
	var items []api.TransferImportItem
	for _, p := range many {
		items = append(items, api.TransferImportItem{Path: p, Kind: "generic"})
	}
	rec = e.do("POST", "/v1/secrets/import-batch?dry_run=true", jsonBody(api.SecretImportBatchRequest{TransferID: strings.Repeat("ab", 16), Strip: "old/",
		FileSHA256: strings.Repeat("cd", 32), Items: items}), asOp("op-stale"))
	if rec.Code != 400 {
		t.Fatalf("1001 secrets: %d", rec.Code)
	}
}

// Acceptance 10: agents cannot call either endpoint; a stale step-up is refused
// for the real runs.
func TestTransferAuthentication(t *testing.T) {
	e := moveEnv(t)
	e.mk("old/a", "generic", xfCanary+"-a", nil)
	id, _ := transfer.GenerateIdentity()
	exp := map[string]any{"prefix": "old/", "recipient": id.Recipient().String()}
	imp := map[string]any{"transfer_id": strings.Repeat("ab", 16), "strip": "old/", "file_sha256": strings.Repeat("cd", 32),
		"items": []map[string]any{{"path": "old/a", "kind": "generic", "value": "v"}}, "plan_digest": strings.Repeat("0", 64)}
	for _, target := range []string{"/v1/secrets/export", "/v1/secrets/export?dry_run=true", "/v1/secrets/import-batch", "/v1/secrets/import-batch?dry_run=true"} {
		body := exp
		if strings.Contains(target, "import") {
			body = imp
		}
		if rec := e.a.do("POST", target, body); rec.Code < 400 || rec.Code == 500 {
			t.Fatalf("an agent called %s: %d %s", target, rec.Code, rec.Body)
		}
		if rec := e.do("POST", target, jsonBody(body)); rec.Code != 401 {
			t.Fatalf("anonymous %s: %d", target, rec.Code)
		}
	}
	for _, c := range []struct {
		target string
		body   any
	}{{"/v1/secrets/export", exp}, {"/v1/secrets/import-batch", imp}} {
		rec := e.do("POST", c.target, jsonBody(c.body), asOp("op-stale"))
		if rec.Code != 401 || problemOf(t, rec).Code != contract.CodeStepUpRequired {
			t.Fatalf("stale step-up on %s: %d %s", c.target, rec.Code, rec.Body)
		}
	}
	if len(e.auditEvents("secret.export")) != 0 || len(e.auditEvents("secret.transfer_import")) != 0 {
		t.Fatal("a refused call was audited as a transfer")
	}
}

// A dry run of the import takes paths and kinds only, and refuses a value.
func TestTransferImportDryRunRefusesValues(t *testing.T) {
	e := moveEnv(t)
	body := api.SecretImportBatchRequest{TransferID: strings.Repeat("ab", 16), Strip: "old/", FileSHA256: strings.Repeat("cd", 32),
		Items: []api.TransferImportItem{{Path: "old/a", Kind: "generic", Value: xfCanary + "-dry"}}}
	rec := e.do("POST", "/v1/secrets/import-batch?dry_run=true", jsonBody(body), asOp("op-stale"))
	if rec.Code != 400 || strings.Contains(rec.Body.String(), xfCanary) {
		t.Fatalf("dry run with a value: %d %s", rec.Code, rec.Body)
	}
	body.Items[0].Value, body.Items[0].Metadata = "", map[string]any{"k": "v"}
	if rec := e.do("POST", "/v1/secrets/import-batch?dry_run=true", jsonBody(body), asOp("op-stale")); rec.Code != 400 {
		t.Fatalf("dry run with metadata: %d", rec.Code)
	}
	if strings.Contains(e.log.String(), xfCanary) {
		t.Fatal("a value reached the log")
	}
}

// Audit order and fail-closed behaviour of both sides.
type actionAudit struct {
	inner contract.AuditLog
	mu    sync.Mutex
	fail  map[string]bool
}

func (a *actionAudit) Append(ctx context.Context, e contract.Event) (int64, error) {
	a.mu.Lock()
	f := a.fail[e.Action]
	a.mu.Unlock()
	if f {
		return 0, errors.New("audit unavailable")
	}
	return a.inner.Append(ctx, e)
}
func (a *actionAudit) Verify(ctx context.Context, from, to int64) error {
	return a.inner.Verify(ctx, from, to)
}
func (a *actionAudit) Read(ctx context.Context, from int64, limit int) ([]contract.Event, error) {
	return a.inner.Read(ctx, from, limit)
}
func (a *actionAudit) set(action string, v bool) {
	a.mu.Lock()
	a.fail[action] = v
	a.mu.Unlock()
}

// countRing counts Open calls: a value that was never opened cannot leak.
type countRing struct {
	contract.Keyring
	opens atomic.Int32
}

func (c *countRing) Open(aad []byte, e contract.Envelope) ([]byte, error) {
	c.opens.Add(1)
	return c.Keyring.Open(aad, e)
}

func TestTransferExportAuditOrderAndFailClosed(t *testing.T) {
	var aud *actionAudit
	var ring *countRing
	var mu sync.Mutex
	var alerts []string
	p := newXfPair(t, []func(*api.Config){
		func(c *api.Config) {
			aud = &actionAudit{inner: c.Audit, fail: map[string]bool{}}
			c.Audit = aud
			ring = &countRing{Keyring: c.Keyring}
			c.Keyring = ring
			c.OnSecurityEvent = func(event, node, summary, detail string) {
				mu.Lock()
				alerts = append(alerts, event+"|"+summary+"|"+detail)
				mu.Unlock()
			}
		}}, nil)
	p.seedFolder()
	p.keygen()
	base := ring.opens.Load() // the seed opens nothing; the dry run must not either
	if r := p.export("old/"); r.e != nil {
		t.Fatal(r.e)
	}
	if ring.opens.Load() != base {
		t.Fatal("a dry run opened a value")
	}
	// The first audit event cannot be written: nothing is opened.
	aud.set("secret.export", true)
	if r := p.export("old/", "--apply"); r.e == nil {
		t.Fatal("export with no audit log succeeded")
	}
	if ring.opens.Load() != base {
		t.Fatal("a value was opened without an audit entry")
	}
	if _, err := os.Stat(p.file); err == nil {
		t.Fatal("a file was made without an audit entry")
	}
	// The second one (the digest) cannot be written: the values were opened but no file is sent.
	aud.set("secret.export", false)
	aud.set("secret.export.sealed", true)
	r := p.export("old/", "--apply")
	if r.e == nil {
		t.Fatal("export succeeded though the digest could not be audited")
	}
	if _, err := os.Stat(p.file); err == nil {
		t.Fatal("a file was sent although the digest was not audited")
	}
	if got := p.src.auditActions(); countAction(got, "secret.export") != 1 || countAction(got, "secret.export.sealed") != 0 || countAction(got, "secret.export.failed") != 1 {
		t.Fatalf("audit after a failed digest entry: %v", got)
	}
	mu.Lock()
	if len(alerts) != 0 {
		t.Fatalf("an export that sent no file alerted: %v", alerts)
	}
	mu.Unlock()
	// Both work: the operator is alerted with a count and the folder, never a path or a value.
	aud.set("secret.export.sealed", false)
	p.exportOK("old/")
	mu.Lock()
	defer mu.Unlock()
	if len(alerts) != 1 || !strings.HasPrefix(alerts[0], "secret.export|") || !strings.Contains(alerts[0], "5 secret(s)") || !strings.Contains(alerts[0], "old/") ||
		strings.Contains(alerts[0], "TOKEN") || strings.Contains(alerts[0], xfCanary) {
		t.Fatalf("alerts: %v", alerts)
	}
	p.scan()
}

func TestTransferImportFailsClosedWithoutAudit(t *testing.T) {
	var aud *actionAudit
	p := newXfPair(t, nil, []func(*api.Config){func(c *api.Config) { aud = &actionAudit{inner: c.Audit, fail: map[string]bool{}}; c.Audit = aud }})
	p.seedFolder()
	p.keygen()
	p.exportOK("old/")
	aud.set("secret.transfer_import", true)
	before := p.dst.snapshot()
	if r := p.importApply("old/"); r.e == nil {
		t.Fatal("import with no audit log succeeded")
	}
	if p.dst.snapshot() != before {
		t.Fatal("a secret was created without an audit entry")
	}
	aud.set("secret.transfer_import", false)
	if r := p.importApply("old/"); r.e != nil {
		t.Fatalf("after the log recovered: %v\n%s", r.e, r.out)
	}
	p.scan()
}

// Size: 1000 secrets of 64 KiB would be 64 MB; a transfer holds 8 MiB. An
// oversize folder is refused at export (no file), and a folder well over the global
// 1 MiB body limit still imports.
func TestTransferSizeLimit(t *testing.T) {
	p := newXfPair(t, nil, nil)
	big := strings.Repeat("x", 64<<10-len(xfCanary)-4)
	for i := 0; i < 130; i++ {
		p.src.mk("big/s"+strconv.Itoa(i), "generic", xfCanary+"-"+strconv.Itoa(i%10)+big[:len(big)-len(strconv.Itoa(i%10))+1], nil)
	}
	p.keygen()
	dry := p.export("big/")
	if dry.e != nil || !strings.Contains(dry.out, "warning") {
		t.Fatalf("dry run of an oversize folder: %v\n%s", dry.e, dry.out)
	}
	r := p.export("big/", "--apply")
	if r.e == nil || !strings.Contains(r.e.Error(), "8 MiB") {
		t.Fatalf("oversize export: %v\n%s", r.e, r.out)
	}
	if _, err := os.Stat(p.file); err == nil {
		t.Fatal("an oversize export made a file")
	}
	if got := p.src.auditActions(); countAction(got, "secret.export.failed") != 1 || countAction(got, "secret.export.sealed") != 0 {
		t.Fatalf("audit after an oversize export: %v", got)
	}
	// 100 secrets of 64 KiB (6.5 MB) go through: import-batch has its own limit.
	q := newXfPair(t, nil, nil)
	for i := 0; i < 100; i++ {
		q.src.mk("big/s"+strconv.Itoa(i), "generic", xfCanary+"-"+strconv.Itoa(i)+big[:len(big)-len(strconv.Itoa(i))], nil)
	}
	q.keygen()
	q.exportOK("big/")
	if r := q.importApply("big/"); r.e != nil {
		t.Fatalf("large import: %v\n%s", r.e, r.out)
	}
	if secs, _ := q.dst.st.ListSecrets(context.Background(), ""); len(secs) != 100+3 {
		t.Fatalf("destination has %d secrets, want 103 (3 seeded)", len(secs))
	}
	// A body over the import limit is refused, and the global limit is unchanged.
	huge := bytes.Repeat([]byte("a"), transfer.MaxBatchBytes+transfer.BodySlack+10)
	if rec := q.dst.do("POST", "/v1/secrets/import-batch?dry_run=true", bytes.NewReader(huge), asOp("op-fresh")); rec.Code != 400 {
		t.Fatalf("oversize body: %d", rec.Code)
	}
	over := bytes.Repeat([]byte(" "), 1<<20+10)
	if rec := q.dst.do("POST", "/v1/secrets", bytes.NewReader(append([]byte(`{"path":"a/b","kind":"generic","value":"v"}`), over...)), asOp("op-fresh")); rec.Code != 400 {
		t.Fatalf("the global limit moved: %d", rec.Code)
	}
	p.scan()
	q.scan()
}

// A rule that already exists in the destination applies to a new path at once: the
// dry run lists who could use or rotate it, and what already names it.
func TestTransferDryRunListsAccessOnArrival(t *testing.T) {
	p := newXfPair(t, nil, nil)
	if rec := p.dst.putPolicy(strings.NewReader(strings.Replace(secretsPolicy(spo{}), `use: { paths: ["agents/builder/**"] }`, `use: { paths: ["agents/builder/**"], operator_paths: ["tools/alpha/*"] }`, 1))); rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	p.src.mk("old/tools/alpha/TOKEN", "api_key", xfCanary+"-1", nil)
	p.src.mk("old/apps/web/KEY", "api_key", xfCanary+"-2", nil)
	p.src.mk("old/agents/builder/gen-key", "api_key", xfCanary+"-3", nil)
	p.src.mk("old/unmatched/X", "api_key", xfCanary+"-4", nil)
	p.src.mk("old/tools/alpha/ADMIN", "db_admin", xfCanary+"-5", nil)
	p.keygen()
	p.exportOK("old/")
	r := p.importer(xfOpts{json: true}, "old/")
	if r.e != nil {
		t.Fatalf("dry run: %v", r.e)
	}
	var res api.SecretImportBatchResult
	if err := json.Unmarshal([]byte(r.out), &res); err != nil {
		t.Fatal(err)
	}
	by := map[string]api.ImportBatchItem{}
	for _, it := range res.Items {
		by[it.To] = it
	}
	if !slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "an agent could replace") }) {
		t.Fatalf("no warning that imported secrets land where an agent can write: %v", res.Warnings)
	}
	grants := func(gs []api.TransferGrant) string {
		var s []string
		for _, g := range gs {
			s = append(s, g.Profile+":"+g.Tier)
		}
		return strings.Join(s, ",")
	}
	if got := grants(by["tools/alpha/TOKEN"].Access.Use); got != "builder:immediate" {
		t.Fatalf("use on arrival of tools/alpha/TOKEN: %q", got)
	}
	if got := grants(by["apps/web/KEY"].Access.Rotate); got != "builder:ask" {
		t.Fatalf("rotate on arrival of apps/web/KEY: %q", got)
	}
	if got := grants(by["agents/builder/gen-key"].Access.Rotate); got != "builder:ask" || by["agents/builder/gen-key"].Access.ReferencedBy != "policy service gen" {
		t.Fatalf("agents/builder/gen-key: %+v", by["agents/builder/gen-key"].Access)
	}
	if a := by["unmatched/X"].Access; len(a.Use)+len(a.Rotate) != 0 || a.ReferencedBy != "" {
		t.Fatalf("unmatched path has access: %+v", a)
	}
	// An operator-imported db_admin secret is never released raw, whatever matches.
	if got := grants(by["tools/alpha/ADMIN"].Access.Use); got != "" {
		t.Fatalf("a db_admin secret is listed as usable: %q", got)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("no warning that existing rules apply at once")
	}
	// The human output names the profiles.
	txt := p.importer(xfOpts{}, "old/")
	if !strings.Contains(txt.out, "could use it on arrival: builder (immediate)") || !strings.Contains(txt.out, "already referenced by: policy service gen") {
		t.Fatalf("output:\n%s", txt.out)
	}
	// The dry run prints the file's digest but never hands it over as a ready
	// --sha256 argument: the operator must copy it from the source screen.
	for _, l := range strings.Split(txt.out, "\n") {
		if strings.Contains(l, "--sha256") && strings.Contains(l, p.sha) {
			t.Fatalf("the dry run suggests --sha256 with the local digest: %s", l)
		}
	}
	if !strings.Contains(txt.out, "--sha256 <digest from the source screen>") {
		t.Fatalf("no placeholder in the suggested command:\n%s", txt.out)
	}
	// A wrong digest is refused without printing the file's digest next to it.
	bad := p.importer(xfOpts{}, "old/", "--apply", "--sha256", strings.Repeat("0", 64))
	if bad.e == nil || strings.Contains(bad.all(), p.sha) {
		t.Fatalf("wrong digest: %v", bad.e)
	}
	// After the apply the closing line says existing rules reach some of them.
	ap := p.importApply("old/")
	if ap.e != nil {
		t.Fatalf("apply: %v\n%s", ap.e, ap.out)
	}
	if strings.Contains(ap.out, "They have no access here") || !strings.Contains(ap.out, "Rules that already exist here apply to 3 of them at once") {
		t.Fatalf("apply output:\n%s", ap.out)
	}
	p.scan()
}

// An agent-written db_admin secret stops being readable by agents after the
// transfer; both dry runs say so.
func TestTransferAgentWrittenLeaseKindIsMarked(t *testing.T) {
	src := newSecretsEnv(t, spo{kinds: "[api_key, db_admin]"})
	code, _, body := src.create("agents/builder/pg-admin", map[string]any{"kind": "db_admin", "value": xfCanary + "-pg"})
	if code != 201 {
		t.Fatalf("agent create: %d %s", code, body)
	}
	dst := moveEnv(t)
	p := &xfPair{t: t, src: src, dst: dst, dir: t.TempDir(), values: map[string]string{}}
	p.idFile, p.file = filepath.Join(p.dir, "id.txt"), filepath.Join(p.dir, "f.tvxf")
	p.keygen()
	exp := p.export("agents/builder/", "--include-agent-written")
	if exp.e != nil || !strings.Contains(exp.out, "can no longer read this db_admin secret") {
		t.Fatalf("export dry run: %v\n%s", exp.e, exp.out)
	}
	p.exportOK("agents/builder/", "--include-agent-written")
	imp := p.importer(xfOpts{}, "agents/builder/")
	if imp.e != nil || !strings.Contains(imp.out, "agents cannot read this db_admin secret here") {
		t.Fatalf("import dry run: %v\n%s", imp.e, imp.out)
	}
	p.scan()
}

func TestTransferCLIGuards(t *testing.T) {
	e := moveEnv(t)
	dir := t.TempDir()
	id := filepath.Join(dir, "id.txt")
	if r := e.run(cli.RunTransferKeygen, xfOpts{local: true}, "--out", id); r.e != nil {
		t.Fatal(r.e)
	}
	if st, _ := os.Stat(id); st.Mode().Perm() != 0o600 {
		t.Fatalf("identity file mode %v", st.Mode())
	}
	b, _ := os.ReadFile(id)
	if r := e.run(cli.RunTransferKeygen, xfOpts{local: true}, "--out", id); r.e == nil {
		t.Fatal("keygen overwrote an identity file")
	}
	if after, _ := os.ReadFile(id); string(after) != string(b) {
		t.Fatal("keygen changed an existing file")
	}
	ident, _ := transfer.ParseIdentity(b)
	out := filepath.Join(dir, "out.tvxf")
	if err := os.WriteFile(out, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.mk("old/a", "generic", xfCanary+"-a", nil)
	r := e.run(cli.RunSecretExportFolder, xfOpts{}, "old/", "--to", ident.Recipient().String(), "--out", out, "--apply")
	if r.e == nil {
		t.Fatal("export overwrote a file")
	}
	if got, _ := os.ReadFile(out); string(got) != "keep me" {
		t.Fatal("the existing out file changed")
	}
	if len(e.auditEvents("secret.export")) != 0 {
		t.Fatal("an export was audited although its out file exists")
	}
	if r := e.run(cli.RunSecretExportFolder, xfOpts{}, "old", "--to", ident.Recipient().String()); r.e == nil {
		t.Fatal("a prefix without a trailing slash was accepted")
	}
	if r := e.run(cli.RunSecretExportFolder, xfOpts{}, "old/", "--to", "not-a-key"); r.e == nil {
		t.Fatal("a bad recipient was accepted")
	}
	if strings.Contains(recorded(t), xfCanary) {
		t.Fatal("a value leaked into the output")
	}
	_ = time.Second
}

// The apply is bound to the dry run: a wrong digest, a different item list, a
// policy change and a new collision since the dry run are each refused and write nothing.
func TestTransferApplyIsBoundToTheDryRun(t *testing.T) {
	e := moveEnv(t)
	req := func(paths ...string) api.SecretImportBatchRequest {
		r := api.SecretImportBatchRequest{TransferID: strings.Repeat("ab", 16), Strip: "old/", FileSHA256: strings.Repeat("cd", 32)}
		for _, p := range paths {
			r.Items = append(r.Items, api.TransferImportItem{Path: p, Kind: "generic", Value: xfCanary + "-" + p})
		}
		return r
	}
	dry := func(r api.SecretImportBatchRequest) api.SecretImportBatchResult {
		d := r
		d.Items = nil
		for _, it := range r.Items {
			d.Items = append(d.Items, api.TransferImportItem{Path: it.Path, Kind: it.Kind})
		}
		rec := e.do("POST", "/v1/secrets/import-batch?dry_run=true", jsonBody(d), asOp("op-fresh"))
		if rec.Code != 200 {
			t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
		}
		return decode[api.SecretImportBatchResult](t, rec)
	}
	apply := func(r api.SecretImportBatchRequest, digest string) int {
		r.PlanDigest = digest
		return e.do("POST", "/v1/secrets/import-batch", jsonBody(r), asOp("op-fresh")).Code
	}
	r := req("old/a", "old/b")
	pl := dry(r)
	if !pl.OK || len(pl.PlanDigest) != 64 {
		t.Fatalf("plan: %+v", pl)
	}
	if code := apply(r, strings.Repeat("0", 64)); code != 409 {
		t.Fatalf("a wrong digest: %d", code)
	}
	if code := apply(req("old/a", "old/b", "old/c"), pl.PlanDigest); code != 409 {
		t.Fatalf("a different item list: %d", code)
	}
	other := r
	other.TransferID = strings.Repeat("99", 16)
	if code := apply(other, pl.PlanDigest); code != 409 {
		t.Fatalf("a different transfer id: %d", code)
	}
	other = r
	other.FileSHA256 = strings.Repeat("99", 32)
	if code := apply(other, pl.PlanDigest); code != 409 {
		t.Fatalf("a different file digest: %d", code)
	}
	// The policy changed since the dry run.
	if code := e.withOperatorPaths(t, `["apps/x"]`); code != 200 {
		t.Fatalf("policy: %d", code)
	}
	if code := apply(r, pl.PlanDigest); code != 409 {
		t.Fatalf("a policy change since the dry run: %d", code)
	}
	pl = dry(r)
	// A secret appeared at a target since the dry run.
	e.mk("b", "generic", "appeared", nil)
	before := e.snapshot()
	if code := apply(r, pl.PlanDigest); code != 409 {
		t.Fatalf("a collision since the dry run: %d", code)
	}
	if e.snapshot() != before {
		t.Fatal("a refused apply changed the vault")
	}
	if _, err := e.st.GetSecretByPath(context.Background(), "a"); err == nil {
		t.Fatal("a refused apply created a secret")
	}
	if len(e.auditEvents("secret.transfer_import")) != 0 {
		t.Fatal("a refused apply was audited as an import")
	}
	if strings.Contains(e.log.String(), xfCanary) {
		t.Fatal("a value reached the log")
	}
}

// A secret an agent rotated (its current version is agent-written) counts as
// agent-written even though the secret itself was created by the operator.
func TestTransferAgentRotatedSecretIsAgentWritten(t *testing.T) {
	src := newSecretsEnv(t, spo{rotateMode: "auto"})
	src.mk("apps/rotated", "api_key", "first", nil)
	if code, _, body := src.rotate("apps/rotated", map[string]any{"value": xfCanary + "-by-agent"}); code != 200 {
		t.Fatalf("agent rotate: %d %s", code, body)
	}
	p := &xfPair{t: t, src: src, dst: moveEnv(t), dir: t.TempDir(), values: map[string]string{}}
	p.idFile, p.file = filepath.Join(p.dir, "id.txt"), filepath.Join(p.dir, "f.tvxf")
	p.keygen()
	if r := p.export("apps/", "--apply"); r.e == nil || !strings.Contains(r.out, "[agent_origin] apps/rotated") {
		t.Fatalf("an agent-rotated secret was not refused: %v\n%s", r.e, r.out)
	}
	p.exportOK("apps/", "--include-agent-written")
	if r := p.importApply("apps/"); r.e != nil {
		t.Fatalf("import: %v\n%s", r.e, r.out)
	}
	p.wantValue(p.dst, "rotated", xfCanary+"-by-agent")
	p.scan()
}

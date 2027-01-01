// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/transfer"
)

// Encrypted folder transfer between two vaults. Three operator commands:
//
//	tailvault transfer keygen --out ID.txt          (destination; local only)
//	tailvault secret export-folder PREFIX/ ...      (source; dry run by default)
//	tailvault import transfer FILE ...              (destination; dry run by default)
//
// The source vault opens the values and seals them to the destination's public
// key, so this CLI only ever sees ciphertext on the export side. On the import
// side it decrypts the file locally (the identity never leaves the machine) and
// sends the secrets to the destination vault over the operator session, with one
// fresh passkey for the whole batch. The dry run of the import is planned by the
// destination and carries paths and kinds only. No value is printed, logged or
// put in an error.

type exportItem struct {
	Path         string   `json:"path"`
	Kind         string   `json:"kind"`
	AgentWritten bool     `json:"agent_written"`
	Notes        []string `json:"notes,omitempty"`
}

type transferProblem struct {
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type exportRequest struct {
	Prefix              string `json:"prefix"`
	Recipient           string `json:"recipient,omitempty"`
	ExpiresIn           string `json:"expires_in,omitempty"`
	IncludeAgentWritten bool   `json:"include_agent_written,omitempty"`
}

type exportResult struct {
	DryRun               bool              `json:"dry_run"`
	OK                   bool              `json:"ok"`
	Prefix               string            `json:"prefix"`
	Count                int               `json:"count"`
	Items                []exportItem      `json:"items"`
	Problems             []transferProblem `json:"problems"`
	Warnings             []string          `json:"warnings"`
	EstimatedBytes       int               `json:"estimated_bytes"`
	MaxBytes             int               `json:"max_bytes"`
	TransferID           string            `json:"transfer_id,omitempty"`
	RecipientFingerprint string            `json:"recipient_fingerprint,omitempty"`
	ExpiresAt            string            `json:"expires_at,omitempty"`
	SHA256               string            `json:"sha256,omitempty"`
	Bytes                int               `json:"bytes,omitempty"`
	File                 []byte            `json:"file,omitempty"`
}

type transferGrant struct {
	Profile string `json:"profile"`
	Tier    string `json:"tier"`
}

type importItem struct {
	Path         string         `json:"path"`
	Kind         string         `json:"kind"`
	Metadata     map[string]any `json:"metadata,omitempty"`
	Value        string         `json:"value,omitempty"`
	AgentWritten bool           `json:"agent_written,omitempty"`
}

type importBatchRequest struct {
	TransferID    string       `json:"transfer_id"`
	Strip         string       `json:"strip"`
	FileSHA256    string       `json:"file_sha256"`
	SourceVersion string       `json:"source_version,omitempty"`
	Items         []importItem `json:"items"`
	PlanDigest    string       `json:"plan_digest,omitempty"`
}

type importPlanItem struct {
	From         string   `json:"from"`
	To           string   `json:"to"`
	Kind         string   `json:"kind"`
	AgentWritten bool     `json:"agent_written"`
	Notes        []string `json:"notes,omitempty"`
	Access       struct {
		Use          []transferGrant `json:"use"`
		Rotate       []transferGrant `json:"rotate"`
		ReferencedBy string          `json:"referenced_by,omitempty"`
	} `json:"access"`
}

type importBatchResult struct {
	DryRun          bool              `json:"dry_run"`
	OK              bool              `json:"ok"`
	AlreadyImported bool              `json:"already_imported"`
	TransferID      string            `json:"transfer_id"`
	FileSHA256      string            `json:"file_sha256"`
	Strip           string            `json:"strip"`
	Count           int               `json:"count"`
	Items           []importPlanItem  `json:"items"`
	Problems        []transferProblem `json:"problems"`
	Warnings        []string          `json:"warnings"`
	PlanDigest      string            `json:"plan_digest"`
	Created         int               `json:"created"`
}

// writeNewFile creates path (mode 0600) and fails if it exists, so an export or
// an identity never overwrites a file.
func writeNewFile(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return usagef("%s already exists; choose another file name (nothing is overwritten)", path)
		}
		return localf("create %s: %v", path, err)
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(path)
		return localf("write %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return localf("write %s: %v", path, err)
	}
	return nil
}

// RunTransferKeygen implements `tailvault transfer keygen`.
func RunTransferKeygen(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault transfer keygen", flag.ContinueOnError)
	out := fs.String("out", "", "where to write the new identity file (mode 0600; must not exist)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || *out == "" {
		return usagef("usage: tailvault transfer keygen --out FILE")
	}
	id, err := transfer.GenerateIdentity()
	if err != nil {
		return localf("cannot generate a key")
	}
	body := fmt.Sprintf("# tailvault transfer identity, created %s\n# public key: %s\n%s\n", e.now().UTC().Format(time.RFC3339), id.Recipient(), id.String())
	if err := writeNewFile(*out, []byte(body)); err != nil {
		return err
	}
	return e.say(map[string]string{"recipient": id.Recipient().String(), "identity_file": *out},
		"identity file: %s (keep it on this machine; delete it when the transfer is done)\npublic key (give this to the source operator): %s\n", clean(*out), id.Recipient())
}

// RunSecretExportFolder implements `tailvault secret export-folder`.
func RunSecretExportFolder(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault secret export-folder", flag.ContinueOnError)
	var of operatorFlags
	of.register(fs)
	to := fs.String("to", "", "the destination's public key (age1...), from `tailvault transfer keygen` on the destination")
	out := fs.String("out", "", "where to write the encrypted file (must not exist)")
	expires := fs.String("expires", "", "how long the importer accepts the file, 1m..72h (default 24h)")
	agent := fs.Bool("include-agent-written", false, "also carry secrets whose value an agent wrote (they arrive as operator-owned imports)")
	apply := fs.Bool("apply", false, "do it (default is a dry run that lists paths, kinds and refusals and reads no value); needs a fresh passkey step-up in the console session")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef("usage: tailvault secret export-folder FOLDER/ --to RECIPIENT --out FILE [--expires 24h] [--include-agent-written] [--apply]")
	}
	prefix := pos[0]
	if !strings.HasSuffix(prefix, "/") {
		return usagef("%q is not a folder: a folder ends with /", clean(prefix))
	}
	if *apply && (*to == "" || *out == "") {
		return usagef("--apply needs --to RECIPIENT and --out FILE")
	}
	if *apply {
		if _, err := os.Lstat(*out); err == nil {
			return usagef("%s already exists; choose another file name (nothing is overwritten)", clean(*out))
		}
	}
	req := exportRequest{Prefix: prefix, Recipient: strings.TrimSpace(*to), ExpiresIn: *expires, IncludeAgentWritten: *agent}
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	post := func(target string) (exportResult, error) {
		var res exportResult
		b, _, err := c.bytes(e.ctx(), request{method: http.MethodPost, target: target, body: jsonBody(req), header: jsonHeader, mode: authOperator})
		if err != nil {
			return res, err
		}
		if err := json.Unmarshal(b, &res); err != nil {
			return res, contract.NewProblem(contract.CodeInternal, "server sent an unreadable response")
		}
		return res, nil
	}
	plan, err := post("/v1/secrets/export?dry_run=true")
	if err != nil {
		return err
	}
	if !*apply || !plan.OK {
		if err := printExportPlan(e, plan); err != nil {
			return err
		}
		if !plan.OK {
			return contract.NewProblem(contract.CodeConflict, fmt.Sprintf("the export cannot be made (%d problem(s)); nothing was opened", len(plan.Problems)))
		}
		if !e.JSON {
			fmt.Fprintln(e.Stdout, "dry run: no value was read and no file was made. Re-run with --to RECIPIENT --out FILE --apply (fresh passkey step-up in the console session) to export.")
		}
		return nil
	}
	if !e.JSON {
		if err := printExportPlan(e, plan); err != nil {
			return err
		}
	}
	res, err := post("/v1/secrets/export")
	if err != nil {
		return err
	}
	if err := writeNewFile(*out, res.File); err != nil {
		return err
	}
	res.File = nil
	if e.JSON {
		return e.printJSON(res)
	}
	w := e.Stdout
	fmt.Fprintf(w, "exported %d secret(s) from %s to %s (%d bytes)\n", res.Count, clean(prefix), clean(*out), res.Bytes)
	fmt.Fprintf(w, "transfer id: %s\nvalid until: %s\nSHA-256: %s\n", res.TransferID, clean(res.ExpiresAt), res.SHA256)
	fmt.Fprintln(w, "The file is encrypted to the destination's key, and the source vault is unchanged. Give the file to the destination operator any way you like.")
	fmt.Fprintln(w, "Tell the destination operator to compare the SHA-256 their import prints with the one above, read from THIS screen; do not trust a digest sent along with the file.")
	return nil
}

func printExportPlan(e *Env, r exportResult) error {
	if e.JSON {
		r.File = nil
		return e.printJSON(r)
	}
	w := e.Stdout
	fmt.Fprintf(w, "%d secret(s) under %s would be exported\n", len(r.Items), clean(r.Prefix))
	for _, it := range r.Items {
		mark := ""
		if it.AgentWritten {
			mark = "  (agent-written)"
		}
		fmt.Fprintf(w, "  %s  [%s]%s\n", clean(it.Path), clean(it.Kind), mark)
		for _, n := range it.Notes {
			fmt.Fprintf(w, "      note: %s\n", clean(n))
		}
	}
	if len(r.Problems) > 0 {
		fmt.Fprintf(w, "%d problem(s):\n", len(r.Problems))
		for _, p := range r.Problems {
			fmt.Fprintf(w, "  [%s] %s: %s\n", clean(p.Code), clean(p.From), clean(p.Detail))
		}
	}
	for _, m := range r.Warnings {
		fmt.Fprintf(w, "warning: %s\n", clean(m))
	}
	return nil
}

// RunImportTransfer implements `tailvault import transfer`.
func RunImportTransfer(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault import transfer", flag.ContinueOnError)
	var of operatorFlags
	of.register(fs)
	idFile := fs.String("identity-file", "", "the identity file made by `tailvault transfer keygen`")
	strip := fs.String("strip", "", "the folder to remove from every path (ends with /); the new path is what is left")
	apply := fs.Bool("apply", false, "do it (default is a dry run planned by this vault); needs --sha256 and a fresh passkey step-up in the console session")
	sha := fs.String("sha256", "", "with --apply: the file's SHA-256 as printed on the SOURCE operator's screen")
	keep := fs.Bool("keep-files", false, "do not delete the transfer file and the identity file after a successful import")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *idFile == "" || *strip == "" {
		return usagef("usage: tailvault import transfer FILE --identity-file ID --strip FOLDER/ [--apply --sha256 HEX] [--keep-files]")
	}
	if !transfer.ValidPrefix(*strip) {
		return usagef("--strip must be a folder: path segments ending with /")
	}
	want := strings.ToLower(strings.TrimSpace(*sha))
	if *apply && !transfer.ValidDigest(want) {
		return usagef("--apply needs --sha256 with the 64-digit SHA-256 the source operator's screen showed for this file")
	}
	file, err := readLimited(pos[0], transfer.MaxFileBytes)
	if err != nil {
		return err
	}
	idb, err := readLimited(*idFile, 64<<10)
	if err != nil {
		return err
	}
	id, err := transfer.ParseIdentity(idb)
	if err != nil {
		return localf("%v", err)
	}
	digest := transfer.Digest(file)
	if *apply && want != digest {
		return usagef("the file's SHA-256 does not match the one you gave; do not import a file whose digest differs from the source operator's screen")
	}
	payload, err := transfer.Decrypt(file, id)
	if err != nil {
		return localf("%v", err)
	}
	if err := payload.CheckExpiry(e.now()); err != nil {
		return localf("%v", err)
	}
	dry := importBatchRequest{TransferID: payload.TransferID, Strip: *strip, FileSHA256: digest, SourceVersion: payload.SourceVersion}
	full := dry
	for _, it := range payload.Items {
		dry.Items = append(dry.Items, importItem{Path: it.Path, Kind: string(it.Kind), AgentWritten: it.AgentWritten})
		full.Items = append(full.Items, importItem{Path: it.Path, Kind: string(it.Kind), Metadata: it.Metadata, Value: it.Value, AgentWritten: it.AgentWritten})
	}
	c, err := e.NewOperatorClient(of.url, of.cookieFile)
	if err != nil {
		return err
	}
	post := func(target string, rq importBatchRequest) (importBatchResult, error) {
		var res importBatchResult
		b, _, err := c.bytes(e.ctx(), request{method: http.MethodPost, target: target, body: jsonBody(rq), header: jsonHeader, mode: authOperator})
		if err != nil {
			return res, err
		}
		if err := json.Unmarshal(b, &res); err != nil {
			return res, contract.NewProblem(contract.CodeInternal, "server sent an unreadable response")
		}
		return res, nil
	}
	plan, err := post("/v1/secrets/import-batch?dry_run=true", dry)
	if err != nil {
		return err
	}
	// The JSON apply prints the plan only when it stops there (a refusal or
	// "already imported"); otherwise its output is the apply result.
	if !e.JSON || !*apply || !plan.OK || plan.AlreadyImported {
		if err := printImportPlan(e, plan, digest, payload); err != nil {
			return err
		}
	}
	if !plan.OK {
		return contract.NewProblem(contract.CodeConflict, fmt.Sprintf("the import cannot be applied (%d problem(s)); nothing was changed", len(plan.Problems)))
	}
	if plan.AlreadyImported {
		if !*apply {
			return nil
		}
		removeTransferFiles(e, *keep, pos[0], *idFile)
		return nil
	}
	if !*apply {
		if !e.JSON {
			fmt.Fprintf(e.Stdout, "dry run: nothing was written. Compare the SHA-256 above with the one on the SOURCE operator's screen (not one sent with the file), then re-run with --apply --sha256 <digest from the source screen> (fresh passkey step-up in the console session).\n")
		}
		return nil
	}
	full.PlanDigest = plan.PlanDigest
	res, err := post("/v1/secrets/import-batch", full)
	if err != nil {
		return err
	}
	for i := range full.Items {
		full.Items[i].Value = ""
	}
	removeTransferFiles(e, *keep, pos[0], *idFile)
	if n := reachedOnArrival(plan); n > 0 {
		return e.say(res, "imported %d secret(s). Rules that already exist here apply to %d of them at once (see the profiles and references listed above); the others have no access until you write policy for them.\n", res.Created, n)
	}
	return e.say(res, "imported %d secret(s). They have no access here until you write policy for them; the new paths are listed above.\n", res.Created)
}

// reachedOnArrival counts the planned items that an existing rule, service or
// lease of the destination reaches as soon as they are created.
func reachedOnArrival(plan importBatchResult) int {
	n := 0
	for _, it := range plan.Items {
		if len(it.Access.Use) > 0 || len(it.Access.Rotate) > 0 || it.Access.ReferencedBy != "" {
			n++
		}
	}
	return n
}

// removeTransferFiles deletes the file and the identity after a confirmed success.
// Unlinking is not a secure erase, which is why the key is per transfer.
func removeTransferFiles(e *Env, keep bool, file, identity string) {
	if keep {
		return
	}
	for _, p := range []string{file, identity} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(e.Stderr, "could not delete %s: %v\n", clean(filepath.Clean(p)), err)
		}
	}
	if !e.JSON {
		fmt.Fprintln(e.Stdout, "deleted the transfer file and the identity file (a deleted file is not securely erased; the key was made for this transfer only)")
	}
}

func readLimited(path string, max int64) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, localf("open %s: %v", clean(path), err)
	}
	if st.Size() > max {
		return nil, usagef("%s is larger than %d bytes", clean(path), max)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, localf("read %s: %v", clean(path), err)
	}
	return b, nil
}

func printImportPlan(e *Env, r importBatchResult, digest string, p transfer.Payload) error {
	if e.JSON {
		return e.printJSON(r)
	}
	w := e.Stdout
	fmt.Fprintf(w, "transfer %s, made by tailvault %s, valid until %s\n", r.TransferID, clean(unknownVersion(p.SourceVersion)), p.ExpiresAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(w, "file SHA-256: %s\n", digest)
	fmt.Fprintln(w, "  Compare it with the SHA-256 the source operator's screen showed. The file is encrypted, but anyone who knows your public key could have made one.")
	if r.AlreadyImported {
		fmt.Fprintf(w, "already imported: all %d secret(s) of this transfer are here; nothing to do.\n", r.Count)
		return nil
	}
	fmt.Fprintf(w, "%d secret(s) to create (folder removed: %s)\n", len(r.Items), clean(r.Strip))
	for _, it := range r.Items {
		mark := ""
		if it.AgentWritten {
			mark = "  (agent-written at the source)"
		}
		fmt.Fprintf(w, "  %s -> %s  [%s]%s\n", clean(it.From), clean(it.To), clean(it.Kind), mark)
		for _, n := range it.Notes {
			fmt.Fprintf(w, "      note: %s\n", clean(n))
		}
		if g := grantList(it.Access.Use); g != "" {
			fmt.Fprintf(w, "      profiles that could use it on arrival: %s\n", g)
		}
		if g := grantList(it.Access.Rotate); g != "" {
			fmt.Fprintf(w, "      profiles that could rotate (overwrite) it on arrival: %s\n", g)
		}
		if it.Access.ReferencedBy != "" {
			fmt.Fprintf(w, "      already referenced by: %s\n", clean(it.Access.ReferencedBy))
		}
	}
	if len(r.Problems) > 0 {
		fmt.Fprintf(w, "%d problem(s):\n", len(r.Problems))
		for _, pr := range r.Problems {
			fmt.Fprintf(w, "  [%s] %s -> %s: %s\n", clean(pr.Code), clean(pr.From), clean(pr.To), clean(pr.Detail))
		}
	}
	for _, m := range r.Warnings {
		fmt.Fprintf(w, "warning: %s\n", clean(m))
	}
	if r.OK {
		fmt.Fprintln(w, "New secrets have no access by default; the rules listed above already exist here and apply at once. Policy is not carried: write grants for the new paths yourself.")
	}
	return nil
}

func grantList(gs []transferGrant) string {
	parts := make([]string, len(gs))
	for i, g := range gs {
		parts[i] = clean(g.Profile) + " (" + clean(g.Tier) + ")"
	}
	return strings.Join(parts, ", ")
}

func unknownVersion(s string) string {
	if s == "" {
		return "(unknown version)"
	}
	return s
}

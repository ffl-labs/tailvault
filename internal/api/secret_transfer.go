// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/policy"
	"github.com/ffl-labs/tailvault/internal/secretmove"
	"github.com/ffl-labs/tailvault/internal/secretwrite"
	"github.com/ffl-labs/tailvault/internal/transfer"
)

// Encrypted folder transfer between two vaults. Two operator endpoints:
//
//   - POST /v1/secrets/export (source vault) opens the current version of every
//     secret under a folder and seals them to one age recipient. Plaintext never
//     leaves this process: the response is the ciphertext file. dry_run=true (no
//     step-up) lists paths, kinds and refusals and reads no value. The apply
//     needs a fresh passkey. Audit order: "secret.export" (transfer id, count,
//     prefix, recipient fingerprint, paths) is written before any value is
//     opened; "secret.export.sealed" (file digest) before the file is sent. If
//     either cannot be written, no file is sent.
//   - POST /v1/secrets/import-batch (destination vault) creates every secret of
//     a decrypted file or none, in one transaction. dry_run=true takes paths and
//     kinds only (never a value) and plans on the server, so a live grace alias
//     or a rule that already matches is seen; its plan_digest must come back with
//     the apply. The apply needs a fresh passkey. Audit "secret.transfer_import"
//     is written first and fails closed.
//
// The source keeps everything unchanged. The file is sealed to a recipient the
// destination made for this transfer, so the source holds nothing that opens it.

// SecretExportRequest is the POST /v1/secrets/export body.
type SecretExportRequest struct {
	// Prefix names the folder (ends with "/").
	Prefix string `json:"prefix"`
	// Recipient is the destination's public age key (required for the apply).
	Recipient string `json:"recipient,omitempty"`
	// ExpiresIn is how long the importer accepts the file, a Go duration
	// (default 24h, 1m..72h).
	ExpiresIn string `json:"expires_in,omitempty"`
	// IncludeAgentWritten also carries secrets whose value an agent wrote.
	IncludeAgentWritten bool `json:"include_agent_written,omitempty"`
}

// ExportItem is one secret of an export plan. Paths and kinds only.
type ExportItem struct {
	Path         string              `json:"path"`
	Kind         contract.SecretKind `json:"kind"`
	AgentWritten bool                `json:"agent_written"`
	Notes        []string            `json:"notes,omitempty"`
}

// SecretExportResult is the plan (dry run) or the outcome of an export.
type SecretExportResult struct {
	DryRun   bool                 `json:"dry_run"`
	OK       bool                 `json:"ok"`
	Prefix   string               `json:"prefix"`
	Count    int                  `json:"count"`
	Items    []ExportItem         `json:"items"`
	Problems []secretmove.Problem `json:"problems"`
	Warnings []string             `json:"warnings"`
	// EstimatedBytes is the sealed size of the values (an upper bound of the
	// values, not of the file); MaxBytes is the limit the export enforces.
	EstimatedBytes int `json:"estimated_bytes"`
	MaxBytes       int `json:"max_bytes"`

	// Apply only.
	TransferID           string     `json:"transfer_id,omitempty"`
	RecipientFingerprint string     `json:"recipient_fingerprint,omitempty"`
	ExpiresAt            *time.Time `json:"expires_at,omitempty"`
	// SHA256 is the digest of File. The operator compares it with the one the
	// destination prints, on the source screen, not with a note sent with the file.
	SHA256 string `json:"sha256,omitempty"`
	Bytes  int    `json:"bytes,omitempty"`
	File   []byte `json:"file,omitempty"`
}

// Problem codes of the transfer endpoints, on top of secretmove's.
const (
	transferCodeTooMany  = "too_many"
	transferCodeTooLarge = "too_large"
	transferCodeMetadata = "invalid_metadata"
	transferCodeNotFound = secretmove.CodeNotFound
)

const transferBodyLimit = transfer.MaxBatchBytes + transfer.BodySlack

type exportEntry struct {
	sec   contract.Secret
	ver   contract.SecretVersion
	agent bool
}

// exportPlan selects the secrets under prefix and checks each one. It reads no
// value.
func (s *Server) exportPlan(ctx context.Context, prefix string, include bool) (items []ExportItem, entries []exportEntry, problems []secretmove.Problem, estimate int, err error) {
	items, entries, problems = []ExportItem{}, nil, []secretmove.Problem{}
	all, err := s.cfg.Store.ListSecrets(ctx, "")
	if err != nil {
		return nil, nil, nil, 0, storeErr(err, "secret")
	}
	var under []contract.Secret
	for _, sec := range all {
		if strings.HasPrefix(sec.Path, prefix) {
			under = append(under, sec)
		}
	}
	slices.SortFunc(under, func(a, b contract.Secret) int { return strings.Compare(a.Path, b.Path) })
	if len(under) == 0 {
		problems = append(problems, secretmove.Problem{From: prefix, Code: transferCodeNotFound, Detail: "no secrets under this folder"})
		return
	}
	if len(under) > transfer.MaxItems {
		problems = append(problems, secretmove.Problem{From: prefix, Code: transferCodeTooMany, Detail: "a transfer holds at most 1000 secrets; split the folder"})
		return
	}
	bad := func(p, code, detail string) {
		problems = append(problems, secretmove.Problem{From: p, Code: code, Detail: detail})
	}
	for _, sec := range under {
		if transfer.Restricted(sec.Path) {
			bad(sec.Path, secretmove.CodeRestricted, "restricted/ secrets are never transferred; move them by hand")
			continue
		}
		vs, err := s.cfg.Store.ListSecretVersions(ctx, sec.ID)
		if err != nil {
			return nil, nil, nil, 0, storeErr(err, "secret version")
		}
		pending := !sec.Usable()
		var cur contract.SecretVersion
		for _, v := range vs {
			if v.Status == contract.VersionPending {
				pending = true
			}
			if v.Version == sec.CurrentVersion {
				cur = v
			}
		}
		if pending || cur.Version == 0 {
			bad(sec.Path, secretmove.CodePending, "the secret has a version waiting for activation; decide it first")
			continue
		}
		agent := sec.Origin == contract.OriginAgent || strings.HasPrefix(cur.CreatedBy, "agt_")
		it := ExportItem{Path: sec.Path, Kind: sec.Kind, AgentWritten: agent}
		if agent {
			it.Notes = append(it.Notes, "written by an agent; it arrives as an operator-owned import and the agent that wrote it gets no access in the destination")
			if !include {
				bad(sec.Path, secretmove.CodeAgentOrigin, "written by an agent; add include_agent_written to carry it")
				continue
			}
			if sec.Kind == contract.SecretDBAdmin || sec.Kind == contract.SecretSSHCA {
				it.Notes = append(it.Notes, "agents can no longer read this "+string(sec.Kind)+" secret after the transfer: only agent-written secrets of this kind are released raw, and it will not be agent-written there")
			}
		}
		items = append(items, it)
		entries = append(entries, exportEntry{sec: sec, ver: cur, agent: agent})
		estimate += len(cur.Envelope.Ciphertext)
	}
	return
}

func (s *Server) exportSecrets(w http.ResponseWriter, r *http.Request) {
	dryRun, err := parseDryRun(r)
	if err != nil {
		fail(w, err)
		return
	}
	var op contract.Caller
	if dryRun {
		op, err = s.operator(r)
	} else {
		op, err = s.stepUp(r)
	}
	if err != nil {
		fail(w, err)
		return
	}
	var req SecretExportRequest
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	if !transfer.ValidPrefix(req.Prefix) {
		fail(w, badField("prefix", "the folder must be slash-separated path segments and end with /"))
		return
	}
	expiry := transfer.DefaultExpiry
	if req.ExpiresIn != "" {
		d, err := time.ParseDuration(req.ExpiresIn)
		if err != nil || d < transfer.MinExpiry || d > transfer.MaxExpiry {
			fail(w, badField("expires_in", "expires_in must be a duration between 1m and 72h, such as 24h"))
			return
		}
		expiry = d
	}
	recipient := strings.TrimSpace(req.Recipient)
	if recipient != "" {
		if _, err := transfer.ParseRecipient(recipient); err != nil {
			fail(w, badField("recipient", "the recipient must be an age public key (age1...)"))
			return
		}
	} else if !dryRun {
		fail(w, badField("recipient", "recipient is required: the destination operator runs `tailvault transfer keygen` and gives you the public key"))
		return
	}
	ctx := r.Context()
	items, entries, problems, est, err := s.exportPlan(ctx, req.Prefix, req.IncludeAgentWritten)
	if err != nil {
		fail(w, err)
		return
	}
	res := SecretExportResult{DryRun: dryRun, OK: len(problems) == 0, Prefix: req.Prefix, Count: len(items), Items: items, Problems: problems,
		Warnings: []string{}, EstimatedBytes: est, MaxBytes: transfer.MaxBatchBytes}
	if est > transfer.MaxBatchBytes {
		res.Warnings = append(res.Warnings, "the sealed values add up to more than the 8 MiB one transfer may hold; the export refuses this folder if the values really are that large. Split it.")
	}
	if dryRun {
		writeJSON(w, http.StatusOK, res)
		return
	}
	if !res.OK {
		fail(w, exportProblem(problems))
		return
	}

	// Audit first, fail closed: no record, no value is opened.
	tid := newTransferID()
	paths := make([]string, len(items))
	var agentPaths []string
	for i, it := range items {
		paths[i] = it.Path
		if it.AgentWritten {
			agentPaths = append(agentPaths, it.Path)
		}
	}
	fp := transfer.RecipientFingerprint(recipient)
	now := s.clock.Now().UTC()
	expires := now.Add(expiry)
	meta := map[string]any{"transfer_id": tid, "count": len(items), "prefix": req.Prefix, "recipient_fingerprint": fp,
		"paths": paths, "include_agent_written": req.IncludeAgentWritten, "agent_written_paths": agentPaths, "expires_at": expires}
	target := "secrets " + req.Prefix + " x" + itoa(len(items))
	if err := s.auditOpStrict(r, op, "secret.export", target, meta); err != nil {
		fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; no secret was opened"))
		return
	}
	failed := func(code string) {
		fm := map[string]any{"transfer_id": tid, "code": code, "sent": false}
		if err := s.auditOpStrict(r, op, "secret.export.failed", target, fm); err != nil {
			s.log.Error("api: audit append failed", "action", "secret.export.failed", "err", err)
		}
	}
	file, err := s.sealExport(ctx, entries, req.Prefix, tid, recipient, now, expires)
	if err != nil {
		failed(string(contract.CodeOf(err)))
		fail(w, err)
		return
	}
	digest := transfer.Digest(file)
	if err := s.auditOpStrict(r, op, "secret.export.sealed", target, map[string]any{"transfer_id": tid, "file_sha256": digest, "bytes": len(file)}); err != nil {
		failed("audit_unavailable")
		fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; the file was not sent"))
		return
	}
	if n := s.cfg.OnSecurityEvent; n != nil {
		n("secret.export", op.NodeID, "a folder of "+itoa(len(items))+" secret(s) under "+req.Prefix+" was exported",
			"One passkey released the whole folder as an encrypted file. Check that you expected this.")
	}
	res.TransferID, res.RecipientFingerprint, res.ExpiresAt = tid, fp, &expires
	res.SHA256, res.Bytes, res.File = digest, len(file), file
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, res)
}

func exportProblem(ps []secretmove.Problem) *contract.Problem {
	p := contract.Problemf(contract.CodeConflict, "the export cannot be made (%d problem(s)); nothing was opened", len(ps))
	for _, pr := range ps {
		p.Errors = append(p.Errors, contract.ValidationError{Path: pr.From, Message: pr.Code + ": " + pr.Detail})
	}
	return p
}

func newTransferID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("api: entropy unavailable: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// sealExport opens the values of entries, builds the payload and encrypts it. Every
// error names paths at most, never a value.
func (s *Server) sealExport(ctx context.Context, entries []exportEntry, prefix, tid, recipient string, now, expires time.Time) ([]byte, error) {
	items := make([]transfer.Item, 0, len(entries))
	defer func() {
		for i := range items {
			items[i].Value = ""
		}
	}()
	for _, e := range entries {
		pt, err := s.cfg.Keyring.Open(contract.VersionAAD(e.sec, e.ver), e.ver.Envelope)
		if err != nil {
			if p := contract.AsProblem(err); p.Code == contract.CodeSealed {
				return nil, p
			}
			return nil, contract.NewProblem(contract.CodeInternal, "a secret could not be opened; nothing was exported")
		}
		val := string(pt)
		zeroBytes(pt)
		if _, err := transfer.FinalMetadata(e.sec.Metadata, tid, val); err != nil {
			p := contract.NewProblem(contract.CodeConflict, "the metadata of "+e.sec.Path+" cannot be imported ("+err.Error()+"); nothing was exported")
			return nil, p
		}
		items = append(items, transfer.Item{Path: e.sec.Path, Kind: e.sec.Kind, Metadata: e.sec.Metadata, Value: val, AgentWritten: e.agent})
	}
	if n, err := transfer.ItemsSize(items); err != nil || n > transfer.MaxBatchBytes {
		p := contract.NewProblem(contract.CodeConflict, "the folder is larger than the 8 MiB one transfer may hold; split it. Nothing was exported")
		p.Errors = []contract.ValidationError{{Path: prefix, Message: transferCodeTooLarge + ": the values add up to more than 8 MiB"}}
		return nil, p
	}
	// A secret rotated or removed while the values were opened would ship a stale
	// value silently; refuse instead.
	for _, e := range entries {
		cur, err := s.cfg.Store.GetSecret(ctx, e.sec.ID)
		if err != nil || cur.CurrentVersion != e.sec.CurrentVersion || cur.Path != e.sec.Path {
			return nil, contract.NewProblem(contract.CodeConflict, "a secret changed while it was exported; nothing was exported, run it again")
		}
	}
	file, err := transfer.Encrypt(transfer.Payload{Format: transfer.FormatVersion, SourceVersion: cleanMeta(s.cfg.Version, 64), TransferID: tid,
		CreatedAt: now, ExpiresAt: expires, SourcePrefix: prefix, Items: items}, recipient)
	if err != nil {
		return nil, contract.NewProblem(contract.CodeInternal, "the file could not be sealed; nothing was exported")
	}
	return file, nil
}

// ---- import ----

// TransferImportItem is one secret of an import-batch request. A dry run sends
// path, kind and agent_written only.
type TransferImportItem struct {
	Path         string              `json:"path"`
	Kind         contract.SecretKind `json:"kind"`
	Metadata     map[string]any      `json:"metadata,omitempty"`
	Value        string              `json:"value,omitempty"`
	AgentWritten bool                `json:"agent_written,omitempty"`
}

// SecretImportBatchRequest is the POST /v1/secrets/import-batch body.
type SecretImportBatchRequest struct {
	TransferID string `json:"transfer_id"`
	// Strip is the folder removed from every path (ends with "/").
	Strip string `json:"strip"`
	// FileSHA256 is the digest of the file the items came from; it is part of
	// the plan digest and of the audit entry.
	FileSHA256    string               `json:"file_sha256"`
	SourceVersion string               `json:"source_version,omitempty"`
	Items         []TransferImportItem `json:"items"`
	// PlanDigest is the digest of the dry run being applied (required unless dry_run).
	PlanDigest string `json:"plan_digest,omitempty"`
}

// TransferGrant is one profile that reaches a new path.
type TransferGrant struct {
	Profile string `json:"profile"`
	// Tier is "immediate" or "ask" (an operator decides each use or version).
	Tier string `json:"tier"`
}

// TransferAccess is who can reach a path the moment it arrives, through rules
// the destination already has.
type TransferAccess struct {
	Use    []TransferGrant `json:"use"`
	Rotate []TransferGrant `json:"rotate"`
	// ReferencedBy names a service or lease that already points at the path.
	ReferencedBy string `json:"referenced_by,omitempty"`
}

// ImportBatchItem is one planned secret.
type ImportBatchItem struct {
	From         string              `json:"from"`
	To           string              `json:"to"`
	Kind         contract.SecretKind `json:"kind"`
	AgentWritten bool                `json:"agent_written"`
	Notes        []string            `json:"notes,omitempty"`
	Access       TransferAccess      `json:"access"`
}

// SecretImportBatchResult is the plan (dry run) or the outcome of the apply.
type SecretImportBatchResult struct {
	DryRun bool `json:"dry_run"`
	OK     bool `json:"ok"`
	// AlreadyImported is true when every target already carries this transfer
	// id: an earlier apply committed and only its reply was lost. Nothing is written.
	AlreadyImported bool                 `json:"already_imported"`
	TransferID      string               `json:"transfer_id"`
	FileSHA256      string               `json:"file_sha256"`
	Strip           string               `json:"strip"`
	Count           int                  `json:"count"`
	Items           []ImportBatchItem    `json:"items"`
	Problems        []secretmove.Problem `json:"problems"`
	Collisions      []secretmove.Problem `json:"collisions"`
	Warnings        []string             `json:"warnings"`
	PlanDigest      string               `json:"plan_digest,omitempty"`
	Created         int                  `json:"created"`
}

type transferState struct {
	secs    map[string]contract.Secret
	aliases map[string]contract.SecretAlias
	// stored names the stored service that points at a path (the first by name).
	stored map[string]string
	policy string
}

func (s *Server) transferState(ctx context.Context, store contract.Store, now time.Time) (transferState, error) {
	st := transferState{secs: map[string]contract.Secret{}, aliases: map[string]contract.SecretAlias{}, stored: map[string]string{}}
	secs, err := store.ListSecrets(ctx, "")
	if err != nil {
		return st, storeErr(err, "secret")
	}
	for _, sec := range secs {
		st.secs[sec.Path] = sec
	}
	as, err := store.ListSecretAliases(ctx)
	if err != nil {
		return st, storeErr(err, "secret alias")
	}
	for _, a := range as {
		if a.Live(now) {
			st.aliases[a.OldPath] = a
		}
	}
	recs, err := store.ListServices(ctx)
	if err != nil {
		return st, storeErr(err, "service")
	}
	for _, rec := range recs {
		if rec.Spec.Secret == "" {
			continue
		}
		if cur, ok := st.stored[rec.Spec.Secret]; !ok || rec.Name < cur {
			st.stored[rec.Spec.Secret] = rec.Name
		}
	}
	d, err := store.LatestPolicyDoc(ctx)
	switch {
	case errors.Is(err, contract.ErrNotFound):
	case err != nil:
		return st, storeErr(err, "policy")
	default:
		st.policy = d.SHA256
	}
	return st, nil
}

// agentWritableWarning is the one sentence for imported or transferred secrets that arrive where an
// agent's rotate rule reaches them; first names one path so the operator can look.
func agentWritableWarning(n int, first string) string {
	who := "secret"
	if n != 1 {
		who = strconv.Itoa(n) + " secrets"
	}
	return "an agent could replace " + who + " here (first: " + first + "): it lands in a folder where an agent may write new versions. " +
		"Keep it there only if that is intended; otherwise choose a folder no agent can write to"
}

// transferPlan validates the batch against the destination's state. It never
// reads a value.
func (s *Server) transferPlan(req SecretImportBatchRequest, st transferState) (items []ImportBatchItem, problems []secretmove.Problem, already bool) {
	items, problems = []ImportBatchItem{}, []secretmove.Problem{}
	bad := func(from, to, code, detail string) {
		problems = append(problems, secretmove.Problem{From: from, To: to, Code: code, Detail: detail})
	}
	if len(req.Items) == 0 {
		bad("", "", secretmove.CodeInvalidPath, "the file holds no secrets")
		return
	}
	if len(req.Items) > transfer.MaxItems {
		bad("", "", transferCodeTooMany, "a transfer holds at most 1000 secrets")
		return
	}
	froms, tos := map[string]bool{}, map[string]bool{}
	carried := 0
	for _, it := range req.Items {
		to, ok := transfer.Strip(it.Path, req.Strip)
		switch {
		case !secretwrite.ValidPath(it.Path):
			bad(it.Path, "", secretmove.CodeInvalidPath, "the old path is not a valid secret path")
			continue
		case !validKind(it.Kind):
			bad(it.Path, to, secretmove.CodeInvalidPath, "the kind is not api_key, password, db_admin, ssh_ca or generic")
			continue
		case !ok:
			bad(it.Path, "", secretmove.CodeInvalidPath, "the path does not start with the folder to remove, or nothing is left after removing it")
			continue
		case !secretwrite.ValidPath(to):
			bad(it.Path, to, secretmove.CodeInvalidPath, "the new path must be slash-separated segments of [A-Za-z0-9._-], no empty or dot segments")
			continue
		}
		if froms[it.Path] || tos[to] {
			bad(it.Path, to, secretmove.CodeDuplicate, "a path appears twice in the batch")
			continue
		}
		froms[it.Path], tos[to] = true, true
		if transfer.Restricted(it.Path) || transfer.Restricted(to) {
			bad(it.Path, to, secretmove.CodeRestricted, "restricted/ secrets are never transferred; do these by hand")
			continue
		}
		bi := ImportBatchItem{From: it.Path, To: to, Kind: it.Kind, AgentWritten: it.AgentWritten}
		if it.AgentWritten {
			bi.Notes = append(bi.Notes, "written by an agent at the source; it arrives as an operator-owned import")
			if it.Kind == contract.SecretDBAdmin || it.Kind == contract.SecretSSHCA {
				bi.Notes = append(bi.Notes, "agents cannot read this "+string(it.Kind)+" secret here: only agent-written secrets of this kind are released raw")
			}
		}
		if ex, taken := st.secs[to]; taken {
			if ex.Origin == contract.OriginImport && ex.Kind == it.Kind && ex.Metadata[transfer.MetaTransferID] == req.TransferID {
				carried++
			} else {
				bad(it.Path, to, secretmove.CodeExists, "a secret already exists at the new path")
			}
			items = append(items, bi)
			continue
		}
		if a, isAlias := st.aliases[to]; isAlias {
			bad(it.Path, to, secretmove.CodeAliasConflict, "the new path is the grace alias of a moved secret ("+a.OldPath+"); wait for it to expire")
		}
		items = append(items, bi)
	}
	if len(problems) == 0 && carried == len(req.Items) {
		already = true
	}
	if !already {
		for i := range items {
			items[i].Access = s.transferAccess(items[i].To, items[i].Kind, st.stored)
		}
	}
	slices.SortFunc(items, func(a, b ImportBatchItem) int { return strings.Compare(a.From, b.From) })
	return
}

// transferAccess lists the profiles that would reach path the moment a secret
// arrives there, through rules the destination already has.
func (s *Server) transferAccess(path string, kind contract.SecretKind, stored map[string]string) TransferAccess {
	acc := TransferAccess{Use: []TransferGrant{}, Rotate: []TransferGrant{}}
	sp, ok := s.cfg.Policy.(contract.SecretPolicy)
	if !ok {
		return acc
	}
	pol := s.cfg.Policy.Current()
	names := make([]string, 0, len(pol.Profiles))
	for n := range pol.Profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	meta := secretwrite.SecretMeta{Path: path, Origin: contract.OriginImport, Kind: kind, Usable: true}
	for _, name := range names {
		c := contract.Caller{Kind: contract.CallerAgent, AgentID: "agt_transfer_check", Profile: name, EnrollmentOrigin: true}
		for _, r := range policy.Reach(sp, c, []secretwrite.SecretMeta{meta}) {
			tier := string(r.Tier)
			if tier == "" {
				tier = string(secretwrite.TierImmediate)
			}
			acc.Use = append(acc.Use, TransferGrant{Profile: name, Tier: tier})
		}
		best := ""
		for _, k := range []contract.SecretKind{"", kind} {
			d := sp.DecideSecret(c, contract.SecretAction{Op: contract.SecretOpRotate, Path: path, Kind: k})
			if d.Effect != contract.EffectAllow {
				best = ""
				break
			}
			t := "immediate"
			if d.Activate == contract.ActivateApprove {
				t = "ask"
			}
			if best == "" || t == "ask" {
				best = t
			}
		}
		if best != "" {
			acc.Rotate = append(acc.Rotate, TransferGrant{Profile: name, Tier: best})
		}
	}
	for n, svc := range pol.Services {
		if svc.Secret == path {
			acc.ReferencedBy = "policy service " + n
		}
	}
	if acc.ReferencedBy == "" {
	leases:
		for pn, prof := range pol.Profiles {
			for ln, l := range prof.Leases {
				if l.Secret == path {
					acc.ReferencedBy = "lease " + ln + " of profile " + pn
					break leases
				}
			}
		}
	}
	if acc.ReferencedBy == "" {
		if n, ok := stored[path]; ok {
			acc.ReferencedBy = "stored service " + n
		}
	}
	return acc
}

func transferDigest(req SecretImportBatchRequest, items []ImportBatchItem, policySHA string) string {
	type it struct {
		From, To string
		Kind     contract.SecretKind
		Agent    bool
	}
	d := struct {
		ID, Strip, File, Policy string
		Items                   []it
	}{ID: req.TransferID, Strip: req.Strip, File: req.FileSHA256, Policy: policySHA}
	for _, i := range items {
		d.Items = append(d.Items, it{i.From, i.To, i.Kind, i.AgentWritten})
	}
	b, _ := json.Marshal(d)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func importProblem(ps []secretmove.Problem) *contract.Problem {
	p := contract.Problemf(contract.CodeConflict, "the import cannot be applied (%d problem(s)); nothing was changed", len(ps))
	for _, pr := range ps {
		path := pr.From
		if path == "" {
			path = pr.To
		}
		p.Errors = append(p.Errors, contract.ValidationError{Path: path, Message: pr.Code + ": " + pr.Detail})
	}
	return p
}

func (s *Server) importBatch(w http.ResponseWriter, r *http.Request) {
	dryRun, err := parseDryRun(r)
	if err != nil {
		fail(w, err)
		return
	}
	var op contract.Caller
	if dryRun {
		op, err = s.operator(r)
	} else {
		op, err = s.stepUp(r)
	}
	if err != nil {
		fail(w, err)
		return
	}
	var req SecretImportBatchRequest
	if err := decodeJSONMax(w, r, &req, transferBodyLimit); err != nil {
		fail(w, err)
		return
	}
	defer func() {
		for i := range req.Items {
			req.Items[i].Value = ""
		}
	}()
	if !transfer.ValidID(req.TransferID) {
		fail(w, badField("transfer_id", "transfer_id must be the 32-digit id of the file"))
		return
	}
	if !transfer.ValidDigest(req.FileSHA256) {
		fail(w, badField("file_sha256", "file_sha256 must be the SHA-256 of the transfer file"))
		return
	}
	if !transfer.ValidPrefix(req.Strip) {
		fail(w, badField("strip", "strip must be the folder to remove: path segments ending with /"))
		return
	}
	if len(req.Items) == 0 || len(req.Items) > transfer.MaxItems {
		fail(w, badField("items", "give 1..1000 secrets"))
		return
	}
	if dryRun {
		for _, it := range req.Items {
			if it.Value != "" || it.Metadata != nil {
				fail(w, badField("items", "a dry run takes paths and kinds only; never send a value"))
				return
			}
		}
	} else {
		if len(req.PlanDigest) != 64 {
			fail(w, badField("plan_digest", "plan_digest is required: run the dry run first and send its plan_digest"))
			return
		}
		if errs := validateImportValues(req); len(errs) > 0 {
			p := contract.NewProblem(contract.CodeInvalidRequest, "invalid secret in the file; nothing was changed")
			p.Errors = errs
			fail(w, p)
			return
		}
		// version read -> plan -> audit -> Tx must not interleave with a policy apply.
		s.policyMu.Lock()
		defer s.policyMu.Unlock()
	}
	ctx := r.Context()
	now := s.clock.Now().UTC()
	st, err := s.transferState(ctx, s.cfg.Store, now)
	if err != nil {
		fail(w, err)
		return
	}
	items, problems, already := s.transferPlan(req, st)
	res := SecretImportBatchResult{DryRun: dryRun, OK: len(problems) == 0, AlreadyImported: already, TransferID: req.TransferID, FileSHA256: req.FileSHA256,
		Strip: req.Strip, Count: len(items), Items: items, Problems: problems, Collisions: []secretmove.Problem{}, Warnings: []string{}}
	for _, p := range problems {
		switch p.Code {
		case secretmove.CodeExists, secretmove.CodeAliasConflict, secretmove.CodeDuplicate:
			res.Collisions = append(res.Collisions, p)
		}
	}
	if res.OK && !already {
		res.PlanDigest = transferDigest(req, items, st.policy)
		pol := s.cfg.Policy.Current()
		var landing []string
		for _, it := range items {
			if detail := policy.OperatorLanding(pol, it.To); detail != "" {
				landing = append(landing, it.To)
			}
		}
		if len(landing) > 0 {
			res.Warnings = append(res.Warnings, agentWritableWarning(len(landing), landing[0]))
		}
		for _, it := range items {
			if it.Access.ReferencedBy != "" || len(it.Access.Use) > 0 || len(it.Access.Rotate) > 0 {
				res.Warnings = append(res.Warnings, "rules that already exist here apply to some of these paths as soon as they arrive; see the access lines")
				break
			}
		}
	}
	if dryRun || already {
		writeJSON(w, http.StatusOK, res)
		return
	}
	if !res.OK {
		fail(w, importProblem(problems))
		return
	}
	if res.PlanDigest != req.PlanDigest {
		fail(w, contract.NewProblem(contract.CodeConflict, "the plan is stale: the secrets, the policy or the request changed since the dry run; run it again"))
		return
	}

	// Seal everything first (no store write), then audit first and fail closed.
	type made struct {
		sec contract.Secret
		ver contract.SecretVersion
	}
	sealed := make([]made, 0, len(req.Items))
	byFrom := make(map[string]TransferImportItem, len(req.Items))
	for _, it := range req.Items {
		byFrom[it.Path] = it
	}
	for _, pi := range items {
		it := byFrom[pi.From]
		md, err := transfer.FinalMetadata(it.Metadata, req.TransferID, it.Value)
		if err != nil {
			p := contract.NewProblem(contract.CodeInvalidRequest, "invalid metadata; nothing was changed")
			p.Errors = []contract.ValidationError{{Path: pi.From, Message: transferCodeMetadata + ": " + err.Error()}}
			fail(w, p)
			return
		}
		sec, ver, err := s.newOperatorSecret(op, now, pi.To, it.Kind, md, it.Value, contract.OriginImport)
		if err != nil {
			fail(w, err)
			return
		}
		sealed = append(sealed, made{sec, ver})
	}
	moves := make([]map[string]any, len(items))
	var agentPaths []string
	for i, it := range items {
		moves[i] = map[string]any{"from": it.From, "to": it.To, "kind": string(it.Kind)}
		if it.AgentWritten {
			moves[i]["agent_written"] = true
			agentPaths = append(agentPaths, it.To)
		}
	}
	meta := map[string]any{"transfer_id": req.TransferID, "count": len(items), "strip": req.Strip, "file_sha256": req.FileSHA256[:16],
		"plan_digest": res.PlanDigest[:16], "source_version": cleanMeta(req.SourceVersion, 64), "secrets": moves, "agent_written_paths": agentPaths}
	target := "secrets x" + itoa(len(items))
	if err := s.auditOpStrict(r, op, "secret.transfer_import", target, meta); err != nil {
		fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; nothing was imported"))
		return
	}
	err = s.cfg.Store.Tx(ctx, func(tx contract.Store) error {
		// Plan AGAIN from reads made inside the transaction: a secret created or
		// a policy change since the dry run must not slip through.
		st2, err := s.transferState(ctx, tx, now)
		if err != nil {
			return err
		}
		items2, problems2, already2 := s.transferPlan(req, st2)
		if len(problems2) > 0 || already2 {
			return importProblem(problems2)
		}
		if transferDigest(req, items2, st2.policy) != req.PlanDigest {
			return contract.NewProblem(contract.CodeConflict, "the secrets or the policy changed since the dry run; run it again")
		}
		for _, m := range sealed {
			if err := tx.CreateSecret(ctx, m.sec, m.ver); err != nil {
				if errors.Is(err, contract.ErrConflict) {
					return contract.NewProblem(contract.CodeConflict, "a secret already exists at "+m.sec.Path+"; nothing was changed")
				}
				return err
			}
		}
		return nil
	})
	if err != nil {
		fm := map[string]any{"transfer_id": req.TransferID, "count": len(items), "code": string(contract.CodeOf(err)), "changed": false}
		if aerr := s.auditOpStrictBG(r, op, "secret.transfer_import.failed", target, fm); aerr != nil {
			s.log.Error("api: audit append failed", "action", "secret.transfer_import.failed", "err", aerr)
		}
		var pr *contract.Problem
		if errors.As(err, &pr) {
			fail(w, pr)
			return
		}
		fail(w, storeErr(err, "secret"))
		return
	}
	res.Created = len(sealed)
	writeJSON(w, http.StatusOK, res)
}

// auditOpStrictBG is auditOpStrict on a context that outlives a cancelled request.
func (s *Server) auditOpStrictBG(r *http.Request, op contract.Caller, action, target string, meta map[string]any) error {
	_, err := s.cfg.Audit.Append(context.WithoutCancel(r.Context()), contract.Event{
		TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
		Action: action, Target: target, Decision: "error", Meta: meta,
	})
	return err
}

// validateImportValues checks what only the apply sees: every value and its metadata.
func validateImportValues(req SecretImportBatchRequest) []contract.ValidationError {
	var errs []contract.ValidationError
	for _, it := range req.Items {
		if err := transfer.CheckValue(it.Value); err != nil {
			errs = append(errs, contract.ValidationError{Path: it.Path, Message: "invalid_value: " + err.Error()})
			continue
		}
		if _, err := transfer.FinalMetadata(it.Metadata, req.TransferID, it.Value); err != nil {
			errs = append(errs, contract.ValidationError{Path: it.Path, Message: transferCodeMetadata + ": " + err.Error()})
		}
	}
	return errs
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"unicode"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Import support (slice S27). The importer core (internal/importer) needs two
// things the secret CRUD endpoints cannot give an operator without revealing
// values: a comparison of a file's value against the stored one, and an audit
// record of the whole import.

const (
	maxImportItems  = 1000
	importFPLen     = 12
	maxImportOrigin = 300
)

var reImportFP = regexp.MustCompile(`^[0-9a-f]{12}$`)

// importFingerprint binds a value to its path: sha256(path NUL value)[:12 hex].
// It must match importer.Fingerprint (checked by a test).
func importFingerprint(path string, value []byte) string {
	h := sha256.New()
	h.Write([]byte(path))
	h.Write([]byte{0})
	h.Write(value)
	return hex.EncodeToString(h.Sum(nil))[:importFPLen]
}

// ImportCheck is POST /v1/imports/check.
type ImportCheck struct {
	Items []ImportCheckItem `json:"items"`
}

// ImportCheckItem asks whether the current value at Path has Fingerprint.
type ImportCheckItem struct {
	Path        string `json:"path"`
	Fingerprint string `json:"fingerprint"`
}

// ImportCheckResult is the response of POST /v1/imports/check.
type ImportCheckResult struct {
	Results []ImportCheckState `json:"results"`
}

// ImportCheckState is one comparison result: same | different | absent.
type ImportCheckState struct {
	Path  string `json:"path"`
	State string `json:"state"`
}

// checkImport compares fingerprints with the stored current values. The
// values never leave the server, but a comparison is a guessing oracle for
// low-entropy secrets, so it needs the same fresh step-up as a reveal and is
// audited before any value is opened.
func (s *Server) checkImport(w http.ResponseWriter, r *http.Request) {
	op, err := s.stepUp(r)
	if err != nil {
		fail(w, err)
		return
	}
	var req ImportCheck
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	if len(req.Items) == 0 || len(req.Items) > maxImportItems {
		fail(w, contract.NewProblem(contract.CodeInvalidRequest, fmt.Sprintf("items must hold 1..%d entries", maxImportItems)))
		return
	}
	for _, it := range req.Items {
		if !validSecretPath(it.Path) || !reImportFP.MatchString(it.Fingerprint) {
			fail(w, contract.NewProblem(contract.CodeInvalidRequest, "each item needs a valid path and a 12-hex-digit fingerprint"))
			return
		}
	}
	if _, err := s.cfg.Audit.Append(r.Context(), contract.Event{
		TS: s.clock.Now().UTC(), ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
		Action: "import.check", Target: fmt.Sprintf("%d secret(s)", len(req.Items)), Decision: "allow",
		Meta: map[string]any{"count": len(req.Items)},
	}); err != nil {
		fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable; nothing compared"))
		return
	}
	out := ImportCheckResult{Results: make([]ImportCheckState, 0, len(req.Items))}
	for _, it := range req.Items {
		sec, err := s.cfg.Store.GetSecretByPath(r.Context(), it.Path)
		if errors.Is(err, contract.ErrNotFound) {
			out.Results = append(out.Results, ImportCheckState{Path: it.Path, State: "absent"})
			continue
		}
		if err != nil {
			fail(w, storeErr(err, "secret"))
			return
		}
		v, err := s.cfg.Store.GetSecretVersion(r.Context(), sec.ID, sec.CurrentVersion)
		if err != nil {
			fail(w, storeErr(err, "secret version"))
			return
		}
		pt, err := s.cfg.Keyring.Open(contract.VersionAAD(sec, v), v.Envelope)
		if err != nil {
			if p := contract.AsProblem(err); p.Code == contract.CodeSealed {
				fail(w, p)
				return
			}
			fail(w, contract.NewProblem(contract.CodeInternal, "secret could not be opened"))
			return
		}
		state := "different"
		if subtle.ConstantTimeCompare([]byte(importFingerprint(it.Path, pt)), []byte(it.Fingerprint)) == 1 {
			state = "same"
		}
		zeroBytes(pt)
		out.Results = append(out.Results, ImportCheckState{Path: it.Path, State: state})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// ImportEvents is POST /v1/imports/events.
type ImportEvents struct {
	Format   string             `json:"format"`
	Origin   string             `json:"origin"`
	Conflict string             `json:"conflict,omitempty"`
	Counts   map[string]int     `json:"counts,omitempty"`
	Items    []ImportEventEntry `json:"items"`
}

// ImportEventEntry is the audit record of one imported secret.
type ImportEventEntry struct {
	Path        string `json:"path"`
	Action      string `json:"action"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

var importActions = map[string]bool{"create": true, "new-version": true, "skip": true, "conflict": true, "failed": true}

func cleanMeta(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return '?'
		}
		return r
	}, s)
}

// recordImport appends one import.summary event (when counts are present)
// and one import.secret event per item. No value is ever part of a request.
func (s *Server) recordImport(w http.ResponseWriter, r *http.Request) {
	op, err := s.operator(r)
	if err != nil {
		fail(w, err)
		return
	}
	var req ImportEvents
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	var errs []contract.ValidationError
	if req.Format == "" || len(req.Format) > 32 || cleanMeta(req.Format, 32) != req.Format {
		errs = append(errs, contract.ValidationError{Path: "/format", Message: "must be 1..32 printable characters"})
	}
	if req.Origin == "" || len(req.Origin) > maxImportOrigin {
		errs = append(errs, contract.ValidationError{Path: "/origin", Message: fmt.Sprintf("must be 1..%d characters", maxImportOrigin)})
	}
	if req.Items == nil || len(req.Items) > maxImportItems {
		errs = append(errs, contract.ValidationError{Path: "/items", Message: fmt.Sprintf("required, at most %d entries", maxImportItems)})
	}
	for i, it := range req.Items {
		if !validSecretPath(it.Path) || !importActions[it.Action] || (it.Fingerprint != "" && !reImportFP.MatchString(it.Fingerprint)) {
			errs = append(errs, contract.ValidationError{Path: fmt.Sprintf("/items/%d", i), Message: "invalid path, action or fingerprint"})
			break
		}
	}
	for k, n := range req.Counts {
		if !importActions[k] || n < 0 {
			errs = append(errs, contract.ValidationError{Path: "/counts", Message: "keys must be import actions and values non-negative"})
			break
		}
	}
	if len(errs) > 0 {
		p := contract.NewProblem(contract.CodeInvalidRequest, "invalid import record")
		p.Errors = errs
		fail(w, p)
		return
	}
	origin := cleanMeta(req.Origin, maxImportOrigin)
	now := s.clock.Now().UTC()
	appendEv := func(action, target string, meta map[string]any) error {
		_, err := s.cfg.Audit.Append(r.Context(), contract.Event{
			TS: now, ActorType: contract.ActorOperator, ActorID: op.OperatorID, NodeID: op.NodeID,
			Action: action, Target: target, Decision: "allow", Meta: meta,
		})
		return err
	}
	if req.Counts != nil {
		counts := map[string]any{}
		for k, n := range req.Counts {
			counts[k] = n
		}
		if err := appendEv("import.summary", "import "+origin, map[string]any{
			"format": req.Format, "origin": origin, "conflict": cleanMeta(req.Conflict, 16), "counts": counts,
		}); err != nil {
			fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable"))
			return
		}
	}
	for _, it := range req.Items {
		meta := map[string]any{"origin": origin, "format": req.Format, "action": it.Action}
		// it.Fingerprint is accepted for old clients but deliberately never
		// persisted: an unsalted value hash in the audit log is an offline
		// guessing oracle readable without step-up.
		if err := appendEv("import.secret", "secret "+it.Path, meta); err != nil {
			fail(w, contract.NewProblem(contract.CodeInternal, "audit log unavailable"))
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

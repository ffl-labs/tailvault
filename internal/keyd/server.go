// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/ffl-labs/tailvault/internal/audit"
	"github.com/ffl-labs/tailvault/internal/contract"
)

const (
	// wrapVersion is the blob version Wrap emits. v2 binds the wrapping
	// caller's node identity into the AEAD AAD (CRYPTO-6). v1 used a
	// constant AAD; it is still opened (legacyWrapVersion) unless
	// Config.RejectLegacyWrap is set, so existing vaults keep unsealing
	// and re-wrap themselves to v2 on their next unseal.
	wrapVersion       = 2
	legacyWrapVersion = 1
	// wrapAAD binds wrapped blobs to this purpose so a KEK-encrypted blob
	// from elsewhere cannot be fed to /v1/unwrap. v2 appends 0x00 and the
	// caller's stable node ID (see wrapAADFor).
	wrapAAD      = "tailvault/keyd/wrap/v1"
	wrapAADv2    = "tailvault/keyd/wrap/v2"
	maxWrapBody  = 1 << 20
	maxCheckBody = 64 << 10
	maxWrapPT    = 64 << 10
)

// Config configures a Server.
type Config struct {
	KEK []byte // 32 bytes; Server keeps a private copy
	// Retired lists KEKs of earlier generations. Blobs under them still
	// unwrap; new wraps always use KEK (CRYPTO-5, see rotate.go).
	Retired    [][]byte
	Identity   contract.IdentityResolver
	Clock      contract.Clock // default SystemClock
	Log        *slog.Logger   // default slog.Default
	Checkpoint string         // JSONL path for witnessed checkpoints; "" = memory only
	Backend    string         // KEK backend name ("tpm2" or "age-file"), reported on /v1/health
	Eval       bool           // evaluation mode, reported on /v1/health
	// RejectLegacyWrap refuses v1 (caller-unbound) blobs on unwrap. Set it
	// once every vault has re-wrapped (a vault re-wraps on its next unseal).
	RejectLegacyWrap bool
}

// Server is keyd's HTTP handler. Construct with New.
type Server struct {
	aead    cipher.AEAD
	retired []cipher.AEAD
	id      contract.IdentityResolver
	clock   contract.Clock
	log     *slog.Logger
	rl      *limiter
	cps     *checkpointLog
	pin     *pinStore
	mux     *http.ServeMux
	peers   peerNotes
	info    contract.KeydInfo

	rejectLegacy bool
}

// limitKey identifies the caller for rate limiting: the stable node ID from
// WhoIs, falling back to the source address.
func limitKey(c contract.Caller) string {
	if c.NodeID != "" {
		return c.NodeID
	}
	return c.Addr.String()
}

// New builds a Server. The KEK is copied into the AEAD and the caller may
// zero its slice afterwards.
func New(cfg Config) (*Server, error) {
	if len(cfg.KEK) != KEKSize {
		return nil, errors.New("keyd: KEK must be 32 bytes")
	}
	if cfg.Identity == nil {
		return nil, errors.New("keyd: identity resolver required")
	}
	aead, err := newKEKAEAD(cfg.KEK)
	if err != nil {
		return nil, err
	}
	var retired []cipher.AEAD
	for _, k := range cfg.Retired {
		a, err := newKEKAEAD(k)
		if err != nil {
			return nil, errors.New("keyd: retired KEK must be 32 bytes")
		}
		retired = append(retired, a)
	}
	cps, err := openCheckpointLog(cfg.Checkpoint, MaxCheckpoints)
	if err != nil {
		return nil, err
	}
	pinPath := ""
	if cfg.Checkpoint != "" {
		pinPath = cfg.Checkpoint + ".pin"
	}
	pin, err := openPinStore(pinPath)
	if err != nil {
		return nil, err
	}
	s := &Server{aead: aead, retired: retired, id: cfg.Identity, clock: cfg.Clock, log: cfg.Log, cps: cps, pin: pin,
		rl: newLimiter(UnwrapLimit, UnwrapWindow), mux: http.NewServeMux(), rejectLegacy: cfg.RejectLegacyWrap,
		info: contract.KeydInfo{Seal: SealName(cfg.Backend), Mode: ModeName(cfg.Eval)}}
	if s.clock == nil {
		s.clock = contract.SystemClock{}
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	s.mux.HandleFunc("GET /v1/health", s.handle("health", s.health))
	s.mux.HandleFunc("POST /v1/wrap", s.handle("wrap", s.wrap))
	s.mux.HandleFunc("POST /v1/unwrap", s.handle("unwrap", s.unwrap))
	s.mux.HandleFunc("POST /v1/checkpoint", s.handle("checkpoint", s.checkpoint))
	s.mux.HandleFunc("POST /v1/audit-key", s.handle("audit-key", s.registerAuditKey))
	s.mux.HandleFunc("POST /v1/audit-key/rotate", s.handle("audit-key-rotate", s.rotateAuditKey))
	s.mux.HandleFunc("GET /v1/checkpoints/latest", s.handle("checkpoints-latest", s.latestCheckpoint))
	s.mux.HandleFunc("POST /v1/checkpoints/rebase", s.handle("rebase", s.rebaseCheckpoint))
	return s, nil
}

// newKEKAEAD builds the AES-256-GCM AEAD for a 32-byte KEK.
func newKEKAEAD(kek []byte) (cipher.AEAD, error) {
	if len(kek) != KEKSize {
		return nil, errors.New("keyd: KEK must be 32 bytes")
	}
	blk, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// Checkpoints returns the retained checkpoints, oldest first.
func (s *Server) Checkpoints() []contract.Checkpoint { return s.cps.snapshot() }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// noteServerVersion logs a warning, once per distinct value, when the calling
// server's version is outside the supported skew window. It never rejects.
func (s *Server) noteServerVersion(v string) {
	if !s.peers.first(v) {
		return
	}
	if msg := SkewMessage(CheckSkew(v, LocalVersion), v, LocalVersion); msg != "" {
		s.log.Warn(msg)
	}
}

type blob struct {
	Data []byte `json:"data"`
}

type handlerFn func(w http.ResponseWriter, r *http.Request, c contract.Caller) error

// handle wraps a route with the WhoIs gate, problem rendering and audit-style
// logging. No request or response body is ever logged.
func (s *Server) handle(action string, fn handlerFn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := s.authorize(r, action)
		if err == nil {
			// Only an authenticated, authorised server may influence skew state.
			s.noteServerVersion(r.Header.Get(VersionHeader))
			err = fn(w, r, c)
		}
		if err != nil {
			s.log.Warn("keyd request denied or failed", "action", action, "node", c.NodeName,
				"node_id", c.NodeID, "remote", r.RemoteAddr, "code", string(contract.CodeOf(err)))
			contract.WriteProblem(w, err)
			return
		}
		s.log.Info("keyd request", "action", action, "node", c.NodeName, "node_id", c.NodeID)
	}
}

// authorize is the WhoIs gate: tag:tailvault + a keyd capability grant;
// unwrap additionally needs {"unwrap":true}. Everything else is not_granted.
func (s *Server) authorize(r *http.Request, action string) (contract.Caller, error) {
	deny := func(format string, a ...any) (contract.Caller, error) {
		return contract.Caller{}, contract.Problemf(contract.CodeNotGranted, format, a...)
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return deny("unparseable peer address")
	}
	c, err := s.id.Resolve(r.Context(), ap)
	if err != nil {
		var p *contract.Problem
		if errors.As(err, &p) {
			return c, p
		}
		return deny("peer identity unknown")
	}
	if !c.HasTag(contract.ServerTag()) {
		return c, contract.Problemf(contract.CodeNotGranted, "keyd refused the caller: it does not carry %s, the tag keyd expects for the vault server (keyd reads it from %s; set it on keyd to the tag your vault node carries, default %s)", contract.ServerTag(), contract.EnvTagServer, contract.DefaultTagServer)
	}
	grants, err := contract.CapValues[contract.CapKeydGrant](c, contract.CapKeydName())
	if err != nil || len(grants) == 0 {
		return c, contract.Problemf(contract.CodeNotGranted, "peer lacks %s", contract.CapKeydName())
	}
	if action == "unwrap" || action == "checkpoint" || action == "audit-key" || action == "audit-key-rotate" || action == "rebase" {
		// Only the wrapping vault node may feed or configure the witness
		// (CRYPTO-4); a wrap-only node cannot.
		ok := false
		for _, g := range grants {
			ok = ok || g.Unwrap
		}
		if !ok {
			return c, contract.Problemf(contract.CodeNotGranted, "%s does not grant unwrap", contract.CapKeydName())
		}
	}
	return c, nil
}

func decode(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	if err := dec.Decode(v); err != nil {
		return contract.NewProblem(contract.CodeInvalidRequest, "malformed JSON body")
	}
	if _, err := dec.Token(); err != io.EOF {
		return contract.NewProblem(contract.CodeInvalidRequest, "trailing data after JSON body")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, v any) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	return json.NewEncoder(w).Encode(v)
}

type healthBody struct {
	OK      bool   `json:"ok"`
	Version string `json:"version,omitempty"`
	Seal    string `json:"seal,omitempty"`
	Mode    string `json:"mode,omitempty"`
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request, _ contract.Caller) error {
	return writeJSON(w, healthBody{OK: true, Version: LocalVersion, Seal: s.info.Seal, Mode: s.info.Mode})
}

// wrapAADFor binds a v2 blob to the vault node that wrapped it: another
// tag:tailvault node holding an unwrap grant (or an attacker with a blob
// copied out of a backup header) cannot open it, because Open fails under
// that node's AAD. A caller without a stable node ID cannot be bound and is
// refused.
func wrapAADFor(c contract.Caller) ([]byte, error) {
	if c.NodeID == "" {
		return nil, contract.NewProblem(contract.CodeNotGranted, "wrap/unwrap needs a caller with a stable node identity")
	}
	out := make([]byte, 0, len(wrapAADv2)+1+len(c.NodeID))
	out = append(out, wrapAADv2...)
	out = append(out, 0)
	return append(out, c.NodeID...), nil
}

func (s *Server) wrap(w http.ResponseWriter, r *http.Request, c contract.Caller) error {
	aad, err := wrapAADFor(c)
	if err != nil {
		return err
	}
	var in blob
	if err := decode(w, r, maxWrapBody, &in); err != nil {
		return err
	}
	if len(in.Data) == 0 || len(in.Data) > maxWrapPT {
		return contract.NewProblem(contract.CodeInvalidRequest, "data must be 1..65536 bytes")
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	out := append([]byte{wrapVersion}, nonce...)
	out = s.aead.Seal(out, nonce, in.Data, aad)
	return writeJSON(w, blob{Data: out})
}

func (s *Server) unwrap(w http.ResponseWriter, r *http.Request, c contract.Caller) error {
	if ok, wait := s.rl.allow(limitKey(c), s.clock.Now()); !ok {
		p := contract.NewProblem(contract.CodeRateLimited, "unwrap is limited to "+strconv.Itoa(UnwrapLimit)+" per minute")
		p.RetryAfterS = int(wait/time.Second) + 1
		return p
	}
	var in blob
	if err := decode(w, r, maxWrapBody, &in); err != nil {
		return err
	}
	ns := s.aead.NonceSize()
	if len(in.Data) < 1+ns+s.aead.Overhead() {
		return contract.NewProblem(contract.CodeInvalidRequest, "not a keyd blob")
	}
	var aad []byte
	switch in.Data[0] {
	case wrapVersion:
		var err error
		if aad, err = wrapAADFor(c); err != nil {
			return err
		}
	case legacyWrapVersion:
		if s.rejectLegacy {
			return contract.NewProblem(contract.CodeInvalidRequest, "legacy (v1) keyd blob refused; re-wrap it under this keyd first")
		}
		s.log.Warn("keyd: unwrapping a legacy v1 blob (not bound to a node); the vault re-wraps it on unseal", "node", c.NodeName, "node_id", c.NodeID)
		aad = []byte(wrapAAD)
	default:
		return contract.NewProblem(contract.CodeInvalidRequest, "not a keyd blob")
	}
	pt, err := s.aead.Open(nil, in.Data[1:1+ns], in.Data[1+ns:], aad)
	for i := 0; err != nil && i < len(s.retired); i++ {
		pt, err = s.retired[i].Open(nil, in.Data[1:1+ns], in.Data[1+ns:], aad)
	}
	if err != nil {
		return contract.NewProblem(contract.CodeInvalidRequest, "blob does not authenticate under this KEK")
	}
	defer clear(pt)
	return writeJSON(w, blob{Data: pt})
}

// Field bounds: SHA-256 roots and Ed25519 signatures, with headroom.
const (
	maxRootHash  = 64
	maxSignature = 128
)

func (s *Server) checkpoint(w http.ResponseWriter, r *http.Request, c contract.Caller) error {
	var cp contract.Checkpoint
	if err := decode(w, r, maxCheckBody, &cp); err != nil {
		return err
	}
	if cp.Seq <= 0 || len(cp.RootHash) == 0 || len(cp.Signature) == 0 {
		return contract.NewProblem(contract.CodeInvalidRequest, "checkpoint needs seq>0, root_hash and signature")
	}
	if len(cp.RootHash) > maxRootHash || len(cp.Signature) > maxSignature {
		return contract.NewProblem(contract.CodeInvalidRequest, "root_hash or signature too large")
	}
	pub, err := s.pin.admit(limitKey(c))
	if err != nil {
		return s.pinProblem(err)
	}
	// Once the vault registered its audit key, every checkpoint must carry a
	// valid signature under it. A forged or junk checkpoint is refused before
	// it can move the head, so it cannot wedge the witness with a seq jump.
	if pub != nil && !audit.VerifyCheckpointSignature(pub, cp) {
		return contract.NewProblem(contract.CodeInvalidRequest, "checkpoint signature does not verify under the pinned audit key")
	}
	if err := s.cps.add(cp); err != nil {
		if errors.Is(err, errCheckpointConflict) {
			return contract.NewProblem(contract.CodeInvalidRequest, "checkpoint seq regresses or conflicts with witnessed history")
		}
		s.log.Error("keyd checkpoint persist failed", "err", err)
		return contract.NewProblem(contract.CodeInternal, "")
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// rebaseCheckpoint moves the witnessed head after an operator accepted a
// restore rollback. It needs the pinned node, a registered audit key, a valid
// signature under that key and a record that names the current head exactly.
func (s *Server) rebaseCheckpoint(w http.ResponseWriter, r *http.Request, c contract.Caller) error {
	var rec contract.RebaseRecord
	if err := decode(w, r, maxCheckBody, &rec); err != nil {
		return err
	}
	if rec.Seq <= 0 || rec.PrevSeq <= 0 || len(rec.RootHash) == 0 || len(rec.PrevRoot) == 0 || len(rec.Signature) == 0 {
		return contract.NewProblem(contract.CodeInvalidRequest, "rebase needs seq, prev_seq, root hashes and signature")
	}
	if len(rec.RootHash) > maxRootHash || len(rec.PrevRoot) > maxRootHash || len(rec.Signature) > maxSignature {
		return contract.NewProblem(contract.CodeInvalidRequest, "root_hash or signature too large")
	}
	pub, err := s.pin.admit(limitKey(c))
	if err != nil {
		return s.pinProblem(err)
	}
	if pub == nil {
		return contract.NewProblem(contract.CodeInvalidRequest, "rebase needs a registered audit key")
	}
	if !audit.VerifyRebaseSignature(pub, rec) {
		return contract.NewProblem(contract.CodeInvalidRequest, "rebase signature does not verify under the pinned audit key")
	}
	if err := s.cps.rebase(rec); err != nil {
		if errors.Is(err, errCheckpointConflict) {
			return contract.NewProblem(contract.CodeInvalidRequest, "rebase does not name the witnessed head")
		}
		s.log.Error("keyd rebase persist failed", "err", err)
		return contract.NewProblem(contract.CodeInternal, "")
	}
	s.log.Info("keyd witnessed head rebased by operator-accepted rollback", "from_seq", rec.PrevSeq, "to_seq", rec.Seq)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) pinProblem(err error) error {
	switch {
	case errors.Is(err, errPinNode):
		return contract.NewProblem(contract.CodeNotGranted, "checkpoint witness is pinned to another node")
	case errors.Is(err, errPinKey), errors.Is(err, errBadKeySize), errors.Is(err, errPinTransition):
		return contract.NewProblem(contract.CodeInvalidRequest, err.Error())
	}
	s.log.Error("keyd witness pin failed", "err", err)
	return contract.NewProblem(contract.CodeInternal, "")
}

// registerAuditKey pins the vault's audit public key (trust on first use,
// wrapping node only).
func (s *Server) registerAuditKey(w http.ResponseWriter, r *http.Request, c contract.Caller) error {
	var in auditKeyReq
	if err := decode(w, r, maxCheckBody, &in); err != nil {
		return err
	}
	if err := s.pin.register(limitKey(c), in.PublicKey); err != nil {
		return s.pinProblem(err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// rotateAuditKey moves the pinned audit key after an MK rotation. The request
// must be signed by the key currently pinned (see pinStore.rotate).
func (s *Server) rotateAuditKey(w http.ResponseWriter, r *http.Request, c contract.Caller) error {
	var in contract.AuditKeyTransition
	if err := decode(w, r, maxCheckBody, &in); err != nil {
		return err
	}
	if err := s.pin.rotate(limitKey(c), in); err != nil {
		return s.pinProblem(err)
	}
	s.log.Info("keyd audit key pin moved by authenticated MK-rotation transition", "seq", in.Seq)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// latestCheckpoint returns the witnessed head (highest seq) so the vault can
// compare its local audit chain against it (CRYPTO-3).
func (s *Server) latestCheckpoint(w http.ResponseWriter, _ *http.Request, _ contract.Caller) error {
	items := s.cps.snapshot()
	if len(items) == 0 {
		return contract.NewProblem(contract.CodeNotFound, "no checkpoint witnessed yet")
	}
	return writeJSON(w, items[len(items)-1])
}

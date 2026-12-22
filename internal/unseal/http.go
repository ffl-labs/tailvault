// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package unseal

import (
	"encoding/json"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Routes owned by this package. Both answer while sealed.
const (
	PathStatus = "/v1/system/status"
	PathUnseal = "/v1/system/unseal"
)

// DefaultExemptPrefixes stay reachable while sealed so the UI can render its
// "Sealed — keyd unreachable" screen and the operator can break glass.
var DefaultExemptPrefixes = []string{PathStatus, PathUnseal, "/ui/"}

// Gate refuses every request with the `sealed` problem while m is sealed,
// except paths equal to or under one of exempt (DefaultExemptPrefixes when
// none given). It runs before authentication, so a sealed server leaks
// nothing about which routes or credentials exist.
func (m *Manager) Gate(next http.Handler, exempt ...string) http.Handler {
	if len(exempt) == 0 {
		exempt = DefaultExemptPrefixes
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.Sealed() {
			if !isExempt(r.URL.Path, exempt) {
				st := m.Status()
				p := contract.NewProblem(contract.CodeSealed, "vault is sealed: "+st.SealReason)
				p.NextAction = &contract.NextAction{Kind: "retry"}
				w.Header().Set("Retry-After", "10")
				contract.WriteProblem(w, p)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func isExempt(p string, exempt []string) bool {
	// Non-canonical paths ("/ui/../v1/secrets") are never exempt: a router
	// that cleans them would otherwise route past the gate.
	if p == "" || p[0] != '/' || (p != "/" && path.Clean(p) != strings.TrimSuffix(p, "/")) {
		return false
	}
	for _, e := range exempt {
		// Entries ending in "/" are prefixes; all others match exactly.
		if p == e || (strings.HasSuffix(e, "/") && strings.HasPrefix(p, e)) {
			return true
		}
	}
	return false
}

// Register mounts GET /v1/system/status and POST /v1/system/unseal on mux.
func (m *Manager) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+PathStatus, m.statusHandler)
	mux.HandleFunc("POST "+PathUnseal, m.unsealHandler())
}

func (m *Manager) statusHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(m.Status())
}

// UnsealRequest is the POST /v1/system/unseal body: the pasted recovery kit.
type UnsealRequest struct {
	RecoveryKit string `json:"recovery_kit"`
}

// Break-glass attempts are capped per peer (host of RemoteAddr): a
// server-wide cap would let any tailnet peer lock the operator out. The kit
// is a 256-bit identity, so the cap only limits abuse, not brute force.
const (
	breakGlassMax    = 5
	breakGlassWindow = time.Minute
	breakGlassPeers  = 1024 // bound on tracked peers
)

type peerLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

// allow records an attempt from peer; false plus a retry delay if over limit.
func (l *peerLimiter) allow(peer string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := now.Add(-breakGlassWindow)
	prune := func(h []time.Time) []time.Time {
		i := 0
		for i < len(h) && !h[i].After(cut) {
			i++
		}
		return h[i:]
	}
	h := prune(l.hits[peer])
	if len(h) >= breakGlassMax {
		l.hits[peer] = h
		return false, int(h[0].Add(breakGlassWindow).Sub(now)/time.Second) + 1
	}
	if _, ok := l.hits[peer]; !ok && len(l.hits) >= breakGlassPeers {
		for k, v := range l.hits {
			if len(prune(v)) == 0 {
				delete(l.hits, k)
			}
		}
		if len(l.hits) >= breakGlassPeers {
			clear(l.hits) // only resets limits; never blocks a new peer
		}
	}
	l.hits[peer] = append(h, now)
	return true, 0
}

func peerHost(remote string) string {
	if h, _, err := net.SplitHostPort(remote); err == nil {
		return h
	}
	return remote
}

func (m *Manager) unsealHandler() http.HandlerFunc {
	lim := &peerLimiter{hits: map[string][]time.Time{}}
	return func(w http.ResponseWriter, r *http.Request) {
		if ok, wait := lim.allow(peerHost(r.RemoteAddr), time.Now()); !ok {
			m.NoteRejected()
			m.log.Warn("unseal attempt", "method", "recovery_kit", "result", "rate_limited", "peer", r.RemoteAddr)
			p := contract.NewProblem(contract.CodeRateLimited, "too many unseal attempts")
			p.RetryAfterS = wait
			contract.WriteProblem(w, p)
			return
		}

		var req UnsealRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
		if err := dec.Decode(&req); err != nil || strings.TrimSpace(req.RecoveryKit) == "" {
			m.NoteRejected()
			contract.WriteProblem(w, contract.NewProblem(contract.CodeInvalidRequest, "body must be {\"recovery_kit\": \"...\"}"))
			return
		}
		if err := m.UnsealWithRecovery(WithPeer(r.Context(), r.RemoteAddr), req.RecoveryKit); err != nil {
			contract.WriteProblem(w, err)
			return
		}
		m.statusHandler(w, r)
	}
}

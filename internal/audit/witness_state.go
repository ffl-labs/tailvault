// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package audit

import (
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Witness step names passed to Log.OnWitness.
const (
	WitnessRegister = "register audit key"
	WitnessPush     = "push checkpoint"
)

// witnessState tracks the health of the keyd witness: one failure slot per
// step, so a successful push does not hide a failing key registration (an
// older keyd without the audit-key endpoint still accepts pushes).
type witnessState struct {
	mu     sync.Mutex
	failed map[string]string // step -> "<step>: <error code>"
	lastOK time.Time
}

func (w *witnessState) note(step string, err error, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err == nil {
		delete(w.failed, step)
		w.lastOK = now
		return
	}
	if w.failed == nil {
		w.failed = map[string]string{}
	}
	w.failed[step] = fmt.Sprintf("%s: %s", step, safeDetail(err))
}

// safeDetail renders err's problem code and detail for the unauthenticated
// status endpoint, bounded in length. keyd client errors carry no URL or
// address, only the code and an HTTP status text.
func safeDetail(err error) string {
	s := contract.AsProblem(err).Error()
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}

// WitnessStatus reports the witness health for /v1/system/status. A log with
// no keyd is healthy (nothing to witness).
func (l *Log) WitnessStatus() contract.AuditWitnessStatus {
	l.wit.mu.Lock()
	defer l.wit.mu.Unlock()
	st := contract.AuditWitnessStatus{Healthy: len(l.wit.failed) == 0}
	if !l.wit.lastOK.IsZero() {
		t := l.wit.lastOK
		st.LastOK = &t
	}
	// Deterministic: registration first.
	for _, step := range []string{WitnessRegister, WitnessPush} {
		if m, ok := l.wit.failed[step]; ok {
			if st.LastError != "" {
				st.LastError += "; "
			}
			st.LastError += m
		}
	}
	l.rbMu.Lock()
	st.Rollback = l.rollback
	l.rbMu.Unlock()
	return st
}

// witness records the outcome of one witness step (err nil = success) and
// forwards it to OnWitness; without a hook failures go to OnError.
func (l *Log) witness(step string, err error) {
	l.wit.note(step, err, time.Now())
	if l.OnWitness != nil {
		l.OnWitness(step, err)
		return
	}
	if err != nil {
		l.report(err)
	}
}

// WarnLimiter turns the witness outcome stream into log lines: the first
// failure of a step is logged at once, repeats at most once per Interval with
// the number of suppressed occurrences, and recovery once. Safe for
// concurrent use.
type WarnLimiter struct {
	Log      *slog.Logger
	Interval time.Duration // default 10 minutes
	Now      func() time.Time

	mu    sync.Mutex
	state map[string]*warnState
}

type warnState struct {
	last       time.Time
	suppressed int
	total      int
}

// Observe logs per the rate limit. err nil means the step succeeded.
func (w *WarnLimiter) Observe(step string, err error) {
	log := w.Log
	if log == nil {
		log = slog.Default()
	}
	iv := w.Interval
	if iv <= 0 {
		iv = 10 * time.Minute
	}
	now := time.Now
	if w.Now != nil {
		now = w.Now
	}
	w.mu.Lock()
	if w.state == nil {
		w.state = map[string]*warnState{}
	}
	st := w.state[step]
	var msg string
	var attrs []any
	switch {
	case err == nil && st != nil:
		delete(w.state, step)
		log.Info("audit witness recovered", "step", step, "failures", st.total)
	case err == nil:
	case st == nil:
		w.state[step] = &warnState{last: now(), total: 1}
		msg, attrs = "audit witness failing", []any{"step", step, "err", err}
	default:
		st.total++
		if now().Sub(st.last) >= iv {
			msg, attrs = "audit witness still failing", []any{"step", step, "err", err, "suppressed", st.suppressed, "since_last_log", now().Sub(st.last).Round(time.Second)}
			st.last, st.suppressed = now(), 0
		} else {
			st.suppressed++
		}
	}
	w.mu.Unlock()
	if msg != "" {
		log.Warn(msg, attrs...)
	}
}

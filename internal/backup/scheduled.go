// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Environment of the in-server scheduled backup. Off unless EnvTarget is set.
// The separate `tailvault backup --every` container remains the production
// path and does not read these.
const (
	EnvTarget    = "TAILVAULT_BACKUP_TARGET"
	EnvEvery     = "TAILVAULT_BACKUP_EVERY"
	EnvKeep      = "TAILVAULT_BACKUP_KEEP"
	EnvRetention = "TAILVAULT_BACKUP_RETENTION"

	// MinEvery is the shortest accepted interval, as for `backup --every`.
	MinEvery = time.Minute
	// WarnInterval is the minimum gap between repeated failure warnings.
	WarnInterval = 10 * time.Minute

	// sealedRetry is how soon a snapshot skipped because the vault was sealed
	// is tried again. The server starts sealed, so without it the first
	// snapshot after every restart would be a whole interval late.
	sealedRetry = 15 * time.Second
)

// ScheduleConfig is the validated in-server schedule.
type ScheduleConfig struct {
	Target    string
	Every     time.Duration // default DefaultInterval
	Keep      int
	Retention time.Duration // default DefaultRetention
}

// ScheduleFromEnv reads the schedule from getenv. It returns (nil, nil) when
// nothing is configured (the feature is off) and an error for any inconsistent
// or invalid setting, so the server refuses to start rather than silently
// running without the backup the operator asked for.
func ScheduleFromEnv(getenv func(string) string) (*ScheduleConfig, error) {
	target := strings.TrimSpace(getenv(EnvTarget))
	every, keep, ret := strings.TrimSpace(getenv(EnvEvery)), strings.TrimSpace(getenv(EnvKeep)), strings.TrimSpace(getenv(EnvRetention))
	if target == "" {
		for _, e := range []struct{ k, v string }{{EnvEvery, every}, {EnvKeep, keep}, {EnvRetention, ret}} {
			if e.v != "" {
				return nil, fmt.Errorf("backup: %s is set but %s is not; set the target or remove %s", e.k, EnvTarget, e.k)
			}
		}
		return nil, nil
	}
	c := &ScheduleConfig{Target: target, Every: DefaultInterval, Retention: DefaultRetention}
	var err error
	if every != "" {
		if c.Every, err = time.ParseDuration(every); err != nil || c.Every < MinEvery {
			return nil, fmt.Errorf("backup: %s must be a duration of at least 1m (for example 1h)", EnvEvery)
		}
	}
	if ret != "" {
		if c.Retention, err = time.ParseDuration(ret); err != nil || c.Retention <= 0 {
			return nil, fmt.Errorf("backup: %s must be a positive duration (for example 720h)", EnvRetention)
		}
	}
	if keep != "" {
		if c.Keep, err = strconv.Atoi(keep); err != nil || c.Keep < 0 {
			return nil, fmt.Errorf("backup: %s must be a whole number, 0 or more", EnvKeep)
		}
	}
	if _, err := ParseTarget(target, getenv); err != nil {
		return nil, err
	}
	return c, nil
}

// Scheduler runs a Backuper inside the server on a fixed interval and tracks
// the outcome for /v1/system/status.
type Scheduler struct {
	b     *Backuper
	every time.Duration
	log   *slog.Logger
	clock contract.Clock
	// WarnEvery overrides WarnInterval (tests).
	WarnEvery time.Duration
	// SealedRetry overrides sealedRetry (tests).
	SealedRetry time.Duration

	mu           sync.Mutex
	lastOK       time.Time
	lastErr      string
	lastErrAt    time.Time
	failures     int
	suppressed   int
	lastWarned   time.Time
	lastSnapshot string
}

// NewScheduler wraps b. every <= 0 means DefaultInterval.
func NewScheduler(b *Backuper, every time.Duration) *Scheduler {
	if every <= 0 {
		every = DefaultInterval
	}
	return &Scheduler{b: b, every: every, log: b.c.Log, clock: b.c.Clock}
}

// Status reports the schedule outcome. The error text carries no paths or URLs.
func (s *Scheduler) Status() contract.BackupStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := contract.BackupStatus{Enabled: true, Every: s.every.String(), LastError: s.lastErr}
	if !s.lastOK.IsZero() {
		t := s.lastOK
		st.LastSuccess = &t
		st.LastSnapshot = s.lastSnapshot
	}
	if s.lastErr != "" {
		t := s.lastErrAt
		st.LastErrorAt = &t
	}
	return st
}

// Run takes a snapshot now and then every interval until ctx ends. While the
// vault is sealed the snapshot is skipped silently (the unseal state is already
// in status) and tried again shortly.
func (s *Scheduler) Run(ctx context.Context) {
	retry := s.SealedRetry
	if retry <= 0 {
		retry = sealedRetry
	}
	for {
		wait := s.every
		if s.Once(ctx) {
			wait = min(retry, s.every)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// Once takes one snapshot and prunes, recording the outcome. It reports
// whether the snapshot was skipped because the vault is sealed.
func (s *Scheduler) Once(ctx context.Context) (sealed bool) {
	if ctx.Err() != nil {
		return false
	}
	o, err := s.b.Snapshot(ctx)
	if err != nil {
		if contract.CodeOf(err) == contract.CodeSealed {
			return true
		}
		s.fail("snapshot", err)
		return false
	}
	if del, err := s.b.Prune(ctx); err != nil {
		// The snapshot itself is safe; only retention failed.
		s.fail("prune", err)
		s.mu.Lock()
		s.lastOK, s.lastSnapshot = s.now(), o.Name
		s.mu.Unlock()
		return false
	} else if len(del) > 0 {
		s.log.Info("backup pruned", "deleted", len(del))
	}
	s.mu.Lock()
	recovered := s.failures
	s.lastOK, s.lastSnapshot, s.lastErr, s.failures, s.suppressed = s.now(), o.Name, "", 0, 0
	s.lastWarned = time.Time{}
	s.mu.Unlock()
	if recovered > 0 {
		s.log.Info("scheduled backup recovered", "name", o.Name, "failures", recovered)
	} else {
		s.log.Info("scheduled backup uploaded", "name", o.Name)
	}
	return false
}

func (s *Scheduler) now() time.Time {
	if s.clock != nil {
		return s.clock.Now().UTC()
	}
	return time.Now().UTC()
}

// statusText names the failing step and its error code only: status is served
// without a login, and the full error (paths, hosts) is in the server log.
func statusText(step string, err error) string {
	return step + " failed (" + string(contract.CodeOf(err)) + "); see the server log"
}

// fail records the failure and logs it at most once per WarnInterval; repeats
// are counted and reported with the next warning.
func (s *Scheduler) fail(step string, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	iv := s.WarnEvery
	if iv <= 0 {
		iv = WarnInterval
	}
	s.mu.Lock()
	s.lastErr, s.lastErrAt = statusText(step, err), s.now()
	s.failures++
	now := time.Now()
	warn := s.lastWarned.IsZero() || now.Sub(s.lastWarned) >= iv
	supp := s.suppressed
	if warn {
		s.lastWarned, s.suppressed = now, 0
	} else {
		s.suppressed++
	}
	s.mu.Unlock()
	if warn {
		s.log.Warn("scheduled backup failing", "step", step, "err", err, "repeats_suppressed", supp)
	}
}

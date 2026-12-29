// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package audit_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/audit"
)

func TestWitnessStatusTracksFailureAndRecovery(t *testing.T) {
	e := setup(t, true)
	e.log.Every = 5
	if st := e.log.WitnessStatus(); !st.Healthy || st.LastOK != nil || st.LastError != "" {
		t.Fatalf("fresh log: %+v", st)
	}
	e.keyd.Down = true
	e.fill(t, 6)
	st := e.log.WitnessStatus()
	if st.Healthy || !strings.Contains(st.LastError, audit.WitnessRegister) || !strings.Contains(st.LastError, audit.WitnessPush) {
		t.Fatalf("keyd down: %+v", st)
	}
	if st.LastOK != nil {
		t.Fatal("nothing succeeded yet")
	}
	e.keyd.Down = false
	if err := e.log.Checkpoint(context.Background()); err != nil {
		t.Fatal(err)
	}
	st = e.log.WitnessStatus()
	if !st.Healthy || st.LastError != "" || st.LastOK == nil {
		t.Fatalf("recovered: %+v", st)
	}
}

func TestWitnessWithoutKeydIsHealthy(t *testing.T) {
	e := setup(t, false)
	e.fill(t, 3)
	if st := e.log.WitnessStatus(); !st.Healthy {
		t.Fatalf("%+v", st)
	}
}

func TestWarnLimiterLogsFirstThenRateLimitedThenRecovery(t *testing.T) {
	var buf bytes.Buffer
	now := time.Unix(1_000_000, 0)
	w := &audit.WarnLimiter{Log: slog.New(slog.NewTextHandler(&buf, nil)), Interval: 10 * time.Minute, Now: func() time.Time { return now }}
	fail := errors.New("keyd unreachable: status Not Found")
	for i := 0; i < 5; i++ { // 5s apart: one log line
		w.Observe(audit.WitnessRegister, fail)
		now = now.Add(5 * time.Second)
	}
	if n := strings.Count(buf.String(), "audit witness failing"); n != 1 {
		t.Fatalf("first failure lines = %d\n%s", n, buf.String())
	}
	// A different step has its own first-failure line.
	w.Observe(audit.WitnessPush, fail)
	if n := strings.Count(buf.String(), "audit witness failing"); n != 2 {
		t.Fatalf("push first failure\n%s", buf.String())
	}
	now = now.Add(11 * time.Minute)
	w.Observe(audit.WitnessRegister, fail)
	if !strings.Contains(buf.String(), "audit witness still failing") || !strings.Contains(buf.String(), "suppressed=4") {
		t.Fatalf("want a repeat with suppressed=4\n%s", buf.String())
	}
	buf.Reset()
	w.Observe(audit.WitnessRegister, fail) // inside the window again: silent
	if buf.Len() != 0 {
		t.Fatalf("expected silence\n%s", buf.String())
	}
	w.Observe(audit.WitnessRegister, nil)
	w.Observe(audit.WitnessRegister, nil) // recovery logs once
	if n := strings.Count(buf.String(), "audit witness recovered"); n != 1 {
		t.Fatalf("recovery lines = %d\n%s", n, buf.String())
	}
}

func TestOnWitnessReceivesOutcomesInsteadOfOnError(t *testing.T) {
	e := setup(t, true)
	var steps []string
	var onErr int
	e.log.OnError = func(error) { onErr++ }
	e.log.OnWitness = func(step string, err error) {
		if err != nil {
			steps = append(steps, step+":fail")
		} else {
			steps = append(steps, step+":ok")
		}
	}
	e.log.Every = 5
	e.keyd.Down = true
	e.fill(t, 5)
	e.keyd.Down = false
	_ = e.log.Checkpoint(context.Background())
	joined := strings.Join(steps, ",")
	if !strings.Contains(joined, audit.WitnessRegister+":fail") || !strings.Contains(joined, audit.WitnessPush+":ok") || !strings.Contains(joined, audit.WitnessRegister+":ok") {
		t.Fatalf("steps: %v", steps)
	}
	if onErr != 0 {
		t.Fatalf("witness outcomes leaked to OnError %d times", onErr)
	}
}

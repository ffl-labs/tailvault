// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package auditfwd_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/auditfwd"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

var ts = time.Date(2026, 12, 3, 12, 0, 0, 123456000, time.UTC)

func sample() []contract.Event {
	return []contract.Event{
		{Seq: 1, TS: ts, ActorType: contract.ActorAgent, ActorID: "agent-1", NodeID: "node-1", Action: "broker.request",
			Target: "github GET /repos/example/x", Decision: "allow", RuleID: "r1", Status: 200, LatencyMS: 12, Bytes: 340,
			Hash: []byte{0xde, 0xad, 0xbe, 0xef}},
		{Seq: 2, TS: ts.Add(time.Second), ActorType: contract.ActorOperator, ActorID: "op@example.com", Action: "approval.decide",
			Target: "ap_1", Decision: "deny", Meta: map[string]any{"approval_id": "ap_1", "verdict": "deny"}},
		{Seq: 3, TS: ts.Add(2 * time.Second), ActorType: contract.ActorSystem, ActorID: "notifier", Action: "notify.delivery",
			Target: "webhook", Decision: "deny", Meta: map[string]any{"attempts": 4, "outcome": "failed"}},
	}
}

// TestSyslogGolden pins schema tailvault.audit/1 and the RFC 5424 layout.
// Regenerate deliberately with UPDATE_GOLDEN=1.
func TestSyslogGolden(t *testing.T) {
	var b strings.Builder
	for _, e := range sample() {
		m, err := auditfwd.FormatSyslog(e, "vault.example.ts.net")
		if err != nil {
			t.Fatal(err)
		}
		b.Write(m)
		b.WriteByte('\n')
	}
	const path = "testdata/syslog_v1.golden"
	if os.Getenv("UPDATE_GOLDEN") != "" {
		_ = os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != b.String() {
		t.Fatalf("syslog output changed.\nwant:\n%s\ngot:\n%s", want, b.String())
	}
}

func TestSyslogShape(t *testing.T) {
	m, _ := auditfwd.FormatSyslog(sample()[1], "h")
	s := string(m)
	if !strings.HasPrefix(s, "<108>1 2026-12-03T12:00:01.123456Z h tailvault - approval.decide [tailvault@32473 seq=\"2\" schema=\"tailvault.audit/1\"] {") {
		t.Fatalf("unexpected header: %s", s)
	}
	if got := string(auditfwd.Frame([]byte("abc"))); got != "3 abc" {
		t.Fatalf("frame %q", got)
	}
	// MSGID must be PRINTUSASCII without spaces even for odd actions.
	m, _ = auditfwd.FormatSyslog(contract.Event{Seq: 9, TS: ts, Action: "a b\nc"}, "")
	if !strings.Contains(string(m), " tailvault - abc [") {
		t.Fatalf("msgid not sanitised: %s", m)
	}
}

// collector is a plain-TCP octet-counting syslog receiver.
func collector(t *testing.T) (addr string, lines chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback listener")
	}
	t.Cleanup(func() { ln.Close() })
	lines = make(chan string, 100)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				r := bufio.NewReader(c)
				for {
					n, err := r.ReadString(' ')
					if err != nil {
						return
					}
					size, err := strconv.Atoi(strings.TrimSpace(n))
					if err != nil {
						return
					}
					buf := make([]byte, size)
					if _, err := io.ReadFull(r, buf); err != nil {
						return
					}
					lines <- string(buf)
				}
			}()
		}
	}()
	return ln.Addr().String(), lines
}

func TestForwarderDeliversAndResumes(t *testing.T) {
	addr, lines := collector(t)
	log := &fakes.AuditLog{}
	for _, e := range sample() {
		_, _ = log.Append(context.Background(), e)
	}
	cur := auditfwd.FileCursor{Path: filepath.Join(t.TempDir(), "cur")}
	f := &auditfwd.Forwarder{Log: log, Cursor: cur, Batch: 2, Sink: &auditfwd.Syslog{Addr: addr, Proto: "tcp", Hostname: "h"}}
	for i, want := range []int{2, 1, 0} {
		n, err := f.Step(context.Background())
		if err != nil || n != want {
			t.Fatalf("step %d: n=%d err=%v", i, n, err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(lines) < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(lines) != 3 {
		t.Fatalf("collector got %d lines", len(lines))
	}
	if seq, _ := cur.Load(); seq != 3 {
		t.Fatalf("cursor=%d", seq)
	}
	// New event after a "restart": only it is forwarded.
	_, _ = log.Append(context.Background(), contract.Event{ActorType: contract.ActorSystem, Action: "system.start"})
	f2 := &auditfwd.Forwarder{Log: log, Cursor: cur, Sink: &auditfwd.Syslog{Addr: addr, Proto: "tcp"}}
	if n, err := f2.Step(context.Background()); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

type failSink struct{ okFor int }

func (s *failSink) Send(context.Context, contract.Event) error {
	if s.okFor == 0 {
		return errors.New("down")
	}
	s.okFor--
	return nil
}
func (s *failSink) Close() error { return nil }

// A collector outage leaves the cursor at the last acknowledged event, so
// nothing is skipped (at-least-once).
func TestForwarderCursorStopsAtFailure(t *testing.T) {
	log := &fakes.AuditLog{}
	for _, e := range sample() {
		_, _ = log.Append(context.Background(), e)
	}
	cur := auditfwd.FileCursor{Path: filepath.Join(t.TempDir(), "cur")}
	f := &auditfwd.Forwarder{Log: log, Cursor: cur, Sink: &failSink{okFor: 1}}
	if n, err := f.Step(context.Background()); err == nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if seq, _ := cur.Load(); seq != 1 {
		t.Fatalf("cursor=%d, want 1", seq)
	}
}

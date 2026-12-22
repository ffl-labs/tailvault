// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package auditfwd streams the audit log to an external collector as
// syslog (RFC 5424) with a versioned JSON event schema (docs/audit-forwarding.md).
//
// Delivery is at-least-once: a cursor (last forwarded seq) is persisted after
// each successful send, so after a crash or collector outage events are
// re-sent from the cursor. Receivers de-duplicate on "seq".
package auditfwd

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// SchemaVersion identifies the Record layout. Fields may be added within a
// version; removing or retyping one requires a new version.
const SchemaVersion = "tailvault.audit/1"

// PEN is the private enterprise number in the RFC 5424 structured-data ID.
// 32473 is the IANA-reserved documentation value; replace it with a
// registered number before relying on the SD-ID across organisations.
const PEN = "32473"

// Record is the forwarded event. It carries metadata only: audit events
// never contain secret values, and Meta is passed through unchanged.
type Record struct {
	Schema    string         `json:"schema"`
	Seq       int64          `json:"seq"`
	TS        string         `json:"ts"`
	ActorType string         `json:"actor_type"`
	ActorID   string         `json:"actor_id,omitempty"`
	NodeID    string         `json:"node_id,omitempty"`
	Action    string         `json:"action"`
	Target    string         `json:"target,omitempty"`
	Decision  string         `json:"decision,omitempty"`
	RuleID    string         `json:"rule_id,omitempty"`
	Status    int            `json:"status,omitempty"`
	LatencyMS int64          `json:"latency_ms,omitempty"`
	Bytes     int64          `json:"bytes,omitempty"`
	Meta      map[string]any `json:"meta,omitempty"`
	Hash      string         `json:"hash,omitempty"`
}

// Project converts a stored event into a Record.
func Project(e contract.Event) Record {
	return Record{Schema: SchemaVersion, Seq: e.Seq, TS: e.TS.UTC().Format(time.RFC3339Nano), ActorType: string(e.ActorType),
		ActorID: e.ActorID, NodeID: e.NodeID, Action: e.Action, Target: e.Target, Decision: e.Decision, RuleID: e.RuleID,
		Status: e.Status, LatencyMS: e.LatencyMS, Bytes: e.Bytes, Meta: e.Meta, Hash: hex.EncodeToString(e.Hash)}
}

// Facility 13 is "log audit"; severity is warning for denials and failures,
// notice otherwise.
const facility = 13

func severity(e contract.Event) int {
	if e.Decision == string(contract.EffectDeny) || e.Decision == "deny" || e.Meta["outcome"] == "failed" {
		return 4
	}
	return 5
}

func printUSASCII(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 33 && r <= 126 {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) > max {
		out = out[:max]
	}
	if out == "" {
		return "-"
	}
	return out
}

// FormatSyslog renders e as one RFC 5424 message (no framing):
//
//	<PRI>1 TIMESTAMP HOSTNAME tailvault - ACTION [tailvault@PEN seq="N" schema="..."] {json}
func FormatSyslog(e contract.Event, hostname string) ([]byte, error) {
	js, err := json.Marshal(Project(e))
	if err != nil {
		return nil, err
	}
	pri := facility*8 + severity(e)
	msg := fmt.Sprintf("<%d>1 %s %s tailvault - %s [tailvault@%s seq=\"%d\" schema=\"%s\"] ", pri,
		e.TS.UTC().Format("2006-01-02T15:04:05.000000Z"), printUSASCII(hostname, 255), printUSASCII(e.Action, 32), PEN, e.Seq, SchemaVersion)
	return append([]byte(msg), js...), nil
}

// Frame applies RFC 6587 octet counting for stream transports.
func Frame(msg []byte) []byte {
	return append([]byte(strconv.Itoa(len(msg))+" "), msg...)
}

// DialFunc dials the collector (tsnet-aware in production).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Syslog is a Sink writing RFC 5424 to a collector. Proto is "tcp+tls"
// (default), "tcp" or "udp".
type Syslog struct {
	Addr      string
	Proto     string
	Hostname  string
	Dial      DialFunc
	TLSConfig *tls.Config

	conn net.Conn
}

func (s *Syslog) connect(ctx context.Context) error {
	dial := s.Dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	}
	network := "tcp"
	if s.Proto == "udp" {
		network = "udp"
	}
	c, err := dial(ctx, network, s.Addr)
	if err != nil {
		return errors.New("auditfwd: cannot reach collector")
	}
	if s.Proto == "" || s.Proto == "tcp+tls" {
		host, _, _ := net.SplitHostPort(s.Addr)
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if s.TLSConfig != nil {
			cfg = s.TLSConfig.Clone()
		}
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
		tc := tls.Client(c, cfg)
		hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := tc.HandshakeContext(hctx); err != nil {
			c.Close()
			return errors.New("auditfwd: TLS handshake with collector failed")
		}
		c = tc
	}
	s.conn = c
	return nil
}

// Send writes e; it reconnects once if an established connection broke.
func (s *Syslog) Send(ctx context.Context, e contract.Event) error {
	msg, err := FormatSyslog(e, s.Hostname)
	if err != nil {
		return err
	}
	if s.Proto != "udp" {
		msg = Frame(msg)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if s.conn == nil {
			if err := s.connect(ctx); err != nil {
				return err
			}
		}
		_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err = s.conn.Write(msg); err == nil {
			return nil
		}
		s.conn.Close()
		s.conn = nil
	}
	return errors.New("auditfwd: write to collector failed")
}

// Close drops the connection.
func (s *Syslog) Close() error {
	if s.conn != nil {
		err := s.conn.Close()
		s.conn = nil
		return err
	}
	return nil
}

// Sink receives events in seq order.
type Sink interface {
	Send(ctx context.Context, e contract.Event) error
	Close() error
}

// FileCursor persists the last forwarded seq.
type FileCursor struct{ Path string }

// Load returns the last forwarded seq (0 if none).
func (c FileCursor) Load() (int64, error) {
	b, err := os.ReadFile(c.Path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
}

// Store writes seq atomically.
func (c FileCursor) Store(seq int64) error {
	tmp := c.Path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatInt(seq, 10)+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.Path)
}

// Cursor is where a Forwarder keeps its position.
type Cursor interface {
	Load() (int64, error)
	Store(int64) error
}

// Forwarder tails Log and sends each event to Sink.
type Forwarder struct {
	Log    contract.AuditLog
	Sink   Sink
	Cursor Cursor
	Poll   time.Duration // default 2s
	Batch  int           // default 200
	Logger *slog.Logger
}

// Step forwards one batch and returns how many events were sent. On a send
// error the cursor stays at the last event that did succeed.
func (f *Forwarder) Step(ctx context.Context) (int, error) {
	last, err := f.Cursor.Load()
	if err != nil {
		return 0, fmt.Errorf("auditfwd: read cursor: %w", err)
	}
	batch := f.Batch
	if batch <= 0 {
		batch = 200
	}
	evs, err := f.Log.Read(ctx, last+1, batch)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range evs {
		if err := f.Sink.Send(ctx, e); err != nil {
			return n, err
		}
		if err := f.Cursor.Store(e.Seq); err != nil {
			return n, fmt.Errorf("auditfwd: write cursor: %w", err)
		}
		n++
	}
	return n, nil
}

// Run forwards until ctx ends, backing off (up to 60s) while the collector
// is unreachable. The log line carries no event content.
func (f *Forwarder) Run(ctx context.Context) {
	poll := f.Poll
	if poll <= 0 {
		poll = 2 * time.Second
	}
	backoff := time.Duration(0)
	defer f.Sink.Close()
	for {
		n, err := f.Step(ctx)
		wait := poll
		switch {
		case err != nil && ctx.Err() == nil:
			if backoff == 0 {
				backoff = time.Second
			} else if backoff < time.Minute {
				backoff *= 2
			}
			wait = backoff
			if f.Logger != nil {
				f.Logger.Warn("audit forwarder", "err", err, "retry_in", backoff.String())
			}
		case err == nil:
			backoff = 0
			if n == f.batch() {
				wait = 0
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (f *Forwarder) batch() int {
	if f.Batch <= 0 {
		return 200
	}
	return f.Batch
}

// CursorPath is the default cursor location for a data directory.
func CursorPath(dataDir string) string { return filepath.Join(dataDir, "audit-forward-syslog.cursor") }

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/ffl-labs/tailvault/internal/fakes"
)

func TestBuildNotifiersAllChannels(t *testing.T) {
	o := Options{NtfyServer: "https://ntfy.example.com", NtfyTopic: "t", WebhookURL: "https://hook.example.com/x", WebhookSecret: "s",
		Notify: NotifyOptions{TelegramToken: "1:abc", TelegramChatID: "9", SMTPAddr: "mail.example.com:587", SMTPFrom: "tv@example.com", SMTPTo: []string{"op@example.com"}}}
	got, err := buildNotifiers(o, nil, &fakes.AuditLog{})
	if err != nil || len(got) != 4 {
		t.Fatalf("n=%d err=%v", len(got), err)
	}
	if n, _ := buildNotifiers(Options{}, nil, nil); len(n) != 0 {
		t.Fatal("notifiers without config")
	}
	bad := o
	bad.Notify.TelegramChatID = ""
	if _, err := buildNotifiers(bad, nil, nil); err == nil {
		t.Fatal("telegram without chat id accepted")
	}
	bad = Options{Notify: NotifyOptions{SMTPAddr: "mail.example.com:587", SMTPFrom: "tv@example.com"}}
	if _, err := buildNotifiers(bad, nil, nil); err == nil {
		t.Fatal("smtp without recipient accepted")
	}
}

type recDialer struct{ addr string }

func (d *recDialer) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	d.addr = addr
	return nil, net.ErrClosed
}

type fixedResolver struct{}

func (fixedResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("100.64.0.1")}, nil
}

// In tsnet mode the resolver and dialer supplied by the tailnet are used
// for notifiers and the audit forwarder; with neither set the default
// dialer applies.
func TestOutboundDialUsesTailnetDialer(t *testing.T) {
	if outboundDial(nil, nil) != nil {
		t.Fatal("expected nil (stdlib default) without tsnet")
	}
	d := &recDialer{}
	_, _ = outboundDial(d, fixedResolver{})(context.Background(), "tcp", "ntfy.tailnet.example:443")
	if d.addr != "100.64.0.1:443" {
		t.Fatalf("dialed %q", d.addr)
	}
}

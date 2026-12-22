// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/approval"
	"github.com/ffl-labs/tailvault/internal/auditfwd"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/egress"
)

// Extra notifier and audit-forwarding environment variables.
const (
	EnvTelegramToken  = "TAILVAULT_TELEGRAM_BOT_TOKEN"
	EnvTelegramChatID = "TAILVAULT_TELEGRAM_CHAT_ID"
	EnvSMTPAddr       = "TAILVAULT_SMTP_ADDR" // host:port
	EnvSMTPFrom       = "TAILVAULT_SMTP_FROM"
	EnvSMTPTo         = "TAILVAULT_SMTP_TO" // comma separated
	EnvSMTPUser       = "TAILVAULT_SMTP_USER"
	EnvSMTPPassword   = "TAILVAULT_SMTP_PASSWORD"
	EnvSMTPTLS        = "TAILVAULT_SMTP_TLS" // starttls (default) | tls | none

	EnvAuditSyslogAddr  = "TAILVAULT_AUDIT_SYSLOG_ADDR"  // host:port
	EnvAuditSyslogProto = "TAILVAULT_AUDIT_SYSLOG_PROTO" // tcp+tls (default) | tcp | udp
	EnvAuditSyslogHost  = "TAILVAULT_AUDIT_SYSLOG_HOSTNAME"
)

// NotifyOptions are the Telegram, SMTP and audit-syslog settings.
type NotifyOptions struct {
	TelegramToken, TelegramChatID                      string
	SMTPAddr, SMTPFrom, SMTPUser, SMTPPass, SMTPTLS    string
	SMTPTo                                             []string
	AuditSyslogAddr, AuditSyslogProto, AuditSyslogHost string
}

func (n *NotifyOptions) fromEnv() {
	set := func(dst *string, env string) {
		if *dst == "" {
			*dst = os.Getenv(env)
		}
	}
	set(&n.TelegramToken, EnvTelegramToken)
	set(&n.TelegramChatID, EnvTelegramChatID)
	set(&n.SMTPAddr, EnvSMTPAddr)
	set(&n.SMTPFrom, EnvSMTPFrom)
	set(&n.SMTPUser, EnvSMTPUser)
	set(&n.SMTPPass, EnvSMTPPassword)
	set(&n.SMTPTLS, EnvSMTPTLS)
	set(&n.AuditSyslogAddr, EnvAuditSyslogAddr)
	set(&n.AuditSyslogProto, EnvAuditSyslogProto)
	set(&n.AuditSyslogHost, EnvAuditSyslogHost)
	if len(n.SMTPTo) == 0 {
		for _, a := range strings.Split(os.Getenv(EnvSMTPTo), ",") {
			if a = strings.TrimSpace(a); a != "" {
				n.SMTPTo = append(n.SMTPTo, a)
			}
		}
	}
}

// outboundDial returns a dial function that resolves with r and dials with
// dl (both nil outside tsnet mode, which yields nil: the stdlib default).
func outboundDial(dl egress.Dialer, r egress.Resolver) approval.DialFunc {
	if dl == nil && r == nil {
		return nil
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		target := addr
		if r != nil {
			if _, perr := netip.ParseAddr(host); perr != nil {
				ips, err := r.LookupNetIP(ctx, "ip", host)
				if err != nil || len(ips) == 0 {
					return nil, fmt.Errorf("cannot resolve %s", host)
				}
				target = net.JoinHostPort(ips[0].Unmap().String(), port)
			}
		}
		if dl != nil {
			return dl.DialContext(ctx, network, target)
		}
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, target)
	}
}

type dialUser interface{ UseDial(approval.DialFunc) }

// buildNotifiers returns every configured notifier, each wrapped in retry +
// delivery auditing and sharing the tsnet-aware dialer.
func buildNotifiers(o Options, dial approval.DialFunc, alog contract.AuditLog) ([]approval.Notifier, error) {
	var out []approval.Notifier
	add := func(channel string, n approval.Notifier) {
		if du, ok := n.(dialUser); ok && dial != nil {
			du.UseDial(dial)
		}
		out = append(out, &approval.Retrying{Inner: n, Channel: channel, Audit: alog})
	}
	if o.NtfyServer != "" && o.NtfyTopic != "" {
		n, err := approval.NewNtfy(o.NtfyServer, o.NtfyTopic, o.NtfyToken)
		if err != nil {
			return nil, fmt.Errorf("api: ntfy: %w", err)
		}
		add("ntfy", n)
	}
	if o.WebhookURL != "" {
		n, err := approval.NewWebhook(o.WebhookURL, []byte(o.WebhookSecret))
		if err != nil {
			return nil, fmt.Errorf("api: webhook: %w", err)
		}
		add("webhook", n)
	}
	if o.Notify.TelegramToken != "" || o.Notify.TelegramChatID != "" {
		n, err := approval.NewTelegram("", o.Notify.TelegramToken, o.Notify.TelegramChatID)
		if err != nil {
			return nil, fmt.Errorf("api: telegram: %w", err)
		}
		add("telegram", n)
	}
	if o.Notify.SMTPAddr != "" {
		n, err := approval.NewSMTP(approval.SMTPConfig{Addr: o.Notify.SMTPAddr, From: o.Notify.SMTPFrom, To: o.Notify.SMTPTo,
			Username: o.Notify.SMTPUser, Password: o.Notify.SMTPPass, TLS: o.Notify.SMTPTLS, Dial: dial})
		if err != nil {
			return nil, fmt.Errorf("api: smtp: %w", err)
		}
		add("smtp", n)
	}
	return out, nil
}

// buildForwarder returns the audit forwarder, or nil when none is configured.
func buildForwarder(o Options, dial approval.DialFunc, alog contract.AuditLog) *auditfwd.Forwarder {
	if o.Notify.AuditSyslogAddr == "" {
		return nil
	}
	host := o.Notify.AuditSyslogHost
	if host == "" {
		host, _ = os.Hostname()
	}
	sink := &auditfwd.Syslog{Addr: o.Notify.AuditSyslogAddr, Proto: o.Notify.AuditSyslogProto, Hostname: host}
	if dial != nil {
		sink.Dial = auditfwd.DialFunc(dial)
	}
	return &auditfwd.Forwarder{Log: alog, Sink: sink, Cursor: auditfwd.FileCursor{Path: auditfwd.CursorPath(o.DataDir)}, Logger: o.Log}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer

import (
	"math"
	"net/url"
	"regexp"
	"strings"
)

type tokenDetector struct {
	name string
	re   *regexp.Regexp
}

// tokenDetectors are high-signal patterns: a match is a credential with very
// high probability, whatever the surrounding text.
var tokenDetectors = []tokenDetector{
	{"anthropic-key", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}`)},
	{"openai-key", regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}`)},
	{"github-token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})`)},
	{"slack-token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}|\bxapp-[0-9]-[A-Za-z0-9-]{10,}`)},
	{"stripe-key", regexp.MustCompile(`\b(?:[sr]k|whsec)_(?:live_|test_)?[A-Za-z0-9]{16,}`)},
	{"aws-access-key-id", regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)},
	{"tailscale-key", regexp.MustCompile(`\btskey-(?:auth|api|client|scim)-[A-Za-z0-9]{6,}(?:-[A-Za-z0-9]{10,})?`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)},
}

var rePEMBegin = regexp.MustCompile(`-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----`)

// reNameSecret matches names whose value is probably a credential.
var reNameSecret = regexp.MustCompile(`(?i)(secret|token|passw(or)?d|passphrase|pwd|credential|api[_-]?key|private[_-]?key|access[_-]?key|signing[_-]?key|auth[_-]?key|(^|[^a-z])key($|[^a-z]))`)

// reNameBenign are suffixes marking a name as a locator, not the secret.
var reNameBenign = regexp.MustCompile(`(?i)(_|-)(file|path|dir|url|uri|endpoint|header|name|ttl|expiry|expires|length|enabled|id|type|algorithm|alg|prefix|host|port|env|ref)$`)

// LooksSecret reports whether a variable name (or its value) looks like it
// carries a credential.
func LooksSecret(name, value string) bool {
	if reNameSecret.MatchString(name) && !reNameBenign.MatchString(name) {
		return true
	}
	// AWS_ACCESS_KEY_ID and friends are caught by the token patterns; a URL
	// with a password in it is a credential whatever it is called.
	return urlWithPassword(value)
}

func urlWithPassword(v string) bool {
	if !strings.Contains(v, "://") || strings.ContainsAny(v, " \t\n") {
		return false
	}
	u, err := url.Parse(v)
	if err != nil || u.User == nil {
		return false
	}
	pw, ok := u.User.Password()
	return ok && pw != "" && !isPlaceholder(pw)
}

var rePlaceholder = regexp.MustCompile(`(?i)^(changeme|change[_-]?me|your[_-].*|<.*>|\$\{.*\}|\$\(.*\)|\{\{.*\}\}|%\(.*\)s|xxx+|\*+|x+|todo|tbd|none|null|nil|true|false|secret|password|example.*|replace[_-]?me.*|insert[_-].*|dummy|test|foo|bar|redacted|placeholder|tailvault-placeholder)$`)

// isPlaceholder spots template markers and obvious dummies.
func isPlaceholder(v string) bool {
	t := strings.TrimSpace(v)
	if t == "" || rePlaceholder.MatchString(t) {
		return true
	}
	l := strings.ToLower(t)
	if strings.Contains(l, "example") || strings.Contains(l, "your_") || strings.Contains(l, "your-") || strings.Contains(l, "placeholder") {
		return true
	}
	// one repeated character
	first := t[0]
	same := true
	for i := 1; i < len(t); i++ {
		if t[i] != first {
			same = false
			break
		}
	}
	return same
}

// Entropy is the Shannon entropy of s in bits per byte.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	var h float64
	n := float64(len(s))
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// Confidence levels.
const (
	ConfHigh   = "high"
	ConfMedium = "medium"
	ConfLow    = "low"
)

func confRank(c string) int {
	switch c {
	case ConfHigh:
		return 3
	case ConfMedium:
		return 2
	case ConfLow:
		return 1
	}
	return 0
}

// entropyConfidence grades a value assigned to a secret-looking name.
func entropyConfidence(v string) string {
	if len(v) < 8 || isPlaceholder(v) {
		return ""
	}
	e := Entropy(v)
	switch {
	case e >= 3.5 && len(v) >= 12:
		return ConfMedium
	case e >= 3.0:
		return ConfLow
	}
	return ""
}

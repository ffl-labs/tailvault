// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// LocalVersion is this binary's release version. cmd/tailvault sets it from
// its -ldflags "-X main.Version=..." value before constructing a Client or
// Server. "" or "dev" marks an unstamped build: skew cannot be checked and the
// pairing is reported as a warning (SkewUnknown), never silently skipped.
var LocalVersion = "dev"

// VersionHeader carries the sender's release version on every server->keyd
// request. keyd reports its own version in the /v1/health body.
const VersionHeader = "Tailvault-Version"

// Skew classifies a server/keyd version pairing. See docs/upgrading.md.
type Skew int

const (
	SkewOK        Skew = iota // same major.minor (any patch), or server exactly one minor ahead
	SkewUnknown               // a version is "dev", empty or unparsable: cannot be checked (warned)
	SkewServerFar             // server more than one minor ahead of keyd
	SkewKeydAhead             // keyd is newer than the server
	SkewMajor                 // different major versions
)

func parseVer(v string) (major, minor int, ok bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	p := strings.Split(v, ".")
	if len(p) < 2 {
		return 0, 0, false
	}
	var err1, err2 error
	major, err1 = strconv.Atoi(p[0])
	minor, err2 = strconv.Atoi(p[1])
	return major, minor, err1 == nil && err2 == nil && major >= 0 && minor >= 0
}

// CheckSkew classifies the pairing of a server version with a keyd version.
// Supported: same major, and the server at most one minor ahead of keyd.
func CheckSkew(server, keyd string) Skew {
	sM, sm, ok1 := parseVer(server)
	kM, km, ok2 := parseVer(keyd)
	switch {
	case !ok1 || !ok2:
		return SkewUnknown
	case sM != kM:
		return SkewMajor
	case km > sm:
		return SkewKeydAhead
	case sm-km > 1:
		return SkewServerFar
	}
	return SkewOK
}

// SkewMessage returns a human warning for an unsupported pairing, or "".
func SkewMessage(s Skew, server, keyd string) string {
	switch s {
	case SkewMajor:
		return fmt.Sprintf("unsupported version skew: server %s and keyd %s have different major versions", server, keyd)
	case SkewKeydAhead:
		return fmt.Sprintf("unsupported version skew: keyd %s is newer than server %s; upgrade the server first", keyd, server)
	case SkewServerFar:
		return fmt.Sprintf("unsupported version skew: server %s is more than one minor version ahead of keyd %s; upgrade keyd", server, keyd)
	case SkewUnknown:
		return fmt.Sprintf("version skew cannot be checked: server version %s, keyd version %s (an unstamped build, or a keyd that reports no version); deploy stamped builds on both sides", describeVer(server), describeVer(keyd))
	}
	return ""
}

func describeVer(v string) string {
	if strings.TrimSpace(v) == "" {
		return "unknown"
	}
	return fmt.Sprintf("%q", v)
}

// maxPeerNotes bounds the warned-about set so a peer cannot grow it without limit.
const maxPeerNotes = 32

// peerNotes remembers which peer major.minor versions were already warned
// about so the 30s health loop does not spam logs. Unparsable versions are
// never recorded, and the set is capped.
type peerNotes struct {
	mu   sync.Mutex
	seen map[[2]int]bool
}

// first reports whether v is a version not seen before. Every unparsable
// version (dev, empty, garbage) shares one slot, so it is warned about once.
func (p *peerNotes) first(v string) bool {
	maj, min, ok := parseVer(v)
	k := [2]int{maj, min}
	if !ok {
		k = [2]int{-1, -1}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen == nil {
		p.seen = map[[2]int]bool{}
	}
	if p.seen[k] || len(p.seen) >= maxPeerNotes {
		return false
	}
	p.seen[k] = true
	return true
}

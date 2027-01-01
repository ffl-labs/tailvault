// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package updatecheck looks for a newer Tailvault release on GitHub, on a
// schedule the operator picks, and remembers the answer.
//
// It only reads. It never downloads, installs or restarts anything, and a
// failed check is recorded for the Settings page and nothing else: the vault
// keeps serving, and no internet is a normal setup.
//
// What leaves the host is one anonymous HTTPS GET to a fixed GitHub API path
// with the User-Agent "tailvault". No version, host name or identifier is
// sent. GitHub sees the vault's public IP address, as for any request.
//
// The answer is untrusted. Only a strict vX.Y.Z tag is accepted, the release
// link is built from that tag, and release text is never kept or shown.
package updatecheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

const (
	// Host and path are fixed on purpose: there is no setting for them.
	apiHost     = "api.github.com"
	apiPath     = "/repos/ffl-labs/tailvault/releases/latest"
	releaseBase = "https://github.com/ffl-labs/tailvault/"

	userAgent = "tailvault"

	// RequestTimeout bounds one check, connect to last byte.
	RequestTimeout = 10 * time.Second
	// MaxBody is the most of a response that is read.
	MaxBody = 512 << 10
	// ManualEvery is the least time between two checks started from the
	// console (GitHub allows 60 anonymous requests per hour per address).
	ManualEvery = time.Minute

	maxRedirects = 3
	// maxBlock caps how long a rate-limit answer from GitHub is honoured.
	maxBlock     = 24 * time.Hour
	defaultBlock = time.Hour

	keyInterval = "update_check.interval"
	keyState    = "update_check.state"
)

// Interval is how often the background check runs.
type Interval string

const (
	Off    Interval = "off"
	Every6 Interval = "6h"
	Daily  Interval = "daily"
	Weekly Interval = "weekly"

	DefaultInterval = Daily
)

// Intervals lists the choices in the order the console shows them.
var Intervals = []Interval{Off, Every6, Daily, Weekly}

// Valid reports whether i is one of the choices.
func (i Interval) Valid() bool {
	for _, v := range Intervals {
		if v == i {
			return true
		}
	}
	return false
}

// Duration is the time between checks; zero for Off.
func (i Interval) Duration() time.Duration {
	switch i {
	case Every6:
		return 6 * time.Hour
	case Daily:
		return 24 * time.Hour
	case Weekly:
		return 7 * 24 * time.Hour
	}
	return 0
}

// ErrTooSoon is returned by CheckNow inside the one-per-minute window.
type ErrTooSoon struct{ RetryAfter time.Duration }

func (e *ErrTooSoon) Error() string {
	return "update check was run a moment ago; try again shortly"
}

// Dial matches net.Dialer.DialContext. Nil means the default dialer.
type Dial func(ctx context.Context, network, addr string) (net.Conn, error)

// Config wires a Checker.
type Config struct {
	Store contract.Store
	Clock contract.Clock // optional
	Dial  Dial           // optional
	Log   *slog.Logger   // optional

	// endpoint and client are test seams (a fake server). Production never
	// sets them: the URL is a constant.
	endpoint string
	client   *http.Client
	// jitter returns the random delay added to a scheduled check; tests fix it.
	jitter func(max time.Duration) time.Duration
	// armed, when set, is told each wait the schedule starts (tests only).
	armed func(time.Duration)
}

// State is what is remembered between checks. It holds no text taken from
// a response other than the validated tag.
type State struct {
	Latest       string     `json:"latest,omitempty"`        // vX.Y.Z, validated
	CheckedAt    *time.Time `json:"checked_at,omitempty"`    // last successful check
	AttemptedAt  *time.Time `json:"attempted_at,omitempty"`  // last attempt, successful or not
	Error        string     `json:"error,omitempty"`         // last failure, fixed wording
	ErrorAt      *time.Time `json:"error_at,omitempty"`      //
	BlockedUntil *time.Time `json:"blocked_until,omitempty"` // GitHub asked us to wait
}

// Checker runs the checks and holds the state.
type Checker struct {
	cfg   Config
	clock contract.Clock
	log   *slog.Logger

	runMu sync.Mutex // one request at a time

	mu      sync.Mutex
	lastReq time.Time // start of the last request, any kind
	// lastTry and blocked mirror the stored attempt time and rate-limit
	// block in memory, so the schedule still waits when the database cannot
	// be read or written (otherwise it would ask again at once, in a loop).
	lastTry  time.Time
	blocked  time.Time
	kick     chan struct{}
	nextJit  time.Duration
	jitterOK bool
}

// New returns a Checker. Call Run to start the schedule.
func New(cfg Config) (*Checker, error) {
	if cfg.Store == nil {
		return nil, errors.New("updatecheck: Store is required")
	}
	c := &Checker{cfg: cfg, clock: cfg.Clock, log: cfg.Log, kick: make(chan struct{}, 1)}
	if c.clock == nil {
		c.clock = contract.SystemClock{}
	}
	if c.log == nil {
		c.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.jitter == nil {
		c.cfg.jitter = func(max time.Duration) time.Duration {
			if max <= 0 {
				return 0
			}
			return time.Duration(rand.Int64N(int64(max)))
		}
	}
	return c, nil
}

// Interval reads the stored choice (Daily when none was ever saved).
func (c *Checker) Interval(ctx context.Context) Interval {
	b, err := c.cfg.Store.GetSystem(ctx, keyInterval)
	if err != nil {
		return DefaultInterval
	}
	if i := Interval(b); i.Valid() {
		return i
	}
	return DefaultInterval
}

// SetInterval stores the choice and wakes the schedule so it applies now.
func (c *Checker) SetInterval(ctx context.Context, i Interval) error {
	if !i.Valid() {
		return fmt.Errorf("updatecheck: unknown interval %q", string(i))
	}
	if err := c.cfg.Store.PutSystem(ctx, keyInterval, []byte(i)); err != nil {
		return err
	}
	c.mu.Lock()
	c.jitterOK = false
	c.mu.Unlock()
	select {
	case c.kick <- struct{}{}:
	default:
	}
	return nil
}

// State returns what is remembered.
func (c *Checker) State(ctx context.Context) State {
	var st State
	if b, err := c.cfg.Store.GetSystem(ctx, keyState); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	// A stored tag is revalidated: the database is not trusted blindly either.
	if _, ok := ParseTag(st.Latest); !ok {
		st.Latest = ""
	}
	return st
}

func (c *Checker) save(ctx context.Context, st State) {
	b, _ := json.Marshal(st)
	if err := c.cfg.Store.PutSystem(ctx, keyState, b); err != nil {
		c.log.Warn("update check: cannot save the result", "err", err)
	}
}

// NextCheck is when the background check will run next; nil when it is off.
func (c *Checker) NextCheck(ctx context.Context) *time.Time {
	iv := c.Interval(ctx)
	if iv == Off {
		return nil
	}
	t := c.due(ctx, iv)
	return &t
}

func (c *Checker) due(ctx context.Context, iv Interval) time.Time {
	now := c.clock.Now()
	st := c.State(ctx)
	next := now
	if st.AttemptedAt != nil {
		next = st.AttemptedAt.Add(iv.Duration())
	}
	if next.Before(now) {
		next = now
	}
	c.mu.Lock()
	if !c.lastTry.IsZero() && c.lastTry.Add(iv.Duration()).After(next) {
		next = c.lastTry.Add(iv.Duration())
	}
	if c.blocked.After(next) {
		next = c.blocked
	}
	c.mu.Unlock()
	if st.BlockedUntil != nil && st.BlockedUntil.After(next) {
		next = *st.BlockedUntil
	}
	c.mu.Lock()
	if !c.jitterOK {
		c.nextJit = c.cfg.jitter(min(iv.Duration()/10, 10*time.Minute))
		c.jitterOK = true
	}
	j := c.nextJit
	c.mu.Unlock()
	return next.Add(j)
}

// Run is the background schedule. It reads the stored interval every time
// round, so a change applies at once, and returns when ctx ends. With the
// interval Off it makes no request at all.
func (c *Checker) Run(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		iv := c.Interval(ctx)
		var timer <-chan time.Time
		var t *time.Timer
		if iv != Off {
			wait := c.due(ctx, iv).Sub(c.clock.Now())
			if wait <= 0 {
				c.mu.Lock()
				c.jitterOK = false
				c.mu.Unlock()
				c.run(ctx)
				continue
			}
			if c.cfg.armed != nil {
				c.cfg.armed(wait)
			}
			t = time.NewTimer(wait)
			timer = t.C
		}
		select {
		case <-ctx.Done():
			if t != nil {
				t.Stop()
			}
			return
		case <-c.kick:
			if t != nil {
				t.Stop()
			}
		case <-timer:
			// Go round again: the due time is recomputed, so a check made
			// meanwhile (Check now) moves the schedule instead of doubling up.
		}
	}
}

// wake makes Run recompute when the next check is due.
func (c *Checker) wake() {
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// CheckNow runs one check for the console. It refuses (ErrTooSoon) when a
// check started less than ManualEvery ago, and does not call GitHub while a
// rate-limit answer is still being honoured.
func (c *Checker) CheckNow(ctx context.Context) (State, error) {
	c.mu.Lock()
	now := c.clock.Now()
	if wait := ManualEvery - now.Sub(c.lastReq); !c.lastReq.IsZero() && wait > 0 {
		c.mu.Unlock()
		return c.State(ctx), &ErrTooSoon{RetryAfter: wait}
	}
	// Claim the slot in the same critical section as the test, so callers
	// arriving together cannot all pass it.
	c.lastReq = now
	c.mu.Unlock()
	c.run(ctx)
	c.mu.Lock()
	c.jitterOK = false
	c.mu.Unlock()
	c.wake()
	return c.State(ctx), nil
}

// run does one request and records the outcome. It never returns an error:
// the outcome is the state.
func (c *Checker) run(ctx context.Context) {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	now := c.clock.Now().UTC()
	st := c.State(ctx)
	c.mu.Lock()
	if !c.blocked.IsZero() && (st.BlockedUntil == nil || c.blocked.After(*st.BlockedUntil)) {
		b := c.blocked
		st.BlockedUntil = &b
	}
	c.lastTry = now
	c.mu.Unlock()
	if st.BlockedUntil != nil && now.Before(*st.BlockedUntil) {
		// GitHub asked us to wait: say so, send nothing.
		st.AttemptedAt = &now
		st.Error, st.ErrorAt = "the release server asked for fewer requests; waiting until "+st.BlockedUntil.UTC().Format(time.RFC3339), &now
		c.save(ctx, st)
		return
	}
	c.mu.Lock()
	c.lastReq = now
	c.mu.Unlock()

	tag, retry, err := c.fetch(ctx)
	st.AttemptedAt = &now
	st.BlockedUntil = nil
	c.mu.Lock()
	c.blocked = time.Time{}
	if err != nil && retry > 0 {
		c.blocked = now.Add(retry)
	}
	c.mu.Unlock()
	if err != nil {
		st.Error, st.ErrorAt = err.Error(), &now
		if retry > 0 {
			until := now.Add(retry)
			st.BlockedUntil = &until
		}
		c.log.Debug("update check failed", "err", err)
		c.save(ctx, st)
		return
	}
	st.Latest, st.CheckedAt = tag, &now
	st.Error, st.ErrorAt = "", nil
	c.save(ctx, st)
}

type release struct {
	Tag        string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

// fetch asks GitHub once. The error text is fixed wording: it never carries
// anything from the response.
func (c *Checker) fetch(ctx context.Context) (tag string, retry time.Duration, err error) {
	target := "https://" + apiHost + apiPath
	if c.cfg.endpoint != "" {
		target = c.cfg.endpoint
	}
	u, perr := url.Parse(target)
	if perr != nil {
		return "", 0, errors.New("internal error: bad endpoint")
	}
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/vnd.github+json")

	client := c.cfg.client
	if client == nil {
		tr := &http.Transport{
			Proxy:                 nil,
			DialContext:           c.cfg.Dial,
			TLSHandshakeTimeout:   RequestTimeout,
			ResponseHeaderTimeout: RequestTimeout,
			DisableKeepAlives:     true,
		}
		client = &http.Client{Transport: tr}
	}
	cl := *client
	cl.Timeout = RequestTimeout
	cl.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return errors.New("too many redirects")
		}
		if r.URL.Scheme != u.Scheme || r.URL.Host != u.Host {
			return errCrossHost
		}
		return nil
	}
	resp, derr := cl.Do(req)
	if derr != nil {
		switch {
		case errors.Is(derr, errCrossHost):
			return "", 0, errors.New("the release server redirected elsewhere; refused")
		case errors.Is(derr, context.DeadlineExceeded) || isTimeout(derr):
			return "", 0, errors.New("the release server did not answer within 10 seconds")
		case ctx.Err() != nil:
			return "", 0, errors.New("the check was cancelled")
		}
		return "", 0, errors.New("could not reach the release server")
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode == http.StatusForbidden:
		return "", blockFor(resp.Header, c.clock.Now()), errors.New("the release server is rate limiting this address; will not ask again for a while")
	case resp.StatusCode == http.StatusNotFound:
		return "", 0, errors.New("the release server reports no published release")
	case resp.StatusCode != http.StatusOK:
		return "", 0, fmt.Errorf("the release server answered with status %d", resp.StatusCode)
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if rerr != nil {
		return "", 0, errors.New("could not read the release server's answer")
	}
	if len(body) > MaxBody {
		return "", 0, errors.New("the release server's answer was too large; ignored")
	}
	var rel release
	if json.Unmarshal(body, &rel) != nil {
		return "", 0, errors.New("the release server's answer was not understood")
	}
	if rel.Draft || rel.Prerelease {
		return "", 0, errors.New("the latest release is a draft or pre-release; ignored")
	}
	if _, ok := ParseTag(rel.Tag); !ok {
		return "", 0, errors.New("the latest release has a tag that is not vX.Y.Z; ignored")
	}
	return rel.Tag, 0, nil
}

var errCrossHost = errors.New("cross-host redirect")

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// blockFor reads a rate-limit answer: Retry-After, else the reset time when
// no requests remain, else an hour. Capped at a day.
func blockFor(h http.Header, now time.Time) time.Duration {
	d := defaultBlock
	if s := h.Get("Retry-After"); s != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n > 0 {
			d = time.Duration(n) * time.Second
		}
	} else if h.Get("X-RateLimit-Remaining") == "0" {
		if n, err := strconv.ParseInt(strings.TrimSpace(h.Get("X-RateLimit-Reset")), 10, 64); err == nil {
			if r := time.Unix(n, 0).Sub(now); r > 0 {
				d = r
			}
		}
	}
	return min(max(d, time.Minute), maxBlock)
}

// ---- versions ----

// Version is a strict major.minor.patch.
type Version struct{ Major, Minor, Patch int }

var tagRE = regexp.MustCompile(`^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

// ParseTag accepts only vX.Y.Z (no suffix, no leading zeros).
func ParseTag(tag string) (Version, bool) {
	m := tagRE.FindStringSubmatch(tag)
	if m == nil {
		return Version{}, false
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	p, _ := strconv.Atoi(m[3])
	return Version{a, b, p}, true
}

// ParseRunning reads a version the binary reports: X.Y.Z with an optional
// leading v. A dev build, a pre-release or a build with metadata is not
// comparable.
func ParseRunning(v string) (Version, bool) {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	return ParseTag(v)
}

// Compare returns -1, 0 or 1.
func (a Version) Compare(b Version) int {
	for _, p := range [][2]int{{a.Major, b.Major}, {a.Minor, b.Minor}, {a.Patch, b.Patch}} {
		switch {
		case p[0] < p[1]:
			return -1
		case p[0] > p[1]:
			return 1
		}
	}
	return 0
}

// Comparison is how a running version relates to the latest release.
type Comparison string

const (
	UpToDate        Comparison = "up_to_date"
	UpdateAvailable Comparison = "update_available"
	CannotCompare   Comparison = "cannot_compare"
	Unknown         Comparison = "unknown" // nothing to compare with yet
)

// Compare relates a running version to the latest tag (which may be empty).
func Compare(running, latest string) Comparison {
	if latest == "" {
		return Unknown
	}
	l, ok := ParseTag(latest)
	if !ok {
		return Unknown
	}
	r, ok := ParseRunning(running)
	if !ok {
		return CannotCompare
	}
	if r.Compare(l) < 0 {
		return UpdateAvailable
	}
	return UpToDate
}

// ReleaseURL is the release notes page for a validated tag; "" otherwise.
func ReleaseURL(tag string) string {
	if _, ok := ParseTag(tag); !ok {
		return ""
	}
	return releaseBase + "releases/tag/" + tag
}

// UpgradingURL is docs/upgrading.md at a validated tag; "" otherwise.
func UpgradingURL(tag string) string {
	if _, ok := ParseTag(tag); !ok {
		return ""
	}
	return releaseBase + "blob/" + tag + "/docs/upgrading.md"
}

// NewForTest is New with the endpoint and HTTP client replaced, so a test can
// point the check at a fake server. TESTS ONLY: the server never calls it, and
// no setting or flag reaches it.
func NewForTest(cfg Config, endpoint string, client *http.Client, jitter func(time.Duration) time.Duration) (*Checker, error) {
	cfg.endpoint, cfg.client, cfg.jitter = endpoint, client, jitter
	return New(cfg)
}

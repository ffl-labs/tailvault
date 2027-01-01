// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package updatecheck

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// fake is a stand-in for the release server.
type fake struct {
	srv    *httptest.Server
	hits   atomic.Int32
	mu     sync.Mutex
	h      http.HandlerFunc
	lastRq *http.Request
}

func newFake(t *testing.T, h http.HandlerFunc) *fake {
	t.Helper()
	f := &fake{h: h}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		f.mu.Lock()
		f.lastRq = r.Clone(context.Background())
		h := f.h
		f.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func releaseJSON(tag string, draft, pre bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"tag_name":%q,"draft":%v,"prerelease":%v,"body":"IGNORED <script>"}`, tag, draft, pre)
	}
}

func newChecker(t *testing.T, f *fake) (*Checker, *clock) {
	t.Helper()
	clk := &clock{t: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)}
	c, err := NewForTest(Config{Store: fakes.NewStore(), Clock: clk}, f.srv.URL+"/repos/x/releases/latest", f.srv.Client(),
		func(time.Duration) time.Duration { return 0 })
	if err != nil {
		t.Fatal(err)
	}
	return c, clk
}

func TestCompareAndTags(t *testing.T) {
	cases := []struct {
		running, latest string
		want            Comparison
	}{
		{"0.2.0", "v0.2.1", UpdateAvailable},
		{"v0.2.0", "v0.2.1", UpdateAvailable},
		{"0.2.1", "v0.2.1", UpToDate},
		{"0.3.0", "v0.2.1", UpToDate}, // newer than latest: nothing to do
		{"0.9.0", "v0.10.0", UpdateAvailable},
		{"1.0.0", "v0.99.99", UpToDate},
		{"dev", "v0.2.1", CannotCompare},
		{"", "v0.2.1", CannotCompare},
		{"0.2.1-rc.1", "v0.2.1", CannotCompare},
		{"0.2.1+dirty", "v0.2.1", CannotCompare},
		{"0.2", "v0.2.1", CannotCompare},
		{"0.2.1", "", Unknown},
		{"0.2.1", "v0.2.1-rc.1", Unknown},
	}
	for _, c := range cases {
		if got := Compare(c.running, c.latest); got != c.want {
			t.Errorf("Compare(%q,%q)=%s want %s", c.running, c.latest, got, c.want)
		}
	}
	for _, bad := range []string{"", "0.2.1", "v0.2", "v0.2.1-rc.1", "v0.2.1+x", "v01.2.3", "v1.2.3 ", "V1.2.3", "v1.2.3\n", "v1.2.3/../x", "v99999999999.0.0", "latest"} {
		if _, ok := ParseTag(bad); ok {
			t.Errorf("ParseTag(%q) accepted", bad)
		}
	}
	if got := ReleaseURL("v0.2.1"); got != "https://github.com/ffl-labs/tailvault/releases/tag/v0.2.1" {
		t.Errorf("release url %q", got)
	}
	if ReleaseURL("v0.2.1/../../x") != "" || UpgradingURL("junk") != "" {
		t.Error("a URL was built from an invalid tag")
	}
}

func TestCheckOutcomes(t *testing.T) {
	cases := []struct {
		name    string
		h       http.HandlerFunc
		latest  string
		errPart string
	}{
		{"newer", releaseJSON("v0.3.0", false, false), "v0.3.0", ""},
		{"pre-release", releaseJSON("v0.3.0-rc.1", false, true), "", "pre-release"},
		{"draft", releaseJSON("v0.3.0", true, false), "", "pre-release"},
		{"malformed tag", releaseJSON("0.3.0", false, false), "", "not vX.Y.Z"},
		{"suffixed tag", releaseJSON("v0.3.0-rc.1", false, false), "", "not vX.Y.Z"},
		{"html in tag", releaseJSON("<b>v1.0.0</b>", false, false), "", "not vX.Y.Z"},
		{"not json", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<html>") }, "", "not understood"},
		{"server error", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }, "", "status 500"},
		{"no release", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }, "", "no published release"},
		{"oversized", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"tag_name":"v0.3.0","pad":"%s"}`, strings.Repeat("a", MaxBody))
		}, "", "too large"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newChecker(t, newFake(t, tc.h))
			st, err := c.CheckNow(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if st.Latest != tc.latest {
				t.Errorf("latest %q want %q", st.Latest, tc.latest)
			}
			if tc.errPart == "" && st.Error != "" || tc.errPart != "" && !strings.Contains(st.Error, tc.errPart) {
				t.Errorf("error %q, want it to contain %q", st.Error, tc.errPart)
			}
			if strings.Contains(st.Error, "IGNORED") || strings.Contains(st.Error, "<") {
				t.Errorf("response text leaked into the error: %q", st.Error)
			}
			if tc.errPart == "" && st.CheckedAt == nil || tc.errPart != "" && st.CheckedAt != nil {
				t.Errorf("checked_at %v", st.CheckedAt)
			}
		})
	}
}

func TestFailureKeepsLastGoodAnswer(t *testing.T) {
	f := newFake(t, releaseJSON("v0.3.0", false, false))
	c, clk := newChecker(t, f)
	if st, _ := c.CheckNow(context.Background()); st.Latest != "v0.3.0" {
		t.Fatalf("first: %+v", st)
	}
	f.mu.Lock()
	f.h = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }
	f.mu.Unlock()
	clk.Add(2 * time.Minute)
	st, _ := c.CheckNow(context.Background())
	if st.Latest != "v0.3.0" || st.Error == "" || st.CheckedAt == nil {
		t.Fatalf("a failure must keep the last good answer and show the error: %+v", st)
	}
	f.mu.Lock()
	f.h = releaseJSON("v0.3.1", false, false)
	f.mu.Unlock()
	clk.Add(2 * time.Minute)
	if st, _ := c.CheckNow(context.Background()); st.Error != "" || st.Latest != "v0.3.1" {
		t.Fatalf("recovery: %+v", st)
	}
}

func TestTimeout(t *testing.T) {
	unblock := make(chan struct{})
	f := newFake(t, func(w http.ResponseWriter, r *http.Request) { <-unblock })
	t.Cleanup(func() { close(unblock) })
	c, _ := newChecker(t, f)
	// Use a short context deadline through a short-lived parent to avoid a 10 s test.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	st, _ := c.CheckNow(ctx)
	if st.Error == "" || st.Latest != "" {
		t.Fatalf("a hung server must be an error: %+v", st)
	}
}

func TestRequestTimeoutIsTenSeconds(t *testing.T) {
	if RequestTimeout != 10*time.Second {
		t.Fatal("the request timeout is part of the contract")
	}
}

func TestRateLimitAnswersAreHonoured(t *testing.T) {
	for _, code := range []int{403, 429} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Retry-After", "1800")
				w.WriteHeader(code)
			})
			c, clk := newChecker(t, f)
			st, _ := c.CheckNow(context.Background())
			if !strings.Contains(st.Error, "rate limiting") || st.BlockedUntil == nil {
				t.Fatalf("%+v", st)
			}
			if got := st.BlockedUntil.Sub(clk.Now()); got != 30*time.Minute {
				t.Errorf("blocked for %v, want 30m", got)
			}
			// Even a manual check past the one-minute limit sends nothing while blocked.
			clk.Add(5 * time.Minute)
			c.CheckNow(context.Background())
			if f.hits.Load() != 1 {
				t.Errorf("requests while rate limited: %d", f.hits.Load())
			}
			// The schedule waits for the block too.
			if next := c.NextCheck(context.Background()); next == nil || next.Before(*st.BlockedUntil) {
				t.Errorf("next check %v before block end %v", next, st.BlockedUntil)
			}
			// After the block it asks again.
			clk.Add(time.Hour)
			c.CheckNow(context.Background())
			if f.hits.Load() != 2 {
				t.Errorf("requests after the block: %d", f.hits.Load())
			}
		})
	}
}

func TestRateLimitResetHeaderAndCap(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	h := http.Header{}
	h.Set("X-RateLimit-Remaining", "0")
	h.Set("X-RateLimit-Reset", fmt.Sprint(now.Add(20*time.Minute).Unix()))
	if got := blockFor(h, now); got != 20*time.Minute {
		t.Errorf("reset header: %v", got)
	}
	h = http.Header{"Retry-After": {"999999999"}}
	if got := blockFor(h, now); got != maxBlock {
		t.Errorf("cap: %v", got)
	}
	if got := blockFor(http.Header{}, now); got != defaultBlock {
		t.Errorf("default: %v", got)
	}
}

func TestRedirects(t *testing.T) {
	other := newFake(t, releaseJSON("v9.9.9", false, false))
	f := newFake(t, nil)
	f.h = func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/final", http.StatusMovedPermanently)
		case "/final":
			releaseJSON("v0.4.0", false, false)(w, r)
		default:
			http.Redirect(w, r, other.srv.URL+"/x", http.StatusFound)
		}
	}
	mk := func(path string) *Checker {
		c, err := NewForTest(Config{Store: fakes.NewStore()}, f.srv.URL+path, f.srv.Client(), func(time.Duration) time.Duration { return 0 })
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if st, _ := mk("/same").CheckNow(context.Background()); st.Latest != "v0.4.0" {
		t.Errorf("a same-host redirect should be followed: %+v", st)
	}
	st, _ := mk("/elsewhere").CheckNow(context.Background())
	if st.Latest != "" || !strings.Contains(st.Error, "redirected elsewhere") {
		t.Errorf("cross-host redirect: %+v", st)
	}
	if other.hits.Load() != 0 {
		t.Error("the other host was contacted")
	}
}

func TestRequestIsAnonymous(t *testing.T) {
	f := newFake(t, releaseJSON("v0.3.0", false, false))
	c, _ := newChecker(t, f)
	c.CheckNow(context.Background())
	r := f.lastRq
	if r == nil {
		t.Fatal("no request seen")
	}
	if r.Method != "GET" || r.URL.RawQuery != "" || r.ContentLength > 0 {
		t.Errorf("request shape: %s %s", r.Method, r.URL)
	}
	if ua := r.Header.Get("User-Agent"); ua != "tailvault" {
		t.Errorf("User-Agent %q, want plain tailvault", ua)
	}
	for k, v := range r.Header {
		switch k {
		case "User-Agent", "Accept", "Accept-Encoding":
		default:
			t.Errorf("unexpected header %s: %v", k, v)
		}
	}
	if len(r.Cookies()) != 0 {
		t.Error("cookies sent")
	}
}

func TestOffMakesNoRequests(t *testing.T) {
	f := newFake(t, releaseJSON("v0.3.0", false, false))
	c, clk := newChecker(t, f)
	if err := c.SetInterval(context.Background(), Off); err != nil {
		t.Fatal(err)
	}
	if c.NextCheck(context.Background()) != nil {
		t.Error("Off must have no next check")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	for i := 0; i < 5; i++ {
		clk.Add(30 * 24 * time.Hour)
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	if n := f.hits.Load(); n != 0 {
		t.Fatalf("Off made %d requests", n)
	}
}

func TestScheduleRunsAndAppliesIntervalWithoutRestart(t *testing.T) {
	f := newFake(t, releaseJSON("v0.3.0", false, false))
	c, _ := newChecker(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	// Off first, then switching to daily must start the schedule at once.
	_ = c.SetInterval(ctx, Off)
	go func() { c.Run(ctx); close(done) }()
	time.Sleep(50 * time.Millisecond)
	if f.hits.Load() != 0 {
		t.Fatal("request while Off")
	}
	_ = c.SetInterval(ctx, Daily)
	deadline := time.Now().Add(3 * time.Second)
	for f.hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if f.hits.Load() != 1 {
		t.Fatalf("requests after enabling: %d", f.hits.Load())
	}
	cancel()
	<-done
	if c.State(context.Background()).Latest != "v0.3.0" {
		t.Error("result not stored")
	}
}

func TestIntervalSurvivesRestart(t *testing.T) {
	st := fakes.NewStore()
	a, _ := New(Config{Store: st})
	if a.Interval(context.Background()) != Daily {
		t.Fatal("default must be daily")
	}
	if err := a.SetInterval(context.Background(), Weekly); err != nil {
		t.Fatal(err)
	}
	if err := a.SetInterval(context.Background(), "hourly"); err == nil {
		t.Fatal("an unknown interval was accepted")
	}
	b, _ := New(Config{Store: st}) // a new process on the same database
	if got := b.Interval(context.Background()); got != Weekly {
		t.Fatalf("after restart: %s", got)
	}
	_ = st.PutSystem(context.Background(), keyInterval, []byte("garbage"))
	if b.Interval(context.Background()) != Daily {
		t.Fatal("an unreadable stored value must fall back to the default")
	}
}

func TestResultSurvivesRestartAndStoredTagIsRevalidated(t *testing.T) {
	f := newFake(t, releaseJSON("v0.3.0", false, false))
	c, clk := newChecker(t, f)
	c.CheckNow(context.Background())
	again, _ := New(Config{Store: c.cfg.Store, Clock: clk})
	if st := again.State(context.Background()); st.Latest != "v0.3.0" || st.CheckedAt == nil {
		t.Fatalf("%+v", st)
	}
	_ = c.cfg.Store.PutSystem(context.Background(), keyState, []byte(`{"latest":"<script>v1.0.0"}`))
	if got := again.State(context.Background()).Latest; got != "" {
		t.Fatalf("a tampered stored tag was trusted: %q", got)
	}
}

func TestManualCheckIsLimitedToOnePerMinute(t *testing.T) {
	f := newFake(t, releaseJSON("v0.3.0", false, false))
	c, clk := newChecker(t, f)
	if _, err := c.CheckNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	clk.Add(59 * time.Second)
	_, err := c.CheckNow(context.Background())
	var soon *ErrTooSoon
	if !errors.As(err, &soon) || soon.RetryAfter <= 0 || soon.RetryAfter > time.Second {
		t.Fatalf("err %v", err)
	}
	if f.hits.Load() != 1 {
		t.Fatalf("requests: %d", f.hits.Load())
	}
	clk.Add(2 * time.Second)
	if _, err := c.CheckNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.hits.Load() != 2 {
		t.Fatalf("requests: %d", f.hits.Load())
	}
}

func TestNextCheckUsesIntervalAndJitter(t *testing.T) {
	f := newFake(t, releaseJSON("v0.3.0", false, false))
	clk := &clock{t: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)}
	c, _ := NewForTest(Config{Store: fakes.NewStore(), Clock: clk}, f.srv.URL, f.srv.Client(), func(max time.Duration) time.Duration { return max / 2 })
	// Jitter is a tenth of the interval, at most ten minutes.
	if got := c.NextCheck(context.Background()).Sub(clk.Now()); got != 5*time.Minute {
		t.Errorf("first check in %v", got)
	}
	c.CheckNow(context.Background())
	_ = c.SetInterval(context.Background(), Every6)
	if got := c.NextCheck(context.Background()).Sub(clk.Now()); got != 6*time.Hour+5*time.Minute {
		t.Errorf("6h next in %v", got)
	}
	_ = c.SetInterval(context.Background(), Weekly)
	if got := c.NextCheck(context.Background()).Sub(clk.Now()); got != 7*24*time.Hour+5*time.Minute {
		t.Errorf("weekly next in %v", got)
	}
}

func TestProductionTargetIsFixed(t *testing.T) {
	// The check has no setting for its address: the constants are the whole of it.
	if apiHost != "api.github.com" || apiPath != "/repos/ffl-labs/tailvault/releases/latest" {
		t.Fatal("the release endpoint changed")
	}
}

// brokenStateStore cannot read or write the remembered state, as on a full disk.
type brokenStateStore struct{ contract.Store }

func (s brokenStateStore) GetSystem(ctx context.Context, k string) ([]byte, error) {
	if k == keyState {
		return nil, errors.New("disk I/O error")
	}
	return s.Store.GetSystem(ctx, k)
}

func (s brokenStateStore) PutSystem(ctx context.Context, k string, v []byte) error {
	if k == keyState {
		return errors.New("disk full")
	}
	return s.Store.PutSystem(ctx, k, v)
}

func TestScheduleWaitsWhenStateCannotBeStored(t *testing.T) {
	for _, code := range []int{200, 429} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			f := newFake(t, func(w http.ResponseWriter, r *http.Request) {
				if code != 200 {
					w.WriteHeader(code)
					return
				}
				releaseJSON("v0.3.0", false, false)(w, r)
			})
			clk := &clock{t: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)}
			c, _ := NewForTest(Config{Store: brokenStateStore{fakes.NewStore()}, Clock: clk}, f.srv.URL+"/x", f.srv.Client(),
				func(time.Duration) time.Duration { return 0 })
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { c.Run(ctx); close(done) }()
			time.Sleep(300 * time.Millisecond)
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Run did not return after its context ended")
			}
			if n := f.hits.Load(); n != 1 {
				t.Fatalf("a check that cannot be stored must still wait: %d requests", n)
			}
			// Check now is limited and a rate-limit answer honoured without the database too.
			clk.Add(2 * time.Minute)
			c.CheckNow(context.Background())
			want := int32(2)
			if code != 200 {
				want = 1
			}
			if n := f.hits.Load(); n != want {
				t.Fatalf("requests after Check now: %d, want %d", n, want)
			}
		})
	}
}

// gatedStateStore holds reads of the state until two have arrived (or a
// second has passed), so two Check now calls overlap at the worst point.
type gatedStateStore struct {
	contract.Store
	mu      sync.Mutex
	arrived int
	open    chan struct{}
}

func (s *gatedStateStore) GetSystem(ctx context.Context, k string) ([]byte, error) {
	if k == keyState {
		s.mu.Lock()
		s.arrived++
		if s.arrived == 2 {
			close(s.open)
		}
		s.mu.Unlock()
		select {
		case <-s.open:
		case <-time.After(time.Second):
		}
	}
	return s.Store.GetSystem(ctx, k)
}

func TestCheckNowLimitHoldsForSimultaneousCalls(t *testing.T) {
	f := newFake(t, releaseJSON("v0.3.0", false, false))
	clk := &clock{t: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)}
	st := &gatedStateStore{Store: fakes.NewStore(), open: make(chan struct{})}
	c, _ := NewForTest(Config{Store: st, Clock: clk}, f.srv.URL+"/x", f.srv.Client(), func(time.Duration) time.Duration { return 0 })
	var wg sync.WaitGroup
	var tooSoon atomic.Int32
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var soon *ErrTooSoon
			if _, err := c.CheckNow(context.Background()); errors.As(err, &soon) {
				tooSoon.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := f.hits.Load(); n != 1 || tooSoon.Load() != 1 {
		t.Fatalf("two simultaneous Check now calls: %d requests, %d refused; want 1 and 1", n, tooSoon.Load())
	}
}

func TestCheckNowMovesTheSchedule(t *testing.T) {
	f := newFake(t, releaseJSON("v0.3.0", false, false))
	c, clk := newChecker(t, f)
	armed := make(chan time.Duration, 16)
	c.cfg.armed = func(d time.Duration) { armed <- d }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	// The first scheduled check runs at once, then the loop waits a day.
	if d := <-armed; d != 24*time.Hour {
		t.Fatalf("first wait %v", d)
	}
	clk.Add(12 * time.Hour)
	if _, err := c.CheckNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case d := <-armed:
		if d != 24*time.Hour {
			t.Fatalf("after Check now the schedule waits %v, want a full day from the manual check", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Check now did not move the schedule; the old timer would fire 12 hours after it")
	}
	if f.hits.Load() != 2 {
		t.Fatalf("requests: %d", f.hits.Load())
	}
}

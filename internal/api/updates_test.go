// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/updatecheck"
)

type updEnv struct {
	*env
	hits *atomic.Int32
	chk  *updatecheck.Checker
}

func newUpdEnv(t *testing.T, running, tag, keyd string) *updEnv {
	t.Helper()
	u := &updEnv{hits: &atomic.Int32{}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		fmt.Fprintf(w, `{"tag_name":%q,"draft":false,"prerelease":false}`, tag)
	}))
	t.Cleanup(srv.Close)
	u.env = newEnv(t, func(c *api.Config) {
		chk, err := updatecheck.NewForTest(updatecheck.Config{Store: c.Store, Clock: c.Clock}, srv.URL, srv.Client(),
			func(time.Duration) time.Duration { return 0 })
		if err != nil {
			t.Fatal(err)
		}
		u.chk = chk
		c.Updates, c.Version = chk, running
		c.KeydVersion = func() string { return keyd }
	})
	return u
}

func (u *updEnv) status(opts ...reqOpt) api.UpdateStatus {
	u.t.Helper()
	rec := u.do("GET", "/v1/system/updates", nil, append([]reqOpt{asOp("op-stale")}, opts...)...)
	if rec.Code != 200 {
		u.t.Fatalf("GET: %d %s", rec.Code, rec.Body)
	}
	return decode[api.UpdateStatus](u.t, rec)
}

func TestUpdatesNewerSameOlderAndKeyd(t *testing.T) {
	cases := []struct {
		running, keyd, tag, want, keydWant string
	}{
		{"0.2.0", "0.2.0", "v0.2.1", "update_available", "update_available"},
		{"0.2.1", "0.2.0", "v0.2.1", "up_to_date", "update_available"},
		{"0.3.0", "0.3.0", "v0.2.1", "up_to_date", "up_to_date"},
		{"dev", "", "v0.2.1", "cannot_compare", ""},
		{"0.2.1", "dev", "v0.2.1", "up_to_date", "cannot_compare"},
	}
	for _, c := range cases {
		t.Run(c.running+"/"+c.keyd+"/"+c.tag, func(t *testing.T) {
			u := newUpdEnv(t, c.running, c.tag, c.keyd)
			if s := u.status(); s.Status != "unknown" || s.LatestVersion != "" || s.Interval != "daily" {
				t.Fatalf("before any check: %+v", s)
			}
			rec := u.do("POST", "/v1/system/updates/check", nil, asOp("op-stale"))
			if rec.Code != 200 {
				t.Fatalf("check: %d %s", rec.Code, rec.Body)
			}
			s := decode[api.UpdateStatus](t, rec)
			if s.Status != c.want || s.KeydStatus != c.keydWant || s.LatestVersion != c.tag || s.RunningVersion != c.running {
				t.Fatalf("%+v", s)
			}
			if s.ReleaseURL != "https://github.com/ffl-labs/tailvault/releases/tag/"+c.tag || !strings.HasSuffix(s.UpgradingURL, "/"+c.tag+"/docs/upgrading.md") {
				t.Errorf("links: %q %q", s.ReleaseURL, s.UpgradingURL)
			}
			if s.CheckedAt == nil || s.Error != "" {
				t.Errorf("%+v", s)
			}
		})
	}
}

func TestUpdatesNeedAnOperatorSession(t *testing.T) {
	u := newUpdEnv(t, "0.2.0", "v0.2.1", "")
	for _, r := range [][2]string{{"GET", "/v1/system/updates"}, {"PUT", "/v1/system/updates"}, {"POST", "/v1/system/updates/check"}} {
		var body *strings.Reader
		if r[0] == "PUT" {
			body = strings.NewReader(`{"interval":"off"}`)
		} else {
			body = strings.NewReader("")
		}
		if rec := u.do(r[0], r[1], body); rec.Code != 401 && rec.Code != 403 {
			t.Errorf("%s %s without a session: %d", r[0], r[1], rec.Code)
		}
	}
	if u.hits.Load() != 0 {
		t.Error("an unauthenticated call reached the release server")
	}
	// An agent token is not an operator session either.
	u.seed()
	a := u.bootstrap(nodeBuilder, "builder")
	if rec := a.do("POST", "/v1/system/updates/check", nil); rec.Code == 200 {
		t.Errorf("agent ran a check: %d", rec.Code)
	}
	if u.hits.Load() != 0 {
		t.Error("an agent call reached the release server")
	}
}

func TestUpdateAvailableIsNotInPublicStatus(t *testing.T) {
	u := newUpdEnv(t, "0.2.0", "v0.2.1", "")
	u.do("POST", "/v1/system/updates/check", nil, asOp("op-stale"))
	for _, p := range []string{"/v1/system/status", "/v1/whoami"} {
		body := u.do("GET", p, nil, asOp("op-stale")).Body.String()
		if strings.Contains(body, "v0.2.1") || strings.Contains(body, "update") {
			t.Errorf("%s mentions an update: %s", p, body)
		}
	}
}

func TestCheckNowIsLimitedToOnePerMinute(t *testing.T) {
	u := newUpdEnv(t, "0.2.0", "v0.2.1", "")
	if rec := u.do("POST", "/v1/system/updates/check", nil, asOp("op-stale")); rec.Code != 200 {
		t.Fatalf("first: %d", rec.Code)
	}
	rec := u.do("POST", "/v1/system/updates/check", nil, asOp("op-stale"))
	if rec.Code != 429 || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("second: %d %v", rec.Code, rec.Header())
	}
	p := decode[contract.Problem](t, rec)
	if p.Code != contract.CodeRateLimited || p.RetryAfterS <= 0 || p.RetryAfterS > 60 {
		t.Errorf("%+v", p)
	}
	if u.hits.Load() != 1 {
		t.Errorf("requests: %d", u.hits.Load())
	}
	u.clock.Advance(61 * time.Second)
	if rec := u.do("POST", "/v1/system/updates/check", nil, asOp("op-stale")); rec.Code != 200 || u.hits.Load() != 2 {
		t.Fatalf("after a minute: %d, requests %d", rec.Code, u.hits.Load())
	}
}

func TestUpdateIntervalChangeIsAuditedAndPersists(t *testing.T) {
	u := newUpdEnv(t, "0.2.0", "v0.2.1", "")
	put := func(v string) int {
		return u.do("PUT", "/v1/system/updates", strings.NewReader(`{"interval":"`+v+`"}`), asOp("op-stale")).Code
	}
	if c := put("hourly"); c != 400 {
		t.Fatalf("unknown interval: %d", c)
	}
	if n := len(u.auditEvents("system.update_check.interval")); n != 0 {
		t.Fatalf("a refused change was audited: %d", n)
	}
	if c := put("off"); c != 200 { // an operator session is enough: no passkey step-up
		t.Fatalf("set off with a stale session: %d", c)
	}
	evs := u.auditEvents("system.update_check.interval")
	if len(evs) != 1 || evs[0].Meta["from"] != "daily" || evs[0].Meta["to"] != "off" || evs[0].ActorType != contract.ActorOperator {
		t.Fatalf("audit: %+v", evs)
	}
	if s := u.status(); s.Interval != "off" || s.NextCheckAt != nil {
		t.Fatalf("%+v", s)
	}
	// A second server process on the same database sees the stored choice.
	again, err := updatecheck.New(updatecheck.Config{Store: u.st})
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Interval(t.Context()); got != updatecheck.Off {
		t.Fatalf("after restart: %s", got)
	}
}

func TestUpdateIntervalFailsClosedWhenAuditFails(t *testing.T) {
	var failing failAudit
	u := &updEnv{hits: &atomic.Int32{}}
	u.env = newEnv(t, func(c *api.Config) {
		failing = failAudit{inner: c.Audit}
		c.Audit = &failing
		chk, _ := updatecheck.New(updatecheck.Config{Store: c.Store})
		u.chk, c.Updates = chk, chk
	})
	failing.fail.Store(true)
	if rec := u.do("PUT", "/v1/system/updates", strings.NewReader(`{"interval":"off"}`), asOp("op-stale")); rec.Code < 500 {
		t.Fatalf("%d", rec.Code)
	}
	if got := u.chk.Interval(t.Context()); got != updatecheck.Daily {
		t.Fatalf("interval changed without an audit record: %s", got)
	}
}

func TestUpdatesAbsentWhenNotConfigured(t *testing.T) {
	e := newEnv(t)
	if rec := e.do("GET", "/v1/system/updates", nil, asOp("op-stale")); rec.Code != 404 {
		t.Fatalf("%d", rec.Code)
	}
}

// updateScenarioEnv is the contract-test env with the update check wired to a
// fake release server (never the real one).
func updateScenarioEnv(t *testing.T) *env {
	return newUpdEnv(t, "0.2.0", "v0.2.1", "0.2.0").env
}

func updateScenarios() map[string]scenario {
	return map[string]scenario{
		"getUpdateCheck": {env: updateScenarioEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{{method: "GET", target: "/v1/system/updates", who: "opstale", expect: 200}, {method: "GET", target: "/v1/system/updates", who: "anon", expect: 401}}
		}},
		"setUpdateCheckInterval": {env: updateScenarioEnv, negative: "all", calls: func(*testing.T, *env, *agent) []call {
			return []call{
				jsonCall("PUT", "/v1/system/updates", "opstale", 200, map[string]any{"interval": "weekly"}),
				jsonCall("PUT", "/v1/system/updates", "opstale", 400, map[string]any{"interval": "hourly"}),
				jsonCall("PUT", "/v1/system/updates", "anon", 401, map[string]any{"interval": "off"}),
			}
		}},
		"checkForUpdatesNow": {env: updateScenarioEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{
				{method: "POST", target: "/v1/system/updates/check", who: "anon", expect: 401},
				{method: "POST", target: "/v1/system/updates/check", who: "opstale", expect: 200},
				{method: "POST", target: "/v1/system/updates/check", who: "opstale", expect: 429},
			}
		}},
	}
}

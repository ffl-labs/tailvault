// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/hostnode"
	"github.com/ffl-labs/tailvault/internal/hostnode/hostnodetest"
)

// `tailvault enroll` (cli.RunEnroll → enrollRun) against the REAL api.Server over real HTTP. Only the
// network identity (whois by source address), the passkey layer, the Tailscale API (fakeTS) and the
// private tailscaled (hostnodetest) are fakes. The CLI signs with contract.EnrollRequestSigningString,
// so any drift between the CLI's request body and the server's canonical body fails here with
// bad_signature, which the clitest fake cannot show.

// cliVault serves te's handler on two listeners that differ only in the tailnet identity the vault
// sees: "host" is the address the CLI uses without a private node, "node" is the new tagged node that
// the private tailscaled's DialTCP reaches (path B).
type cliVault struct {
	te       *tsEnv
	url      string // vault base URL given to the CLI; also the signing authority (api.Config.BaseURL)
	nodeURL  string
	d        *hostnodetest.Daemon
	cfgDir   string
	stateDir string

	mu       sync.Mutex
	approved map[string]bool
}

func newCLIVault(t *testing.T, hostAddr string) *cliVault {
	t.Helper()
	hostSrv := httptest.NewUnstartedServer(nil) // the listener exists now, so BaseURL can name it
	t.Cleanup(hostSrv.Close)
	base := "http://" + hostSrv.Listener.Addr().String()
	te := newTSEnv(t, func(c *api.Config) { c.BaseURL = base })
	as := func(addr string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.RemoteAddr = addr + ":5000"
			te.h.ServeHTTP(w, r)
		})
	}
	hostSrv.Config.Handler = as(hostAddr)
	hostSrv.Start()
	nodeSrv := httptest.NewServer(as(nodeEnroll))
	t.Cleanup(nodeSrv.Close)

	sd, err := os.MkdirTemp("", "tvs") // short: unix socket paths are length-limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sd) })
	cv := &cliVault{te: te, url: base, nodeURL: nodeSrv.URL, d: hostnodetest.New(), approved: map[string]bool{},
		cfgDir: filepath.Join(t.TempDir(), "cfg"), stateDir: filepath.Join(sd, "tailvault")}
	cv.d.DialTo = func(string, uint16) (net.Conn, error) { return net.Dial("tcp", nodeSrv.Listener.Addr().String()) }
	return cv
}

// run runs one CLI command with the shared config and state dirs. While enroll waits for the operator,
// the operator approves every pending request with a fresh passkey step-up (what the console does).
func (cv *cliVault) run(t *testing.T, fn func(*cli.Env, []string) error, jsonOut bool, args ...string) (string, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	vars := map[string]string{contract.EnvConfigDir: cv.cfgDir, cli.EnvStateDir: cv.stateDir, "HOME": "/home/agent", "PATH": "/usr/bin"}
	e := &cli.Env{
		Ctx: t.Context(), Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, JSON: jsonOut,
		Getenv:  func(k string) string { return vars[k] },
		Environ: func() []string { return []string{"PATH=/usr/bin", "HOME=" + t.TempDir()} },
		Sleep: func(_ context.Context, d time.Duration) {
			cv.te.clock.Advance(d) // the vault rate-limits polls to one per 2s of ITS clock
			cv.approvePending(t)
		},
		NodeHook: func(n *hostnode.Node) {
			n.Binary, n.Spawn, n.Open = "/fake/tailscaled", cv.d.Spawn, cv.d.Open
			n.Sleep, n.StartTimeout = func(time.Duration) {}, time.Second
		},
	}
	err := fn(e, args)
	return out.String(), errb.String(), err
}

func (cv *cliVault) approvePending(t *testing.T) {
	t.Helper()
	recs, err := cv.te.st.ListEnrollments(context.Background(), contract.EnrollmentFilter{Status: contract.EnrollPending})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		cv.mu.Lock()
		done := cv.approved[r.ID]
		cv.approved[r.ID] = true
		cv.mu.Unlock()
		if !done {
			cv.te.approve(r.ID)
		}
	}
}

func (cv *cliVault) enrollments(t *testing.T) []contract.EnrollmentRecord {
	t.Helper()
	recs, err := cv.te.st.ListEnrollments(context.Background(), contract.EnrollmentFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

func whoamiOf(t *testing.T, cv *cliVault) contract.WhoAmI {
	t.Helper()
	out, errb, err := cv.run(t, cli.RunWhoami, true)
	if err != nil {
		t.Fatalf("whoami: %v\n%s\n%s", err, out, errb)
	}
	var w contract.WhoAmI
	if err := json.Unmarshal([]byte(out), &w); err != nil {
		t.Fatalf("whoami json: %v\n%s", err, out)
	}
	return w
}

// Path A: the requesting host is itself a tagged node holding the enroll grant. enroll files, waits for
// the passkey approval, opens a session over the host network and whoami works. No private daemon.
func TestEnrollCLIPathAThroughWhoamiRealServer(t *testing.T) {
	cv := newCLIVault(t, nodeEnroll)
	out, errb, err := cv.run(t, cli.RunEnroll, false, cv.url, "--same-as", "builder", "--reason", "Build and review PRs")
	if err != nil {
		t.Fatalf("enroll: %v\nstdout:\n%s\nstderr:\n%s", err, out, errb)
	}
	if !strings.Contains(out, "enrolled.") {
		t.Errorf("stdout:\n%s", out)
	}
	recs := cv.enrollments(t)
	if len(recs) != 1 || recs[0].Status != contract.EnrollApproved || recs[0].JoinRequired || recs[0].Access.Kind != contract.AccessSameAs {
		t.Fatalf("enrollments = %+v", recs)
	}
	if cv.d.SpawnCount() != 0 || cv.d.DialCount() != 0 {
		t.Fatalf("path A started a private daemon: spawns %d dials %d", cv.d.SpawnCount(), cv.d.DialCount())
	}
	w := whoamiOf(t, cv)
	ags := mustAgents(t, cv.te.env)
	if len(ags) != 1 || w.Profile != "builder" || w.Agent != ags[0].ID || ags[0].NodeID != "nN1" {
		t.Fatalf("whoami = %+v, agents = %+v", w, ags)
	}
	// A second run files nothing and creates nothing.
	if _, _, err := cv.run(t, cli.RunEnroll, false, cv.url, "--same-as", "builder"); err != nil {
		t.Fatalf("re-run: %v", err)
	}
	if n := len(cv.enrollments(t)); n != 1 {
		t.Fatalf("re-run filed another request: %d", n)
	}
}

// Path B: an untagged, user-owned host. The CLI seals a join recipient, the vault mints a key from the
// fake Tailscale API and returns it sealed, the CLI opens it in memory and hands it to the (fake)
// private daemon, then the NEW tagged node binds the agent on its first signed session.
func TestEnrollCLIPathBJoinAndBindRealServer(t *testing.T) {
	cv := newCLIVault(t, nodeUserDev)
	if rec := cv.te.configure("op-fresh"); rec.Code != 200 {
		t.Fatalf("configure join credential: %d %s", rec.Code, rec.Body)
	}
	out, errb, err := cv.run(t, cli.RunEnroll, false, cv.url, "--same-as", "builder", "--reason", "Build and review PRs")
	if err != nil {
		t.Fatalf("enroll: %v\nstdout:\n%s\nstderr:\n%s", err, out, errb)
	}
	for _, want := range []string{"✓ approved", "✓ starting private tailscaled", "✓ joined tailnet as", "✓ bound agent"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
	recs := cv.enrollments(t)
	if len(recs) != 1 || !recs[0].JoinRequired || recs[0].JoinClaimedAt == nil || recs[0].BoundAt == nil {
		t.Fatalf("enrollment = %+v", recs)
	}
	// The daemon got exactly the key the fake Tailscale API minted, shields first, and it never reached
	// output or disk.
	minted := cv.te.ts.minted()
	if len(minted) != 1 || len(cv.d.StartKeys) != 1 || cv.d.StartKeys[0] != minted[0].Secret {
		t.Fatalf("minted %+v, daemon keys %v", minted, cv.d.StartKeys)
	}
	if sh, st := cv.d.CallIndex("EditPrefs:shields=true"), cv.d.CallIndex("Start"); sh < 0 || sh > st {
		t.Errorf("shields must precede Start: %d %d", sh, st)
	}
	if strings.Contains(out+errb, minted[0].Secret) {
		t.Error("join key in CLI output")
	}
	for _, root := range []string{cv.cfgDir, cv.stateDir} {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(minted[0].Secret)) {
					t.Errorf("join key written to %s", p)
				}
			}
			return nil
		})
	}
	// The agent is bound to the new node, and later commands go through the managed node.
	ags := mustAgents(t, cv.te.env)
	if len(ags) != 1 || ags[0].NodeID != "nN1" {
		t.Fatalf("agents = %+v", ags)
	}
	before := cv.d.DialCount()
	w := whoamiOf(t, cv)
	if w.Profile != "builder" || w.Agent != ags[0].ID || cv.d.DialCount() <= before {
		t.Fatalf("whoami = %+v (dials %d -> %d)", w, before, cv.d.DialCount())
	}
	if cv.d.SpawnCount() != 1 {
		t.Errorf("spawns = %d, want 1", cv.d.SpawnCount())
	}
}

// A template request with namespace, services and leases: the signed canonical body must match what
// the server re-marshals (field order, omitted empties), and the server must apply the params.
func TestEnrollCLITemplateNamespaceServicesLeasesRealServer(t *testing.T) {
	cv := newCLIVault(t, nodeEnroll)
	out, errb, err := cv.run(t, cli.RunEnroll, false, cv.url, "--template", "ci",
		"--namespace", "work/devbox", "--services", "github", "--lease", "pg-analytics", "--reason", "CI runner")
	if err != nil {
		t.Fatalf("enroll: %v\nstdout:\n%s\nstderr:\n%s", err, out, errb)
	}
	recs := cv.enrollments(t)
	if len(recs) != 1 || recs[0].Status != contract.EnrollApproved {
		t.Fatalf("enrollments = %+v", recs)
	}
	p := recs[0].Access.Params
	if recs[0].Access.Kind != contract.AccessTemplate || recs[0].Access.Name != "ci" || p == nil ||
		p.Namespace != "work/devbox" || !slices.Equal(p.Services, []string{"github"}) || !slices.Equal(p.Leases, []string{"pg-analytics"}) {
		t.Fatalf("stored access = %+v params %+v", recs[0].Access, p)
	}
	w := whoamiOf(t, cv)
	var svc, lease bool
	for _, s := range w.Services {
		svc = svc || s.Name == "github"
	}
	for _, l := range w.Leases {
		lease = lease || l.Name == "pg-analytics"
	}
	if !svc || !lease {
		t.Fatalf("whoami lacks the template's service/lease: %+v", w)
	}
	// --lease applies only to a template (checked before anything is filed).
	cv2 := newCLIVault(t, nodeEnroll)
	if _, _, err := cv2.run(t, cli.RunEnroll, false, cv2.url, "--same-as", "builder", "--lease", "pg-analytics"); err == nil || len(cv2.enrollments(t)) != 0 {
		t.Fatalf("--lease with --same-as must be a usage error and file nothing: %v", err)
	}
}

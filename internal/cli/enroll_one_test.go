// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/cli/clitest"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/hostnode"
	"github.com/ffl-labs/tailvault/internal/hostnode/hostnodetest"
)

const joinCanary = "tskey-auth-JOINCANARY-0123456789abcdef"

// enrollSrv is a mock of the server side of docs/design/agent-enrollment-one-request.md
// (the real one is built in parallel). It verifies signatures with the same
// contract.* helpers the real server must use.
type enrollSrv struct {
	t *testing.T
	v *clitest.Vault

	mu           sync.Mutex
	posts        int
	creates      int
	polls        int
	joins        int
	approveAfter int // polls answered "pending" before "approved"
	final        contract.EnrollmentStatus
	joinRequired bool
	createErr    *contract.Problem
	joinErr      *contract.Problem
	req          contract.EnrollmentRequest
	id           string
	recipient    string
	bad          []string // protocol violations the CLI committed
}

func newEnrollSrv(t *testing.T, v *clitest.Vault) *enrollSrv {
	s := &enrollSrv{t: t, v: v, final: contract.EnrollApproved, joinRequired: true, id: "enr_7K2M"}
	v.Public("POST /v1/enrollments", s.create)
	v.Public("GET /v1/enrollments/{id}", s.poll)
	v.Public("POST /v1/enrollments/{id}/join", s.join)
	v.Agent("GET /v1/whoami", func(w http.ResponseWriter, r *http.Request, fp string) {
		clitest.JSON(w, 200, contract.WhoAmI{Agent: "agt_4F9", Profile: "hermes", Node: "tailvault-devbox", Tags: []string{"tag:tailvault-agent"}})
	})
	return s
}

func (s *enrollSrv) violate(f string, a ...any) { s.bad = append(s.bad, fmt.Sprintf(f, a...)) }

func (s *enrollSrv) create(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.posts++
	if s.createErr != nil {
		contract.WriteProblem(w, s.createErr)
		return
	}
	b, _ := io.ReadAll(r.Body)
	var req contract.EnrollmentRequest
	if err := json.Unmarshal(b, &req); err != nil {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeInvalidRequest, "bad json"))
		return
	}
	pub := ed25519.PublicKey(req.PublicKey)
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, contract.EnrollRequestSigningString(r.Host, req), req.Signature) {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeBadSignature, "bad signature"))
		return
	}
	if d := time.Since(time.Unix(req.TS, 0)); d > contract.SignatureMaxSkew || d < -contract.SignatureMaxSkew {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeBadSignature, "skew"))
		return
	}
	if req.Join == nil {
		s.violate("join missing")
		return
	}
	//lint:ignore SA1019 the ADR fixes the join recipient format as age X25519
	if _, err := age.ParseX25519Recipient(req.Join.Recipient); err != nil {
		s.violate("join recipient is not an age X25519 key: %v", err)
	}
	if s.creates > 0 {
		clitest.JSON(w, 200, s.view(contract.EnrollPending)) // idempotent
		return
	}
	s.creates++
	s.req, s.recipient = req, req.Join.Recipient
	s.v.RegisterKey(pub)
	w.Header().Set("Content-Type", "application/json")
	clitest.JSON(w, 201, s.view(contract.EnrollPending))
}

func (s *enrollSrv) view(st contract.EnrollmentStatus) contract.Enrollment {
	e := contract.Enrollment{ID: s.id, Status: st, ExpiresAt: time.Now().Add(15 * time.Minute).UTC(),
		PollAfterS: 3, Fingerprint: contract.KeyFingerprint(ed25519.PublicKey(s.req.PublicKey)), JoinRequired: s.joinRequired}
	if st == contract.EnrollApproved {
		e.AgentID, e.JoinAvailable = "agt_4F9", s.joinRequired
	}
	if st == contract.EnrollRejected {
		e.Reason = "not today"
	}
	return e
}

var proofRE = regexp.MustCompile(`^v1 ts=(\d+),sig=(.+)$`)

func (s *enrollSrv) checkProof(w http.ResponseWriter, r *http.Request) bool {
	if r.PathValue("id") != s.id || s.creates == 0 {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeNotFound, ""))
		return false
	}
	m := proofRE.FindStringSubmatch(r.Header.Get(contract.HeaderEnrollProof))
	if m == nil {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeNotFound, ""))
		return false
	}
	ts, _ := strconv.ParseInt(m[1], 10, 64)
	sig, _ := base64.StdEncoding.DecodeString(m[2])
	if !ed25519.Verify(ed25519.PublicKey(s.req.PublicKey), contract.EnrollProofSigningString(r.Host, s.id, r.Method, r.URL.Path, ts), sig) {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeNotFound, ""))
		return false
	}
	return true
}

func (s *enrollSrv) poll(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.checkProof(w, r) {
		return
	}
	s.polls++
	st := contract.EnrollPending
	if s.polls > s.approveAfter {
		st = s.final
	}
	clitest.JSON(w, 200, s.view(st))
}

func (s *enrollSrv) join(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.checkProof(w, r) {
		return
	}
	if s.joinErr != nil {
		contract.WriteProblem(w, s.joinErr)
		return
	}
	if s.joins > 0 {
		contract.WriteProblem(w, contract.NewProblem(contract.CodeConflict, "already claimed"))
		return
	}
	s.joins++
	//lint:ignore SA1019 the ADR fixes the join recipient format as age X25519
	rcp, _ := age.ParseX25519Recipient(s.recipient)
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	ew, _ := age.Encrypt(aw, rcp)
	io.WriteString(ew, joinCanary)
	ew.Close()
	aw.Close()
	clitest.JSON(w, 200, contract.EnrollmentJoin{SealedKey: buf.String(), ExpiresAt: time.Now().Add(15 * time.Minute).UTC(), Tags: []string{"tag:tailvault-agent"}})
}

// enrollRig wires a rig to the mock and a fake private daemon.
type enrollRig struct {
	*rig
	srv   *enrollSrv
	d     *hostnodetest.Daemon
	state string
}

func newEnrollRig(t *testing.T) *enrollRig {
	r := newRig(t)
	sd, err := os.MkdirTemp("", "tvs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sd) })
	state := filepath.Join(sd, "tailvault")
	r.env[cli.EnvStateDir] = state
	r.env["HOME"], r.env["PATH"] = "/home/agent", "/usr/bin"
	r.env["TS_AUTHKEY"] = "must-not-be-forwarded"
	er := &enrollRig{rig: r, srv: newEnrollSrv(t, r.v), d: hostnodetest.New(), state: state}
	er.d.DialTo = func(host string, port uint16) (net.Conn, error) {
		return net.Dial("tcp", r.v.Server.Listener.Addr().String())
	}
	r.tweak = func(e *cli.Env) {
		e.NodeHook = func(n *hostnode.Node) {
			n.Binary, n.Spawn, n.Open = "/fake/tailscaled", er.d.Spawn, er.d.Open
			n.Sleep, n.StartTimeout = func(time.Duration) {}, time.Second
		}
	}
	t.Cleanup(func() {
		if len(er.srv.bad) > 0 {
			t.Errorf("CLI protocol violations: %v", er.srv.bad)
		}
	})
	return er
}

func (er *enrollRig) enroll(args ...string) error {
	er.t.Helper()
	return er.run(cli.RunEnroll, append([]string{er.v.URL()}, args...)...)
}

// treeContains reports files under roots whose content includes needle.
func treeContains(t *testing.T, needle string, roots ...string) []string {
	t.Helper()
	var hits []string
	for _, root := range roots {
		filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
			if err != nil || fi.IsDir() || fi.Mode()&os.ModeSocket != 0 {
				return nil
			}
			if b, _ := os.ReadFile(p); strings.Contains(string(b), needle) {
				hits = append(hits, p)
			}
			return nil
		})
	}
	return hits
}

func TestEnrollOnePathBHappyPath(t *testing.T) {
	er := newEnrollRig(t)
	er.srv.approveAfter = 2
	if err := er.enroll("--same-as", "hermes", "--reason", "Build and review PRs"); err != nil {
		t.Fatalf("enroll: %v\nstdout:\n%s\nstderr:\n%s", err, er.stdout, er.stderr)
	}
	out := er.stdout.String()
	// Transcript shape (ADR §9).
	for _, re := range []string{
		`(?m)^✓ key ready at .*agent\.key \(0600\)$`,
		`(?m)^  fingerprint  SHA256:\S+$`,
		`(?m)^✓ request enr_7K2M filed, expires \d\d:\d\d:\d\d$`,
		`(?m)^  Ask the operator to approve request enr_7K2M in the Tailvault console; do not ask them to edit YAML\.$`,
		`(?m)^  It shows this host, "same access as hermes", and fingerprint SHA256:\S+\.$`,
		`(?m)^… waiting for approval \(Ctrl-C is safe; resume with: tailvault enroll --resume enr_7K2M\)$`,
		`(?m)^✓ approved$`,
		`(?m)^✓ starting private tailscaled \(.*/ts, shields up, no local listeners\); system tailscaled untouched$`,
		`(?m)^✓ joined tailnet as tailvault-[a-z0-9-]+ \(tag:tailvault-agent\)$`,
		`(?m)^✓ bound agent agt_4F9 to profile hermes$`,
		`(?m)^enrolled\. try: tailvault whoami$`,
	} {
		if !regexp.MustCompile(re).MatchString(out) {
			t.Errorf("stdout missing %s\n%s", re, out)
		}
	}
	// Exactly one request, one claim, one daemon.
	if er.srv.posts != 1 || er.srv.creates != 1 || er.srv.joins != 1 || er.d.SpawnCount() != 1 {
		t.Fatalf("posts %d creates %d joins %d spawns %d", er.srv.posts, er.srv.creates, er.srv.joins, er.d.SpawnCount())
	}
	// The signed request carried what the operator needs to see.
	rq := er.srv.req
	if rq.Access.Kind != "same_as" || rq.Access.Name != "hermes" || rq.Reason != "Build and review PRs" || rq.Host == "" || rq.Name == "" {
		t.Errorf("request = %+v", rq)
	}
	// Join key reached the daemon, over LocalAPI only, shields first.
	if len(er.d.StartKeys) != 1 || er.d.StartKeys[0] != joinCanary {
		t.Fatalf("daemon saw keys %v", er.d.StartKeys)
	}
	if sh, st := er.d.CallIndex("EditPrefs:shields=true"), er.d.CallIndex("Start"); sh < 0 || sh > st {
		t.Errorf("shields must precede Start: %d %d", sh, st)
	}
	// State, permissions, persistence.
	for _, p := range []string{er.state, filepath.Join(er.state, "ts"), filepath.Join(er.state, "enroll")} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v", p, fi, err)
		}
	}
	ents, _ := os.ReadDir(filepath.Join(er.state, "enroll"))
	for _, e := range ents {
		t.Errorf("join identity left behind after claim: %s", e.Name())
	}
	for _, p := range []string{filepath.Join(er.dir, "agent.json"), filepath.Join(er.dir, "agent.key"), filepath.Join(er.state, "ts", "tailscaled.log")} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", p, fi, err)
		}
	}
	var st cli.AgentState
	b, _ := os.ReadFile(filepath.Join(er.dir, "agent.json"))
	if err := json.Unmarshal(b, &st); err != nil || st.Transport != "private" || st.Phase != "enrolled" || st.AgentID != "agt_4F9" || st.RequestID != "enr_7K2M" {
		t.Errorf("agent.json = %s (%v)", b, err)
	}
	// No secrets anywhere: argv/env of the daemon, stdout, stderr, any file.
	all := out + er.stderr.String()
	for _, s := range er.d.Spawns {
		all += strings.Join(s.Args, " ") + strings.Join(s.Env, " ")
	}
	if strings.Contains(all, joinCanary) {
		t.Error("join key in output or daemon argv/env")
	}
	if hits := treeContains(t, joinCanary, er.dir, er.state); len(hits) > 0 {
		t.Errorf("join key written to disk: %v", hits)
	}
	key, _ := os.ReadFile(filepath.Join(er.dir, "agent.key"))
	if hits := treeContains(t, strings.TrimSpace(string(key)), er.state); len(hits) > 0 || strings.Contains(all, strings.TrimSpace(string(key))) {
		t.Errorf("agent private key leaked: %v", hits)
	}
	if strings.Contains(strings.Join(er.d.Spawns[0].Env, " "), "must-not-be-forwarded") {
		t.Error("TS_AUTHKEY from the CLI environment reached the daemon")
	}
	// Only the private socket was ever opened.
	for _, s := range er.d.Sockets {
		if s != filepath.Join(er.state, "ts", "tailscaled.sock") || hostnode.IsSystemSocket(s) {
			t.Errorf("unexpected socket %s", s)
		}
	}
}

func TestEnrollOneSubsequentCommandsRouteThroughManagedNode(t *testing.T) {
	er := newEnrollRig(t)
	if err := er.enroll("--template", "hermes-like", "--services", "github"); err != nil {
		t.Fatal(err)
	}
	if er.srv.req.Access.Kind != "template" || er.srv.req.Access.Params == nil || er.srv.req.Access.Params.Services[0] != "github" {
		t.Errorf("template request = %+v", er.srv.req.Access)
	}
	// The bind itself already went through the node; nothing before the join did.
	if first, start := er.d.CallIndex("Dial"), er.d.CallIndex("Start"); first < 0 || first < start {
		t.Fatalf("first dial %d, start %d: pre-join traffic must use the host network, bind must use the node", first, start)
	}
	before := er.d.DialCount()
	if err := er.run(cli.RunWhoami); err != nil {
		t.Fatalf("whoami: %v", err)
	}
	if er.d.DialCount() <= before {
		t.Fatal("whoami did not go through the managed node")
	}
	if !strings.Contains(er.stdout.String(), "agt_4F9") {
		t.Errorf("whoami output: %s", er.stdout)
	}
}

func TestEnrollOneIsIdempotent(t *testing.T) {
	er := newEnrollRig(t)
	if err := er.enroll("--same-as", "hermes"); err != nil {
		t.Fatal(err)
	}
	// Run it again: nothing new is created.
	if err := er.enroll("--same-as", "hermes"); err != nil {
		t.Fatalf("second enroll: %v", err)
	}
	if !strings.Contains(er.stdout.String(), "already enrolled as agt_4F9") {
		t.Errorf("stdout: %s", er.stdout)
	}
	if er.srv.posts != 1 || er.srv.joins != 1 || er.d.SpawnCount() != 1 {
		t.Fatalf("duplicate work: posts %d joins %d spawns %d", er.srv.posts, er.srv.joins, er.d.SpawnCount())
	}
	// The daemon dies (reboot): the re-run restarts it, with no key and no new request/node.
	er.d.Kill()
	if err := er.enroll("--same-as", "hermes"); err != nil {
		t.Fatalf("enroll after daemon death: %v", err)
	}
	if er.d.SpawnCount() != 2 || er.srv.posts != 1 || er.srv.joins != 1 || len(er.d.StartKeys) != 1 {
		t.Fatalf("restart: spawns %d posts %d joins %d keys %d", er.d.SpawnCount(), er.srv.posts, er.srv.joins, len(er.d.StartKeys))
	}
	if !er.d.Prefs.ShieldsUp {
		t.Error("restarted node is not shields-up")
	}
	// A plain command also restarts a dead daemon (persistence).
	er.d.Kill()
	if err := er.run(cli.RunWhoami); err != nil {
		t.Fatal(err)
	}
	if er.d.SpawnCount() != 3 {
		t.Errorf("whoami did not restart the node (%d spawns)", er.d.SpawnCount())
	}
}

func TestEnrollOneNoWaitThenRerunAndResumeFileOneRequest(t *testing.T) {
	er := newEnrollRig(t)
	er.srv.approveAfter = 1
	if err := er.enroll("--same-as", "hermes", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(er.stdout.String(), "pending: Ask the operator to approve request enr_7K2M in the Tailvault console; do not ask them to edit YAML. Then run `tailvault enroll --resume enr_7K2M`.") {
		t.Errorf("stdout: %s", er.stdout)
	}
	// Re-running the same command resumes; it must not post again.
	err := er.enroll("--same-as", "hermes", "--no-wait")
	if code := contract.CodeOf(err); code != contract.CodeEnrollmentPending {
		t.Fatalf("rerun while pending = %v, want enrollment_pending", err)
	}
	if er.srv.posts != 1 {
		t.Fatalf("second run posted again (%d)", er.srv.posts)
	}
	// Approval arrives; --resume finishes the join and the bind.
	if err := er.run(cli.RunEnroll, "--resume", "enr_7K2M"); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if er.srv.posts != 1 || er.srv.joins != 1 || er.d.SpawnCount() != 1 {
		t.Fatalf("posts %d joins %d spawns %d", er.srv.posts, er.srv.joins, er.d.SpawnCount())
	}
	if err := er.run(cli.RunEnroll, "--resume", "enr_other"); contract.CodeOf(err) != contract.CodeNotFound {
		t.Errorf("resume of a foreign id = %v, want not_found", err)
	}
}

func TestEnrollOnePathAUsesHostTransport(t *testing.T) {
	er := newEnrollRig(t)
	er.srv.joinRequired = false
	if err := er.enroll("--profile", "builder"); err != nil {
		t.Fatalf("%v\n%s", err, er.stdout)
	}
	if er.d.SpawnCount() != 0 || er.d.DialCount() != 0 || er.srv.joins != 0 {
		t.Fatalf("path A started a daemon or joined: spawns %d dials %d joins %d", er.d.SpawnCount(), er.d.DialCount(), er.srv.joins)
	}
	if _, err := os.Stat(filepath.Join(er.state, "ts", "tailscaled.sock")); err == nil {
		t.Error("path A created a private socket")
	}
	var st cli.AgentState
	b, _ := os.ReadFile(filepath.Join(er.dir, "agent.json"))
	_ = json.Unmarshal(b, &st)
	if st.Transport != "host" || st.Phase != "enrolled" {
		t.Errorf("agent.json = %s", b)
	}
}

// The join identity is created when the request is filed; with no join step nothing removes it
// except completeEnrollment.
func TestEnrollOneNoJoinStepLeavesNoJoinIdentityFile(t *testing.T) {
	er := newEnrollRig(t)
	er.srv.joinRequired = false
	if err := er.enroll("--template", "builder-namespace-only", "--name", "x", "--reason", "test"); err != nil {
		t.Fatalf("%v\n%s", err, er.stdout)
	}
	if er.srv.joins != 0 {
		t.Fatalf("test needs a host with no join step, got %d joins", er.srv.joins)
	}
	left, _ := filepath.Glob(filepath.Join(er.state, "enroll", "*.join.key"))
	if len(left) != 0 {
		t.Errorf("join identity files left after enrollment: %v", left)
	}
}

func TestEnrollOneJSONOutputIsOneDocumentWithoutSecrets(t *testing.T) {
	er := newEnrollRig(t)
	er.json = true
	if err := er.enroll("--same-as", "hermes"); err != nil {
		t.Fatal(err)
	}
	var res cli.EnrollOneResult
	if err := json.Unmarshal(er.stdout.Bytes(), &res); err != nil {
		t.Fatalf("stdout is not one JSON document: %v\n%s", err, er.stdout)
	}
	if res.Status != "enrolled" || res.Transport != "private" || res.RequestID != "enr_7K2M" || res.AgentID != "agt_4F9" {
		t.Errorf("result = %+v", res)
	}
	if strings.Contains(er.stdout.String()+er.stderr.String(), joinCanary) {
		t.Error("join key in output")
	}
}

func TestEnrollOneTerminalStatusesAndErrorMessages(t *testing.T) {
	// Each row: what the mock does, then the exact next step the agent reads.
	cases := []struct {
		name  string
		setup func(s *enrollSrv)
		code  contract.ErrorCode
		exit  int
		msg   string
	}{
		{"rejected", func(s *enrollSrv) { s.final = contract.EnrollRejected }, contract.CodeApprovalDenied, 20,
			"The operator rejected request enr_7K2M. Report that to the operator and stop. Do not file another request or work around it."},
		{"expired", func(s *enrollSrv) { s.final = contract.EnrollExpired }, contract.CodeNotEnrolled, 11,
			"Request enr_7K2M expired before it was approved. Run `tailvault enroll %URL%` again to file a new request. Do not ask the operator for anything else."},
		{"profile_unknown", func(s *enrollSrv) { s.createErr = contract.NewProblem(contract.CodeProfileUnknown, "server text") }, contract.CodeProfileUnknown, 32,
			"No such profile or template. Retry with `--template builder-namespace-only`, `--template hermes-like`, `--template ci`, or `--same-as <profile name the operator gave you>`. Do not write policy YAML."},
		{"not_agent_node", func(s *enrollSrv) { s.createErr = contract.NewProblem(contract.CodeNotAgentNode, "server text") }, contract.CodeNotAgentNode, 31,
			"This node is not a tagged agent node. Run `tailvault enroll %URL%` on the host that will run the agent; it creates its own agent node. Do not tag this machine, edit the tailnet policy, or ask for an auth key."},
		{"not_granted", func(s *enrollSrv) { s.createErr = contract.NewProblem(contract.CodeNotGranted, "server text") }, contract.CodeNotGranted, 10,
			"This node has no Tailvault grant. Tell the operator in one sentence that this node was refused, then stop. Do not edit the tailnet policy or try other nodes."},
		{"not_granted_revoked_key", func(s *enrollSrv) {
			s.createErr = contract.EnrollProblem(contract.CodeNotGranted, contract.EnrollSitRevoked, contract.EnrollVars{VaultURL: "https://other.example.ts.net"})
		}, contract.CodeNotGranted, 10,
			"This key belonged to an agent that was revoked. Run `tailvault enroll --leave --yes`, then `tailvault enroll %URL%` again to create a new key."},
		{"join_unavailable", func(s *enrollSrv) { s.joinErr = contract.NewProblem(contract.CodeJoinUnavailable, "server text") }, contract.CodeJoinUnavailable, 33,
			"This vault is not set up to create agent nodes for untagged hosts. Tell the operator that and stop. Do not mint auth keys or run `tailscale up` yourself."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			er := newEnrollRig(t)
			c.setup(er.srv)
			err := er.enroll("--same-as", "hermes")
			p := contract.AsProblem(err)
			if err == nil || p.Code != c.code || p.Code.ExitCode() != c.exit {
				t.Fatalf("err = %v (code %s), want %s exit %d", err, p.Code, c.code, c.exit)
			}
			want := strings.ReplaceAll(c.msg, "%URL%", er.v.URL())
			if p.Detail != want {
				t.Errorf("detail =\n%q\nwant\n%q", p.Detail, want)
			}
			if p.NextAction == nil || p.NextAction.Message != want {
				t.Errorf("next_action = %+v", p.NextAction)
			}
			if strings.Contains(p.Detail, "server text") {
				t.Error("server free text must not reach the agent")
			}
			if c.code != contract.CodeJoinUnavailable && er.d.SpawnCount() != 0 {
				t.Error("a failed enrollment started a daemon")
			}
		})
	}
}

func TestEnrollOneRejectedAndExpiredLetANewRequestBeFiled(t *testing.T) {
	er := newEnrollRig(t)
	er.srv.final = contract.EnrollExpired
	if err := er.enroll("--same-as", "hermes"); contract.CodeOf(err) != contract.CodeNotEnrolled {
		t.Fatalf("err = %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(er.state, "enroll")); len(ents) != 0 {
		t.Errorf("join identity not cleaned up after expiry: %v", ents)
	}
	// The next run files a fresh request (a new key is not needed).
	er.srv.mu.Lock()
	er.srv.creates, er.srv.polls, er.srv.final = 0, 0, contract.EnrollApproved
	er.srv.mu.Unlock()
	if err := er.enroll("--same-as", "hermes"); err != nil {
		t.Fatalf("re-enroll: %v", err)
	}
	if er.srv.posts != 2 {
		t.Errorf("posts = %d, want 2", er.srv.posts)
	}
}

func TestEnrollOneUnreachableVaultIsOneNextStep(t *testing.T) {
	er := newEnrollRig(t)
	er.env[contract.EnvURL] = ""
	err := er.run(cli.RunEnroll, "http://127.0.0.1:1", "--same-as", "hermes")
	var xe *cli.ExitError
	if !errors.As(err, &xe) || !strings.Contains(xe.Msg, "cannot reach the vault at http://127.0.0.1:1") || !strings.Contains(xe.Msg, "Tell the operator in one sentence and stop") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(strings.ToLower(xe.Msg), "yaml") || strings.Contains(strings.ToLower(xe.Msg), "auth key") {
		t.Errorf("message suggests setup steps: %s", xe.Msg)
	}
}

func TestEnrollOneUsage(t *testing.T) {
	er := newEnrollRig(t)
	for name, args := range map[string][]string{
		"no access chosen":    {er.v.URL()},
		"two accesses":        {er.v.URL(), "--same-as", "a", "--template", "ci"},
		"services w/o templ.": {er.v.URL(), "--same-as", "a", "--services", "x"},
		"two urls":            {er.v.URL(), "http://x.example", "--same-as", "a"},
		"leave with url":      {er.v.URL(), "--leave"},
	} {
		err := er.run(cli.RunEnroll, args...)
		var xe *cli.ExitError
		if !errors.As(err, &xe) || xe.Code != cli.ExitUsage {
			t.Errorf("%s: err = %v, want usage error", name, err)
		}
	}
	if er.srv.posts != 0 {
		t.Error("a usage error filed a request")
	}
}

func TestEnrollOneLeaveNeedsConfirmationAndLogsOutPrivateNodeOnly(t *testing.T) {
	er := newEnrollRig(t)
	if err := er.enroll("--same-as", "hermes"); err != nil {
		t.Fatal(err)
	}
	var xe *cli.ExitError
	if err := er.run(cli.RunEnroll, "--leave"); !errors.As(err, &xe) || xe.Code != cli.ExitUsage {
		t.Fatalf("leave without --yes = %v", err)
	}
	if er.d.Logouts != 0 {
		t.Fatal("logged out without confirmation")
	}
	if err := er.run(cli.RunEnroll, "--leave", "--yes"); err != nil {
		t.Fatal(err)
	}
	if er.d.Logouts != 1 {
		t.Errorf("logouts = %d", er.d.Logouts)
	}
	for _, p := range []string{filepath.Join(er.state, "ts"), filepath.Join(er.dir, "agent.json"), filepath.Join(er.dir, "agent.key")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s still exists (%v)", p, err)
		}
	}
	if !strings.Contains(er.stdout.String(), "system tailscaled was not touched") || !strings.Contains(er.stdout.String(), "The vault was not changed") {
		t.Errorf("stdout: %s", er.stdout)
	}
	for _, s := range er.d.Sockets {
		if hostnode.IsSystemSocket(s) {
			t.Errorf("system socket opened: %s", s)
		}
	}
}

// With the keychain keystore, --leave must clear the keychain entry; otherwise the next enroll
// signs with the same (possibly revoked) key and the "create a new key" advice loops.
func TestEnrollOneLeaveClearsKeychainKeyAndNextEnrollMakesANewKey(t *testing.T) {
	er := newEnrollRig(t)
	er.env[cli.EnvKeystore] = "keychain"
	var secret []byte
	var cleared int
	inner := er.tweak
	er.tweak = func(e *cli.Env) {
		inner(e)
		e.RunCmd = func(name string, stdin []byte, args ...string) ([]byte, error) {
			switch args[0] {
			case "store":
				secret = append([]byte(nil), stdin...)
				return nil, nil
			case "clear":
				cleared++
				secret = nil
				return nil, nil
			}
			if secret == nil {
				return nil, noMatch()
			}
			return secret, nil
		}
	}
	if err := er.enroll("--same-as", "hermes"); err != nil {
		t.Fatal(err)
	}
	first := string(secret)
	if first == "" {
		t.Fatal("key never reached the keychain")
	}
	if err := er.run(cli.RunEnroll, "--leave", "--yes"); err != nil {
		t.Fatal(err)
	}
	if cleared != 1 || secret != nil {
		t.Fatalf("leave did not clear the keychain key (clear calls = %d)", cleared)
	}
	// The mock serves one request; a fresh key files a new one.
	er.srv.mu.Lock()
	er.srv.creates, er.srv.joins, er.srv.polls = 0, 0, 0
	er.srv.mu.Unlock()
	if err := er.enroll("--same-as", "hermes"); err != nil {
		t.Fatal(err)
	}
	if second := string(secret); second == "" || second == first {
		t.Fatalf("next enroll reused the old key (new key present: %v)", second != "")
	}
}

func TestEnrollOneInstallServiceWritesUserUnitOnly(t *testing.T) {
	er := newEnrollRig(t)
	if err := er.enroll("--same-as", "hermes"); err != nil {
		t.Fatal(err)
	}
	cfgHome := t.TempDir()
	er.env["XDG_CONFIG_HOME"] = cfgHome
	if err := er.run(cli.RunEnroll, "--install-service"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(cfgHome, "systemd", "user", "tailvault-tsd.service"))
	if err != nil {
		t.Fatal(err)
	}
	u := string(b)
	for _, want := range []string{"--tun=userspace-networking", "--socket=" + filepath.Join(er.state, "ts", "tailscaled.sock"), "--port=0", "WantedBy=default.target"} {
		if !strings.Contains(u, want) {
			t.Errorf("unit missing %q:\n%s", want, u)
		}
	}
	for _, bad := range []string{"socks", "authkey", joinCanary, "ExecStartPre"} {
		if strings.Contains(strings.ToLower(u), strings.ToLower(bad)) {
			t.Errorf("unit contains %q", bad)
		}
	}
}

// One stderr line names the flow; stdout under --json stays one document.
func TestEnrollNamesItsFlowOnStderr(t *testing.T) {
	er := newEnrollRig(t)
	er.json = true
	if err := er.enroll("--same-as", "hermes"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(er.stderr.String(), "enroll: one-request flow"); got != 1 {
		t.Errorf("stderr should name the one-request flow once: %q", er.stderr.String())
	}
	var res cli.EnrollOneResult
	if err := json.Unmarshal(er.stdout.Bytes(), &res); err != nil {
		t.Errorf("stdout is not one JSON document: %v", err)
	}

	r := newRig(t)
	if err := r.run(cli.RunEnroll, "--profile", "builder"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.stderr.String(), "enroll: legacy flow") || !strings.Contains(r.stderr.String(), "--template builder-namespace-only") {
		t.Errorf("legacy flow stderr: %q", r.stderr.String())
	}
	if strings.Contains(r.stdout.String(), "legacy flow") {
		t.Error("flow line must not go to stdout")
	}
}

func TestEnrollLegacyFlowUnchanged(t *testing.T) {
	r := newRig(t)
	if err := r.run(cli.RunEnroll, "--profile", "builder"); err != nil {
		t.Fatal(err)
	}
	if r.v.Count("POST", "/v1/enroll") != 1 || r.v.Count("POST", "/v1/enrollments") != 0 {
		t.Error("legacy `enroll --profile P` must keep using POST /v1/enroll")
	}
	var st = filepath.Join(r.dir, "agent.json")
	if _, err := os.Stat(st); err == nil {
		t.Error("legacy flow wrote agent.json")
	}
}

// Crash window: the POST was accepted but the request id was never saved (or the POST's answer was
// lost). The server's idempotent create then returns the existing request with the OLD recipient, so
// a re-run must reuse the pending join identity, never regenerate it, or the join fails at decrypt.
func TestEnrollOneRerunReusesPendingJoinIdentity(t *testing.T) {
	er := newEnrollRig(t)
	// Run 1: the vault answers 500; the identity must survive it.
	er.srv.createErr = contract.NewProblem(contract.CodeInternal, "boom")
	if err := er.enroll("--same-as", "hermes"); err == nil {
		t.Fatal("enroll against a failing vault succeeded")
	}
	pending := filepath.Join(er.state, "enroll", "pending.join.key")
	first, err := os.ReadFile(pending)
	if err != nil {
		t.Fatalf("pending join identity was not kept after a failed POST: %v", err)
	}
	// Run 2: the vault is back; the request carries the SAME recipient, and the join opens.
	er.srv.createErr = nil
	if err := er.enroll("--same-as", "hermes"); err != nil {
		t.Fatalf("re-run: %v\n%s", err, er.stdout)
	}
	id, err := age.ParseX25519Identity(strings.TrimSpace(string(first)))
	if err != nil {
		t.Fatal(err)
	}
	if er.srv.recipient != id.Recipient().String() {
		t.Fatalf("re-run regenerated the join identity: server saw %s, want %s", er.srv.recipient, id.Recipient())
	}
	if len(er.d.StartKeys) != 1 || er.d.StartKeys[0] != joinCanary {
		t.Fatalf("join did not decrypt with the reused identity: %v", er.d.StartKeys)
	}
	if _, err := os.Stat(pending); err == nil {
		t.Error("pending identity left behind after the request id was saved")
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/hostnode"
)

// EnrollOneResult is the --json output of the one-request flow
// (`tailvault enroll <vault-url> ...`, `--resume`, `--leave`).
type EnrollOneResult struct {
	RequestID   string   `json:"request_id,omitempty"`
	Status      string   `json:"status"` // pending | approved | enrolled | left
	Fingerprint string   `json:"fingerprint,omitempty"`
	URL         string   `json:"url,omitempty"`
	Transport   string   `json:"transport,omitempty"` // host | private
	AgentID     string   `json:"agent_id,omitempty"`
	Profile     string   `json:"profile,omitempty"`
	Node        string   `json:"node,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	ExpiresAt   string   `json:"expires_at,omitempty"`
	Next        string   `json:"next,omitempty"` // what to relay or run next, verbatim
	Reused      bool     `json:"reused,omitempty"`
}

type enrollOpts struct {
	url, name, reason      string
	profile, sameAs, tmpl  string
	services, namespace    string
	leases                 string
	resume                 string
	leave, yes             bool
	noWait, installService bool
	timeout                time.Duration
}

// runEnrollOne is the one-request flow of docs/design/agent-enrollment-one-request.md.
func runEnrollOne(e *Env, o enrollOpts) error {
	switch {
	case o.leave:
		return enrollLeave(e, o)
	case o.installService && o.url == "" && o.resume == "":
		return enrollInstallService(e, o)
	}
	return enrollRun(e, o)
}

// progress is where human progress lines go: stdout, or stderr under --json
// so stdout carries exactly one JSON document.
func (e *Env) progress() io.Writer {
	if e.JSON {
		return e.Stderr
	}
	return e.Stdout
}

func accessOf(o enrollOpts) (contract.EnrollmentAccess, error) {
	n := 0
	var a contract.EnrollmentAccess
	if o.profile != "" {
		n++
		a = contract.EnrollmentAccess{Kind: contract.AccessProfile, Name: o.profile}
	}
	if o.sameAs != "" {
		n++
		a = contract.EnrollmentAccess{Kind: contract.AccessSameAs, Name: o.sameAs}
	}
	if o.tmpl != "" {
		n++
		a = contract.EnrollmentAccess{Kind: contract.AccessTemplate, Name: o.tmpl}
		p := contract.EnrollmentParams{Namespace: o.namespace, Services: splitList(o.services), Leases: splitList(o.leases)}
		if len(p.Services) > 0 || p.Namespace != "" || len(p.Leases) > 0 {
			a.Params = &p
		}
	} else if o.services != "" || o.namespace != "" || o.leases != "" {
		return a, usagef("--services, --namespace and --lease apply only with --template")
	}
	if n != 1 {
		return a, usagef("choose exactly one access: --template builder-namespace-only|hermes-like|ci, --same-as <profile>, or --profile <profile>")
	}
	return a, nil
}

// splitList splits a comma-separated flag value, dropping blanks.
func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func describeAccess(a contract.EnrollmentAccess) string {
	switch a.Kind {
	case contract.AccessSameAs:
		return "same access as " + a.Name
	case contract.AccessTemplate:
		return "template " + a.Name
	}
	return "profile " + a.Name
}

func authorityOf(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	return u.Host
}

func (e *Env) fmtTime(rfc string) string {
	t, err := time.Parse(time.RFC3339, rfc)
	if err != nil {
		return rfc
	}
	return t.Local().Format("15:04:05")
}

func enrollRun(e *Env, o enrollOpts) error {
	out := e.progress()
	he := e.hostOnly()

	st, err := e.LoadAgentState()
	if err != nil {
		return err
	}
	cfg, err := e.LoadConfig()
	if err != nil {
		return err
	}
	var base string
	switch {
	case o.url != "":
		if base, err = normalizeURL(o.url); err != nil {
			return err
		}
	case st.VaultURL != "":
		base = st.VaultURL
	default:
		if base, err = e.ServerURL("", cfg); err != nil {
			return err
		}
	}
	if o.resume != "" && st.RequestID != o.resume {
		return enrollProblem(contract.NewProblem(contract.CodeNotFound, ""), contract.EnrollSitAny, o.resume, base, "")
	}

	// Already enrolled here: no second request, no second node. Re-verify
	// that the private node is up and shielded (this is what restarts it).
	if st.Phase == PhaseEnrolled && st.VaultURL == base {
		return enrollAlready(e, st, o)
	}
	resuming := st.RequestID != "" && st.Phase != "" && st.Phase != PhaseEnrolled
	if resuming && st.VaultURL != base {
		return localf("a request for another vault is in progress on this host; finish it with `tailvault enroll --resume %s` or discard it with `tailvault enroll --leave --yes`", st.RequestID)
	}

	ks, err := e.OpenKeyStore(firstNonEmpty(cfg.Keystore))
	if err != nil {
		return err
	}
	layout, err := e.layout()
	if err != nil {
		return err
	}
	if err := layout.Prepare(); err != nil {
		return localf("%v", err)
	}
	key, err := ks.Load()
	newKey := false
	switch {
	case errors.Is(err, errNoKey):
		if key, err = GenerateKey(); err != nil {
			return localf("generate key: %v", err)
		}
		if err := ks.Save(key); err != nil {
			return err
		}
		newKey = true
	case err != nil:
		return err
	}
	pub := key.Public().(ed25519.PublicKey)
	fp := contract.KeyFingerprint(pub)
	if newKey || !resuming {
		keyWhere := "in the keychain"
		if ks.Name() == "file" {
			dir, _ := e.ConfigDir()
			keyWhere = "at " + filepath.Join(dir, keyFile) + " (0600)"
		}
		fmt.Fprintf(out, "✓ key ready %s\n  fingerprint  %s\n", keyWhere, fp)
	}
	host, _ := os.Hostname()
	name := sanitizeName(firstNonEmpty(o.name, st.Name, host))

	if !resuming {
		access, err := accessOf(o)
		if err != nil {
			return err
		}
		st, err = fileRequest(he, base, name, host, o.reason, access, key, fp, layout, ks.Name(), cfg)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "✓ request %s filed, expires %s\n\n", st.RequestID, e.fmtTime(st.ExpiresAt))
		fmt.Fprintf(out, "  Ask the operator to approve request %s in the Tailvault console; do not ask them to edit YAML.\n", st.RequestID)
		fmt.Fprintf(out, "  It shows this host, %q, and fingerprint %s.\n\n", describeAccess(access), fp)
		if o.noWait {
			return e.finishPending(st, base, "pending", false)
		}
	} else {
		fmt.Fprintf(out, "… resuming request %s (no new request is filed)\n", st.RequestID)
	}

	// Wait for the operator, then finish the join and bind.
	cl := he.NewPublicClient(base)
	enr, err := waitApproved(he, cl, base, key, &st, o, out)
	if err != nil {
		return err
	}
	if enr == nil { // --no-wait on resume, still pending
		return enrollProblem(contract.NewProblem(contract.CodeEnrollmentPending, ""), contract.EnrollSitPending, st.RequestID, base, st.ExpiresAt)
	}
	fmt.Fprintf(out, "✓ approved\n")
	if st.Phase == PhaseFiled || st.Phase == "" {
		st.Phase = PhaseApproved
	}
	st.AgentID = firstNonEmpty(enr.AgentID, st.AgentID)
	if err := e.saveAgentState(st); err != nil {
		return err
	}
	return completeEnrollment(e, he, cl, base, key, enr, st, layout, ks.Name(), out)
}

func (e *Env) layout() (hostnode.Layout, error) {
	sd, err := e.StateDir()
	if err != nil {
		return hostnode.Layout{}, err
	}
	return hostnode.Layout{Root: sd}, nil
}

func enrollVars(st AgentState, base string) contract.EnrollVars {
	v := contract.EnrollVars{ID: st.RequestID, VaultURL: base}
	v.Expires, _ = time.Parse(time.RFC3339, st.ExpiresAt)
	return v
}

func (e *Env) finishPending(st AgentState, base, status string, reused bool) error {
	pm := contract.EnrollProblem(contract.CodeEnrollmentPending, contract.EnrollSitPending, enrollVars(st, base))
	msg := pm.Detail
	res := EnrollOneResult{RequestID: st.RequestID, Status: status, Fingerprint: st.Fingerprint, URL: base,
		ExpiresAt: st.ExpiresAt, Next: msg, Reused: reused}
	if e.JSON {
		return e.printJSON(res)
	}
	fmt.Fprintf(e.Stdout, "pending: %s\n", msg)
	return nil
}

// fileRequest creates the age identity, signs and posts the single request,
// and persists the request id before anything else can fail.
func fileRequest(he *Env, base, name, host, reason string, access contract.EnrollmentAccess,
	key ed25519.PrivateKey, fp string, layout hostnode.Layout, keystore string, cfg Config) (AgentState, error) {

	// Crash window: if an earlier run died after the server accepted the POST but before the request id
	// was saved, the server's idempotent create answers with the OLD recipient. So an existing pending
	// identity is reused, never regenerated; a new one is made only when there is none.
	pending := filepath.Join(layout.EnrollDir(), "pending.join.key")
	var ident *age.X25519Identity
	if b, rerr := hostnode.ReadPrivateFile(pending); rerr == nil {
		if id, perr := age.ParseX25519Identity(strings.TrimSpace(string(b))); perr == nil {
			ident = id
		}
	}
	if ident == nil {
		//lint:ignore SA1019 ADR §3.2 fixes the join recipient as a throw-away age X25519 key; the sealed key is single-use and dead after 15 minutes, so post-quantum hybrids add nothing here and would not parse on the server.
		id, err := age.GenerateX25519Identity()
		if err != nil {
			return AgentState{}, localf("generate join identity: %v", err)
		}
		ident = id
		_ = os.Remove(pending) // unreadable or corrupt leftover
		if err := hostnode.CreatePrivateFile(pending, []byte(ident.String()+"\n")); err != nil {
			return AgentState{}, localf("%v", err)
		}
	}
	req := contract.EnrollmentRequest{
		Name: name, Host: trimTo(host, 128), Reason: trimTo(reason, 280), Access: access,
		PublicKey: []byte(key.Public().(ed25519.PublicKey)),
		Join:      &contract.EnrollJoin{Recipient: ident.Recipient().String()},
		TS:        he.now().Unix(),
	}
	req.Signature = ed25519.Sign(key, contract.EnrollRequestSigningString(authorityOf(base), req))
	var enr contract.Enrollment
	err := he.NewPublicClient(base).json(he.ctx(), request{method: http.MethodPost, target: "/v1/enrollments",
		body: jsonBody(req), header: jsonHeader, mode: authNone}, &enr)
	if err != nil {
		// Keep pending.join.key: the POST may have been accepted, and a re-run must reuse this identity.
		err = he.reachable(err, base)
		sit := contract.EnrollSitAny
		if revokedKeyRefusal(err) {
			sit = contract.EnrollSitRevoked
		}
		return AgentState{}, enrollProblem(err, sit, "", base, "")
	}
	if enr.ID == "" || !validID(enr.ID) {
		_ = os.Remove(pending)
		return AgentState{}, enrollProblem(contract.NewProblem(contract.CodeInternal, ""), contract.EnrollSitAny, "", base, "")
	}
	if err := os.Rename(pending, layout.JoinKeyFile(enr.ID)); err != nil {
		return AgentState{}, localf("keep join identity: %v", err)
	}
	st := AgentState{VaultURL: base, RequestID: enr.ID, Name: name, Phase: PhaseFiled,
		Fingerprint: firstNonEmpty(enr.Fingerprint, fp), ExpiresAt: enr.ExpiresAt.UTC().Format(time.RFC3339), AgentID: enr.AgentID}
	if err := he.saveAgentState(st); err != nil {
		return st, err
	}
	// Keep the existing commands pointed at this vault.
	cfg.URL, cfg.Name, cfg.KeyFP, cfg.Keystore = base, name, st.Fingerprint, keystore
	if err := he.SaveConfig(cfg); err != nil {
		return st, err
	}
	return st, nil
}

func trimTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// validID keeps ids out of paths unless they are plain tokens.
func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// reachable rewrites a transport failure into the one next step for an agent.
func (e *Env) reachable(err error, base string) error {
	var xe *ExitError
	if errors.As(err, &xe) && xe.Unreachable {
		return localf("this host cannot reach the vault at %s. Tell the operator in one sentence and stop. Do not change network or tailnet settings.", base)
	}
	return err
}

// proofHeader builds Tailvault-Enroll-Proof for one call.
func (e *Env) proofHeader(key ed25519.PrivateKey, base, id, method, path string) http.Header {
	ts := e.now().Unix()
	sig := ed25519.Sign(key, contract.EnrollProofSigningString(authorityOf(base), id, method, path, ts))
	return http.Header{contract.HeaderEnrollProof: {fmt.Sprintf("v1 ts=%d,sig=%s", ts, base64.StdEncoding.EncodeToString(sig))}}
}

func (e *Env) pollOnce(cl *Client, base string, key ed25519.PrivateKey, id string) (contract.Enrollment, error) {
	path := "/v1/enrollments/" + url.PathEscape(id)
	var enr contract.Enrollment
	err := cl.json(e.ctx(), request{method: http.MethodGet, target: path, header: e.proofHeader(key, base, id, http.MethodGet, path), mode: authNone}, &enr)
	return enr, err
}

// waitApproved polls until approved. It returns (nil, nil) when noWait is set
// and the request is still pending.
func waitApproved(e *Env, cl *Client, base string, key ed25519.PrivateKey, st *AgentState, o enrollOpts, out io.Writer) (*contract.Enrollment, error) {
	ctx := e.ctx()
	if o.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, o.timeout)
		defer cancel()
	}
	announced := false
	failures := 0
	for {
		enr, err := e.pollOnce(cl, base, key, st.RequestID)
		if err != nil {
			var xe *ExitError
			if errors.As(err, &xe) && xe.Unreachable && failures < 5 && ctx.Err() == nil {
				failures++
				e.sleep(ctx, 3*time.Second)
				continue
			}
			if p := (*contract.Problem)(nil); errors.As(err, &p) && p.Code == contract.CodeNotFound {
				st.Phase = ""
				_ = e.saveAgentState(*st)
			}
			return nil, enrollProblem(e.reachable(err, base), contract.EnrollSitAny, st.RequestID, base, st.ExpiresAt)
		}
		failures = 0
		switch enr.Status {
		case contract.EnrollApproved:
			return &enr, nil
		case contract.EnrollRejected:
			st.Phase = ""
			_ = e.saveAgentState(*st)
			cleanupJoinKey(e, st.RequestID)
			return nil, enrollProblem(contract.NewProblem(contract.CodeApprovalDenied, ""), contract.EnrollSitRejected, st.RequestID, base, "")
		case contract.EnrollExpired:
			st.Phase = ""
			_ = e.saveAgentState(*st)
			cleanupJoinKey(e, st.RequestID)
			return nil, enrollProblem(contract.NewProblem(contract.CodeNotEnrolled, ""), contract.EnrollSitExpired, st.RequestID, base, "")
		case contract.EnrollPending:
		default:
			return nil, enrollProblem(contract.NewProblem(contract.CodeInternal, ""), contract.EnrollSitAny, st.RequestID, base, "")
		}
		if o.noWait {
			return nil, nil
		}
		if !announced {
			fmt.Fprintf(out, "… waiting for approval (Ctrl-C is safe; resume with: tailvault enroll --resume %s)\n", st.RequestID)
			announced = true
		}
		d := time.Duration(enr.PollAfterS) * time.Second
		if d < time.Second {
			d = 3 * time.Second
		}
		if d > 15*time.Second {
			d = 15 * time.Second
		}
		e.sleep(ctx, d)
		if ctx.Err() != nil {
			return nil, localf("stopped waiting. Resume with: tailvault enroll --resume %s", st.RequestID)
		}
	}
}

func cleanupJoinKey(e *Env, id string) {
	if l, err := e.layout(); err == nil && validID(id) {
		_ = os.Remove(l.JoinKeyFile(id))
	}
}

// completeEnrollment runs after approval: join (path B), persist, bind.
func completeEnrollment(e, he *Env, cl *Client, base string, key ed25519.PrivateKey, enr *contract.Enrollment,
	st AgentState, layout hostnode.Layout, keystore string, out io.Writer) error {

	ctx := e.ctx()
	st.Transport = TransportHost
	var node *hostnode.Node
	tags := []string{}
	if enr.JoinRequired && st.Phase != PhaseJoined {
		var err error
		if node, err = e.joinPrivateNode(he, cl, base, key, &st, layout, out); err != nil {
			return err
		}
		tags = []string{node.Tag}
	} else if st.Phase == PhaseJoined {
		st.Transport = TransportPrivate
	}
	if st.Transport == TransportPrivate && node == nil {
		var err error
		if node, err = e.newNode(st.Name, st.Tag); err != nil {
			return err
		}
		tags = []string{node.Tag}
	}
	if st.Transport == TransportHost {
		fmt.Fprintf(out, "✓ this host's node is already a tagged agent node; no private tailscaled is needed\n")
	}

	// First signed session from the (now tagged) node is the bind (ADR §3.6).
	e.priv = nil
	w, err := e.bind(ctx, base)
	if err != nil {
		return enrollProblem(err, contract.EnrollSitAny, st.RequestID, base, st.ExpiresAt)
	}
	st.Phase, st.AgentID = PhaseEnrolled, firstNonEmpty(w.Agent, st.AgentID)
	if err := e.saveAgentState(st); err != nil {
		return err
	}
	// Enrolled: the join identity has nothing left to open. Path A (host already
	// tagged) never reaches joinPrivateNode, which is the other place it is removed.
	cleanupJoinKey(e, st.RequestID)
	cfg, _ := e.LoadConfig()
	cfg.URL, cfg.AgentID, cfg.Profile, cfg.Keystore = base, st.AgentID, w.Profile, keystore
	if err := e.SaveConfig(cfg); err != nil {
		return err
	}
	fmt.Fprintf(out, "✓ bound agent %s to profile %s\n", st.AgentID, w.Profile)
	res := EnrollOneResult{RequestID: st.RequestID, Status: "enrolled", Fingerprint: st.Fingerprint, URL: base,
		Transport: st.Transport, AgentID: st.AgentID, Profile: w.Profile, Tags: tags, Next: "run `tailvault whoami`"}
	if node != nil {
		res.Node = node.Hostname
	}
	if e.JSON {
		return e.printJSON(res)
	}
	fmt.Fprintf(e.Stdout, "enrolled. try: tailvault whoami\n")
	return nil
}

// bind makes the first authenticated call (whoami), which creates the session
// and binds the agent to the node. Transient failures right after a join (DNS
// and routes not up yet) are retried briefly.
func (e *Env) bind(ctx context.Context, base string) (contract.WhoAmI, error) {
	var last error
	for i := 0; i < 8; i++ {
		c, err := e.NewAgentClient(base)
		if err != nil {
			return contract.WhoAmI{}, err
		}
		var w contract.WhoAmI
		err = c.json(ctx, request{method: http.MethodGet, target: "/v1/whoami", mode: authAgent}, &w)
		if err == nil {
			return w, nil
		}
		last = err
		var xe *ExitError
		if !errors.As(err, &xe) || !xe.Unreachable {
			return w, err
		}
		e.sleep(ctx, 2*time.Second)
		if ctx.Err() != nil {
			break
		}
	}
	return contract.WhoAmI{}, e.reachable(last, base)
}

// joinPrivateNode claims the sealed join key (once), opens it in memory,
// and joins the private node. The key never touches argv, env, a file or output.
func (e *Env) joinPrivateNode(he *Env, cl *Client, base string, key ed25519.PrivateKey, st *AgentState,
	layout hostnode.Layout, out io.Writer) (*hostnode.Node, error) {

	idFile := layout.JoinKeyFile(st.RequestID)
	idBytes, err := hostnode.ReadPrivateFile(idFile)
	if err != nil {
		return nil, localf("the join identity for request %s is missing; run `tailvault enroll --leave --yes` and then `tailvault enroll %s` again", st.RequestID, base)
	}
	node, err := e.newNode(st.Name, st.Tag)
	if err != nil {
		return nil, err
	}
	if node.Binary == "" {
		return nil, localf("%v", hostnode.ErrNoTailscaled)
	}
	path := "/v1/enrollments/" + url.PathEscape(st.RequestID) + "/join"
	var join contract.EnrollmentJoin
	err = cl.json(he.ctx(), request{method: http.MethodPost, target: path,
		header: he.proofHeader(key, base, st.RequestID, http.MethodPost, path), mode: authNone}, &join)
	if err != nil {
		return nil, enrollProblem(he.reachable(err, base), contract.EnrollSitAny, st.RequestID, base, st.ExpiresAt)
	}
	authKey, err := openSealedKey(string(idBytes), join.SealedKey)
	_ = os.Remove(idFile) // the identity is useless once the key is claimed
	if err != nil {
		return nil, localf("could not open the sealed join key; run `tailvault enroll --leave --yes` and then `tailvault enroll %s` again", base)
	}
	if len(join.Tags) == 1 && strings.HasPrefix(join.Tags[0], "tag:") {
		node.Tag = join.Tags[0]
	}
	st.Tag = node.Tag
	fmt.Fprintf(out, "✓ starting private tailscaled (%s, shields up, no local listeners); system tailscaled untouched\n", layout.TSDir())
	if err := node.Join(e.ctx(), authKey); err != nil {
		authKey = ""
		return nil, localf("private node: %v", err)
	}
	authKey = ""
	fmt.Fprintf(out, "✓ joined tailnet as %s (%s)\n", node.Hostname, node.Tag)
	st.Transport, st.Phase = TransportPrivate, PhaseJoined
	if err := e.saveAgentState(*st); err != nil {
		return nil, err
	}
	return node, nil
}

func openSealedKey(identity, sealed string) (string, error) {
	id, err := age.ParseX25519Identity(strings.TrimSpace(identity))
	if err != nil {
		return "", errors.New("bad identity")
	}
	r, err := age.Decrypt(armor.NewReader(strings.NewReader(sealed)), id)
	if err != nil {
		return "", errors.New("cannot decrypt")
	}
	b, err := io.ReadAll(io.LimitReader(r, 4096))
	if err != nil {
		return "", errors.New("cannot read")
	}
	return strings.TrimSpace(string(b)), nil
}

// enrollAlready handles a re-run on an enrolled host: nothing new is created.
func enrollAlready(e *Env, st AgentState, o enrollOpts) error {
	if st.Transport == TransportPrivate {
		n, err := e.newNode(st.Name, st.Tag)
		if err != nil {
			return err
		}
		if _, err := n.Ensure(e.ctx()); err != nil {
			return localf("private node: %v", err)
		}
	}
	if o.installService {
		if err := enrollInstallService(e, o); err != nil {
			return err
		}
	}
	res := EnrollOneResult{Status: "enrolled", URL: st.VaultURL, Transport: st.Transport, AgentID: st.AgentID,
		Fingerprint: st.Fingerprint, Reused: true, Next: "run `tailvault whoami`"}
	if e.JSON {
		return e.printJSON(res)
	}
	fmt.Fprintf(e.Stdout, "already enrolled as %s (%s transport); no new request or node was created. try: tailvault whoami\n", st.AgentID, st.Transport)
	return nil
}

// cliEnrollMessages are the CLI's agent-readable messages for failures the
// server's fixed set (contract.EnrollProblem) does not cover. Same discipline:
// one next step, no YAML/ACL/auth-key advice except as something not to do.
var cliEnrollMessages = map[contract.ErrorCode]string{
	contract.CodeNotFound:       "The vault does not know request <id> from this node. Run `tailvault enroll <vault-url>` to file a new request. Do not ask the operator for anything else.",
	contract.CodeConflict:       "The vault refused this request because it clashes with an existing or earlier request. Run `tailvault enroll --resume <id>` if you have a request id, otherwise tell the operator in one sentence and stop. Do not retry in a loop.",
	contract.CodeRateLimited:    "Too many enrollment requests. Wait the time given by the vault, then run `tailvault enroll <vault-url>` once more. Do not retry sooner.",
	contract.CodeInvalidRequest: "The vault rejected the request fields. Check `tailvault enroll --help`, fix the flags (name, reason, template or profile) and run `tailvault enroll <vault-url>` again. Do not write policy YAML.",
	contract.CodeBadSignature:   "The vault could not verify this host's key or clock. Check that the system clock is correct, then run `tailvault enroll <vault-url>` again. Do not create another key by hand.",
	contract.CodeUpstreamError:  "The vault could not reach Tailscale to create this host's agent node. Run `tailvault enroll --resume <id>` in a minute. Do not mint auth keys or run `tailscale up` yourself.",
	contract.CodeSealed:         "The vault is sealed. Tell the operator in one sentence, then run `tailvault enroll --resume <id>` after they unseal it. Do not retry in a loop.",
	contract.CodeInternal:       "The vault hit an internal error. Run `tailvault enroll --resume <id>` once; if it fails again, tell the operator in one sentence and stop.",
	contract.CodeStepUpRequired: "This action needs the operator at the Tailvault console. Tell the operator in one sentence and stop.",
}

// EnrollFallbackMessages returns a copy of the CLI's own agent-readable enrollment messages (codes
// the server's fixed set does not cover). The docs test checks docs/guide/agent-enrollment.md against it.
func EnrollFallbackMessages() map[contract.ErrorCode]string {
	out := make(map[contract.ErrorCode]string, len(cliEnrollMessages))
	for k, v := range cliEnrollMessages {
		out[k] = v
	}
	return out
}

// enrollProblem attaches the fixed agent-readable message for the situation:
// the server's (contract.EnrollProblem) where it has one, else the CLI's.
// expires is RFC 3339 or "". Anything that is not a Tailvault problem is
// returned unchanged.
func enrollProblem(err error, situation contract.EnrollSituation, id, vaultURL, expires string) error {
	var p *contract.Problem
	if !errors.As(err, &p) {
		return err
	}
	var q *contract.Problem
	if contract.HasEnrollMessage(p.Code, situation) {
		v := contract.EnrollVars{ID: id, VaultURL: vaultURL}
		v.Expires, _ = time.Parse(time.RFC3339, expires)
		q = contract.EnrollProblem(p.Code, situation, v)
	} else if m, ok := cliEnrollMessages[p.Code]; ok {
		if id == "" {
			id = "<id>"
		}
		m = strings.NewReplacer("<id>", id, "<vault-url>", vaultURL).Replace(m)
		q = contract.NewProblem(p.Code, m)
		q.NextAction = &contract.NextAction{Kind: nextKind(p.Code), Message: m}
	} else {
		return err
	}
	switch p.Code {
	case contract.CodeEnrollmentPending:
		q.NextAction.Command = contract.BinaryName + " enroll --resume " + id
	case contract.CodeNotEnrolled, contract.CodeNotAgentNode, contract.CodeNotFound:
		if vaultURL != "" {
			q.NextAction.Command = contract.BinaryName + " enroll " + vaultURL
		}
	}
	return q
}

// revokedKeyRefusal reports whether err is the server's not_granted for a key
// that belonged to a revoked agent (its fixed message carries the --leave
// command). The CLI then prints that message with its own vault URL, rather
// than the generic not_granted text.
func revokedKeyRefusal(err error) bool {
	var p *contract.Problem
	return errors.As(err, &p) && p.Code == contract.CodeNotGranted && p.NextAction != nil &&
		p.NextAction.Command == contract.EnrollProblem(contract.CodeNotGranted, contract.EnrollSitRevoked, contract.EnrollVars{}).NextAction.Command
}

func nextKind(c contract.ErrorCode) string {
	switch c {
	case contract.CodeNotAgentNode, contract.CodeNotEnrolled, contract.CodeNotFound:
		return "enroll"
	case contract.CodeEnrollmentPending:
		return "poll_approval"
	case contract.CodeProfileUnknown, contract.CodeInvalidRequest, contract.CodeRateLimited,
		contract.CodeUpstreamError, contract.CodeBadSignature, contract.CodeInternal, contract.CodeConflict:
		return "retry"
	}
	return "stop"
}

// enrollLeave logs the private node out on its own socket, stops its daemon
// and removes the local enrollment files. It never touches the vault (revoking
// the agent is an operator action) and never the system tailscaled.
func enrollLeave(e *Env, o enrollOpts) error {
	st, err := e.LoadAgentState()
	if err != nil {
		return err
	}
	layout, err := e.layout()
	if err != nil {
		return err
	}
	if !o.yes {
		return usagef("`tailvault enroll --leave` deletes this host's private node and enrollment files (%s); re-run with --yes to confirm. The vault is not changed: an operator revokes the agent in the console.", layout.Root)
	}
	loggedOut := false
	if st.Transport == TransportPrivate {
		n, err := e.newNode(st.Name, st.Tag)
		if err != nil {
			return err
		}
		if loggedOut, err = n.Leave(e.ctx()); err != nil {
			return localf("leave: %v", err)
		}
	}
	if entries, err := os.ReadDir(layout.EnrollDir()); err == nil {
		for _, en := range entries {
			if strings.HasSuffix(en.Name(), ".join.key") {
				_ = os.Remove(filepath.Join(layout.EnrollDir(), en.Name()))
			}
		}
	}
	// Resolve the keystore from the saved config before config.json is deleted.
	var ks KeyStore
	if cfg, err := e.LoadConfig(); err == nil {
		ks, _ = e.OpenKeyStore(cfg.Keystore)
	}
	var keyErr error
	if ks != nil {
		keyErr = ks.Delete()
	}
	if dir, err := e.ConfigDir(); err == nil {
		for _, f := range []string{agentStateFile, configFile, sessionFile} {
			_ = os.Remove(filepath.Join(dir, f))
		}
		_ = os.Remove(filepath.Join(dir, keyFile)) // a stray file key from an earlier keystore
	}
	msg := "left. The private node's local state and this host's enrollment key were removed; the system tailscaled was not touched. The vault was not changed: ask the operator to revoke agent " +
		firstNonEmpty(st.AgentID, "this agent") + " in the Tailvault console and to delete the old device in the Tailscale console."
	if keyErr != nil {
		msg += " The enrollment key could NOT be removed (" + keyErr.Error() + "); delete it by hand before enrolling again, or the same revoked key is reused."
	}
	if st.Transport == TransportPrivate && !loggedOut {
		msg += " The node could not be logged out at the control plane (it was not running); the operator should delete it in the Tailscale console."
	}
	if e.JSON {
		return e.printJSON(EnrollOneResult{Status: "left", Next: msg})
	}
	fmt.Fprintln(e.Stdout, msg)
	return nil
}

// enrollInstallService writes a systemd *user* unit that starts the private
// daemon at login with the same flags. It runs nothing and needs no root.
func enrollInstallService(e *Env, o enrollOpts) error {
	st, err := e.LoadAgentState()
	if err != nil {
		return err
	}
	if st.Transport != TransportPrivate {
		return localf("--install-service applies only to hosts with a private node; this host uses the host network (or is not enrolled yet)")
	}
	n, err := e.newNode(st.Name, st.Tag)
	if err != nil {
		return err
	}
	if n.Binary == "" {
		return localf("%v", hostnode.ErrNoTailscaled)
	}
	spec := n.DaemonSpec()
	h, err := os.UserHomeDir()
	if err != nil {
		return localf("cannot find a home directory")
	}
	dir := firstNonEmpty(e.getenv("XDG_CONFIG_HOME"), filepath.Join(h, ".config"))
	unitDir := filepath.Join(dir, "systemd", "user")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		return localf("create %s: %v", unitDir, err)
	}
	args := make([]string, 0, len(spec.Args)+1)
	args = append(args, systemdQuote(spec.Binary))
	for _, a := range spec.Args {
		args = append(args, systemdQuote(a))
	}
	unit := "[Unit]\nDescription=Tailvault private userspace tailscaled (shields up, no local listeners)\nAfter=network-online.target\n\n" +
		"[Service]\nExecStart=" + strings.Join(args, " ") + "\nRestart=on-failure\nUMask=0077\n\n[Install]\nWantedBy=default.target\n"
	p := filepath.Join(unitDir, "tailvault-tsd.service")
	if err := writeFile0600(p, []byte(unit)); err != nil {
		return err
	}
	fmt.Fprintf(e.progress(), "✓ wrote %s\n  start at login with: systemctl --user enable --now tailvault-tsd.service\n", p)
	return nil
}

func systemdQuote(s string) string {
	if strings.ContainsAny(s, " \t\"'\\") {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
	}
	return s
}

// enrollFlagSet declares every flag of `tailvault enroll` (legacy and new).
func enrollFlagSet() (*flag.FlagSet, *enrollOpts, *enrollLegacy) {
	fs := flag.NewFlagSet("tailvault enroll", flag.ContinueOnError)
	o, l := &enrollOpts{}, &enrollLegacy{}
	fs.StringVar(&o.profile, "profile", "", "access: an existing profile by name (with a vault URL: request it; without: legacy enroll, granted to this node by the tailnet policy)")
	fs.StringVar(&o.name, "name", "", "display name for this agent (default: hostname)")
	fs.StringVar(&l.url, "url", "", "vault base URL (or "+contract.EnvURL+"); the one-request flow takes it as the argument instead")
	fs.StringVar(&l.keystore, "keystore", "", "where to keep the key: file (default) or keychain")
	fs.BoolVar(&l.newKey, "new-key", false, "replace any existing key with a freshly generated one (legacy flow)")
	fs.StringVar(&o.tmpl, "template", "", "access: a built-in template: builder-namespace-only, hermes-like or ci")
	fs.StringVar(&o.sameAs, "same-as", "", "access: the same access as an existing profile (operator's choice of attach or copy happens at approval)")
	fs.StringVar(&o.services, "services", "", "with --template: comma-separated service names the template should cover")
	fs.StringVar(&o.leases, "lease", "", "with --template ci: comma-separated lease names the CI agent may request")
	fs.StringVar(&o.namespace, "namespace", "", "with --template: secret namespace for the template (default agents/<name>)")
	fs.StringVar(&o.reason, "reason", "", "why this host needs access; shown to the operator and visible in process listings, so never put a secret here")
	fs.BoolVar(&o.noWait, "no-wait", false, "file the request and return; resume with --resume <id>")
	fs.StringVar(&o.resume, "resume", "", "resume waiting for request `id` (finishes the join and bind after approval)")
	fs.DurationVar(&o.timeout, "timeout", 0, "stop waiting for approval after this long (default: until the request expires)")
	fs.BoolVar(&o.leave, "leave", false, "log the private node out, stop its daemon and delete the local enrollment files (needs --yes; the vault is not changed)")
	fs.BoolVar(&o.yes, "yes", false, "confirm --leave")
	fs.BoolVar(&o.installService, "install-service", false, "write a systemd user unit that starts the private node at login (no root; runs nothing)")
	return fs, o, l
}

type enrollLegacy struct {
	url, keystore string
	newKey        bool
}

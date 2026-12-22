// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build headscale

// Headscale compatibility harness. It needs a real Headscale binary, so it is
// behind the "headscale" build tag and skipped unless TAILVAULT_TEST_HEADSCALE_BIN
// names that binary. Run it with `make headscale-test` (see test/headscale/run.sh
// and docs/headscale.md). Sidecar-mode checks also need TAILVAULT_TEST_TAILSCALED.
//
// Everything is local and throwaway: Headscale listens on 127.0.0.1 with an
// embedded DERP and no public DERP map, its state lives in a temp dir, and the
// auth keys are minted at run time and never printed.
package tailnet

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/identity"
	"github.com/ffl-labs/tailvault/internal/tailnetpolicy"
)

const hsAdmin = "tvadmin" // throwaway Headscale user that owns the tags

type hsServer struct {
	t      *testing.T
	bin    string
	cfg    string
	url    string
	Ver    string
	cancel context.CancelFunc
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// startHeadscale runs a throwaway Headscale in a temp dir and waits for it to be healthy.
func startHeadscale(t *testing.T) *hsServer {
	t.Helper()
	bin := os.Getenv("TAILVAULT_TEST_HEADSCALE_BIN")
	if bin == "" {
		t.Skip("TAILVAULT_TEST_HEADSCALE_BIN not set; run `make headscale-test` (test/headscale/run.sh)")
	}
	// Unix socket paths are limited to ~100 bytes, so use a short root.
	dir, err := os.MkdirTemp("/tmp", "tvhs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	port, grpc, stun, metrics := freePort(t), freePort(t), freePort(t), freePort(t)
	h := &hsServer{t: t, bin: bin, cfg: filepath.Join(dir, "config.yaml"), url: fmt.Sprintf("http://127.0.0.1:%d", port)}
	cfg := fmt.Sprintf(`---
server_url: %[2]s
listen_addr: 127.0.0.1:%[3]d
metrics_listen_addr: 127.0.0.1:%[4]d
grpc_listen_addr: 127.0.0.1:%[5]d
grpc_allow_insecure: true
noise:
  private_key_path: %[1]s/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
derp:
  server:
    enabled: true
    region_id: 999
    region_code: local
    region_name: Local Embedded DERP
    verify_clients: false
    stun_listen_addr: 127.0.0.1:%[6]d
    private_key_path: %[1]s/derp_server_private.key
    automatically_add_embedded_derp_region: true
    ipv4: 127.0.0.1
  urls: []
  paths: []
  auto_update_enabled: false
disable_check_updates: true
database:
  type: sqlite
  sqlite:
    path: %[1]s/db.sqlite
policy:
  mode: database
dns:
  magic_dns: true
  base_domain: example-tailnet.test
  override_local_dns: false
  nameservers:
    global: []
unix_socket: %[1]s/hs.sock
unix_socket_permission: "0700"
log:
  level: warn
logtail:
  enabled: false
`, dir, h.url, port, metrics, grpc, stun)
	if err := os.WriteFile(h.cfg, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	cmd := exec.CommandContext(ctx, bin, "-c", h.cfg, "serve")
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("headscale log:\n%s", logs.String())
		}
	})
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := h.cli("health"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("headscale did not become healthy:\n%s", logs.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Fatal(err)
	}
	h.Ver = strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	return h
}

func (h *hsServer) cli(args ...string) ([]byte, error) {
	cmd := exec.Command(h.bin, append([]string{"-c", h.cfg, "-o", "json"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("headscale %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func (h *hsServer) mustCLI(args ...string) []byte {
	h.t.Helper()
	out, err := h.cli(args...)
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

func (h *hsServer) createUser(name string) uint64 {
	h.t.Helper()
	var u struct {
		ID uint64 `json:"id"`
	}
	if err := json.Unmarshal(h.mustCLI("users", "create", name), &u); err != nil || u.ID == 0 {
		h.t.Fatalf("create user: %v %+v", err, u)
	}
	return u.ID
}

// preauthKey mints a reusable, short-lived key. The value is returned for
// immediate use and is never logged.
func (h *hsServer) preauthKey(user uint64, tags ...string) string {
	h.t.Helper()
	args := []string{"preauthkeys", "create", "--reusable", "-e", "10m", "-u", fmt.Sprint(user)}
	if len(tags) > 0 {
		args = append(args, "--tags", strings.Join(tags, ","))
	}
	var k struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(h.mustCLI(args...), &k); err != nil || k.Key == "" {
		h.t.Fatalf("preauth key: %v", err)
	}
	return k.Key
}

func (h *hsServer) setPolicy(policy string) error {
	f := filepath.Join(filepath.Dir(h.cfg), "policy.hujson")
	if err := os.WriteFile(f, []byte(policy), 0o600); err != nil {
		h.t.Fatal(err)
	}
	_, err := h.cli("policy", "set", "-f", f)
	return err
}

// matrix records a verdict in a stable, greppable form for docs/headscale.md.
func (h *hsServer) matrix(item, verdict, note string) {
	h.t.Logf("MATRIX %s | %s | %s | %s", h.Ver, item, verdict, note)
}

// patchGenerated adapts the generator's placeholder member to the throwaway user.
func patchGenerated(s string) string {
	return strings.ReplaceAll(s, `"admin@example.com"`, `"`+hsAdmin+`@"`)
}

func genHeadscalePolicy(t *testing.T, extra ...string) string {
	t.Helper()
	p := tailnetpolicy.Params{Headscale: true, ClientTags: append([]string{"tag:agent-example"}, extra...)}
	out, err := tailnetpolicy.Generate(p)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func peerAddr(t *testing.T, ctx context.Context, s *tsnet.Server) netip.Addr {
	t.Helper()
	lc, err := s.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil || len(st.TailscaleIPs) == 0 {
		t.Fatalf("status: %v", err)
	}
	return st.TailscaleIPs[0]
}

func tsnetNode(t *testing.T, ctx context.Context, h *hsServer, dir, host, key string, tags ...string) *tsnet.Server {
	t.Helper()
	p := &tsnet.Server{
		Dir: filepath.Join(dir, host), Hostname: host, ControlURL: h.url, AuthKey: key,
		AdvertiseTags: tags, Ephemeral: true, Logf: logger.Discard, UserLogf: logger.Discard,
	}
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	if _, err := p.Up(ctx); err != nil {
		t.Fatalf("%s up: %v", host, err)
	}
	return p
}

func serveBanner(t *testing.T, ln net.Listener, banner string) {
	t.Helper()
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, banner) }))
	}()
	t.Cleanup(func() { ln.Close() })
}

func tryGet(ctx context.Context, n *tsnet.Server, addr string, d time.Duration) (string, error) {
	c, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	hc := &http.Client{Transport: &http.Transport{DialContext: n.Dial}, Timeout: d}
	req, _ := http.NewRequestWithContext(c, "GET", "http://"+addr+"/", nil)
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b), nil
}

// TestHeadscale drives the vault's tailnet code (tsnet mode through tailnet.Start,
// the identity resolver, and the generated policy) against a real Headscale.
func TestHeadscale(t *testing.T) {
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	h := startHeadscale(t)
	t.Logf("headscale %s", h.Ver)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	dir := t.TempDir()

	admin := h.createUser(hsAdmin)

	// 1. The generator's Headscale output must be accepted by Headscale.
	raw := genHeadscalePolicy(t)
	rawErr := h.setPolicy(raw)
	if rawErr != nil {
		t.Logf("raw generator output (placeholder admin@example.com) rejected: %v", rawErr)
	}
	pol := patchGenerated(raw)
	if err := h.setPolicy(pol); err != nil {
		h.matrix("generator output accepted (policy set)", "FAIL", err.Error())
		t.Fatalf("generated Headscale policy rejected: %v", err)
	}
	h.matrix("generator output accepted (policy set)", "PASS", "raw placeholder member accepted="+fmt.Sprint(rawErr == nil))

	// 2. Vault node through tailnet.Start in tsnet mode, with the tag requested
	// via TAILVAULT_TS_TAGS (AdvertiseTags) and an untagged key owned by the tag owner.
	vault, err := Start(ctx, Config{
		Mode: ModeTSNet, StateDir: filepath.Join(dir, "vault"), ControlURL: h.url, Hostname: "tailvault",
		AuthKey: h.preauthKey(admin, contract.DefaultTagServer), DataDir: dir, Ephemeral: true,
	})
	if err != nil {
		t.Fatalf("vault Start (tsnet, control url %s): %v", h.url, err)
	}
	defer vault.Close()
	vaultIP := mustSelfIP(t, ctx, vault)

	ln, err := vault.Listen("tcp", ":8443")
	if err != nil {
		t.Fatal(err)
	}
	serveBanner(t, ln, "vault-8443")
	ln2, err := vault.Listen("tcp", ":9999")
	if err != nil {
		t.Fatal(err)
	}
	serveBanner(t, ln2, "vault-9999")

	// 3. Agent node (tag from the pre-auth key), a second agent with a tag the
	// policy does not mention, and an operator node (user-owned, untagged).
	agent := tsnetNode(t, ctx, h, dir, "agent1", h.preauthKey(admin, "tag:agent-example"))
	agentIP := peerAddr(t, ctx, agent)
	keyd := tsnetNode(t, ctx, h, dir, "keyd1", h.preauthKey(admin, contract.DefaultTagKeyd))
	keydLn, err := keyd.Listen("tcp", ":8443")
	if err != nil {
		t.Fatal(err)
	}
	serveBanner(t, keydLn, "keyd-8443")
	_ = peerAddr(t, ctx, keyd)
	op := tsnetNode(t, ctx, h, dir, "operator1", h.preauthKey(admin))

	res := identity.New(vault.LC)
	var who contract.Caller
	var resolveErr error
	waitFor(t, 60*time.Second, "vault sees agent", func() bool {
		who, resolveErr = res.Resolve(ctx, netip.AddrPortFrom(agentIP, 40000))
		return resolveErr == nil || contract.AsProblem(resolveErr).Code == contract.CodeNotGranted
	})

	// --- WhoIs identity.
	raw1, err := vault.LC.WhoIs(ctx, netip.AddrPortFrom(agentIP, 40000).String())
	if err != nil {
		h.matrix("WhoIs returns node identity", "FAIL", err.Error())
		t.Fatalf("WhoIs: %v", err)
	}
	if raw1.Node == nil || raw1.Node.Name == "" || raw1.Node.StableID == "" {
		h.matrix("WhoIs returns node identity", "FAIL", "empty node")
		t.Fatalf("WhoIs node = %+v", raw1.Node)
	}
	h.matrix("WhoIs returns node identity", "PASS", fmt.Sprintf("name=%s stableID set, userProfile=%v", raw1.Node.Name, raw1.UserProfile != nil))

	// --- Tags.
	if !slices.Contains(raw1.Node.Tags, "tag:agent-example") {
		h.matrix("tags visible in WhoIs (key-assigned)", "FAIL", fmt.Sprint(raw1.Node.Tags))
		t.Errorf("agent tags = %v", raw1.Node.Tags)
	} else {
		h.matrix("tags visible in WhoIs (key-assigned)", "PASS", fmt.Sprint(raw1.Node.Tags))
	}
	self, err := vault.LC.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if self.Self == nil || self.Self.Tags == nil || !slices.Contains(self.Self.Tags.AsSlice(), contract.DefaultTagServer) {
		h.matrix("tags visible in WhoIs (vault node via tailnet.Start, key-assigned)", "FAIL", fmt.Sprintf("self tags=%v", self.Self))
		t.Errorf("vault self tags = %+v", self.Self)
	} else {
		h.matrix("tags visible in WhoIs (vault node via tailnet.Start, key-assigned)", "PASS", "vault node holds "+contract.DefaultTagServer)
	}
	// The vault's own tags as the agent sees it, via WhoIs from the agent side.
	alc, _ := agent.LocalClient()
	vw, err := alc.WhoIs(ctx, netip.AddrPortFrom(vaultIP, 8443).String())
	if err != nil || !slices.Contains(vw.Node.Tags, contract.DefaultTagServer) {
		t.Errorf("agent's WhoIs of vault = %+v, %v", vw, err)
	}
	// Operator node: user-owned, so WhoIs has a UserProfile and no tags.
	opIP := peerAddr(t, ctx, op)
	var ow contract.Caller
	waitFor(t, 60*time.Second, "vault sees operator", func() bool {
		var err error
		ow, err = res.Resolve(ctx, netip.AddrPortFrom(opIP, 40001))
		return err == nil
	})
	if ow.Login == "" || ow.Tagged() {
		h.matrix("user identity for untagged node", "FAIL", fmt.Sprintf("login=%q tags=%v", ow.Login, ow.Tags))
		t.Errorf("operator caller = %+v", ow)
	} else {
		h.matrix("user identity for untagged node", "PASS", "login="+ow.Login)
		if !strings.EqualFold(ow.Login, hsAdmin) && !strings.HasPrefix(strings.ToLower(ow.Login), strings.ToLower(hsAdmin)+"@") {
			t.Errorf("operator login %q does not name user %q", ow.Login, hsAdmin)
		}
	}

	// --- ACLs on the vault port.
	vaultTarget := func(port int) string { return net.JoinHostPort(vaultIP.String(), fmt.Sprint(port)) }
	var body string
	waitFor(t, 60*time.Second, "agent reaches vault:8443", func() bool {
		body, err = tryGet(ctx, agent, vaultTarget(8443), 5*time.Second)
		return err == nil
	})
	aclOK := body == "vault-8443"
	if _, err := tryGet(ctx, agent, vaultTarget(9999), 5*time.Second); err == nil {
		aclOK = false
		t.Error("agent reached vault:9999, which no rule allows")
	}
	if _, err := tryGet(ctx, keyd, vaultTarget(8443), 5*time.Second); err == nil {
		aclOK = false
		t.Error("node with another tag reached vault:8443")
	}
	if aclOK {
		h.matrix("ACLs restrict access to the vault port", "PASS", "allowed tag reaches :8443; other port and other tag are dropped")
	} else {
		h.matrix("ACLs restrict access to the vault port", "FAIL", "see test errors")
	}

	// Operator (user-owned node of the group member) reaches the console port only.
	var opOK bool
	waitFor(t, 60*time.Second, "operator reaches vault:8443", func() bool {
		b, err := tryGet(ctx, op, vaultTarget(8443), 5*time.Second)
		opOK = err == nil && b == "vault-8443"
		return opOK
	})
	if _, err := tryGet(ctx, op, vaultTarget(9999), 5*time.Second); err == nil {
		opOK = false
		t.Error("operator reached vault:9999, which no rule allows")
	}
	h.matrix("operator group ACL (user-owned node -> console port)", map[bool]string{true: "PASS", false: "FAIL"}[opOK], "group:tailvault-admins member reaches :8443 only")

	// --- App-capability grants.
	capNames := make([]string, 0, len(raw1.CapMap))
	for k := range raw1.CapMap {
		capNames = append(capNames, string(k))
	}
	slices.Sort(capNames)
	t.Logf("agent CapMap names seen by vault: %v", capNames)
	agentCap := contract.NetNames{}.WithDefaults().CapAgent()
	vals := raw1.CapMap[tailcfg.PeerCapability(agentCap)]
	switch {
	case len(vals) == 0:
		h.matrix("app-capability grants delivered to vault (WhoIs CapMap)", "FAIL", "CapMap empty; identity.Resolve="+fmt.Sprint(resolveErr))
		t.Errorf("no %s in CapMap %v; Resolve error: %v", agentCap, capNames, resolveErr)
	default:
		var parsed []struct {
			Profiles []string `json:"profiles"`
		}
		for _, v := range vals {
			var one struct {
				Profiles []string `json:"profiles"`
			}
			if err := json.Unmarshal([]byte(v), &one); err != nil {
				t.Errorf("cap value not parsed: %v", err)
			}
			parsed = append(parsed, one)
		}
		if resolveErr != nil || len(parsed) == 0 || !slices.Contains(parsed[0].Profiles, tailnetpolicy.DefaultProfile) || len(who.Caps[agentCap]) == 0 {
			h.matrix("app-capability grants delivered to vault (WhoIs CapMap)", "PARTIAL", fmt.Sprintf("parsed=%v resolveErr=%v", parsed, resolveErr))
			t.Errorf("parsed=%v resolveErr=%v caller=%+v", parsed, resolveErr, who)
		} else {
			h.matrix("app-capability grants delivered to vault (WhoIs CapMap)", "PASS", fmt.Sprintf("profiles=%v; identity.Resolve filtered caps ok", parsed[0].Profiles))
		}
	}
}

func mustSelfIP(t *testing.T, ctx context.Context, n *Node) netip.Addr {
	t.Helper()
	st, err := n.LC.StatusWithoutPeers(ctx)
	if err != nil || len(st.TailscaleIPs) == 0 {
		t.Fatalf("self status: %v", err)
	}
	return st.TailscaleIPs[0]
}

func waitFor(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for !f() {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// probeRegister reports whether a tsnet node registers, and with which tags.
func probeRegister(ctx context.Context, h *hsServer, dir, host, key string, adv ...string) (tags []string, err error) {
	p := &tsnet.Server{
		Dir: filepath.Join(dir, host), Hostname: host, ControlURL: h.url, AuthKey: key,
		AdvertiseTags: adv, Ephemeral: true, Logf: logger.Discard, UserLogf: logger.Discard,
	}
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		return nil, err
	}
	defer p.Close()
	c, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := p.Up(c); err != nil {
		return nil, err
	}
	lc, err := p.LocalClient()
	if err != nil {
		return nil, err
	}
	st, err := lc.Status(c)
	if err != nil {
		return nil, err
	}
	if st.Self != nil && st.Self.Tags != nil {
		tags = st.Self.Tags.AsSlice()
	}
	return tags, nil
}

// TestHeadscaleTagOwnership records how tags reach a node: from the pre-auth
// key, or advertised by the client, with the generator's placeholder owner and
// with a real user.
func TestHeadscaleTagOwnership(t *testing.T) {
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	h := startHeadscale(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	dir := t.TempDir()
	plain := h.createUser(hsAdmin)
	var emailed struct {
		ID uint64 `json:"id"`
	}
	if err := json.Unmarshal(h.mustCLI("users", "create", "emailed", "--email", "admin@example.com"), &emailed); err != nil {
		t.Fatal(err)
	}
	raw := genHeadscalePolicy(t)
	patched := patchGenerated(raw)
	direct := `{"tagOwners":{"tag:agent-example":["` + hsAdmin + `@"]},"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`
	tag := []string{"tag:agent-example"}
	// wantTags is what the node must end up with when it registers (wantOK).
	for _, tc := range []struct {
		name, policy string
		user         uint64
		keyTags, adv []string
		wantOK       bool
	}{
		{"key tags; generated policy as printed (placeholder owner, no matching user)", raw, plain, tag, nil, true},
		{"key tags; generated policy, user with matching email", raw, emailed.ID, tag, nil, true},
		{"key tags; generated policy with the owner edited", patched, plain, tag, nil, true},
		{"key tags plus the same tag advertised by the client", patched, plain, tag, tag, false},
		{"advertised tags only, untagged key, owner group edited", patched, plain, nil, tag, false},
		{"advertised tags only, untagged key, user listed directly in tagOwners", direct, plain, nil, tag, false},
	} {
		if err := h.setPolicy(tc.policy); err != nil {
			t.Fatal(err)
		}
		tags, err := probeRegister(ctx, h, dir, fmt.Sprintf("probe%d", time.Now().UnixNano()%100000), h.preauthKey(tc.user, tc.keyTags...), tc.adv...)
		ok := err == nil && slices.Equal(tags, tag)
		verdict := map[bool]string{true: "PASS", false: "FAIL"}[ok]
		h.matrix("tag assignment: "+tc.name, verdict, fmt.Sprintf("tags=%v err=%v", tags, err))
		if ok != tc.wantOK {
			t.Errorf("%s: registered=%v (tags=%v err=%v), want %v; Headscale behaviour changed, update docs/headscale.md", tc.name, ok, tags, err, tc.wantOK)
		}
	}
}

// TestHeadscaleKeydGrant checks the vault -> keyd hop: the vault may reach the
// keyd port, and keyd sees the unwrap capability the generated grant gives the
// vault's node.
func TestHeadscaleKeydGrant(t *testing.T) {
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	h := startHeadscale(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	dir := t.TempDir()
	admin := h.createUser(hsAdmin)
	if err := h.setPolicy(patchGenerated(genHeadscalePolicy(t))); err != nil {
		t.Fatal(err)
	}
	vault := tsnetNode(t, ctx, h, dir, "tailvault", h.preauthKey(admin, contract.DefaultTagServer))
	keyd := tsnetNode(t, ctx, h, dir, "keyd1", h.preauthKey(admin, contract.DefaultTagKeyd))
	vaultIP, keydIP := peerAddr(t, ctx, vault), peerAddr(t, ctx, keyd)
	ln, err := keyd.Listen("tcp", ":8443")
	if err != nil {
		t.Fatal(err)
	}
	serveBanner(t, ln, "keyd-8443")
	ln2, err := keyd.Listen("tcp", ":9999")
	if err != nil {
		t.Fatal(err)
	}
	serveBanner(t, ln2, "keyd-9999")

	var body string
	var err2 error
	waitFor(t, 60*time.Second, "vault reaches keyd:8443", func() bool {
		body, err2 = tryGet(ctx, vault, net.JoinHostPort(keydIP.String(), "8443"), 5*time.Second)
		return err2 == nil
	})
	if _, err := tryGet(ctx, vault, net.JoinHostPort(keydIP.String(), "9999"), 5*time.Second); err == nil {
		t.Error("vault reached keyd:9999, which no rule allows")
	}
	klc, _ := keyd.LocalClient()
	who, err := klc.WhoIs(ctx, netip.AddrPortFrom(vaultIP, 40000).String())
	if err != nil {
		t.Fatal(err)
	}
	vals := who.CapMap[tailcfg.PeerCapability(contract.NetNames{}.WithDefaults().CapKeyd())]
	var unwrap struct {
		Unwrap bool `json:"unwrap"`
	}
	if len(vals) == 0 || json.Unmarshal([]byte(vals[0]), &unwrap) != nil || !unwrap.Unwrap || body != "keyd-8443" {
		h.matrix("vault -> keyd ACL and unwrap grant", "FAIL", fmt.Sprintf("caps=%v body=%q", who.CapMap, body))
		t.Fatalf("keyd sees caps %v for the vault", who.CapMap)
	}
	h.matrix("vault -> keyd ACL and unwrap grant", "PASS", "vault reaches keyd:8443 only; keyd sees {unwrap:true}")
}

// TestHeadscalePolicyVariants records which generator outputs Headscale accepts.
func TestHeadscalePolicyVariants(t *testing.T) {
	h := startHeadscale(t)
	h.createUser(hsAdmin)
	set := func(name, policy string, wantOK bool) {
		err := h.setPolicy(policy)
		verdict := map[bool]string{true: "PASS", false: "FAIL"}[err == nil]
		note := "accepted"
		if err != nil {
			note = strings.TrimSpace(err.Error())
			if len(note) > 400 {
				note = note[:400]
			}
		}
		h.matrix("policy accepted: "+name, verdict, note)
		if (err == nil) != wantOK {
			t.Errorf("%s: accepted=%v, want %v (err=%v)", name, err == nil, wantOK, err)
		}
	}
	for _, ct := range [][]string{nil, {"tag:agent-a", "tag:agent-b"}} {
		out, err := tailnetpolicy.Generate(tailnetpolicy.Params{Headscale: true, ClientTags: ct, BrokerPort: 8080})
		if err != nil {
			t.Fatal(err)
		}
		set(fmt.Sprintf("--headscale, %d client tag(s), broker port", max(1, len(ct))), patchGenerated(out), true)
	}
	custom, err := tailnetpolicy.Generate(tailnetpolicy.Params{
		Headscale: true, Port: 9443, KeydPort: 9444, Profile: "p1",
		Names: contract.NetNames{TagServer: "tag:vault-x", TagKeyd: "tag:keyd-x", CapPrefix: "example.test/cap"},
	})
	if err != nil {
		t.Fatal(err)
	}
	set("--headscale with custom tags, ports and capability prefix", patchGenerated(custom), true)

	ts, err := tailnetpolicy.Generate(tailnetpolicy.Params{})
	if err != nil {
		t.Fatal(err)
	}
	set("Tailscale variant as printed (autogroup:admin owner, grants with ip)", ts, false)

	enr, err := tailnetpolicy.Generate(tailnetpolicy.Params{Enrollment: true, Owner: hsAdmin + "@"})
	if err != nil {
		t.Fatal(err)
	}
	enr = strings.Replace(enr, `"tagOwners": {`, `"tagOwners": {"tag:tailvault": ["`+hsAdmin+`@"],`, 1) // the base snippet defines the vault tag; this test applies the block alone
	set("--enrollment block as printed (its policy `tests` need a node with the knock tag)", enr, false)
	if i := strings.Index(enr, "\t// Fails the admin console"); i > 0 {
		set("--enrollment block without its `tests` block (grants with ip + app)", enr[:i]+"}\n", true)
	} else {
		t.Fatal("enrollment output no longer has the tests block; update this test")
	}
}

// TestHeadscaleSidecar runs the vault side as a real tailscaled sidecar
// (userspace networking, so no root or TUN) and drives it the way the server
// does in sidecar mode: tailnet.Start(ModeSidecar) over the LocalAPI socket,
// then identity.Resolve. Needs TAILVAULT_TEST_TAILSCALED and TAILVAULT_TEST_TAILSCALE.
func TestHeadscaleSidecar(t *testing.T) {
	tsd, tsc := os.Getenv("TAILVAULT_TEST_TAILSCALED"), os.Getenv("TAILVAULT_TEST_TAILSCALE")
	if tsd == "" || tsc == "" {
		t.Skip("TAILVAULT_TEST_TAILSCALED / TAILVAULT_TEST_TAILSCALE not set; sidecar checks skipped")
	}
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	h := startHeadscale(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	dir := t.TempDir()
	admin := h.createUser(hsAdmin)
	if err := h.setPolicy(patchGenerated(genHeadscalePolicy(t))); err != nil {
		t.Fatal(err)
	}

	sd, err := os.MkdirTemp("/tmp", "tvts")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sd) })
	sock := filepath.Join(sd, "ts.sock")
	var dlog bytes.Buffer
	dctx, dcancel := context.WithCancel(ctx)
	d := exec.CommandContext(dctx, tsd, "--tun=userspace-networking", "--socket="+sock, "--statedir="+sd, "--port=0", "--no-logs-no-support")
	d.Stdout, d.Stderr = &dlog, &dlog
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		dcancel()
		_ = d.Wait()
		if t.Failed() {
			t.Logf("tailscaled log:\n%s", dlog.String())
		}
	})
	keyFile := filepath.Join(sd, "authkey")
	if err := os.WriteFile(keyFile, []byte(h.preauthKey(admin, contract.DefaultTagServer)), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 30*time.Second, "tailscaled socket", func() bool { _, err := os.Stat(sock); return err == nil })
	if out, err := exec.CommandContext(ctx, tsc, "--socket="+sock, "up", "--login-server="+h.url, "--auth-key=file:"+keyFile, "--hostname=tv-sidecar", "--timeout=60s").CombinedOutput(); err != nil {
		t.Fatalf("tailscale up: %v: %s", err, strings.ReplaceAll(string(out), h.url, "<control>"))
	}

	node, err := Start(ctx, Config{Mode: ModeSidecar, TSSocket: sock})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	vaultIP := mustSelfIP(t, ctx, node)

	// Proxy the vault port through the sidecar (the compose sidecar does this with the shared netns).
	back, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveBanner(t, back, "sidecar-8443")
	if out, err := exec.CommandContext(ctx, tsc, "--socket="+sock, "serve", "--bg", "--tcp=8443", "tcp://"+back.Addr().String()).CombinedOutput(); err != nil {
		t.Fatalf("tailscale serve: %v: %s", err, out)
	}

	agent := tsnetNode(t, ctx, h, dir, "agent1", h.preauthKey(admin, "tag:agent-example"))
	stranger := tsnetNode(t, ctx, h, dir, "stranger", h.preauthKey(admin, contract.DefaultTagKeyd))
	agentIP := peerAddr(t, ctx, agent)

	res := identity.New(node.LC)
	var who contract.Caller
	waitFor(t, 60*time.Second, "sidecar resolves the agent", func() bool {
		var err error
		who, err = res.Resolve(ctx, netip.AddrPortFrom(agentIP, 40000))
		return err == nil
	})
	capName := contract.NetNames{}.WithDefaults().CapAgent()
	okIdentity := who.NodeName != "" && who.NodeID != "" && slices.Contains(who.Tags, "tag:agent-example")
	h.matrix("sidecar: WhoIs identity and tags", map[bool]string{true: "PASS", false: "FAIL"}[okIdentity], fmt.Sprintf("name=%s tags=%v", who.NodeName, who.Tags))
	okCap := len(who.Caps[capName]) == 1 && strings.Contains(string(who.Caps[capName][0]), tailnetpolicy.DefaultProfile)
	h.matrix("sidecar: app-capability grant delivered", map[bool]string{true: "PASS", false: "FAIL"}[okCap], fmt.Sprintf("caps=%v", who.Caps))
	if !okIdentity || !okCap {
		t.Errorf("sidecar caller = %+v", who)
	}

	target := net.JoinHostPort(vaultIP.String(), "8443")
	var body string
	waitFor(t, 60*time.Second, "agent reaches the sidecar", func() bool {
		body, err = tryGet(ctx, agent, target, 5*time.Second)
		return err == nil
	})
	aclOK := body == "sidecar-8443"
	if b, err := tryGet(ctx, stranger, target, 5*time.Second); err == nil {
		aclOK = false
		t.Errorf("node with another tag reached the sidecar (body %q)", b)
	}
	h.matrix("sidecar: ACL restricts the vault port", map[bool]string{true: "PASS", false: "FAIL"}[aclOK], "allowed tag reaches :8443 via the sidecar; other tag is dropped")
	if !aclOK {
		t.Error("sidecar ACL check failed")
	}
}

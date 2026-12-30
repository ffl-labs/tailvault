// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// EnrollResult is the --json output of `tailvault enroll`.
type EnrollResult struct {
	AgentID     string `json:"agent_id"`
	Fingerprint string `json:"fingerprint"`
	Status      string `json:"status"`
	Profile     string `json:"profile"`
	URL         string `json:"url"`
	Keystore    string `json:"keystore"`
	NewKey      bool   `json:"new_key"`
	Next        string `json:"next,omitempty"`
}

const enrollUsage = "tailvault enroll <vault-url> (--template N | --same-as P | --profile P) [--reason TEXT] [--name N] [--no-wait]" +
	"  |  tailvault enroll --resume <id>  |  tailvault enroll --leave --yes  |  legacy: tailvault enroll --profile P --url URL"

// RunEnroll implements `tailvault enroll`.
func RunEnroll(e *Env, args []string) error {
	fs, oo, lg := enrollFlagSet()
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	// One-request flow: `tailvault enroll <vault-url> --template|--same-as|--profile ...`,
	// `--resume`, `--leave`, `--install-service`. Legacy flow: `--profile P [--url URL]` alone.
	oneRequest := len(pos) > 0 || oo.resume != "" || oo.leave || oo.installService ||
		oo.tmpl != "" || oo.sameAs != "" || oo.noWait || oo.reason != ""
	// One line on stderr, so --json output on stdout stays one document.
	if oneRequest {
		fmt.Fprintln(e.Stderr, "enroll: one-request flow (an operator approves the request in the console)")
	} else {
		fmt.Fprintln(e.Stderr, "enroll: legacy flow (this node must already be tagged and granted in the tailnet policy); for a new agent run: tailvault enroll <vault-url> "+enrollNewAgentFlags)
	}
	if oneRequest {
		if len(pos) > 1 || (len(pos) == 1 && (lg.url != "" || oo.resume != "" || oo.leave)) {
			return usagef("usage: %s", enrollUsage)
		}
		if len(pos) == 1 {
			oo.url = pos[0]
		} else {
			oo.url = lg.url
		}
		return runEnrollOne(e, *oo)
	}
	profile, name, urlFlag, ksName, newKey := &oo.profile, &oo.name, &lg.url, &lg.keystore, &lg.newKey
	if *profile == "" {
		return usagef("usage: %s", enrollUsage)
	}
	cfg, err := e.LoadConfig()
	if err != nil {
		return err
	}
	base, err := e.ServerURL(*urlFlag, cfg)
	if err != nil {
		return err
	}
	ks, err := e.OpenKeyStore(firstNonEmpty(*ksName, cfg.Keystore))
	if err != nil {
		return err
	}
	key, err := ks.Load()
	generated := false
	switch {
	case errors.Is(err, errNoKey) || (err == nil && *newKey):
		if key, err = GenerateKey(); err != nil {
			return localf("generate key: %v", err)
		}
		if err := ks.Save(key); err != nil {
			return err
		}
		generated = true
	case err != nil:
		return err
	}
	pub := key.Public().(ed25519.PublicKey)
	fp := contract.KeyFingerprint(pub)
	host, _ := os.Hostname()
	nm := firstNonEmpty(*name, host)
	ts := e.now().Unix()
	body := jsonBody(contract.EnrollRequest{
		Profile: *profile, Name: nm, PublicKey: []byte(pub), TS: ts,
		Signature: ed25519.Sign(key, contract.EnrollSigningString(*profile, fp, ts)),
	})
	var resp contract.EnrollResponse
	err = e.NewPublicClient(base).json(e.ctx(), request{method: http.MethodPost, target: "/v1/enroll", body: body, header: jsonHeader, mode: authNone}, &resp)
	if err != nil {
		return err
	}
	if err := e.SaveConfig(Config{URL: base, Profile: *profile, Name: nm, AgentID: resp.AgentID, KeyFP: resp.Fingerprint, Keystore: ks.Name()}); err != nil {
		return err
	}
	res := EnrollResult{AgentID: resp.AgentID, Fingerprint: resp.Fingerprint, Status: string(resp.Status),
		Profile: *profile, URL: base, Keystore: ks.Name(), NewKey: generated}
	if resp.Status == contract.AgentPending {
		res.Next = "ask an operator to approve key " + resp.Fingerprint + " in the console, then run `tailvault whoami`"
	} else {
		res.Next = "run `tailvault whoami` to see what this agent can do"
	}
	if e.JSON {
		return e.printJSON(res)
	}
	fmt.Fprintf(e.Stdout, "enrolled %s as profile %q (status: %s)\nfingerprint: %s\nkey stored in: %s\nnext: %s\n",
		res.AgentID, res.Profile, res.Status, res.Fingerprint, res.Keystore, res.Next)
	return nil
}

// RunWhoami implements `tailvault whoami`.
func RunWhoami(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault whoami", flag.ContinueOnError)
	urlFlag := fs.String("url", "", "vault base URL")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("usage: tailvault whoami [--json]")
	}
	c, err := e.NewAgentClient(*urlFlag)
	if err != nil {
		return err
	}
	var w contract.WhoAmI
	if err := c.json(e.ctx(), request{method: http.MethodGet, target: "/v1/whoami", mode: authAgent}, &w); err != nil {
		return err
	}
	if w.Tags == nil {
		w.Tags = []string{}
	}
	if w.Services == nil {
		w.Services = []contract.ServiceCapability{}
	}
	if w.Leases == nil {
		w.Leases = []contract.LeaseCapability{}
	}
	if e.JSON {
		return e.printJSON(w)
	}
	fmt.Fprintf(e.Stdout, "agent:   %s\nprofile: %s\nnode:    %s\ntags:    %s\n", w.Agent, w.Profile, w.Node, strings.Join(w.Tags, ", "))
	if w.SessionExpiresAt != nil {
		fmt.Fprintf(e.Stdout, "session: expires %s\n", w.SessionExpiresAt.Format("2006-01-02 15:04:05Z07:00"))
	}
	printServices(e, w.Services)
	if sc := w.Secrets; sc != nil && len(sc.Namespaces) > 0 {
		fmt.Fprintln(e.Stdout, "\nsecrets you may write (never read back):")
		for _, ns := range sc.Namespaces {
			fmt.Fprintf(e.Stdout, "  %s\n", ns)
		}
		fmt.Fprintf(e.Stdout, "  create: %s   rotate: %s   (`tailvault secret create PATH --generate`)\n", orDash(sc.CreateMode), orDash(sc.RotateMode))
	}
	fmt.Fprintln(e.Stdout, "\nleases:")
	if len(w.Leases) == 0 {
		fmt.Fprintln(e.Stdout, "  (none)")
	}
	for _, l := range w.Leases {
		ap := ""
		if l.Approve {
			ap = "  needs approval"
		}
		fmt.Fprintf(e.Stdout, "  %-20s %-9s ttl %s%s\n    %s\n", l.Name, l.Mode, l.TTL.D(), ap, l.Command)
	}
	return nil
}

func printServices(e *Env, svcs []contract.ServiceCapability) {
	fmt.Fprintln(e.Stdout, "\nservices:")
	if len(svcs) == 0 {
		fmt.Fprintln(e.Stdout, "  (none)")
	}
	for _, s := range svcs {
		fmt.Fprintf(e.Stdout, "  %s  %s\n", s.Name, s.BaseURL)
		for _, a := range s.Allowed {
			fmt.Fprintf(e.Stdout, "    allow     %s\n", a)
		}
		for _, a := range s.NeedsApproval {
			fmt.Fprintf(e.Stdout, "    approval  %s\n", a)
		}
		if s.Rate != "" {
			fmt.Fprintf(e.Stdout, "    rate      %s\n", s.Rate)
		}
	}
}

// RunServices implements `tailvault services`.
func RunServices(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault services", flag.ContinueOnError)
	urlFlag := fs.String("url", "", "vault base URL")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("usage: tailvault services [--json]")
	}
	c, err := e.NewAgentClient(*urlFlag)
	if err != nil {
		return err
	}
	var svcs []contract.ServiceCapability
	if err := c.json(e.ctx(), request{method: http.MethodGet, target: "/v1/services", mode: authAgent}, &svcs); err != nil {
		return err
	}
	if svcs == nil {
		svcs = []contract.ServiceCapability{}
	}
	for i := range svcs {
		if svcs[i].Allowed == nil {
			svcs[i].Allowed = []string{}
		}
		if svcs[i].NeedsApproval == nil {
			svcs[i].NeedsApproval = []string{}
		}
	}
	if e.JSON {
		return e.printJSON(svcs)
	}
	printServices(e, svcs)
	return nil
}

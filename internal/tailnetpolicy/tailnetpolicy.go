// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package tailnetpolicy generates the tailnet policy snippet (HuJSON) a
// Tailvault deployment needs: tag owners, access rules that let clients reach
// the vault, and the app-capability grants the vault and keyd check. The names
// and ports come from the same configuration the server reads (OSS-5).
package tailnetpolicy

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Default placeholder values used when the caller supplies none.
const (
	DefaultClientTag  = "tag:agent-example"
	DefaultProfile    = "example-profile"
	DefaultPort       = 8443
	DefaultBrokerPort = 8080
	DefaultKeydPort   = 8443
	DefaultOwner      = "autogroup:admin"
	// DefaultHeadscaleOwner is a group the generated Headscale snippet defines.
	DefaultHeadscaleOwner = "group:tailvault-admins"
)

// Params describes the snippet to generate.
type Params struct {
	Names      contract.NetNames // zero value = defaults
	ClientTags []string          // agent host tags; default DefaultClientTag
	Profile    string            // profile name shown in the agent grant
	Owner      string            // tagOwners value; default depends on Headscale
	Port       int               // vault HTTPS port
	BrokerPort int               // plain-HTTP broker port; 0 = disabled
	KeydPort   int               // keyd port
	Headscale  bool              // emit the Headscale variant
	// Enrollment emits the one-time agent-enrollment block (ADR §6.3) instead of the base snippet.
	Enrollment bool
	EnrollTag  string // the knock tag; default contract.DefaultTagEnroll
}

// ParseListenPort is the strict form of PortFromListen for operator-supplied
// config: "" and "off" give 0, a numeric port 1-65535 is returned, anything
// else (":https", "junk") is an error rather than a silent fallback.
func ParseListenPort(addr string) (int, error) {
	t := strings.TrimSpace(addr)
	if t == "" || strings.EqualFold(t, "off") {
		return 0, nil
	}
	if n := PortFromListen(t); n != 0 {
		return n, nil
	}
	return 0, fmt.Errorf("cannot read a numeric port from %q (want host:port or :port)", addr)
}

// PortFromListen extracts the port of a listen address (":8443",
// "100.64.0.5:8443", "off"). It returns 0 for "off", "" or unparsable input.
func PortFromListen(addr string) int {
	addr = strings.TrimSpace(addr)
	if addr == "" || strings.EqualFold(addr, "off") {
		return 0
	}
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

// Validate checks p after defaults are applied.
func (p Params) Validate() error {
	if err := p.Names.WithDefaults().Validate(); err != nil {
		return err
	}
	for _, t := range p.ClientTags {
		if err := contract.ValidateTag(t); err != nil {
			return fmt.Errorf("client tag: %w", err)
		}
	}
	if p.Enrollment {
		tag := p.EnrollTag
		if tag == "" {
			tag = contract.DefaultTagEnroll
		}
		if err := contract.ValidateTag(tag); err != nil {
			return fmt.Errorf("enrollment tag: %w", err)
		}
		// The knock tag must be its own tag: sharing one with the vault, keyd or an agent host would
		// hand that role the enrollment grant (or the enrollment node that role's access).
		n := p.Names.WithDefaults()
		for _, other := range append([]string{n.TagServer, n.TagKeyd}, p.ClientTags...) {
			if other == tag {
				return fmt.Errorf("enrollment tag %s is also used as another tag; it must be a tag of its own", tag)
			}
		}
	}
	for _, v := range []struct {
		name string
		n    int
		zero bool
	}{{"port", p.Port, false}, {"broker port", p.BrokerPort, true}, {"keyd port", p.KeydPort, false}} {
		if v.n < 0 || v.n > 65535 || (v.n == 0 && !v.zero) {
			return fmt.Errorf("%s %d out of range", v.name, v.n)
		}
	}
	for _, s := range []string{p.Profile, p.Owner} {
		if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f || r == '"' || r == '\\' }) {
			return fmt.Errorf("%q contains a character not allowed in the policy", s)
		}
	}
	return nil
}

func (p Params) withDefaults() Params {
	p.Names = p.Names.WithDefaults()
	if len(p.ClientTags) == 0 {
		p.ClientTags = []string{DefaultClientTag}
	}
	if p.Profile == "" {
		p.Profile = DefaultProfile
	}
	if p.Owner == "" {
		p.Owner = DefaultOwner
		if p.Headscale {
			p.Owner = DefaultHeadscaleOwner
		}
	}
	if p.Port == 0 {
		p.Port = DefaultPort
	}
	if p.KeydPort == 0 {
		p.KeydPort = DefaultKeydPort
	}
	if p.EnrollTag == "" {
		p.EnrollTag = contract.DefaultTagEnroll
	}
	return p
}

func q(s string) string { return `"` + s + `"` }

func qlist(ss []string) string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = q(s)
	}
	return "[" + strings.Join(out, ", ") + "]"
}

// Generate returns the snippet. Output is deterministic.
func Generate(p Params) (string, error) {
	p = p.withDefaults()
	if err := p.Validate(); err != nil {
		return "", err
	}
	if p.Enrollment {
		if p.Headscale {
			return "", fmt.Errorf("--enrollment is not available for Headscale: the enrollment join credential is not verified against Headscale (see docs/headscale.md)")
		}
		return generateEnrollment(p), nil
	}
	if p.Headscale {
		return generateHeadscale(p), nil
	}
	return generateTailscale(p), nil
}

// generateEnrollment emits the one-time knock grant of ADR §6.3: the enrollment tag, the grant that
// lets it reach the vault's ports with {"enroll": true} and nothing else, and a policy `tests` block
// so a later ACL edit that widens the tag fails the admin console's policy check. The leading
// comments carry the two review warnings (M4) the block cannot express.
func generateEnrollment(p Params) string {
	n := p.Names
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	w("// Tailnet policy snippet for Tailvault agent enrollment, generated by `tailvault policy generate --enrollment`.\n")
	w("// MERGE into your existing policy file (Admin console -> Access controls); do not replace it. Once, ever.\n")
	w("//\n")
	w("// WARNING (allow-all): if your policy still has the default rule {\"src\": [\"*\"], \"dst\": [\"*:*\"]},\n")
	w("// every enrollment node can reach everything else on the tailnet. Replace it before enabling enrollment.\n")
	w("// WARNING (tag ownership): add NO rule that has %s (or \"*\") as a destination, and do not make\n", p.EnrollTag)
	w("// %s an owner in any other tagOwners entry. A Tailscale OAuth client can mint keys for the tags it is\n", p.EnrollTag)
	w("// assigned AND the tags those tags own, so an owned tag silently widens what the join credential can mint.\n")
	w("{\n	\"tagOwners\": {\n")
	w("		%s %s, // the knock tag: it may only file enrollment requests\n", q(p.EnrollTag)+":", qlist([]string{p.Owner}))
	w("	},\n\n	\"grants\": [\n")
	w("		// Enrollment nodes -> the vault's ports, carrying the enroll grant and nothing else.\n")
	w("		{\n			\"src\": %s,\n			\"dst\": %s,\n			\"ip\":  %s,\n", qlist([]string{p.EnrollTag}), qlist([]string{n.TagServer}), qlist(agentPorts(p)))
	w("			\"app\": {\n				%s: [{\"enroll\": true}],\n			},\n		},\n", q(n.CapAgent()))
	w("	],\n\n")
	w("	// Fails the admin console's policy check if a later ACL edit widens the enrollment tag.\n")
	accept := []string{fmt.Sprintf("%s:%d", n.TagServer, p.Port)}
	if p.BrokerPort != 0 {
		accept = append(accept, fmt.Sprintf("%s:%d", n.TagServer, p.BrokerPort))
	}
	w("	\"tests\": [\n		{\n			\"src\":    %s,\n			\"accept\": %s,\n			\"deny\":   %s,\n		},\n	],\n}\n",
		q(p.EnrollTag), qlist(accept), qlist([]string{fmt.Sprintf("%s:%d", n.TagKeyd, p.KeydPort)}))
	return b.String()
}

func uniqSorted(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		m[s] = true
	}
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func agentPorts(p Params) []string {
	ports := []string{fmt.Sprintf("tcp:%d", p.Port)}
	if p.BrokerPort != 0 {
		ports = append(ports, fmt.Sprintf("tcp:%d", p.BrokerPort))
	}
	return ports
}

func generateTailscale(p Params) string {
	n := p.Names
	clients := uniqSorted(p.ClientTags)
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	w("// Tailnet policy snippet for Tailvault, generated by `tailvault policy generate`.\n")
	w("// MERGE into your existing policy file (Admin console -> Access controls); do not replace it.\n")
	w("// Tailscale tags do not support wildcards: list one tag per agent host in \"src\"\n")
	w("// and add a matching tagOwners entry for each.\n")
	w("{\n\t\"tagOwners\": {\n")
	w("\t\t%s %s, // the vault server\n", q(n.TagServer)+":", qlist([]string{p.Owner}))
	w("\t\t%s %s, // keyd\n", q(n.TagKeyd)+":", qlist([]string{p.Owner}))
	for _, c := range clients {
		w("\t\t%s %s, // agent host\n", q(c)+":", qlist([]string{p.Owner}))
	}
	w("\t},\n\n\t\"grants\": [\n")
	w("\t\t// Agents -> vault broker + API, carrying the profile grant the vault checks.\n")
	w("\t\t{\n\t\t\t\"src\": %s,\n\t\t\t\"dst\": %s,\n\t\t\t\"ip\":  %s,\n", qlist(clients), qlist([]string{n.TagServer}), qlist(agentPorts(p)))
	w("\t\t\t\"app\": {\n\t\t\t\t%s: [{\"profiles\": %s}],\n\t\t\t},\n\t\t},\n", q(n.CapAgent()), qlist([]string{p.Profile}))
	w("\t\t// Operators (any member device) -> console.\n")
	w("\t\t{\n\t\t\t\"src\": [\"autogroup:member\"],\n\t\t\t\"dst\": %s,\n\t\t\t\"ip\":  [%s],\n\t\t},\n", qlist([]string{n.TagServer}), q(fmt.Sprintf("tcp:%d", p.Port)))
	w("\t\t// Vault -> keyd: the only path allowed to unwrap the master key.\n")
	w("\t\t{\n\t\t\t\"src\": %s,\n\t\t\t\"dst\": %s,\n\t\t\t\"ip\":  [%s],\n", qlist([]string{n.TagServer}), qlist([]string{n.TagKeyd}), q(fmt.Sprintf("tcp:%d", p.KeydPort)))
	w("\t\t\t\"app\": {\n\t\t\t\t%s: [{\"unwrap\": true}],\n\t\t\t},\n\t\t},\n", q(n.CapKeyd()))
	w("\t],\n}\n")
	return b.String()
}

// generateHeadscale emits the Headscale variant.
//
// Differences from the Tailscale variant: tag owners must be users or groups (no
// autogroup:admin), so a `groups` block is emitted; rules are `acls` entries
// with "host:port" destinations, not `grants` "ip" lists. The `grants` "app"
// blocks are emitted unchanged: Headscale v0.29.8 delivers them to WhoIs/CapMap
// (docs/headscale.md, internal/tailnet/headscale_test.go).
func generateHeadscale(p Params) string {
	n := p.Names
	clients := uniqSorted(p.ClientTags)
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	dst := func(tag string, ports ...int) string {
		out := make([]string, len(ports))
		for i, port := range ports {
			out[i] = q(fmt.Sprintf("%s:%d", tag, port))
		}
		return "[" + strings.Join(out, ", ") + "]"
	}
	agentPortsList := []int{p.Port}
	if p.BrokerPort != 0 {
		agentPortsList = append(agentPortsList, p.BrokerPort)
	}
	w("// Headscale policy snippet for Tailvault, generated by `tailvault policy generate --headscale`.\n")
	w("// MERGE into your existing policy file; do not replace it.\n")
	w("// Verified against Headscale v0.29.8 (docs/headscale.md). Give nodes their tags with `headscale preauthkeys create --tags`;\n")
	w("// tagOwners is only consulted for tags that a user-owned node requests.\n")
	w("{\n\t\"groups\": {\n\t\t%s [\"admin@example.com\"], // replace with your Headscale users: \"name@\" or the user's email\n\t},\n\n", q(DefaultHeadscaleOwner)+":")
	w("\t\"tagOwners\": {\n")
	w("\t\t%s %s,\n", q(n.TagServer)+":", qlist([]string{p.Owner}))
	w("\t\t%s %s,\n", q(n.TagKeyd)+":", qlist([]string{p.Owner}))
	for _, c := range clients {
		w("\t\t%s %s,\n", q(c)+":", qlist([]string{p.Owner}))
	}
	w("\t},\n\n\t\"acls\": [\n")
	w("\t\t// Agents -> vault broker + API.\n")
	w("\t\t{\"action\": \"accept\", \"src\": %s, \"dst\": %s},\n", qlist(clients), dst(n.TagServer, agentPortsList...))
	w("\t\t// Operators (members) -> console.\n")
	w("\t\t{\"action\": \"accept\", \"src\": %s, \"dst\": %s},\n", qlist([]string{p.Owner}), dst(n.TagServer, p.Port))
	w("\t\t// Vault -> keyd.\n")
	w("\t\t{\"action\": \"accept\", \"src\": %s, \"dst\": %s},\n", qlist([]string{n.TagServer}), dst(n.TagKeyd, p.KeydPort))
	w("\t],\n\n")
	w("\t// App-capability grants: delivered to the vault's WhoIs CapMap by Headscale v0.29.8 (verified); an older release that\n")
	w("\t// does not deliver them leaves the vault returning not_granted for every agent.\n")
	w("\t\"grants\": [\n\t\t{\n\t\t\t\"src\": %s,\n\t\t\t\"dst\": %s,\n", qlist(clients), qlist([]string{n.TagServer}))
	w("\t\t\t\"app\": {\n\t\t\t\t%s: [{\"profiles\": %s}],\n\t\t\t},\n\t\t},\n", q(n.CapAgent()), qlist([]string{p.Profile}))
	w("\t\t{\n\t\t\t\"src\": %s,\n\t\t\t\"dst\": %s,\n", qlist([]string{n.TagServer}), qlist([]string{n.TagKeyd}))
	w("\t\t\t\"app\": {\n\t\t\t\t%s: [{\"unwrap\": true}],\n\t\t\t},\n\t\t},\n\t],\n}\n", q(n.CapKeyd()))
	return b.String()
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
)

// Configurable tailnet names (OSS-5). The constants in names.go are the
// DEFAULTS; a deployment may override them with flags or TAILVAULT_* env vars
// (see docs/configuration.md). Code that checks a tag or capability must use
// the accessors below, never the Default* constants directly.
const (
	DefaultCapPrefix = "tailvault.local/cap" // capabilities are <prefix>/agent and <prefix>/keyd
	DefaultTagServer = "tag:tailvault"
	DefaultTagKeyd   = "tag:tailvault-keyd"

	EnvCapPrefix = "TAILVAULT_CAP_PREFIX" // capability namespace
	EnvTagServer = "TAILVAULT_TAG_SERVER" // tag of the vault server node
	EnvTagKeyd   = "TAILVAULT_TAG_KEYD"   // tag of the keyd node
)

// NetNames is the effective tailnet naming configuration. The zero value
// means "all defaults".
type NetNames struct {
	CapPrefix string `json:"cap_prefix"`
	TagServer string `json:"tag_server"`
	TagKeyd   string `json:"tag_keyd"`
}

// WithDefaults fills empty fields with the defaults.
func (n NetNames) WithDefaults() NetNames {
	if n.CapPrefix == "" {
		n.CapPrefix = DefaultCapPrefix
	}
	if n.TagServer == "" {
		n.TagServer = DefaultTagServer
	}
	if n.TagKeyd == "" {
		n.TagKeyd = DefaultTagKeyd
	}
	return n
}

// FromEnv fills empty fields from the TAILVAULT_* variables (flags win over env).
func (n NetNames) FromEnv() NetNames {
	if n.CapPrefix == "" {
		n.CapPrefix = os.Getenv(EnvCapPrefix)
	}
	if n.TagServer == "" {
		n.TagServer = os.Getenv(EnvTagServer)
	}
	if n.TagKeyd == "" {
		n.TagKeyd = os.Getenv(EnvTagKeyd)
	}
	return n
}

// Validate rejects values that cannot be Tailscale tags / capability names.
func (n NetNames) Validate() error {
	for _, t := range []struct{ name, v string }{{"server tag", n.TagServer}, {"keyd tag", n.TagKeyd}} {
		if err := ValidateTag(t.v); err != nil {
			return fmt.Errorf("%s: %w", t.name, err)
		}
	}
	if n.TagServer == n.TagKeyd {
		return fmt.Errorf("server tag and keyd tag must differ (both %q)", n.TagServer)
	}
	return ValidateCapPrefix(n.CapPrefix)
}

// ValidateTag checks a Tailscale tag: "tag:" + [A-Za-z0-9-]+, starting with a letter.
func ValidateTag(t string) error {
	name, ok := strings.CutPrefix(t, "tag:")
	if !ok || name == "" {
		return fmt.Errorf("%q must look like tag:<name>", t)
	}
	for i, r := range name {
		letter := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		if !(letter || (i > 0 && (r >= '0' && r <= '9' || r == '-'))) {
			return fmt.Errorf("%q: tag names are letters, digits and dashes, starting with a letter", t)
		}
	}
	return nil
}

// ValidateCapPrefix checks a capability prefix: a domain-like name with a path,
// no trailing slash, no whitespace or quotes.
func ValidateCapPrefix(p string) error {
	if p == "" || strings.HasSuffix(p, "/") || !strings.Contains(p, "/") {
		return fmt.Errorf("capability prefix %q must look like example.com/cap (contain a '/', no trailing '/')", p)
	}
	for _, r := range p {
		if r <= ' ' || r == '"' || r == '\\' || r == 0x7f {
			return fmt.Errorf("capability prefix %q contains an invalid character", p)
		}
	}
	return nil
}

// CapAgent returns the agent capability name for this configuration.
func (n NetNames) CapAgent() string { return n.WithDefaults().CapPrefix + "/agent" }

// CapKeyd returns the keyd capability name for this configuration.
func (n NetNames) CapKeyd() string { return n.WithDefaults().CapPrefix + "/keyd" }

// CapNamespace is the prefix under which capabilities are copied into
// Caller.Caps. The default prefix keeps its historical "tailvault.local/"
// namespace; a custom prefix is its own namespace (prefix + "/"), so a prefix
// like "github.com/org/tailvault" does not pull in every "github.com/*" cap.
func (n NetNames) CapNamespace() string {
	p := n.WithDefaults().CapPrefix
	if p == DefaultCapPrefix {
		return "tailvault.local/"
	}
	return p + "/"
}

var active atomic.Pointer[NetNames]

// SetNetNames installs the process-wide names (call once at startup, after
// Validate). Empty fields keep their defaults.
func SetNetNames(n NetNames) {
	n = n.WithDefaults()
	active.Store(&n)
}

// Names returns the process-wide effective names (defaults until SetNetNames).
func Names() NetNames {
	if p := active.Load(); p != nil {
		return *p
	}
	return NetNames{}.WithDefaults()
}

// Accessors for the effective names; use these in every check.
func CapAgentName() string { return Names().CapAgent() }
func CapKeydName() string  { return Names().CapKeyd() }
func CapNamespace() string { return Names().CapNamespace() }
func ServerTag() string    { return Names().TagServer }
func KeydTag() string      { return Names().TagKeyd }

// RegisterNetNameFlags adds --cap-prefix, --tag-server and --tag-keyd to fs and
// returns a function that resolves flags > env > defaults, validates and
// installs the result process-wide. Call it after fs.Parse.
func RegisterNetNameFlags(fs *flag.FlagSet) func() (NetNames, error) {
	var n NetNames
	fs.StringVar(&n.CapPrefix, "cap-prefix", "", "tailnet app-capability prefix (env "+EnvCapPrefix+"; default "+DefaultCapPrefix+")")
	fs.StringVar(&n.TagServer, "tag-server", "", "tailnet tag of the vault server node (env "+EnvTagServer+"; default "+DefaultTagServer+")")
	fs.StringVar(&n.TagKeyd, "tag-keyd", "", "tailnet tag of the keyd node (env "+EnvTagKeyd+"; default "+DefaultTagKeyd+")")
	return func() (NetNames, error) {
		r := n.FromEnv().WithDefaults()
		if err := r.Validate(); err != nil {
			return r, err
		}
		SetNetNames(r)
		return r, nil
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/flaghelp"
	"github.com/ffl-labs/tailvault/internal/tailnetpolicy"
)

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			*l = append(*l, s)
		}
	}
	return nil
}

// runPolicyGenerate is `tailvault policy generate`: prints a tailnet policy
// snippet from flags, falling back to the same TAILVAULT_* env the server reads.
func runPolicyGenerate(e *env, args []string) error {
	fs := flag.NewFlagSet("policy generate", flag.ContinueOnError)
	flaghelp.Setup(fs, e.Stderr)
	var p tailnetpolicy.Params
	var clients listFlag
	fs.StringVar(&p.Names.TagServer, "vault-tag", "", "tag of the vault server node (env "+contract.EnvTagServer+"; default "+contract.DefaultTagServer+")")
	fs.StringVar(&p.Names.TagKeyd, "keyd-tag", "", "tag of the keyd node (env "+contract.EnvTagKeyd+"; default "+contract.DefaultTagKeyd+")")
	fs.Var(&clients, "client-tag", "tag of an agent host; repeat or comma-separate (default "+tailnetpolicy.DefaultClientTag+")")
	fs.StringVar(&p.Names.CapPrefix, "cap-prefix", "", "app-capability prefix (env "+contract.EnvCapPrefix+"; default "+contract.DefaultCapPrefix+")")
	fs.IntVar(&p.Port, "port", 0, "vault HTTPS port (env "+api.EnvListen+" port; default 8443)")
	fs.IntVar(&p.BrokerPort, "broker-port", -1, "plain-HTTP broker port, 0 = none (env "+api.EnvBrokerHTTP+" port; default 8080)")
	fs.IntVar(&p.KeydPort, "keyd-port", 0, "keyd port (default 8443)")
	fs.StringVar(&p.Profile, "profile", "", "profile name in the agent grant (default "+tailnetpolicy.DefaultProfile+")")
	fs.StringVar(&p.Owner, "owner", "", "tagOwners value (default autogroup:admin; with --headscale a generated group)")
	fs.BoolVar(&p.Headscale, "headscale", false, "emit the Headscale variant (verified on v0.29.8, see docs/headscale.md)")
	fs.BoolVar(&p.Enrollment, "enrollment", false, "emit the one-time agent-enrollment block (knock tag, grant, policy tests) with its warnings, instead of the base snippet")
	fs.StringVar(&p.EnrollTag, "enroll-tag", "", "enrollment tag for --enrollment (env TAILVAULT_ENROLL_TAG; default "+contract.DefaultTagEnroll+")")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return usageErr(err.Error())
	}
	if fs.NArg() > 0 {
		return usageErr("policy generate takes no arguments")
	}
	p.ClientTags = clients
	p.Names = p.Names.FromEnv()
	if p.EnrollTag == "" {
		p.EnrollTag = strings.TrimSpace(os.Getenv("TAILVAULT_ENROLL_TAG"))
	}
	if p.Port == 0 {
		if v := os.Getenv(api.EnvListen); strings.TrimSpace(v) != "" {
			n, err := tailnetpolicy.ParseListenPort(v)
			if err != nil {
				return usageErr(api.EnvListen + ": " + err.Error())
			}
			if n == 0 {
				return usageErr(api.EnvListen + ": must be host:port")
			}
			p.Port = n
		}
	}
	if p.BrokerPort < 0 {
		p.BrokerPort = tailnetpolicy.DefaultBrokerPort
		if v, ok := os.LookupEnv(api.EnvBrokerHTTP); ok && strings.TrimSpace(v) != "" {
			n, err := tailnetpolicy.ParseListenPort(v)
			if err != nil {
				return usageErr(api.EnvBrokerHTTP + ": " + err.Error())
			}
			p.BrokerPort = n
		}
	}
	out, err := tailnetpolicy.Generate(p)
	if err != nil {
		return usageErr(err.Error())
	}
	_, err = fmt.Fprint(e.Stdout, out)
	return err
}

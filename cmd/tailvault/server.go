// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/ffl-labs/tailvault/internal/flaghelp"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/mcp"
	"github.com/ffl-labs/tailvault/internal/tailnet"
)

// mountMCP builds /mcp: an in-process REST handler that trusts only the Caller
// mcp authenticated, plus the MCP Streamable HTTP handler in front of it.
func mountMCP(p api.MCPParts) (http.Handler, error) {
	inner, err := p.Inner(mcp.ContextAgents(p.Agents))
	if err != nil {
		return nil, err
	}
	return mcp.New(mcp.Config{Auth: p.Auth, Policy: p.Policy, Broker: p.Broker, API: inner, Version: p.Version, Log: p.Log})
}

// runServer is `tailvault server` (S14): api, broker, mcp and ui in one process.
func runServer(e *env, args []string) error {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	flaghelp.Setup(fs, e.Stderr)
	var o api.Options
	var operators string
	fs.StringVar(&o.Listen, "listen", "", "HTTPS listen address (default "+contract.DefaultListen+")")
	fs.StringVar(&o.BrokerHTTP, "broker-http", "", "plain-HTTP broker listen address, or \"off\" (default "+contract.DefaultBrokerHTTP+")")
	fs.StringVar(&o.DataDir, "data", "", "data directory (env "+contract.EnvData+")")
	fs.StringVar(&o.KeydURL, "keyd-url", "", "keyd base URL (env "+contract.EnvKeydURL+")")
	fs.StringVar(&o.TSSocket, "ts-socket", "", "tailscaled LocalAPI socket (env "+contract.EnvTSSocket+")")
	var mode string
	fs.StringVar(&mode, "tailnet-mode", "", "tailnet attachment: tsnet (embedded node; default) or sidecar (external tailscaled; implied when --ts-socket is set without a mode) (env "+tailnet.EnvMode+")")
	fs.StringVar(&o.Tailnet.StateDir, "ts-state-dir", "", "tsnet: node state directory (env "+tailnet.EnvStateDir+"; default <data>/tsnet)")
	fs.StringVar(&o.Tailnet.AuthKeyFile, "ts-authkey-file", "", "tsnet: file holding the auth key (env "+tailnet.EnvAuthKeyFile+"; or "+tailnet.EnvAuthKey+")")
	fs.StringVar(&o.Tailnet.ControlURL, "ts-control-url", "", "tsnet: control server URL, e.g. Headscale (env "+tailnet.EnvControlURL+")")
	fs.StringVar(&o.Tailnet.Hostname, "ts-hostname", "", "tsnet: node hostname (env "+tailnet.EnvHostname+"; default tailvault)")
	var tags string
	fs.StringVar(&tags, "ts-tags", "", "tsnet: comma-separated tags to request, e.g. tag:tailvault (env "+tailnet.EnvTags+")")
	fs.BoolVar(&o.Tailnet.Ephemeral, "ts-ephemeral", false, "tsnet: register as an ephemeral node (env "+tailnet.EnvEphemeral+")")
	fs.StringVar(&operators, "operators", "", "comma-separated Tailscale logins allowed to use the console (env "+contract.EnvOperators+")")
	fs.BoolVar(&o.InsecureKeyd, "insecure-keyd", false, "TESTS ONLY: talk to keyd without WhoIs tag or SPKI pin verification")
	fs.BoolVar(&o.AllowNonTailnet, "allow-non-tailnet", false, "TESTS ONLY: serve requests from any source address and bind every interface (default: tailnet sources and the node's tailnet IPs only)")
	fs.BoolVar(&o.Init, "init", false, "first-boot setup: create the master key, print the recovery kit once, exit")
	fs.DurationVar(&o.SecretMoveGrace, "secret-move-grace", 0, "how long the old path of a moved secret keeps working, e.g. 168h (default 7 days; a move request may override it)")
	fs.DurationVar(&o.TrashRetention, "trash-retention", api.DefaultTrashRetention, "how long a deleted secret stays restorable in the trash, e.g. 168h; 0 turns the trash off, so a delete destroys at once, and the first purge pass after start-up also destroys everything already in the trash; negative is refused")
	applyNames := contract.RegisterNetNameFlags(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return contract.NewProblem(contract.CodeInvalidRequest, err.Error())
	}
	if _, err := applyNames(); err != nil {
		return contract.NewProblem(contract.CodeInvalidRequest, err.Error())
	}
	if o.TrashRetention < 0 {
		return contract.NewProblem(contract.CodeInvalidRequest, "--trash-retention must not be negative (use 0 to turn the trash off)")
	}
	for _, l := range strings.Split(operators, ",") {
		if l = strings.TrimSpace(l); l != "" {
			o.Operators = append(o.Operators, l)
		}
	}
	o.Tailnet.Mode = tailnet.Mode(mode)
	o.Tailnet.Tags = tailnet.SplitTags(tags)
	o.Version = Version
	if Commit != "unknown" {
		o.Commit = Commit // "unknown" is the unstamped default; report no commit rather than that
	}
	o.MountMCP = mountMCP
	o.Stdout = e.Stdout
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := api.Run(ctx, o); err != nil {
		return fmt.Errorf("server: %w", err)
	}
	return nil
}

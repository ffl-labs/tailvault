// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"tailscale.com/client/tailscale/apitype"
)

// DefaultTailscaleSocket is tailscaled's LocalAPI socket on Linux.
const DefaultTailscaleSocket = "/var/run/tailscale/tailscaled.sock"

// LocalAPIResolver implements contract.IdentityResolver for keyd by calling
// tailscaled's LocalAPI WhoIs over its unix socket. keyd runs on the host
// tailscale node, so it needs no tsnet. (The vault server's richer resolver
// is S4's; keyd carries this small one so it stays standalone.)
type LocalAPIResolver struct {
	hc *http.Client
}

// NewLocalAPIResolver talks to the tailscaled socket at path.
func NewLocalAPIResolver(socket string) *LocalAPIResolver {
	if socket == "" {
		socket = DefaultTailscaleSocket
	}
	return &LocalAPIResolver{hc: &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
		},
	}}
}

// WhoIser is the WhoIs subset of *local.Client.
type WhoIser interface {
	WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
}

// NewClientResolver resolves via a LocalAPI client (tsnet mode: the embedded
// node's client) instead of a unix socket.
func NewClientResolver(lc WhoIser) contract.IdentityResolver { return clientResolver{lc} }

type clientResolver struct{ lc WhoIser }

func (r clientResolver) Resolve(ctx context.Context, remote netip.AddrPort) (contract.Caller, error) {
	resp, err := r.lc.WhoIs(ctx, remote.String())
	if err != nil {
		return contract.Caller{}, fmt.Errorf("keyd: whois: %w", err)
	}
	b, err := json.Marshal(resp)
	if err != nil {
		return contract.Caller{}, err
	}
	return callerFromWhoIs(b, remote)
}

type whoIsResponse struct {
	Node struct {
		ID       int64    `json:"ID"`
		StableID string   `json:"StableID"`
		Name     string   `json:"Name"`
		Tags     []string `json:"Tags"`
	} `json:"Node"`
	UserProfile *struct {
		LoginName string `json:"LoginName"`
	} `json:"UserProfile"`
	CapMap map[string][]json.RawMessage `json:"CapMap"`
}

func (r *LocalAPIResolver) Resolve(ctx context.Context, remote netip.AddrPort) (contract.Caller, error) {
	u := "http://local-tailscaled.sock/localapi/v0/whois?addr=" + url.QueryEscape(remote.String())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return contract.Caller{}, err
	}
	resp, err := r.hc.Do(req)
	if err != nil {
		return contract.Caller{}, fmt.Errorf("keyd: whois: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return contract.Caller{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return contract.Caller{}, fmt.Errorf("keyd: whois %s: status %d", remote.Addr(), resp.StatusCode)
	}
	return callerFromWhoIs(body, remote)
}

func callerFromWhoIs(body []byte, remote netip.AddrPort) (contract.Caller, error) {
	var w whoIsResponse
	if err := json.Unmarshal(body, &w); err != nil {
		return contract.Caller{}, errors.New("keyd: whois: bad response")
	}
	c := contract.Caller{
		Kind:     contract.CallerAnonymous,
		NodeID:   w.Node.StableID,
		NodeName: strings.TrimSuffix(w.Node.Name, "."),
		Tags:     w.Node.Tags,
		Addr:     remote.Addr(),
		Caps:     map[string][]json.RawMessage{},
	}
	if c.NodeID == "" {
		c.NodeID = fmt.Sprint(w.Node.ID)
	}
	if w.UserProfile != nil && len(w.Node.Tags) == 0 {
		c.Login = w.UserProfile.LoginName
	}
	for k, v := range w.CapMap {
		if strings.HasPrefix(k, contract.CapNamespace()) {
			c.Caps[k] = v
		}
	}
	if c.HasTag(contract.ServerTag()) {
		c.Kind = contract.CallerServer
	}
	return c, nil
}

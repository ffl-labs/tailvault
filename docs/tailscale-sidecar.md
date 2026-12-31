# Tailscale identity and the sidecar

Tailvault identifies callers by calling LocalAPI `WhoIs` on the **real TCP source
address** of each connection (`internal/identity`). Serve identity headers are
never used (tagged nodes get none, and they are spoofable on any non-Serve path).

This applies to both tailnet modes. In the default embedded (`tsnet`) mode the lookup goes to the
embedded node's own LocalAPI; in `sidecar` mode (`--tailnet-mode sidecar`) it goes to the external
tailscaled socket (`--ts-socket`). The sections on kernel and userspace networking below concern only
the sidecar layout, where the vault shares a network namespace with a tailscaled container.

## What `identity.Resolver.Resolve` does

| Input | Result |
|---|---|
| Source not in `100.64.0.0/10` or `fd7a:115c:a1e0::/48` | `identity.ErrNotTailnetAddr` (WhoIs is not even asked) |
| WhoIs error / no node | `identity.ErrUnknownPeer` (wraps the LocalAPI error) |
| LocalAPI 403 | distinct "access denied" error (fix socket permissions / `--operator`) |
| Tagged node with no `tailvault.local/*` capability | `*contract.Problem` `not_granted` (HTTP 403) |
| Tagged node with caps | `Caller{Kind: anonymous, Tags, Caps (filtered to tailvault.local/*)}`; `Login` empty |
| User-owned (untagged) node | `Caller{Login}`; no caps needed. The human-auth slice calls `identity.IsOperatorNode(c, cfg.Operators)` |

Notes: a value that is not valid JSON in a capability is dropped; a capability
with no valid values is omitted. Agents are checked for a profile grant later
via `Caller.GrantedProfiles()`; keyd checks `tag:tailvault` + `CapKeyd`.

MagicDNS certs: `Resolver.CertDomain`, `CertPair`, and `TLSConfig(domain)`
(`GetCertificate` per handshake via LocalAPI, SNI pinned to the domain).
Requires MagicDNS + HTTPS enabled in the tailnet admin console.

## Sidecar networking: kernel vs userspace

The design (SPEC §3) requires **kernel mode** for the Tailscale sidecar
(`TS_USERSPACE=false`, `/dev/net/tun`, `NET_ADMIN`) so the app, sharing the
sidecar's netns via `network_mode: service:tailscale`, sees the peer's real
`100.x` source address.

**Userspace mode (default `TS_USERSPACE=true`).** tailscaled terminates the
tunnel in-process (netstack) and forwards inbound connections to the app over
loopback, so the app sees `127.0.0.1:<ephemeral port>` as the source, not the
peer's `100.x`. Per the tailscale 1.106.3 source, netstack `forwardTCP`
registers that loopback `ip:port` -> peer IP in the ProxyMapper
(`wgengine/netstack/netstack.go`) and `LocalBackend.WhoIs` resolves `ip:port`
through it (`ipn/ipnlocal/local.go`), so a raw LocalAPI WhoIs *can* succeed
while the connection is open (the mapping disappears when it closes).
Tailvault still refuses it: `Resolve` returns `ErrNotTailnetAddr` for any
non-tailnet source (fail closed), because loopback is shared with every local
process on the host and the spec mandates kernel mode. Deploy with kernel mode.

> **Verification status:** unit tests use a fake LocalAPI HTTP server through
> the real `local.Client`. All four live tests have also been run against the
> real tailnet; see "Live check results" below. The userspace claim above is
> now confirmed by observation, not just source reading.

## Live check results (real tailnet, netns sidecar emulation)

Run 2026-12-04 (UTC), tailscaled/tailscale 1.106.3, no Docker. A compose
sidecar with `network_mode: service:ts` is a shared netns, so each node was a
`tailscaled` in its own `ip netns` with a veth+NAT uplink
(`e2e/tailnet/netns-nodes.sh up <name> <tag> <kernel|userspace>` / `down <name>`;
keys come from `~/.config/tailvault-e2e/authkeys.env` and are never echoed).

Nodes: vault `tag:tailvault` 100.64.0.2; agent `tag:agent-example`
100.64.0.3; ungranted `tag:tailvault-keyd` 100.64.0.4 (no
`tailvault.local/cap/agent`); user node `operator-node` 100.64.0.5 (operator
`you@example.com`).

| Test | Mode | Result |
|---|---|---|
| `TestE2ETaggedNodeResolvesTagsAndCaps` (WhoIs by the **vault** node's LocalAPI) | kernel | PASS: `tag:agent-example`, `claude-code-builder` granted |
| `TestE2EMissingGrantIsNotGranted` | kernel | PASS |
| `TestE2EUserOwnedNodeIsOperator` | kernel | PASS |
| `TestE2ESidecarSourceAddr` | kernel | PASS: source `[::ffff:100.64.0.3]:42554` (v4-mapped 100.x, the agent's real address); WhoIs -> `tv-e2e-agent`, `tag:agent-example`, 1 cap |
| `TestE2ESidecarSourceAddr` | userspace | PASS: source `[::ffff:127.0.0.1]:35534` (loopback, not the peer); raw LocalAPI WhoIs on that ip:port succeeded -> `tv-e2e-agent`, `tag:agent-example`, 1 cap |

The userspace observation matches the paragraph above (loopback source, raw
WhoIs resolves via the ProxyMapper, Tailvault refuses it with
`ErrNotTailnetAddr`), so no correction was needed. Notes:

- The tailnet policy must grant the **listen port** you test on (the live
  policy grants tcp:8443/8080); a first attempt on :18443 was silently dropped
  by the tailnet ACL and the test timed out.
- Go reports a dual-stack listener's IPv4 peers as v4-mapped IPv6
  (`::ffff:100.x`); `identity.IsTailnetAddr` handles this.
- Any tagged node without an agent grant works as the "ungranted" address;
  `tag:tailvault-keyd` has none toward the vault, so it resolves `not_granted`.
- All `tv-e2e-*` nodes were logged out and their namespaces, state and
  iptables rules removed afterwards.
- Re-run after the key-handling fix (fresh keys; all four tests and both
  sidecar modes passed again; kernel source `[::ffff:100.64.0.6]`,
  userspace source `[::ffff:127.0.0.1]` with raw WhoIs resolving).
- `netns-nodes.sh` passes the auth key to `tailscale up` via a 0600 file
  (`--auth-key=file:`), deleted right after `up`, never on a command line
  (sudo logs argv to the journal). `exec --as-user[=USER] <name> <cmd>` runs a
  command as a non-root user in the node's netns (env must be passed with
  `env K=V`). `up` refuses a node name whose hashed network index collides with
  another node's.

## Residual risks

- A host behind a subnet router that SNATs gets the router node's identity.
- A local process on the vault host connecting to the vault's own 100.x
  address resolves as the vault's own node.
- `Resolve` success is not a grant; callers check `GrantedProfiles()`,
  `Tagged()`+`CapKeyd`, or `IsOperatorNode`.

## Running the live checks (`TAILVAULT_E2E_TAILNET=1`)

1. Tailnet policy (admin console → Access controls). Adjust `src` and the
   vault tag; `dst` must be the vault's tag:

   ```json
   {
     "tagOwners": {
       "tag:tailvault":      ["autogroup:admin"],
       "tag:tailvault-keyd": ["autogroup:admin"],
       "tag:agent-example":   ["autogroup:admin"],
       "tag:agent-nogrant":  ["autogroup:admin"]
     },
     "grants": [
       {"src": ["tag:agent-example", "tag:agent-nogrant", "autogroup:member"],
        "dst": ["tag:tailvault"], "ip": ["tcp:8443", "tcp:443"]},
       {"src": ["tag:agent-example"], "dst": ["tag:tailvault"],
        "app": {"tailvault.local/cap/agent": [{"profiles": ["claude-code-builder"]}]}}
     ]
   }
   ```
   `tag:agent-nogrant` gets network access but no `app` capability.
2. Start three peers: one tagged `tag:agent-example`, one tagged
   `tag:agent-nogrant`, and one user-owned node. Note their tailnet IPs.
3. On the vault node (tagged `tag:tailvault`, tailscaled running):
   ```
   TAILVAULT_E2E_TAILNET=1 \
   TAILVAULT_E2E_GRANTED_ADDR=<agent-example ip> \
   TAILVAULT_E2E_UNGRANTED_ADDR=<agent-nogrant ip> \
   TAILVAULT_E2E_USER_ADDR=<user node ip> TAILVAULT_E2E_OPERATOR=<login> \
   go test -count=1 -v -run 'E2E' ./internal/identity
   ```
   (`TAILVAULT_E2E_SOCKET` overrides the tailscaled socket path.)
4. Sidecar mode. Compose a sidecar (`tailscale/tailscale`, `TS_AUTHKEY`,
   `TS_USERSPACE=false`, `cap_add: NET_ADMIN`, `/dev/net/tun`) plus a Go
   container with `network_mode: service:tailscale` and the tailscaled socket
   volume mounted. Inside it run:
   ```
   TAILVAULT_E2E_TAILNET=1 TAILVAULT_E2E_SIDECAR_MODE=kernel \
   TAILVAULT_E2E_LISTEN=:8443 TAILVAULT_E2E_SOCKET=/var/run/tailscale/tailscaled.sock \
   go test -count=1 -v -run TestE2ESidecarSourceAddr ./internal/identity
   ```
   then within 120 s from a tailnet peer: `curl http://<sidecar-ip>:8443`.
   Expect a `100.x` source and a successful WhoIs. Repeat with
   `TS_USERSPACE=true` and `TAILVAULT_E2E_SIDECAR_MODE=userspace`; read the
   logged source and raw WhoIs result and correct the userspace paragraph above
   if it differs.

For an agent-run version of these steps (no Docker) use `e2e/tailnet/netns-nodes.sh`.

> Note: `netns-nodes.sh up` chmods each node socket to 0666 so non-root test runs can reach it. The sockets are in a 0700 state dir and the nodes are ephemeral test nodes; do not reuse this on a real host.

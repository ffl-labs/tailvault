# Design note: embedded tsnet as the default tailnet attachment

**Status: DECIDED by the user — embedded tsnet becomes the default install; the sidecar stays as a documented alternative.**
**The default is flipped:** `DefaultMode` in `internal/tailnet` is `tsnet` (OSS-5); a configured tailscaled socket with no mode implies `sidecar`. See §6.

> **Correction:** the server does not run on Headscale today, because it needs a MagicDNS HTTPS certificate. The Headscale notes below cover the tailnet connection only; see [headscale.md](../headscale.md).

Branch: merged to `main` (the spike). The reference deployments (compose, systemd, Helm) are in `deploy/`, indexed by [`docs/deploy.md`](../deploy.md). Each sets `TAILVAULT_TAILNET_MODE` explicitly; the built-in `DefaultMode` is also `tsnet` now.

## 1. How the sidecar is wired today

- `deploy/compose/compose.sidecar.yaml` (this file was `deploy/compose.yaml` when the spike was written): a `tailscale/tailscale` container (`ts`, kernel mode: `/dev/net/tun`, `NET_ADMIN`, `TS_USERSPACE=false`) holds the node. `tailvault` and the backup job use `network_mode: service:ts`, i.e. they share its network namespace, so they listen on the node's `100.x` address and see peers' real source addresses.
- LocalAPI is a unix socket (`TAILVAULT_TS_SOCKET`, `/var/run/tailscale/tailscaled.sock`) in a shared `ts-sock` volume. tailscaled only permits non-root users (the vault's uid) via `--operator`.
- Identity: `internal/identity.Resolver` calls `WhoIs` on the **TCP source address** of every connection. Non-tailnet sources are refused (`ErrNotTailnetAddr`). Userspace sidecars are rejected on purpose: they proxy to the app over loopback, so the source is `127.0.0.1`, which every local process shares (`docs/tailscale-sidecar.md`).
- TLS: `Resolver.TLSConfig` fetches the MagicDNS cert per handshake with LocalAPI `CertPair`; `CertDomain` comes from LocalAPI status.
- keyd: the vault verifies keyd (`tag:tailvault-keyd`) with `keyd.NewLocalAPIResolver(socket)` on the dialled address before sending anything. keyd itself runs on a host with a normal tailscaled and is unchanged.
- App capabilities (`tailvault.local/cap/agent`, `.../keyd`) arrive in the `WhoIs` response `CapMap`, which tailscaled derives from `grants` with `app` in the tailnet policy (packet-filter cap rules). `identity.FilterCaps` keeps only `tailvault.local/*`.

## 2. What the spike adds

New package `internal/tailnet` and a `--tailnet-mode=sidecar|tsnet` flag (env `TAILVAULT_TAILNET_MODE`) on `tailvault server`:

| Flag | Env | Notes |
|---|---|---|
| `--tailnet-mode` | `TAILVAULT_TAILNET_MODE` | `tsnet` (default) or `sidecar`; a configured `--ts-socket` with no mode implies `sidecar` |
| `--ts-state-dir` | `TAILVAULT_TS_STATE_DIR` | default `<data>/tsnet`, mode 0700; must persist across restarts |
| `--ts-authkey-file` | `TAILVAULT_TS_AUTHKEY_FILE` | preferred; also `TAILVAULT_TS_AUTHKEY` (e.g. `tskey-auth-XXXX`). Only needed on first boot |
| `--ts-control-url` | `TAILVAULT_TS_CONTROL_URL` | Headscale, e.g. `https://headscale.example.com` |
| `--ts-hostname`, `--ts-tags`, `--ts-ephemeral` | `TAILVAULT_TS_HOSTNAME/TAGS/EPHEMERAL` | default hostname `tailvault` |

Behaviour: in tsnet mode `api.Run` starts a `tsnet.Server`, waits for `Up`, uses `Server.LocalClient()` as the `identity.LocalAPI` (same `Resolver`, same `WhoIs`/`CertPair`), and takes both listeners (`:8443` TLS, `:8080` broker) from `Server.Listen`. keyd is dialled through `Server.Dial` and verified with `keyd.NewClientResolver(lc)` (WhoIs through the embedded node). Sidecar mode takes the same code path with `net.Listen` and the socket-backed resolver, so it is unchanged. The auth key is never logged: tsnet's `Logf` is discarded, `UserLogf` goes to debug with the key redacted, and a first boot that needs an interactive login (no auth key and no stored state, or an expired stored node key) fails fast within about a second with an error that names the settings (`TAILVAULT_TS_AUTHKEY_FILE` / `TAILVAULT_TS_AUTHKEY`), not the value. tsnet's own `Up` would wait for that login forever, so the node state is polled alongside it (`TestStartFailsFastWithoutAuthKey`). Mode `sidecar` with an auth key or control URL is a startup error; sidecar with `--ts-state-dir`, hostname, tags or ephemeral logs a warning (they are ignored).

Outbound traffic: in tsnet mode the host has no route into the tailnet and cannot resolve MagicDNS, so the node is also wired in as the dialer and resolver for the broker's egress guard (`egress.Guard.Dialer/Resolver`) and for the `pg` lease provider's admin connection (`pgx` `DialFunc/LookupFunc`). Tailnet node names (short or FQDN) resolve from the node's peer list, anything else falls back to the system resolver. The guard's SSRF checks still run on the resolved addresses, so `internal: true` upstreams on 100.64/10 behave as in sidecar mode (`TestEgressViaNode`). Not covered: other outbound clients (webhook/ntfy notifiers, OIDC/importers) still use the host network, which is correct for public endpoints but means they cannot target tailnet-only hosts in tsnet mode.

Small changes outside the new package (S-slice contracts untouched): `keyd.ClientConfig.Dial` and `keyd.NewClientResolver`; `api.Options.Tailnet`.

### Evidence

`internal/tailnet/tailnet_test.go::TestTSNetWhoIs` runs the vault as an embedded node against an in-process `testcontrol` server with a tagged agent node, no real tailnet:

```
WhoIs(100.64.0.2:45897) -> node="agent-one.example.ts.net" tags=[tag:agent-test] caps={"tailvault.local/cap/agent":[{"profiles":["demo-profile"]}]}
--- PASS: TestTSNetWhoIs
```

It also asserts the accepted connection's source is the peer's real tailnet address (not loopback) and that non-`tailvault.local/` caps are filtered. Note that testcontrol models the grant with `SetGlobalAppCaps`; it confirms the cap path through the packet filter, not a hand-written policy file.

Also in-process against `testcontrol` (all in `internal/tailnet/tailnet_net_test.go`):

- `TestKeydOverTSNet`: `keyd.NewAuthenticatedClient{Dial: vault.Dial, Resolver: keyd.NewClientResolver(vault.LC)}` succeeds against a peer tagged `tag:tailvault-keyd` and is refused for a peer with another tag, with zero requests reaching that peer.
- `TestStartFailsFastWithoutAuthKey`: `RequireAuth` control server, no key: `Start` returns the named-setting error promptly instead of hanging.
- `TestEgressViaNode`: a MagicDNS short name and FQDN resolve through the node and an HTTP request reaches a tailnet peer through the node dialer.

Not verified: real control plane (Tailscale SaaS or Headscale) and MagicDNS cert issuance via tsnet `CertPair` (needs HTTPS enabled in a real tailnet). These need a live tailnet; see "Human run steps".

Wiring tests (each goes red when its wiring line is removed; checked by mutation):

- `TestEgressGuardViaNode` (`internal/tailnet`, testcontrol): `egress.Guard{Dialer: node, Resolver: node}.Client(svc)` with `Internal: true` reaches a tsnet peer by MagicDNS short name; the same host with `Internal: false` is refused with `upstream_blocked` by the SSRF check.
- `TestWireBrokerEgressUsesDepsNet`, `TestWirePGProviderUsesDepsNet` (`internal/api`): `Wire` with recording `Deps.Dialer/Resolver`; the broker guard and the pg provider resolve and dial through them.
- `TestChooseNet` (`internal/api`): `Run`'s tsnet-vs-sidecar choice (egress dialer/resolver, keyd `Dial` and peer resolver) lives in `chooseNet`, `netChoice.deps` and `netChoice.keydConfig`, tested for both modes. `TestOpenListeners` covers listener selection (below).
- `TestIssueThroughDialerAndResolver` (`internal/lease/pg`): the package's embedded Postgres, a recording `Dialer`, and a `Resolver` mapping `pg.example.ts.net` to 127.0.0.1. The lease succeeds, the recorders show both were used, and the same DSN fails without them.

Residual: the single call sites inside `Run` (`chooseNet(...)`, `netw.deps(...)`, `openListeners(... node.Mode == ModeTSNet ...)`) run only with a live `Run`, which needs a real MagicDNS certificate domain, so they are not unit-tested.

Listeners: main's INPUT-4 binds a hostless `--listen`/`--broker-http` to the node's tailnet IPs with host `net.Listen`. The host does not own tsnet IPs, so in tsnet mode `openListeners` takes both listeners from `node.Listen` and skips `listenHosts`/`listenAll`. `--allow-non-tailnet` and an explicit host that is not a tailnet IP are startup errors in tsnet mode. Sidecar mode keeps the INPUT-4 path unchanged.

## 3. Options

1. **tsnet default, sidecar unsupported.** Simplest docs; breaks existing installs and anyone who wants kernel networking/subnet routes.
2. **Sidecar default, tsnet optional.** Zero change; keeps the main onboarding hurdle (a second container, tun device, `NET_ADMIN`, socket volume, uid matching).
3. **Both supported, tsnet default (chosen).** One container for new users; sidecar remains for existing deployments and people who already run tailscaled on the host.

## 4. Tradeoffs (tsnet vs sidecar)

| Topic | tsnet (embedded) | sidecar |
|---|---|---|
| Binary size | `tailvault` 29.9 MB → 42.2 MB (+12.3 MB, +41%), stripped `CGO_ENABLED=0` linux/amd64, measured on this spike. Container image shrinks by the whole tailscale image (one container instead of two) | no change |
| Privileges | none: no tun, no `NET_ADMIN`, no shared netns | needs `/dev/net/tun` + `NET_ADMIN` + shared netns |
| Networking performance | userspace netstack: more CPU per packet and lower peak throughput than kernel WireGuard. Vault traffic is small JSON requests, so it is irrelevant for this workload. Not benchmarked | kernel mode, fastest |
| Source address | peer's real `100.x` (verified in the test); no loopback-proxy issue, so the userspace objection in `docs/tailscale-sidecar.md` does not apply to tsnet | real `100.x` only in kernel mode |
| State | one more directory to persist (`ts-state-dir`, holds the node private key; treat like `--data`). Losing it creates a new node and needs a new auth key | `ts-state` volume on the sidecar; the vault itself holds none |
| Key rotation / expiry | node key expiry applies as usual: use a **tagged** node (tagged nodes do not expire by default) or the vault drops off the tailnet. Auth keys are single-use bootstrap; rotate by issuing a new key and re-registering with a fresh state dir. Disable key expiry for `tag:tailvault` in the admin console | same expiry rules |
| Ephemeral nodes | `--ts-ephemeral` makes the node vanish when offline. Fine for throwaway demos, wrong for production (the node name, IP and policy matches can change on re-registration). Default off | via `TS_EXTRA_ARGS` on the sidecar |
| App-capability grants | identical mechanism: policy `grants` with `app` caps for `tailvault.local/cap/agent` and `.../keyd` are delivered by control into the embedded node's packet filter and surface in `WhoIs.CapMap`. The policy must target the vault's tag (`dst: tag:tailvault`). Nothing about grant delivery differs by mode | same |
| Tags | `--ts-tags` requests tags (must be permitted by `tagOwners` / a tagged auth key); simplest is a tagged auth key | tags come from the sidecar's auth key |
| Headscale | `--ts-control-url`; supported by tsnet. Verified on Headscale v0.29.8 only (WhoIs, tags via tagged pre-auth keys, ACLs, `grants` app caps); see [headscale.md](../headscale.md); leave `TAILVAULT_TS_TAGS` unset there | `TS_EXTRA_ARGS=--login-server=...` |
| Container ergonomics | one container, one volume, one env var for the key | two containers, three volumes/sockets, uid coupling between `--operator` and the vault user |
| systemd ergonomics | a single unit with `Environment=TAILVAULT_TAILNET_MODE=tsnet`, `StateDirectory=tailvault`; no host tailscaled needed. A host that already runs tailscaled gets a second node (own name/IP) | the host tailscaled is shared with other services; point `--ts-socket` at it |
| Debuggability | no `tailscale` CLI inside the container; use the vault's logs and the admin console | `tailscale status/ping` available |
| Supply chain | tailscale code is compiled into the vault; a tailscale CVE means rebuilding tailvault (govulncheck already pinned in `tools/`) | tailscale image updates independently (pinned by digest today) |
| Egress to tailnet-internal upstreams and tailnet Postgres | the node is the egress dialer and resolver (broker guard, `pg` leases); MagicDNS names resolve from the peer list. Other outbound clients (notifiers, importers) use the host network | shared netns routes 100.64/10 and resolves MagicDNS for everything |
| First boot without credentials | fails fast with a named-setting error | the sidecar owns login; the vault just sees no LocalAPI identity until it is up |
| keyd | keyd is unchanged (host tailscale node). The vault reaches it through the tsnet node | the vault shares the sidecar's netns |

## 5. Migration path for existing sidecar users

No forced migration; sidecar mode keeps working with the same flags and env. **Existing sidecar users who use `internal: true` services on tailnet addresses or tailnet-hosted Postgres leases keep working in either mode** (the node is the egress dialer in tsnet mode), but verify with one request per internal service after switching; non-broker outbound clients (notifiers, importers) cannot reach tailnet-only hosts in tsnet mode, so stay on sidecar if you depend on that.

To move to tsnet (do it in a maintenance window; the node identity changes):

1. In the tailnet admin, create a tagged (`tag:tailvault`), non-ephemeral, reusable-off auth key. Store it in a file (`chmod 600`).
2. Stop the stack. Remove the `ts` service and the `network_mode: service:ts` lines; publish nothing (tsnet listens on the tailnet only). Mount a persistent volume at the state dir.
3. Set `TAILVAULT_TAILNET_MODE=tsnet`, `TAILVAULT_TS_AUTHKEY_FILE`, `TAILVAULT_TS_STATE_DIR`, `TAILVAULT_TS_TAGS=tag:tailvault`. Use the same hostname as the old node so the MagicDNS name (and the WebAuthn RP ID / passkeys, which are bound to it) does not change. **Delete the old node in the admin console first**, or the new node gets `tailvault-1`.
4. Start; confirm `/readyz` and a test agent request. Policy needs no change if it already targets `tag:tailvault`.
5. Remove the old `ts-state` and `ts-sock` volumes after a week. The backup job (`tailvault backup`) still verifies keyd via a LocalAPI socket; keep it on the sidecar/host tailscaled until it also supports tsnet (see below).

Rollback: stop, restore the old compose file, start. The data dir is not touched by either mode.

## 6. Recommendation

Go with option 3: both supported, tsnet default for new installs, sidecar documented as the alternative. Rationale: it removes the largest first-run hurdle (tun device, `NET_ADMIN`, shared netns, socket permissions) with a ~12 MB size cost and no behaviour change to identity, grants, egress to tailnet hosts or the data model (other than that non-broker outbound clients stay on the host network); the performance cost does not matter for this traffic. Do it in this order:

1. Merge the spike (flag + tests) with `DefaultMode = sidecar`.
2. Flip `DefaultMode` to `tsnet`, add the single-service compose and keep the sidecar compose, update README/operator guide/RUNBOOK, add the systemd single-unit example. **Done (reference deployments):** `deploy/compose/compose.yaml` (tsnet, single service) and `compose.sidecar.yaml`, `deploy/systemd/`, `deploy/helm/`, docs updated, all setting the mode explicitly. **Done (default flip):** `tailnet.DefaultMode` is now `tsnet`, no test relied on the sidecar default; only `internal/tailnet` `TestValidate` changed, and `CHANGELOG.md` records the breaking default. **Decision:** a configured tailscaled socket (`--ts-socket` or `TAILVAULT_TS_SOCKET`) with no explicit mode implies `sidecar`, so deployments that already pass a socket upgrade without changes; an explicit `TAILVAULT_TAILNET_MODE` always wins. Sidecar deployments using tailscale's default socket path with nothing set must add `TAILVAULT_TAILNET_MODE=sidecar`. **Still open:** none for this step.

## 7. What remains (not in this spike)

- Flip the default and rewrite the deploy files/docs (step 2 above). `deploy/deploy_test.go` and doc-drift tests will need updating.
- `tailvault backup` (`cmd/tailvault/backup.go`) still talks to a LocalAPI socket for keyd verification; it needs the same `tailnet` abstraction (or a tsnet-mode story such as running it in-process).
- Auth-key handling on restart: once state exists the key is ignored; consider warning when both are set.
- Auth-key expiry/rotation runbook and a `tailvault doctor` check that the node is tagged and not expiring.
- Cert issuance: tsnet's `CertPair` needs HTTPS enabled in the tailnet; add a clear error (the existing `CertDomain` error already mentions it).
- Zero-touch upgrade for existing sidecar users (see step 2 note).

## 8. Human run steps (live check)

Needs a real tailnet (or Headscale) and an auth key; do not paste the key anywhere shared.

1. `printf '%s' 'tskey-auth-XXXX' > ./ts.key && chmod 600 ./ts.key` (use a tagged key for `tag:tailvault`).
2. Run keyd as today, then
   `tailvault server --tailnet-mode=tsnet --ts-state-dir ./tsstate --ts-authkey-file ./ts.key --ts-tags tag:tailvault --keyd-url https://tailvault-keyd.example.ts.net --operators you@example.com`
   (add `--ts-control-url https://headscale.example.com` for Headscale).
3. From an agent node with a `tailvault.local/cap/agent` grant: `curl https://tailvault.example.ts.net:8443/healthz`; expect success, and check that an ungranted tagged node gets `not_granted`.
4. Restart without the key flag; the node should come back from `./tsstate`.

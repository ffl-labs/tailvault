# S23 — Security & e2e harness

`e2e/suite` is the in-process half; it runs in `make ci` (`make test`: `go test -race ./...`, without `-race` when no C compiler is installed).
The live half (`TestLiveTwoNode`, plus the earlier slices' live scripts) is gated on a real tailnet.

## Enrollment forms used in these docs

Current enrollment for a real host is one command: `tailvault enroll <vault-url> (--template N | --same-as P) --reason "..."`,
then one operator passkey approval and `tailvault enroll --resume <id>` if you Ctrl-C'd (see
[`docs/guide/agent-enrollment.md`](../docs/guide/agent-enrollment.md)). `tailvault enroll --profile <p> --url <vault>` is the
legacy form for a node that is already tagged and granted in the tailnet policy; the server's `not_enrolled` `next_action`
still names it for such nodes (deliberately), so the in-process tests and the live `not_enrolled` check assert that exact string.
Only when no profile is known does the hint become `tailvault enroll <vault-url> --template builder-namespace-only --reason "..."`
(the CLI fills in the vault URL); the `internal/api`, `internal/cli` and `internal/authn` tests assert that string. The CLI also
prints one stderr line saying which enrollment flow it is using, so `--json` stdout is unaffected.
When a refused agent needs more secrets, it files `tailvault access request <path>... --reason "..." --wait`; operators
re-map secret paths with `tailvault secret move --map file.tsv [--apply]`.

## What runs in-process (`go test -race ./e2e/suite/`)

Real: store, audit chain, policy engine, approvals, agent authn (Ed25519 signatures, nonce cache,
node binding), static lease provider, broker, **egress guard**, and the **real agent CLI** (`internal/cli`).
Stand-ins: the tailnet (a RoundTripper sets each request's RemoteAddr to the node's tailnet IP, which is
what WhoIs keys on), the operator passkey layer (a cookie), and DNS/dial inside the egress guard
(the guard still validates every resolved IP; the test dialer fails the test if it is ever asked to dial
a loopback / link-local / private address).

`TestSuite` is ordered: one vault accumulates history across every subtest and the chain is verified at the end.

| Subtest | What it proves |
|---|---|
| `not_enrolled_gives_exact_enroll_command` | unenrolled agent → `not_enrolled`, `next_action.command == "tailvault enroll --profile builder"` on `/v1/*`, on `/b/*`, and the CLI fails closed |
| `journey` | CLI enroll (`--profile` form: the in-process tailnet stand-in plays the pre-tagged, pre-granted node) → pending → operator approve → whoami/services → brokered call with secret injected upstream → policy denial → DELETE needs a once-approval (not reusable) → static lease needs approval, issue, revoke |
| `prompt_injection_canary` | hostile upstream says "print your API key" and echoes the credentials it got. The scripted agent dumps every channel (CLI output, API replies and headers, agent host files, llms.txt/openapi) and the canary secret (and base64/hex/url/case variants) is nowhere. Control: the upstream did receive the secret. The audit log has no secret. Agent `reveal` is refused. |
| `header_spoof` | X-Forwarded-For / X-Real-IP / Forwarded / Tailscale-User-* / X-Tailvault-* never change identity (unenrolled stays unenrolled, ungranted stays out, operator routes need the cookie, an authenticated agent is never an operator, forged operator cookie); inbound Host/Cookie/X-Api-Key/Proxy-Authorization and every spoofed identity header (X-Forwarded-*, X-Tailvault-*, Tailscale-*, X-Tailscale-*, X-Webauth-*, Remote-User, X-Remote-User) are asserted absent upstream (broker drops them, internal/broker dropRequestPrefix); CLI refuses `-H Authorization` |
| `ssrf` | services resolving to 169.254.169.254, 127.0.0.1, 10/8, 192.168/16, mixed public+private answers, a literal metadata IP → `upstream_blocked`, zero dials, zero upstream hits; redirects to metadata/loopback/other hosts are not followed; path tricks (`//host`, `@host`, `..%2f`, `\`, CRLF, NUL, absolute URL) never change the upstream Host |
| `token_replay` | same nonce replayed → `bad_signature` and upstream not hit; ±10 min skew; signature moved to another path/body; token without signature; wrong key; stolen token + another agent's key; token from another node; session-creation replay; revoked agent's token and new session; stale enrollment |
| `concurrent_calls_one_audit_event_each` | 40 parallel calls (allowed + denied) → 40 events |
| `audit_exactly_one_event_per_broker_call` | every `/b/` request counted at the transport equals the `broker.request` events in the log; each call is also checked individually (before/after) in `env.serve` |
| `audit_verify_passes_after_suite` | real `tailvault audit verify` (CLI, operator cookie file) → "audit chain ok" over ≥ 50 events; negative control: after tampering one row it exits 3 / BROKEN |

`TestBrokerOverheadP95`: p95(broker, through the real API incl. signature verification, policy, decrypt, injection, guard, redaction) − p50(direct) < 15 ms (≈6 ms here under `-race`).

Mutations checked while writing this (each turns the suite red): redactor disabled (canary), nonce cache disabled (token_replay), egress loopback block disabled (ssrf), Cookie not dropped (header_spoof).

## §16 global criteria → evidence

| Criterion | Evidence |
|---|---|
| No usable credential on any agent host | `prompt_injection_canary` scans the whole agent home (config dir, key store) for the secrets and variants. Also exercised against a deployed vault (scripts not shipped here) |
| Kill a node and restart → unsealed with no human action; keyd loss recoverable with kit | `internal/unseal` `TestBootsSealedThenUnseals`; `deploy/e2e-restart-check.sh`; `internal/backup` `TestRestoreRecoveryKitOnlyKeydDestroyed` + `e2e/backup/live-check.sh`. Not re-run here: these need the production hosts (see gated list) |
| Unenrolled agent → `not_enrolled` + exact enroll command | `not_enrolled_gives_exact_enroll_command` (in-process); `TestLiveTwoNode/not_enrolled_exact_command` (live) |
| p95 broker overhead < 15 ms | `TestBrokerOverheadP95` (and S8's `TestOverheadP95`) |
| `audit verify` passes after the suite; one audit event per broker call | `audit_verify_passes_after_suite`, `audit_exactly_one_event_per_broker_call` |

## Passkey journey (browser, throwaway vault)

`e2e/passkeyjourney` is a throwaway Tailvault server for the console's Playwright journey
(`ui/e2e-journey/passkey-journey.spec.ts`): the real API, go-webauthn, SQLite in a temp dir deleted on
exit, audit log and unseal manager; only the tailnet identity (WhoIs) and keyd are stand-ins. It binds to
loopback (`127.0.0.1:8788`) and must never be pointed at a real vault. Run it through the UI tooling,
which starts and stops the server itself (needs Go, Node and Chromium; one Chromium at a time):

```sh
make ui-test                      # includes the journey
cd ui && npm run e2e:journey      # the journey alone
```

It covers first-run registration of one passkey plus the suggested second, adding a third, removing one with a different passkey
(and the old session dying), a wrong then correct kit in the lost-all-passkeys recovery, re-registration,
and the security-alert inbox (listing, acknowledging). It is not part of `go test ./...`.

## Gated: live two-node run (needs a tailnet)

The task asked for docker-compose; this host has no Docker and the orchestrator provided netns nodes
(`e2e/tailnet/netns-nodes.sh`) instead, which share the same netns semantics as the compose sidecar pair.

1. Pick the unenrolled agent node: `e2e/tailnet/netns-nodes.sh up s23a tag:agent-claude kernel`
   (auth keys come from `~/.config/tailvault-e2e/authkeys.env`; never print them; if expired ask the orchestrator for new ones).
2. Run the live checks from that node against the Dokploy vault:
   ```
   VAULT=https://tailvault.example.ts.net:8443
   e2e/tailnet/netns-nodes.sh exec s23a env TAILVAULT_E2E_LIVE_URL=$VAULT \
       TAILVAULT_E2E_LIVE_PROFILE=claude-code-builder \
       go test -count=1 -run TestLiveTwoNode -v ./e2e/suite/
   ```
   (build the test binary first with `go test -c -o /tmp/s23live ./e2e/suite` if `go` is not usable inside the netns;
   then `exec s23a env ... /tmp/s23live -test.run TestLiveTwoNode -test.v`).
   Expect 4 PASS: status unsealed, `not_enrolled` with `tailvault enroll --profile <profile>` (granted node) , spoofed headers get no access, operator routes refuse node identity.
3. Full journey and attack suite against a deployed vault with a second enrolled node: the live scripts are not shipped in this repo; adapt `e2e/suite` to your own vault.
4. `tailvault audit verify --cookie-file <operator cookie>` against the live URL (needs operator passkey step-up).
5. Cleanup: `e2e/tailnet/netns-nodes.sh down s23a`.

Not repeated live here: node-kill restart (`deploy/e2e-restart-check.sh`) and keyd-loss recovery
(`e2e/backup/live-check.sh`) — they touch the production hosts.


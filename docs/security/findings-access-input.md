# Tailvault security findings: authentication, authorization and input validation

> Snapshot at `a828709`. Some findings below have since been fixed; see the [remediation status in REPORT.md](REPORT.md#remediation-status-as-of-9f2a993).
>
> **SEC-12:** AUTH-4, AUTH-5, AUTH-7 and INPUT-2 to INPUT-5 are fixed; their PoC tests no longer carry the `securityaudit` tag and run in every build. AUTH-8 is documented as an accepted risk. See [docs/security-review-2026.md](../security-review-2026.md).

Defensive review of the owner's own code at `main` @ `a828709` (code identical to `3518d3b`; the two later commits are docs only). Input: `docs/security/threat-model.md` §§3–4, 6.1–6.6, 6.10–6.12 and hypotheses 1–3, 6, 8–10.

This review ran on the same vendor as the builder (a different model, not a different vendor). Earlier build-review approvals were treated as unverified, and every conclusion below comes from reading the code and running it.

## Summary

There is no Critical or High finding. Authentication cannot be skipped on any route I could find. Every agent and operator route has an explicit check. WhoIs fails closed, request signatures cover method, target, body, token, timestamp and nonce, and the console cookie, CSRF and CORS setup is correct. The weaknesses are mostly **confused-deputy and approval-integrity gaps in the broker and policy engine**, a **revocation gap for leases**, **server logs going to `io.Discard` in production**, and **availability problems** that one compromised principal can cause for everyone else.

| ID | Severity | Title | Location | PoC (fails today) |
|---|---|---|---|---|
| AUTH-1 | Medium | Broker forwards HTTP method-override headers, which bypasses the method allow-list | `internal/broker/broker.go:87-109,371-380` | `TestAuditBrokerDropsMethodOverrideHeaders` |
| AUTH-2 | Medium | Once-approvals bind only the first 512 (redacted) body bytes | `internal/broker/broker.go:184-191,584-620`, `internal/approval/approval.go:448-451` | `TestAuditOnceApprovalBindsWholeBody` |
| AUTH-3 | Medium | Revoking an agent leaves its leases (live Postgres roles) active | `internal/authn/agent.go:304-323` | `TestAuditAgentRevokeRevokesLeases` |
| AUTH-9 | Medium | `tailvault server` discards all logs, and break-glass unseal leaves no trace | `cmd/tailvault/server.go:30-61`, `internal/api/run.go:80-114,157-160`, `internal/unseal/unseal.go:200-222` | `TestAuditServerLogsByDefault` |
| INPUT-1 | Medium | Case-sensitive, non-normalising path match lets upstream-equivalent paths skip `approve` rules | `internal/policy/glob.go:103-106,173-204`, `engine.go:156-173` | `TestAuditApproveRuleNotBypassedByPathVariants` |
| AUTH-4 | Low | One replay cache for all agents: one agent can lock every agent out | `internal/authn/agent.go:54-56,96,565-590` | `TestAuditNonceCacheIsPerAgent` |
| AUTH-5 | Low | One passkey-ceremony table (1024) for all operators: one operator node can block login and step-up | `internal/authn/human/human.go:46,181-200` | `TestAuditCeremonyCapIsPerNode` |
| AUTH-6 | Low | `use` (secret-env) is not bound to the writing agent or profile | `internal/secretwrite/secretwrite.go:948-969` | `TestAuditSecretUseIsBoundToWritingProfile` |
| AUTH-7 | Low | Operator can create or rotate injected credentials without step-up | `internal/api/admin.go:529-534,585-590` | `TestAuditCredentialRotateNeedsStepUp` |
| INPUT-2 | Low | `import file` hangs forever on a FIFO (e.g. a compose `env_file`) | `internal/importer/files.go:70-81,709-726` | `TestAuditImportFileDoesNotBlockOnFIFO` |
| INPUT-3 | Low | Internal-mode egress allows cloud-metadata and quad-100 addresses | `internal/egress/guard.go:60-62,122-124` | `TestAuditInternalModeStillDeniesMetadata` |
| INPUT-4 | Low | Pre-auth routes ignore the source address; listeners bind all interfaces by default | `internal/contract/names.go:35-36`, `internal/api/api.go:198-213`, `internal/unseal/http.go:132-153` | `TestAuditPublicRoutesRefuseNonTailnetSources` |
| INPUT-5 | Low | No read or body deadline on the HTTP servers (slow-body resource hold) | `internal/api/run.go:345-358` | none (see entry) |
| AUTH-8 | Info | `allow_reveal` is enforced only by the CLI; the API returns lease material to any agent allowed the lease | `internal/api/leases.go:94-108,199-202` | existing `TestLeaseMetadataByDefaultMaterialOnRequest` |

### Running the PoCs

The regression tests sit behind the `securityaudit` build tag, so `main`'s CI stays green until the fixes land. Each test asserts the **safe** behaviour and **fails on `a828709`**.

```sh
export GOFLAGS=-p=2 GOMAXPROCS=2
go test -tags securityaudit -run TestAudit -count=1 \
  ./internal/api ./internal/authn ./internal/authn/human ./internal/policy \
  ./internal/importer ./internal/egress
```

Observed on this host: all 12 tests fail, with the messages quoted in each finding. INPUT-5 is the only finding without a test. When a finding is fixed, remove the build tag from its test so it keeps guarding the fix.

| File | Tests |
|---|---|
| `internal/api/zz_audit_access_test.go` | AUTH-1, AUTH-2, AUTH-3, AUTH-6, AUTH-7, INPUT-4 (real `api.Server`, SQLite store, audit chain, policy engine, approvals, agent authn, broker; only the upstream, the identity resolver and the passkey layer are stubbed) |
| `internal/api/zz_audit_logging_test.go` | AUTH-9 |
| `internal/authn/zz_audit_nonce_test.go` | AUTH-4 |
| `internal/authn/human/zz_audit_ceremony_test.go` | AUTH-5 |
| `internal/policy/zz_audit_pathcase_test.go` | INPUT-1 |
| `internal/importer/zz_audit_fifo_test.go` | INPUT-2 |
| `internal/egress/zz_audit_metadata_test.go` | INPUT-3 |

The fuzz harnesses (no tag; they pass and run their seeds in normal `go test`) are listed under [Fuzzing](#fuzzing).

---

## Findings

### AUTH-1 — Broker forwards HTTP method-override headers (Medium)

**Where:** `internal/broker/broker.go:87-109` (drop lists) and `:371-380` (header copy loop).

**What:** The policy decides on the request-line method (`broker.go:173-177`). The broker forwards every header that is not on the drop list. `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override` are not on it. Underscore spellings are canonicalised to the dash form on the way out (`:374`), which makes them more likely to be honoured. Policy also ignores the query string by design, so `?_method=DELETE` is forwarded too.

**When it matters:** The upstream honours method override. Examples: Google APIs (`X-HTTP-Method-Override` on POST), Rails/Rack `MethodOverride` (`_method`), Laravel and Symfony (`X-HTTP-Method-Override` / `_method` on POST), ASP.NET, Express `method-override`, and many API gateways. Any profile allowed POST (typical for LLM and SaaS APIs) or GET on such an upstream can then run PUT, PATCH or DELETE on the allowed paths with the vault's credential, and never meets an `approve: DELETE` rule.

**Why Medium:** It is a full bypass of the method allow-list and of approval gates (threat-model hypothesis 1). It depends on upstream behaviour, and the path stays policy-constrained.

**PoC:** `TestAuditBrokerDropsMethodOverrideHeaders`. Profile `builder` may only `GET /repos/acme/**`.
```
policy allows only GET, but the broker forwarded X-Http-Method-Override: [DELETE] upstream
… X-Http-Method: [DELETE] … X-Method-Override: [DELETE] … (and the X_HTTP_Method_Override spelling, re-emitted as X-Http-Method-Override)
```

**Fix:**
1. Add `X-Http-Method-Override`, `X-Http-Method` and `X-Method-Override` to `dropRequest`, or better, refuse such requests with `invalid_request` so the agent learns it cannot do this.
2. For query and body `_method`, add a per-service `deny_query: [...]` (default `[_method]`) enforced in `upstreamURL`, and document the residual for form bodies.
3. Keep the header list in one place shared with the fwdproxy path.

### AUTH-2 — Once-approvals bind only a 512-byte redacted body preview (Medium)

**Where:** `internal/broker/broker.go:184-191` sets `action.BodyPreview` from `peekBody` (`:584-620`, `previewMax = 512`, JSON values of password/token/secret… keys replaced by `***`). `internal/approval/approval.go:448-451` consumes a once-approval when `r.Action == a`, comparing the struct including `BodyPreview`.

**What:** The operator approves a request whose body they saw only as a truncated, redacted preview. The agent can then spend that approval on a **different** request with the same method, path, query and first 512 bytes, but any tail. Two bodies that differ only in redacted JSON values also collapse to the same preview.

**When it matters:** An `approve` rule covers a method with a body (POST, PUT, PATCH, DELETE), and the agent is prompt-injected. Example: approve "delete branch `feature-123`", then send a padded body ending in `"ref":"refs/heads/main"`.

**Why Medium:** It breaks the integrity guarantee of the human-in-the-loop control. Exploiting it needs a pending approval the operator actually grants.

**PoC:** `TestAuditOnceApprovalBindsWholeBody`.
```
operator approved body ending "ref\":\"refs/heads/feature-123\"}", but the approval was spent on a different body;
upstream received ..."\",\"ref\":\"refs/heads/main\"}"
```

**Fix:**
1. Add `BodySHA256` (hex of the **full** request body) to the approval action. Compute it in the broker before `Consume` (the body is already bounded by authn at 10 MiB) and compare it on consume.
2. Show the hash and the full length on the approval card, with a "truncated" marker.
3. Optionally keep the approved body server-side and forward exactly that.
4. Window-scope approvals are by design not body-bound; say so in the UI.

### AUTH-3 — Agent revocation does not revoke the agent's leases (Medium)

**Where:** `internal/authn/agent.go:304-323`. `Revoke` sets the status and deletes sessions only. Nothing in `internal/lease` reacts to agent status (`grep AgentRevoked` finds only authn).

**What:** After an operator revokes a compromised agent, the agent's dynamic Postgres role (`VALID UNTIL` up to `max_ttl`, 4 h in the docs example) keeps working, and its SSH certificate stays valid until expiry. The same applies when an agent key reaches `key_ttl`. SPEC §6 says the Postgres provider "revokes and drops the role on expiry or revocation". Operators reasonably expect the revoke button to be a kill switch.

**When it matters:** Exactly in incident response: the credential has already been delivered to the compromised host.

**Why Medium:** It leaves the attacker hours of database access after the operator has acted.

**PoC:** `TestAuditAgentRevokeRevokesLeases`.
```
agent agt_… revoked, but its lease lse_… is still active until 05:35:23 and the provider was never asked to drop the role (provider revokes: [])
```

**Fix:**
1. After the revoke transaction commits, list `LeaseFilter{AgentID, Status: active}` and call `Leases.Revoke` on each, using `context.WithoutCancel` plus a timeout and an operator actor. Audit each revocation, and on failure leave the lease for the reaper.
2. Let the reaper also finish active leases whose agent is not `active` or has expired (this covers key expiry and lost revokes).
3. Expire the agent's pending and approved approvals.
4. Document that issued SSH certificates cannot be recalled before `ttl`.

### AUTH-9 — The server discards all logs; break-glass unseal leaves no trace (Medium)

**Where:**
- `cmd/tailvault/server.go:30-61`: `runServer` never sets `api.Options.Log`.
- `internal/api/run.go:157-160`: `Wire` falls back to `slog.New(slog.NewTextHandler(io.Discard, nil))`. `OptionsFromEnv` (`:80-114`) never builds a logger.
- `contract.EnvLogLevel` (`TAILVAULT_LOG_LEVEL`) is declared in `internal/contract/names.go:47`, documented in the threat model, and read nowhere.
- `internal/unseal/unseal.go:200-222`: `UnsealWithRecovery` reports success only through `m.log.Warn` and writes no audit event. `unseal.Manager` has no audit dependency at all.

`keyd` is unaffected: it logs to stderr (`internal/keyd/run.go:136`).

**What:** In production, the vault's only log sink is `io.Discard`. Lines that matter for detection and incident response are lost:
- `vault unsealed via recovery kit (break-glass)` / `break-glass unseal rejected`: someone holding the kit, or guessing at it, is never noticed;
- `broker audit append failed`: the upstream call has already been made, so an allowed call can happen with **neither** an audit row **nor** a log line, for example when the disk is full;
- `stored policy does not compile; running deny-all`;
- audit checkpoint errors, approval notifier errors, and `could not revoke unrecorded lease`.

**When it matters:** Always, in the shipped deploy. It matters most during an incident or a keyd outage, which is exactly when break-glass gets used.

**Why Medium:** It takes away detection and repudiation controls for authentication-critical events (unseal) and audit failures. There is no direct bypass. It compounds `findings-crypto-storage.md` CRYPTO-1 (unseal accepts any MK): a rogue unseal would be just as silent.

**PoC:** `TestAuditServerLogsByDefault`.
```
OptionsFromEnv leaves Log nil: `tailvault server` discards every log line (break-glass unseal, audit-append failures, deny-all fallback)
```
The break-glass audit gap can be confirmed by reading `unseal.go:200-222` and `internal/unseal` (`grep Append` returns nothing).

**Fix:**
1. In `OptionsFromEnv`, or in `runServer`, default `Log` to `slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: <TAILVAULT_LOG_LEVEL, default info>}))`.
2. After a successful break-glass unseal, append a `system.unseal` audit event (method `recovery_kit`, source peer address). Count rejected attempts and expose them in `/v1/system/status`.
3. Make the broker fail closed or alert when the audit append fails, or at least keep the log line.

### INPUT-1 — Upstream-equivalent path variants skip `approve` rules (Medium)

**Where:** `internal/policy/glob.go:103-106` (exact, case-sensitive segment compare) and `:173-204` (`CanonicalPath` only decodes unreserved escapes and keeps case). `internal/policy/engine.go:156-173` applies approve rules before allow rules on that string.

**What:** `engine.go` promises that "approve rules win over allow rules … so a broad allow can never silently bypass a narrower approval requirement". Matching is byte-exact, but upstreams normalise differently:
- GitHub, the flagship preset, resolves `owner/repo` case-insensitively.
- Servlet, Tomcat, Jetty and Spring strip `;params` from segments.

`DELETE /repos/ACME/prod`, `/repos/acme/Prod`, `/repos/%41cme/prod`, `/repos/acme/prod;x=1` and `/repos/acme;/prod` all miss `approve: /repos/acme/prod` and match `allow: /repos/**`. The upstream then acts on the approval-gated resource.

**When it matters:** A policy has a broad allow and a narrower approve on the same method. This is the pattern the engine comment endorses; for example `allow DELETE /repos/**` with `approve DELETE /repos/acme/prod/**`. Deny-by-default stays sound: a variant that matches *no* rule is still denied.

**Why Medium:** Approval bypass for destructive operations (deleting a GitHub repo) under a plausible policy shape.

**PoC:** `TestAuditApproveRuleNotBypassedByPathVariants` reports 5/5 variants `allowed without approval`.

**Fix:**
1. Make approve matching *looser* than allow matching. Evaluate approve rules against a case-folded path with `;…` stripped from each segment, and allow rules against the strict form.
2. Or add a per-service `paths_case_insensitive: true` (default on for the github preset) that folds both pattern and path.
3. Refuse any path segment containing `;` unless the service opts in.
4. Add a policy warning (`internal/policy/warnings.go`) when an approve rule is nested inside an allow rule of the same method.

### AUTH-4 — Global replay cache: one agent can lock out every agent (Low)

**Where:** `internal/authn/agent.go:54-56` (`MaxNonces = 200_000`), `:96` (one cache per `AgentAuth`), `:565-590` (`add` returns `rate_limited` when full; entries live 121 s). Session challenges (`s|…`) and request signatures (`r|…`) share the cache.

**What:** An enrolled agent that completes about 1,650 signed requests per second (200k ÷ 121 s) fills the cache. Every other agent's requests and new sessions are then refused until entries age out.

**When it matters:** A compromised or prompt-injected agent with a fast link to the vault. Entries are added only after a valid signature, so unauthenticated peers cannot do this.

**Why Low:** Availability only. It needs a valid agent and a sustained high request rate, and the noisy agent is visible in the audit log via broker events.

**PoC:** `TestAuditNonceCacheIsPerAgent`.
```
an unrelated agent is refused because another agent filled the shared replay cache: rate_limited: replay cache full; retry shortly
an unrelated agent cannot even open a session: rate_limited: …
```

**Fix:** Give each principal a quota (for example 5k live nonces per agent ID) and refuse only the agent that exceeds it. Add a per-agent token bucket in `Authenticate`. Keep the global cap only as a memory backstop, sized well above `agents × quota`.

### AUTH-5 — Global passkey-ceremony cap: one operator node blocks the others (Low)

**Where:** `internal/authn/human/human.go:46` (`maxChallenges = 1024`), `:181-200` (`putChallenge` keeps one map with a 5-minute TTL and no per-node or per-login quota). Callers without a session: `RegisterBegin` during the setup window (`passkey.go:91-137`) and `LoginBegin` (`passkey.go:244-261`).

**What:** A process on any operator node can open 1024 ceremonies every 5 minutes. Every operator then gets `429 too many pending ceremonies` on login, step-up and register, and with no step-up there are no approvals, reveals or policy changes. Apart from this cap, no rate limiting exists on the passkey or enroll begin endpoints. Enrollment is bounded per node only by `MaxPendingPerNode = 10` (`authn/agent.go:47,226-232`).

**When it matters:** There are several operators, or one operator device is compromised or runs untrusted code. Tagged and agent nodes cannot do this, because `operatorNode` refuses them first.

**Why Low:** Availability, and it requires an operator-owned device.

**PoC:** `TestAuditCeremonyCapIsPerNode`.
```
alice cannot start a login after another operator node opened 1024 ceremonies: 429 … "too many pending ceremonies"
```

**Fix:** Limit live ceremonies per node ID (for example 8) and per login, and add a small per-node token bucket on all `*/begin` routes. Evict the oldest ceremony of the *same node* instead of refusing everyone.

### AUTH-6 — `use` releases secrets written by other agents or profiles (Low)

**Where:** `internal/secretwrite/secretwrite.go:948-969`. `Env` requires `sec.Origin == agent`, a current version `CreatedBy` some `agt_*`, and the caller's `use` glob. It never compares the writer with the caller.

**What:** If two profiles' globs overlap (a shared `ci/**`), profile B gets profile A's generated credential in plaintext through `POST /v1/agent/secret-env` / `tailvault run --secret`. The addendum (`docs/SPEC-addendum-agent-writes.md:23,62`) calls this the agent's "own namespace", and the threat model (§3) says another profile "must not read or use another profile's … `use` paths". Nothing in policy validation warns about the overlap.

**When it matters:** The policy has overlapping `use` globs, or `use` overlaps another profile's `create`.

**Why Low:** It requires a policy that permits the overlap, but the code gives no backstop.

**PoC:** `TestAuditSecretUseIsBoundToWritingProfile`.
```
profile revealer (agent agt_…) obtained profile builder's agent-written secret in plaintext (32 bytes)
```

**Fix:** Record the writer's profile on the version (or resolve `CreatedBy` to its profile). In `Env`, release only when the writer's profile equals the caller's profile, unless the policy opts in explicitly (`use: {paths, from_profiles: [...]}`). Add a compile-time warning for cross-profile glob overlap.

### AUTH-7 — Injected credentials can be created or rotated without step-up (Low)

**Where:** `internal/api/admin.go:529-534` (`createSecret`) and `:585-590` (`rotateSecret`) use `s.operator`. Rollback, delete, service routing (`putService`), policy apply, import check and audit export all use `s.stepUp`.

**What:** A console session up to 24 h old, with no fresh passkey, can replace `github/pat` with an attacker-owned token (every broker call then acts as the attacker's account) or plant or rotate a `db_admin` or `ssh_ca` secret that later leases use. Changing *where* a credential goes needs step-up (`putService`), but changing *what* the credential is does not.

**When it matters:** An unattended unlocked browser, or a process on the operator node that holds the cookie. The cookie is node-bound, and CSRF is blocked (see the verified controls).

**Why Low:** It needs operator-session access. SPEC §4 does not list rotate among step-up actions, so this is hardening, not a spec violation.

**PoC:** `TestAuditCredentialRotateNeedsStepUp`.
```
operator session without step-up replaced the injected credential of service github: 200
operator session without step-up created a db_admin secret: 201
```

**Fix:** Use `s.stepUp` for `rotateSecret`, and for `createSecret` at least for kinds `db_admin` and `ssh_ca` or paths bound to a service or lease. The importer already requires step-up for `imports/check`, so the CLI flow would need one more assertion.

### INPUT-2 — `import file` blocks forever on a FIFO (Low)

**Where:** `internal/importer/files.go:70-81`. `ReadFile` calls `os.Open` before `IsRegular`, and `os.Open` on a FIFO blocks until a writer appears. Compose `env_file` entries go through the same function (`:709-726`) after a containment check that a FIFO inside the project passes. `ctx` is never consulted. `scan.go:221` already opens with `O_NONBLOCK|O_NOFOLLOW`.

**When it matters:** An operator imports a hostile repo's `docker-compose.yml` (threat-model hypothesis 6). Signal handling uses `NotifyContext`, so Ctrl-C does not interrupt the blocked open either.

**Why Low:** Local DoS of an operator CLI run; no data exposure.

**PoC:** `TestAuditImportFileDoesNotBlockOnFIFO`.
```
compose import blocked >5s opening a FIFO env_file (ctx deadline 2s was ignored)
import file blocked >3s on a FIFO instead of refusing a non-regular file
```

**Fix:** In `ReadFile`, open with `O_RDONLY|O_NONBLOCK` (plus `O_NOFOLLOW` where symlinks are not intended), `Stat` the fd, refuse non-regular files, then clear `O_NONBLOCK` or just read. This is the same pattern as `scan.go:221`.

### INPUT-3 — Internal-mode egress allows metadata and quad-100 addresses (Low)

**Where:** `internal/egress/guard.go:60-62`. `WithInternal` says "Loopback, link-local and metadata stay denied regardless". `:122-124` returns early for internal services, allowing all of 100.64/10 and fc00::/7.

**What:** Those ranges contain Alibaba Cloud metadata (`100.100.100.200`), AWS IMDS over IPv6 (`fd00:ec2::254`), and Tailscale's own quad-100 service (`100.100.100.100`). A service marked `internal: true` whose DNS name an attacker can influence (internal DNS, a typo'd upstream, rebinding of an internal name) is steered there with the vault's credential attached. Non-internal services already block all of these. Agents cannot choose the host, so this is not agent-reachable without control of operator-configured DNS. The broker otherwise **cannot be pointed at internal hosts**, as verified below.

**Why Low:** It needs an operator-defined internal service plus DNS influence.

**PoC:** `TestAuditInternalModeStillDeniesMetadata`.
```
internal-mode dial to metadata/quad-100 address 100.100.100.200 was allowed (dialed [100.100.100.200:443])
… fd00:ec2::254 … 100.100.100.100 …
```

**Fix:** Before the `internal` early return, always deny `100.100.100.0/24` (Tailscale service and Alibaba metadata), `fd00:ec2::/64`, `fd7a:115c:a1e0::53` (quad-100 v6) and any other known metadata IPs. Allow internal services only inside operator-listed CIDRs (`internal_cidrs:`) and not the whole private space.

### INPUT-4 — Pre-auth routes answer any source; listeners bind all interfaces (Low)

**Where:** `internal/contract/names.go:35-36` (`DefaultListen = ":8443"`, `DefaultBrokerHTTP = ":8080"`). `internal/api/api.go:198-213` (`/llms.txt`, `/openapi.json`, `/v1/system/*`, `/ui/`) and `internal/unseal/http.go:132-153` never check that `RemoteAddr` is a tailnet address. Agent and operator auth do check it, through WhoIs, and fail closed.

**What:** In the shipped compose file the vault shares the sidecar's netns and publishes no ports, so only the tailnet and the project bridge reach it. A systemd, bare-metal or host-network deploy (or a mistakenly published port) exposes to the LAN or internet:
- seal state, version and keyd health (`/v1/system/status`);
- the break-glass unseal endpoint, rate-limited per source IP, which a public attacker can rotate;
- the full route and tool map;
- the UI bundle.

**When it matters:** Any deploy that is not the documented sidecar layout. SPEC §1 says there is "no public internet listener by design".

**Why Low:** Exposure and recon. It does not bypass authentication, and the kit is 256-bit.

**PoC:** `TestAuditPublicRoutesRefuseNonTailnetSources`, with source `203.0.113.7`.
```
GET /v1/system/status … answered 200; POST /v1/system/unseal … answered 400 (kit processed); GET /llms.txt … 200; GET /openapi.json … 200
```

**Fix:**
1. Wrap the whole handler (both listeners) in a middleware that refuses any `RemoteAddr` outside 100.64/10 and fd7a:115c:a1e0::/48 before routing, with an explicit `--allow-non-tailnet` escape hatch for tests.
2. Default `--listen` to the node's Tailscale IPs, taken from LocalAPI `Status().Self.TailscaleIPs`.

### INPUT-5 — No read or body deadline on the HTTP servers (Low)

**Where:** `internal/api/run.go:345-358`. Both `http.Server`s set only `ReadHeaderTimeout` (10 s) and `IdleTimeout`. There is no `ReadTimeout` and no per-handler body deadline.

**What:** A tailnet peer can open many connections to unauthenticated routes (`/v1/enroll`, `/v1/auth/session`, passkey begins, unseal) and trickle request bodies (up to 1 MiB via `decodeJSON`). Each connection holds a goroutine and buffer indefinitely. For an authenticated agent, `Authenticate` buffers up to 10 MiB per request (`authn/agent.go:446`). A global `WriteTimeout` cannot be set because of SSE streaming.

**When it matters:** A hostile or compromised tailnet node; availability only. The ACL limits which nodes can reach the port.

**PoC:** No unit test: the servers are constructed inside `api.Run`, so a meaningful test needs a refactor that exposes the `http.Server` options. Manual check against a throwaway vault: open 2,000 connections that each send headers plus `Content-Length: 1000000` and one byte every 9 s, then watch goroutines and RSS grow without bound. I did **not** run this against the live or a throwaway vault.

**Fix:** Set `ReadTimeout` (for example 30 s) on both servers. Body reads after authentication can use `http.NewResponseController(w).SetReadDeadline` per route. Optionally cap concurrent connections per source IP with a `ConnContext` + `ConnState` limiter.

### AUTH-8 — `allow_reveal` is a client-side control (Info)

**Where:** `internal/api/leases.go:94-108,199-202`. The server applies `ActionReveal`, and therefore `allow_reveal`, only when the request sets `reveal: true`. Any agent allowed a lease can send `deliver: "material"` without `reveal` and receive the raw values in the JSON response: the Postgres password, or the static secret after approval.

**What:** This is necessary for `tailvault run`, because the child process needs the material, so the agent host can always read it. SPEC §6 ("Raw values can be printed only with `--reveal`, which requires `allow_reveal`") describes CLI behaviour, but operators may read it as a server-enforced boundary.

**PoC:** The existing `TestLeaseMetadataByDefaultMaterialOnRequest` (`internal/api`) passes and shows material is returned on request.

**Fix:** Docs. State in the operator guide and policy reference that `allow_reveal` only changes what the CLI prints, and that a profile allowed a lease can always obtain its material.

---

## Verified controls (no finding)

Each was checked by reading the code. Where noted, a probe was run or an existing test was re-run (`go test -race` passed; see [Test runs](#test-runs)).

**Agent authentication cannot be skipped.**
- `api.agent` → `AgentAuth.Authenticate` (`authn/agent.go:411-473`) requires all of:
  - `Authorization: Tailvault`;
  - a `Tailvault-Signature` over method, `RequestURI`, body SHA-256, token SHA-256, timestamp and nonce;
  - ±60 s skew;
  - a nonce checked only after the signature verifies;
  - a session bound to the agent, key fingerprint and node, re-checked against live agent status on every request;
  - the WhoIs grant for the profile.
- Fakes are not used in production wiring.
- Tests: `TestTokenReplayFromOtherNodeFails`, `TestReplayedRequestFails`, `TestConcurrentReplayExactlyOneWins`, `TestSkewBeyond60sFails`, `TestRevokedAgentLiveSessionDiesWithinOneRequest`.
- MCP (`mcp/mcp.go:109-129`) authenticates every POST the same way. The in-process API trusts only the context `Caller` (`ContextAgents`). The forward proxy is off by default (threat-model hypothesis 10 stays latent).

**Operator authentication.**
- Passkeys with UV required (`human.go:108-122`). Login is bound to the operator node and login on every request (`session.go:70-112`). Sessions have a 12 h idle and 24 h absolute limit, and the operator list is re-read on every request.
- Step-up is 5 min and bound to the session and node (`passkey.go:395-429`). Clone detection is via the sign counter.
- Agents and tagged nodes are refused before any passkey work (`identity.IsOperatorNode`).

**Session tokens.**
- 32 bytes from `crypto/rand`, base64url, stored only as SHA-256 (`authn/agent.go:386-398`, `human.go:173-179`).
- Agent TTL is 10 min, capped by key expiry. Logout deletes the session server-side and clears the cookie.

**Every route checks authorization.**
- I listed every mux pattern (`api.go:198-263`, plus the passkey and `/v1/system/*` patterns) and each handler's first statement. Agent-only, operator-only and step-up routes match the threat-model table. Also: `rotateSecret`/`createSecret` (AUTH-7); `revokeAgent` uses operator without step-up, which is the safe direction.
- Agents see only their own approvals, leases and secrets (`approvals.go:135-164`, `leases.go:39-41`, `lease/reaper.go:87-90`). An agent with an operator cookie is refused (`api.go:312-316`; `TestAgentOnOperatorRouteIsNotGranted`).

**Console cookie, CSRF and CORS.**
- The cookie is `__Host-tailvault_session`; `Secure` and `HttpOnly` are set and `SameSite=Strict`, with path `/` and no Domain (`session.go:14-24`; `TestCookieAttributes`).
- Non-GET operator requests reject `Sec-Fetch-Site: cross-site`, a mismatched `Origin` and `Origin: null` (`api.go:350-363`; `TestCrossOriginOperatorMutationsRefused`). GET routes are read-only.
- No `Access-Control-*` header is emitted anywhere. The UI has a strict CSP, `frame-ancestors 'none'`, `X-Frame-Options: DENY` and `nosniff` (`ui/ui.go:23,54-57`).
- Note: `*.ts.net` is on the Public Suffix List, so other hosts in the same tailnet are *same-site*. That does not matter here, because the `Origin` check still refuses them.

**Broker cannot be pointed at internal hosts.**
- The upstream host is fixed by operator policy. The agent controls only path and query, and the URL is rebuilt from the service base (`broker.go:477-507`).
- The egress guard enforces scheme, host:port allow-list, no userinfo, DNS resolved once and pinned per dial, every resolved IP checked, private, CGNAT, ULA, metadata, loopback, link-local and transition ranges blocked, same-host redirects only, no https→http downgrade, credentials stripped on redirect, size caps, and scrubbed errors (`egress/guard.go`; `TestDNSRebinding*`, `TestMetadataByHostnameBlocked`, `TestCrossHostRedirectBlocked`, …). Residual: INPUT-3.

**Path handling.**
- The Go mux redirects `..` and `//`.
- The MCP path skips the mux, but `policy.PathSafe` rejects dot segments after up to 4 decodes, including `\`, and `CanonicalPath` rejects encoded `/` and `\` (`glob.go:140-204`).
- Secret paths are restricted to `[A-Za-z0-9._-]` segments (`secretwrite.ValidPath`, `admin.go validSecretPath`).
- Residual: INPUT-1 (case and `;`).

**SQL, shell and templates.**
- SQL: the store uses parameterised queries. Postgres role DDL uses `pgx.Identifier.Sanitize()` for the role and `IN ROLE`, a hex password and a formatted timestamp, and `roleRe` validates role names at compile time (`lease/pg/pg.go:187-188`, `policy/compile.go:309`).
- Shell: no shell is invoked anywhere. `run` execs argv directly with an env-name block list (`LD_*`, `DYLD_*`, `TAILVAULT_*`) and validated file names (`cli/lease.go:103-110,196-200,260`). `op` and `restic` use `exec.CommandContext` with argv.
- Templates: the only template is the `{{secret}}` placeholder in `inject.format` (operator-controlled). A secret containing CR, LF or NUL is refused before injection (`broker.go:348`).

**Archives and symlinks.**
- `.1pux` reads only `export.data` from the zip, with an entry cap and nothing extracted (`onepassword/pux.go:95-110`).
- `scan` and `--rewrite` use `O_NOFOLLOW`, `EvalSymlinks` containment, `Lstat` + `SameFile` re-checks and `O_EXCL` backups (`importer/scan.go:116,173,221`, `rewrite.go:61-77,152,223`).
- Compose `env_file` is confined to the project directory (`files.go:709-725`). Residual: INPUT-2.

**Oversized and malformed input.**
- Limits: JSON 1 MiB with `DisallowUnknownFields` and a trailing-data check (`api.go:367-384`); passkey 64 KiB; unseal 8 KiB; policy 1 MiB; agent body 10 MiB (checked before hashing); MCP body 1 MiB and output 64 KiB; egress request 10 MiB and response 64 MiB; headers 1 MiB.
- Policy YAML rejects anchors, aliases, merge keys, unknown fields, duplicate keys and multiple documents (`policy/parse.go`).
- Importer YAML has an alias-amplification budget (`maxNodes = 50000`).
- Errors are RFC 9457 problems with stable codes.

**Error messages.**
- No stack traces, SQL or store errors reach clients: `storeErr` maps unknown errors to `internal` with an empty detail (`api.go:405-420`), and panics are recovered with only the path logged (`api.go:176-186`). JSON errors echo only field names (`api.go:386-396`).
- Upstream transport errors are scrubbed so the URL, which may contain a query secret, never leaks (`egress/guard.go:400-418`).
- Info only: agents learn the secret *path* a service is bound to when it is missing (`broker.go:262-273`) and their own node name in grant errors.

**Concurrency.** The race detector found no data races in the full suite (see [Test runs](#test-runs)). Code reading found:
- Atomic check-and-insert where needed: the nonce cache (mutex), approval request and consume (`approval.Service.mu`), and policy apply (`policyMu`, the S14 fix).
- Single-winner secret inserts, guarded by the store's unique constraints.
- A per-lease lock in the reaper.

**Defaults.**
- No debug endpoints, `pprof` or verbose error mode exist. Logging is worse than safe: see AUTH-9.
- TLS 1.2 minimum, with the certificate from LocalAPI restricted to the configured SNI.
- The cookie `Secure` flag can be turned off only through the tests-only `CookieInsecure`, which nothing in `run.go` sets.
- Residual: INPUT-4 (bind address) and INPUT-5 (timeouts).

**Environment variables.**
- `TAILVAULT_URL` must be `http(s)` with no userinfo; query and fragment are dropped (`cli/config.go:135-143`).
- Clients that carry credentials (importer vault client, Vault/OpenBao, Infisical, Doppler, Bitwarden) disable redirects (`CheckRedirect → ErrUseLastResponse`), so tokens and cookies are never replayed to a `Location`.
- `TAILVAULT_OPERATORS` is trimmed and compared case-insensitively.
- `TAILVAULT_KEYSTORE` accepts only `file` or `keychain`.
- Info only: `TAILVAULT_URL=http://…` is accepted for agent and operator clients. WireGuard still encrypts the traffic, and the plaintext listener serves only `/b/`.

## Fuzzing

Native Go fuzzing, run one campaign at a time on this host with `GOFLAGS=-p=2 GOMAXPROCS=2 GOMEMLIMIT=1500MiB`, 3 minutes each. New harnesses are in `zz_audit_fuzz_test.go` in each package. Invariants checked: no panic, no hang (5 s ctx for KDBX XML), item output stays within budget, valid `Pair` spans, and a document `CompileDoc` rejects is never loaded. On a compiled policy, `Decide` and `DecideSecret` run without panic for several callers and actions.

| Target | Package | Execs | New coverage | Result |
|---|---|---|---|---|
| `FuzzAuditCompileDoc` (policy YAML parse + compile + decide) | `internal/policy` | 1,918,851 | 185 | no failure |
| `FuzzAuditFileFormats` (auto, dotenv, json, yaml, compose, k8s, tfvars, generic) | `internal/importer` | 886,219 | 375 | no failure |
| `FuzzAuditTFVars` | `internal/importer` | 3,918,869 | 340 | no failure |
| `FuzzDotenv` (existing) | `internal/importer` | 3,623,911 | 202 | no failure |
| `FuzzAuditInnerXML` (KDBX inner header + XML tree + item mapping) | `internal/importer/keepass` | 2,523,049 | 265 | no failure |
| `FuzzAuditPUX` (1Password export.data) | `internal/importer/onepassword` | 1,232,927 | 96 | no failure |
| `FuzzAuditExport` (Bitwarden JSON, plain + encrypted envelope) | `internal/importer/bitwarden` | 21,026 | 10 | no failure (slow: the encrypted-envelope seed runs a real KDF per input) |
| `FuzzGlobMatch` (existing; glob + `PathSafe`) | `internal/policy` | 5,493,453 | 322 | no failure |

To reproduce: `go test ./internal/policy -run '^$' -fuzz '^FuzzAuditCompileDoc$' -fuzztime 3m`, and likewise for the others. The parser-level findings (INPUT-1, INPUT-2) came from code review, not from the fuzzer: both are semantic and do not crash anything.

## Test runs

All runs on this host (Go 1.27.4, `GOFLAGS=-p=2 GOMAXPROCS=2`):

- `go build ./... && go vet ./... && go vet -tags securityaudit ./...`: clean.
- `go test -race -count=1 ./...` (untagged, i.e. what CI runs): **every package ok**. The new fuzz harnesses run their seed corpora and pass. The race detector reported nothing, including `internal/api` (27.7 s), `authn`, `approval`, `audit`, `broker`, `secretwrite` (via `api`), `lease` and `mcp`.
- `go test -tags securityaudit -run TestAudit -count=1 ./internal/{api,authn,authn/human,policy,importer,egress}`: the **12 expected failures**, and nothing else:
  - `api`: `TestAuditBrokerDropsMethodOverrideHeaders`, `TestAuditOnceApprovalBindsWholeBody`, `TestAuditSecretUseIsBoundToWritingProfile`, `TestAuditCredentialRotateNeedsStepUp`, `TestAuditPublicRoutesRefuseNonTailnetSources`, `TestAuditAgentRevokeRevokesLeases`, `TestAuditServerLogsByDefault`;
  - `authn`: `TestAuditNonceCacheIsPerAgent`;
  - `authn/human`: `TestAuditCeremonyCapIsPerNode`;
  - `policy`: `TestAuditApproveRuleNotBypassedByPathVariants`;
  - `importer`: `TestAuditImportFileDoesNotBlockOnFIFO`;
  - `egress`: `TestAuditInternalModeStillDeniesMetadata`.

## Scope, method and gaps

- **Method.** I read every handler in `internal/api`, plus `authn` (agent and human), `identity`, `unseal/http`, `broker`, `egress`, `mcp`, `policy` (parse, glob, engine, secrets), `approval`, `lease/static`, `lease/pg` (DDL only), `secretwrite` (decide and `Env`), `importer` (files, scan, rewrite, network clients, 1pux), `cli` (config, run), `cmd/tailvault/server.go` and `deploy/compose.yaml`. Each suspicion was turned into an in-process test against the real `api.Server` stack (real SQLite store, audit chain, policy engine, approvals, agent authn and broker), with only the upstream HTTP, the identity resolver and the passkey layer stubbed.
- **Not done.** I did not use the live production instance (`https://tailvault.example.ts.net:8443`), not even its read-only endpoints, and I did not run the live throwaway-vault script (not shipped in this repo). Every result above comes from local tests, which also means INPUT-5 has no executed PoC.
- **Out of scope** (other reviews): crypto, keyd and unseal internals; supply chain; response redaction completeness (threat-model hypothesis 1, encoding variants); SSH CA certificate constraints; MCP `create_secret.value` entering model context (a design residual, threat-model §6.6).
- **Residual risk I accept as design:** a prompt-injected agent misusing *allowed* broker operations (SPEC §9); profile-wide service rate limits shared by all agents in a profile; WhoIs trust in the tailnet control plane.
- **Code is unchanged.** This branch adds only this report, the tagged failing regression tests and passing fuzz harnesses.

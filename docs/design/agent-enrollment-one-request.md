# ADR: one-request agent enrollment with passkey approval

Status: **Accepted with changes** (adversarial security review, §12). The review edited §2–§4 and §6–§11 in place; every
edit is tagged with its finding id (B1–B4 blockers, M1–M8 major, m1–m13 minor). §12 lists the findings, the change made for each,
and the accepted residual risks. **If any text above §12 conflicts with §12, §12 wins.**
No code changes accompany this document.
Read with `docs/SPEC.md` §1 (threat model), §4 (enrollment, step-up), §7 (errors), `docs/tailnet-policy.md`, `docs/threat-model.md`.
All names, hosts and IPs below are fake (`vault.example.ts.net`, `100.64.0.x`), per `AGENTS.md`.

## 1. Problem and target

Enrolling an agent today takes four steps across three systems:

1. Edit the tailnet policy: a `tagOwners` entry plus a `tailvault.local/cap/agent` grant **per agent tag** (tags have no wildcards).
2. Write or copy a vault policy profile keyed to that tag ("same as ops-agent" meant dozens of paths of YAML, imported by hand).
3. On a user-owned host that cannot be tagged, run a separate userspace `tailscaled` with a pre-authorised tagged auth key that the operator minted and delivered.
4. `tailvault enroll --profile …`, then approve in the console.

Target: the operator says "enroll with Tailvault at `https://vault.example.ts.net:8443`". The agent does everything else.
The operator sees **one** request (who, which host, which access, key fingerprint) and approves it with **one passkey assertion**.
The operator never writes YAML, edits the tailnet policy per agent, mints an auth key, or moves a file between machines.

Invariants that must still hold (each is checked in §10):
identity comes from the tailnet; deny by default; passkey step-up for anything that widens access; everything audited; secrets never in
argv, env or output; contract changes stay minimal (`AGENTS.md`).

## 2. Decisions at a glance

| # | Question | Decision | Main rejected alternative |
|---|---|---|---|
| D1 | Request contract | New `enrollment request` object: `POST /v1/enrollments`, lifecycle `pending → approved \| rejected \| expired`, TTL 15 min, operator `approve` with step-up applies profile + agent binding under the policy-apply lock (audit first, then one store transaction, then engine load; B4), bound to a server-computed plan digest that covers the approval options (B2) | Extend `POST /v1/enroll` (it has no request object, no profile creation, no poll) |
| D2 | Presets | `access.kind` is `profile` \| `same_as` \| `template`. `same_as` **attaches** to the source profile by default. Built-in templates `builder-namespace-only`, `hermes-like`, `ci` expand to plain profiles; no policy-schema change | Free-form YAML in the request (re-creates today's pain and lets an agent author its own access) |
| D3 | Tailnet side | **Option (a)**: a single dedicated tag `tag:tailvault-agent` with one standing grant that carries only `{"enroll": true}`. All access comes from the vault profile chosen at approval, not from the ACL. **Option (b) is rejected as specified** (ACL write). One narrow, opt-in exception: a vault-held OAuth client scoped to `auth_keys` for that one tag, used to mint one single-use key per approved host (§6.4) | `autogroup:tagged` (includes the vault, keyd and every server); one tag per agent (today); vault edits the ACL |
| D4 | Host bootstrap | `tailvault enroll` runs its own userspace `tailscaled` under `~/.local/state/tailvault/ts/` with its own socket, **shields up and no SOCKS listener** (B1); the CLI dials the vault through `LocalAPI /dial` on the 0600 socket. It never reads or writes the system `tailscaled`. The join key arrives age-sealed, is decrypted in memory and handed to `tailscaled` over its 0600 LocalAPI socket. Nothing secret is in argv, env, files or output | Embedding `tsnet` in every CLI invocation (cold start per call, node churn); an `--authkey` flag or `TS_AUTHKEY` env; a loopback SOCKS port (B1) |
| D5 | Errors | Two new codes (`profile_unknown`, `join_unavailable`). Pending, rejected and expired reuse `enrollment_pending`, `approval_denied` and `not_enrolled` (M7). `not_agent_node` and `not_granted` get fixed next-step text. Every message is a fixed contract string the agent relays verbatim | Free-text `detail` the agent paraphrases; five new codes (M7) |

## 3. Enrollment request contract (D1)

### 3.1 Who may call what

| Caller (from WhoIs, never from a header) | `POST /v1/enrollments` | `GET /v1/enrollments/{id}`, `POST …/join` | Operator endpoints |
|---|---|---|---|
| Tagged node with `cap/agent` value `{"enroll": true}` | allowed, **path A** (node already tagged) | allowed with key proof | refused |
| Untagged node whose owner login is in `operators` | allowed, **path B** (host will create its own agent node) | allowed with key proof | only with passkey session |
| Untagged node of any other login | `not_granted` | `not_granted` | refused |
| Tagged node without the grant | `not_granted` | `not_granted` | refused |
| Non-tailnet source | refused before WhoIs (`ErrNotTailnetAddr`, unchanged) | same | same |

A request is not authority. Nothing is created in policy or in the agent table until an operator approves it.

Review additions:
- **Order of checks (m1).** WhoIs and the caller matrix first, then body size and schema, then the Ed25519 signature and skew,
  and only then any lookup by fingerprint or id. No state (pending, rejected, known key) is ever revealed for a key whose
  signature has not verified in the same request.
- **Poll and join come from the requester node only (M3).** `GET /v1/enrollments/{id}` and `POST …/join` additionally require
  the WhoIs node ID to equal the request's `requester.node_id`. A wrong node, an unknown id and a bad proof all return the same
  `not_found` (ids cannot be probed). `not_granted` is only for callers outside the matrix above.
- **One node, one enrollment agent (M2).** A path-A request is refused with `not_granted` (and audited) when the requester node
  ID appears in `agents.node_id` for **any** agent row in any status (active, pending, revoked) or in another pending request
  (an identical re-POST still returns the existing request, §3.2). So a
  compromised, already-bound agent node cannot ask for a second, wider agent, and a node whose agent was revoked or hit
  `bind_expire` is burned: the host re-enrolls with a fresh private node (`tailvault enroll --leave`, then `enroll`), and the
  operator deletes the old device in the Tailscale console. Enforced by a partial unique index on `agents(node_id)` for
  `origin = 'enrollment' AND node_id <> ''` plus the check above.
- **Keys already known are refused (m1).** A `public_key` whose fingerprint exists in `agents` (any status) cannot file a request:
  `not_granted` for a revoked key, `conflict` otherwise (`agents.fingerprint` is already `UNIQUE`).

### 3.2 Request body

```json
{
  "name": "claude-devbox",
  "host": "devbox",
  "reason": "Build and review PRs for the acme org",
  "access": { "kind": "template", "name": "hermes-like", "params": { "services": ["github"] } },
  "public_key": "<base64 raw 32-byte Ed25519 key>",
  "join": { "recipient": "age1…" },
  "ts": 1796841764,
  "signature": "<base64 Ed25519 over EnrollRequestSigningString>"
}
```

- `access.kind` is one of `profile` (name of an existing profile), `same_as` (name of an existing profile), `template` (built-in template name plus bounded `params`). Exactly one.
- `name` 1–64 chars `[a-z0-9-]`; `host` ≤ 128 chars; `reason` ≤ 280 chars. `host` and `reason` are **self-declared, untrusted text**: stored, shown as plain text, never interpreted and never given to an LLM.
- `join.recipient` is a throw-away age X25519 public key the CLI generated; the join key is sealed to it (§6.4, §7.3). The CLI always sends it, because it cannot tell path A from path B locally without asking the system `tailscaled`, which it must not do. The server keeps it only on path B and reports `join_required: true|false` in `Enrollment` (m4).
- The signature covers `"tailvault-enroll-v2\n" + vault_authority + "\n" + hex(sha256(canonical body))` (m2). `vault_authority` is the host[:port] of the vault URL the CLI was given, so a signed body cannot be replayed to another vault. The *canonical body* is the request with `signature` removed, `params` decoded into the template's typed struct, and the result marshalled by `encoding/json` from a fixed Go struct (field order fixed, no maps). So every field, including `name`, `reason` and `join`, is signed; the original hand-picked list left `name` and `reason` unsigned and `params` canonicalisation undefined. Same ±60 s skew rule as `EnrollSigningString` (`internal/contract/wire.go`), with shared test vectors in `wire_test.go`. It proves possession of the private key; the tailnet identity comes from the connection.
- A signature value is accepted once: the server stores `sha256(signature)` with the request. A body whose signature hash it has seen returns the existing request if that request is still `pending` and from the same node (the idempotent retry below), and `conflict` in every other case. This stops a captured body being replayed within the skew window after a rejection (m3).
- `access.params` is decoded into a per-template typed struct with unknown fields disallowed; anything else is `invalid_request` (m2).
- Body cap 16 KiB. Per node: at most 3 pending requests from an operator's own node (path B) and 1 from a tagged node (path A, §3.1), plus 10 requests per hour; globally at most 50 pending. These are new constants; the legacy `MaxPendingPerNode` (10) stays for `/v1/enroll`. Overflow is `rate_limited` (existing).
- Idempotent: the same node, key and canonical body returns the existing pending request. The same key with a different body, or from another node, is `conflict` (existing). A request is **immutable** once created.

### 3.3 Server-computed plan

At creation the server computes a **plan** and stores it with the request: the exact profile document that approval would apply, the `AccessSummary` (§4.3), the policy version it was computed against, and the `plan_digest`. The plan is deterministic in (request, approval options, current policy, template version) and is recomputed on every read and at approval. The agent supplies no policy text; it can only point at a profile or template.

**Digest definition (B2).** `plan_digest = hex(sha256(json(PlanBinding)))` where `PlanBinding` is one fixed Go struct, marshalled by `encoding/json`, with: `request_id`, `requester_node_id`, `key_fp`, `access` as requested (kind, name, typed params) and the **effective** `access` after any operator override, `template_version`, the **approval options** `mode`, sorted `exclude_services` and `access_override`, `action` (`create_profile` / `attach_profile`), `profile_name`, the canonical YAML of the profile exactly as it will be stored (empty for a pure attach), `policy_version` and `policy_sha256` (the `GET /v1/policy` ETag) it was computed against, and `join_required`. No `‖` concatenation. Anything that changes what approval does changes the digest.

**Options are previewed by the server (B2).** The console never edits a plan. When the operator changes `mode`, un-ticks a service or picks a different profile or template, the console calls `GET /v1/enrollments/{id}/plan?mode=…&exclude=…&access_kind=…&access_name=…` (operator session, no step-up, no state change; template params for an override go in a repeated `param=key:value`, validated against the template's typed struct) and renders the returned plan and digest. Approval sends the same options and that digest; the server recomputes with those options and refuses on any difference.

**Operator override (m13).** The operator may replace the requested access with any other `profile`, `same_as` or `template` choice before approving; the implementation card requires it. This is not an agent-driven widening: the operator chooses it, sees the server-computed summary, diff and flags for the effective access, and approves with step-up like any other approval. The plan carries the flag `operator_override`, the card shows "requested: X → approving: Y", and `enrollment.approve` records both. An agent can never cause an override.

`profile_unknown` can be returned on create only to the callers in §3.1 that are allowed to file requests (a tagged enroll node or an operator's own node). It names no profile in the message.

### 3.4 Lifecycle

```
                    POST /v1/enrollments
                            │
                            ▼
                      ┌───────────┐  operator approve (step-up, plan_digest, policy_version match)
          ┌──────────▶│  pending  │──────────────────────────────────────────────┐
          │           └───────────┘                                              ▼
          │             │      │                                           ┌───────────┐
 idempotent re-POST     │      │ operator reject (no step-up needed:       │ approved  │  terminal for the request;
 returns same request   │      │ narrowing only; still audited)            └───────────┘  flags: join_claimed_at, bound_at
                        │      ▼
                        │  ┌───────────┐
                        │  │ rejected  │  terminal
                        │  └───────────┘
                        │ now > expires_at (system reaper and lazy check on read)
                        ▼
                   ┌───────────┐
                   │  expired  │  terminal
                   └───────────┘
```

- **TTL 15 minutes** from creation (`TAILVAULT_ENROLL_TTL`, bounds 1 min–24 h). This matches the 15-minute approval expiry in SPEC §6; enrollment is a ceremony the operator just started, so a short window is right.
- Transitions are compare-and-set on `status = pending`; two concurrent decisions cannot both win. Expiry is checked inside the same transaction as approval, so an expired request cannot be approved by a race.
- `approved` is terminal for the request. What follows is tracked as timestamps on the same row: `join_claimed_at` (path B, once, compare-and-set on `join_claimed_at IS NULL`) and `bound_at` (first signed session from the tagged node, compare-and-set on `agents.node_id = ''`, M8). An approved agent that is not bound by `bind_until` (1 hour after approval) is revoked by the reaper and audited; the reaper also asks Tailscale to delete the minted auth key by id if it was claimed but never used (best effort, audited, m9). A revoked or unbound key authenticates nothing.
- `rejected` and `expired` keep the row (for audit and so the agent gets the right error) for 7 days, then the row is deleted; the audit events remain.
- A request that was rejected or expired does not block a new request from the same key; it just creates a new one.

### 3.5 Approval endpoint

`POST /v1/enrollments/{id}/approve` (operator session). It requires a passkey step-up assertion no older than 5 minutes (`stepUp(r)`, the same helper that guards `approveAgent`; missing or stale is `step_up_required`).
Approval is always step-up gated, because every approval widens access from nothing. Rejection does not widen access and needs only the operator session.

Body: `{ "plan_digest": "…", "policy_version": 12, "policy_sha256": "…", "mode": "attach" | "copy", "exclude_services": ["…"], "access_override": { "kind": "…", "name": "…", "params": {…} } }`.
`mode` applies only to `same_as` (§4.1). `exclude_services` applies only where the approval **creates** a profile (`template`, or `same_as` with `mode: copy`); on any attach it is `invalid_request`, because narrowing a shared profile would silently change every other agent on it (B2). `access_override` is the operator's replacement choice (§3.3, m13). Apart from an explicit override, the operator can only **narrow**. All three options are inside `plan_digest` (§3.3).

Server steps (B4). They follow the existing `policy apply` discipline in `internal/api/admin.go`, not a parallel writer, so the engine can never end up on an older version than the store:

1. Take `s.policyMu` (the same mutex `applyPolicy` holds for "version read → audit → Tx → Load").
2. Load the request; require `status = pending` and `now < expires_at`.
3. Recompute the plan against the **current** policy with the body's options. If `plan_digest`, `policy_version` or `policy_sha256` differ, return `conflict` with the fresh plan and change nothing. The console re-renders and the operator approves again. This is the TOCTOU guard: the operator approves a digest, and exactly that is applied.
4. **Audit first, fail closed:** append `enrollment.approve` (decision `allow`, digest, versions, options, step-up age). If the audit append fails, return `internal` and change nothing, exactly as `applyPolicyDoc` does. The audit module is a separate append-only chain and is **not** part of the store transaction; the original "audit in the same transaction" was not implementable.
5. One `Store.Tx`: compare-and-set the request `pending → approved` (with `decided_by`, `decided_at`, step-up age, applied policy version); if the plan creates a profile, `InsertPolicyDoc(version+1)` with the new YAML plus `syncProfiles` (the unique version makes a concurrent writer fail with `conflict`); create the agent row (`origin = 'enrollment'`, `active`, `enrolled_by` = operator id, `node_id` set on path A, empty on path B with `bind_until = now + 1h`).
6. After commit, `Policy.Load` the new document (only if one was written), still under `policyMu`. A load failure is logged and returned as `internal`; the agent stays deny-by-default until the next boot loads the stored version, which is the existing fail-closed behaviour.
7. If the Tx fails after the audit append, append `enrollment.approve` with decision `deny` and the problem code, so the chain never shows an approval that did not happen without its failure record.

Nothing external happens in these steps. In particular the join key is **not** minted here (§6.4); it is minted later, only when the legitimate agent asks for it. So a failure of the Tailscale API cannot leave a half-approved enrollment, and an unclaimed approval leaves no live credential behind.

Prerequisite (unchanged from §11.4): the stale-policy-apply revert bug must be fixed first, because step 5 depends on the version rule being sound.

`POST /v1/enrollments/{id}/reject`: compare-and-set `pending → rejected`, optional `reason` ≤ 280 chars shown to the agent, audited.

### 3.6 Agent poll, join and first session

- `GET /v1/enrollments/{id}` returns `{id, status, expires_at, fingerprint, agent_id?, join_required, join_available}` and, for `rejected`, the reason. It never returns the plan. The caller proves it is the requester with the header `Tailvault-Enroll-Proof: v1 ts=<unix>,sig=<base64>` where `sig` is an Ed25519 signature by the enrollment key over `"tailvault-enroll-proof-v1\n" + vault_authority + "\n" + id + "\n" + method + "\n" + path + "\n" + ts` (±60 s). The WhoIs node must be the requester node (§3.1, M3). Polling is not audited (rate-limited to 1 request per 2 s per request id). A replayed proof inside the skew window can only repeat an idempotent read from the same node; the one state-changing call (`join`) is once-only by compare-and-set.
- `POST /v1/enrollments/{id}/join` (path B, status `approved`, `now < bind_until`, once): same proof header and requester-node rule. The server re-checks that the requester login is still an operator, mints one auth key (§6.4), seals it to `join.recipient` with age, returns the ciphertext and sets `join_claimed_at`. A second call returns `conflict`. The plaintext key is never stored, logged or audited.
- **First session = bind (M8).** `POST /v1/auth/session` is unchanged on the wire. If the agent row has `origin = 'enrollment'`, no `node_id`, `join_claimed_at` set and `now < bind_until`, the call must come from a node that (a) carries the configured enrollment tag and the `{"enroll": true}` grant, (b) has no other agent row and is not the requester node, and (c) signs the challenge with the enrolled key. The server then writes `node_id` once with compare-and-set on `node_id = ''`; a concurrent second bind loses and gets `not_granted`. Every refused bind is audited (`agent.bind`, `deny`). Any later session must come from that same node ID. This is the "binds the agent identity" step; it adds no endpoint.
- **Agent authentication for enrollment-origin agents (B3).** Today `resolveGranted` (internal/authn/agent.go) requires the agent's profile to be listed in the node's `cap/agent` grant on every session and every request. Enrollment-created agents run on nodes whose grant is only `{"enroll": true}`, so the rule becomes, keyed on the **agent row**, never on the caller's grants:
  - `origin = 'legacy'` (every existing row; the migration backfills it): unchanged. `GrantedProfiles()` must contain the profile.
  - `origin = 'enrollment'`: the caller must carry exactly the configured enrollment tag (`tag:tailvault-agent` by default, from server config per OSS-5) **and** a `cap/agent` value with `enroll: true`, and its node ID must equal `agents.node_id`. The ACL profile list is not consulted (R4).
  - `MayEnroll()` alone never satisfies the legacy rule, and a `profiles` grant never satisfies the enrollment rule. An `enroll`-only caller with no agent session reaches only `POST /v1/enrollments` and the proof-gated poll/join routes.
  - Legacy `POST /v1/enroll` keeps requiring a `profiles` grant, so an `enroll`-only node cannot use it (and cannot reach an `enrollment: auto` profile through it).
- Before approval, `POST /v1/auth/session` for an unknown key looks the fingerprint up in the request table only **after** the challenge signature verifies under the request's stored public key and the WhoIs node is the requester node (m1). It then returns `enrollment_pending`, `approval_denied` or `not_enrolled` with the fixed messages of §8. Otherwise it returns `not_enrolled` as today, so a public fingerprint is not a status oracle.

### 3.7 Audit events

All go through the existing audit module (hash-chained, secret-free). Fields are identifiers, fingerprints and digests only.

| Action | Actor | Decision | Meta (never values) |
|---|---|---|---|
| `enrollment.request` | node | `pending` | request id, node id, login, tags, fp, access kind/name, plan_digest, host (as declared) |
| `enrollment.request` | node | `deny` | node id, problem code (`not_granted`, `rate_limited`, `conflict`, `bad_signature`); coalesced to one event per node per code per minute so a flood cannot flood the chain (m5) |
| `enrollment.reject` | operator | `deny` | request id, reason present? |
| `enrollment.expire` | system | `expire` | request id |
| `enrollment.approve` | operator | `allow` | request id, plan_digest, policy_version/sha256 before/after, mode, exclude_services, risk flags, step-up age |
| `policy.apply` | operator | `allow` | existing event, emitted in the audit-first step only when the plan writes a profile, meta `via: enrollment <id>` (there is no `policy.profile.*` event today; do not invent one) |
| `agent.approve` | operator | `allow` | existing event, agent id |
| `enrollment.join` | node | `allow` / `deny` | request id, Tailscale key **id**, key expiry, tags Tailscale returned. Never the key |
| `agent.bind` | node | `allow` / `deny` | agent id, node id, problem code on deny |
| `agent.bind_expire` | system | `deny` | agent id (the agent is revoked), Tailscale key id deleted (if any) |
| `agent.revoke` | operator | `allow` | existing event; for enrollment-origin agents also records that the node ID is now burned (§3.1) |
| `join.configure` / `join.remove` | operator | `allow` / `deny` | OAuth client **id** only, scopes Tailscale reported, problem code on deny (§6.4) |

A failed approval attempt (stale digest, expired, missing step-up, audit or store failure) is audited as `enrollment.approve` with `decision: deny` and the problem code. A missing step-up is audited too, rate-coalesced like refused requests. Polls are the only unaudited enrollment calls (read-only, requester-only).

### 3.8 OpenAPI additions

Minimal: seven operations under one tag (the seventh, `previewEnrollmentPlan`, was added by review B2), the schemas below, one security scheme. `x-stability: experimental` until the first release that ships them.
`/v1/enroll` and `approveAgent` stay as they are (the legacy `tailvault enroll --profile` keeps working); marking them deprecated is a later card.

```yaml
paths:
  /v1/enrollments:
    post:
      tags: [auth]
      operationId: createEnrollment
      x-stability: experimental
      summary: File an enrollment request (tailnet identity + key proof; no session)
      security: []
      requestBody:
        required: true
        content: { application/json: { schema: { $ref: '#/components/schemas/EnrollmentRequest' } } }
      responses:
        '200': { description: 'Existing identical request returned', content: { application/json: { schema: { $ref: '#/components/schemas/Enrollment' } } } }
        '201': { description: 'Request created (pending)', content: { application/json: { schema: { $ref: '#/components/schemas/Enrollment' } } } }
        default: { $ref: '#/components/responses/Problem' }
    get:
      tags: [admin]
      operationId: listEnrollments
      x-stability: experimental
      summary: List requests with their server-computed plans (operator)
      security: [ { operatorSession: [] } ]
      parameters: [ { name: status, in: query, schema: { $ref: '#/components/schemas/EnrollmentStatus' } } ]
      responses:
        '200': { description: OK, content: { application/json: { schema: { type: array, items: { $ref: '#/components/schemas/EnrollmentAdminView' } } } } }
        default: { $ref: '#/components/responses/Problem' }
  /v1/enrollments/{id}:
    get:
      tags: [auth]
      operationId: getEnrollment
      x-stability: experimental
      summary: Poll one request (requester only, key proof)
      security: [ { enrollProof: [] } ]
      parameters: [ { $ref: '#/components/parameters/ID' } ]
      responses:
        '200': { description: OK, content: { application/json: { schema: { $ref: '#/components/schemas/Enrollment' } } } }
        default: { $ref: '#/components/responses/Problem' }
  /v1/enrollments/{id}/join:
    post:
      tags: [auth]
      operationId: claimEnrollmentJoin
      x-stability: experimental
      summary: Once, after approval, receive an age-sealed single-use tailnet join key (path B)
      security: [ { enrollProof: [] } ]
      parameters: [ { $ref: '#/components/parameters/ID' } ]
      responses:
        '200': { description: 'Sealed key', content: { application/json: { schema: { $ref: '#/components/schemas/EnrollmentJoin' } } } }
        default: { $ref: '#/components/responses/Problem' }
  /v1/enrollments/{id}/plan:
    get:
      tags: [admin]
      operationId: previewEnrollmentPlan
      x-stability: experimental
      summary: Server-computed plan and digest for the chosen approval options (operator; no state change)
      security: [ { operatorSession: [] } ]
      parameters:
        - { $ref: '#/components/parameters/ID' }
        - { name: mode, in: query, schema: { type: string, enum: [attach, copy] } }
        - { name: exclude, in: query, style: form, explode: true, schema: { type: array, items: { type: string } } }
        - { name: access_kind, in: query, schema: { type: string, enum: [profile, same_as, template] } }
        - { name: access_name, in: query, schema: { type: string, maxLength: 64 } }
        - { name: param, in: query, style: form, explode: true, schema: { type: array, items: { type: string } }, description: 'key:value template params for an override' }
      responses:
        '200': { description: OK, content: { application/json: { schema: { $ref: '#/components/schemas/EnrollmentPlan' } } } }
        default: { $ref: '#/components/responses/Problem' }
  /v1/enrollments/{id}/approve:
    post:
      tags: [admin]
      operationId: approveEnrollment
      x-stability: experimental
      summary: Approve (operator, fresh passkey step-up). Applies profile and agent binding atomically
      security: [ { operatorSession: [] } ]
      parameters: [ { $ref: '#/components/parameters/ID' } ]
      requestBody:
        required: true
        content: { application/json: { schema: { $ref: '#/components/schemas/EnrollmentApproval' } } }
      responses:
        '200': { description: Approved, content: { application/json: { schema: { $ref: '#/components/schemas/Enrollment' } } } }
        default: { $ref: '#/components/responses/Problem' }   # step_up_required, conflict (stale digest or not pending/expired), invalid_request, profile_unknown
  /v1/enrollments/{id}/reject:
    post:
      tags: [admin]
      operationId: rejectEnrollment
      x-stability: experimental
      summary: Reject a pending request (operator)
      security: [ { operatorSession: [] } ]
      parameters: [ { $ref: '#/components/parameters/ID' } ]
      requestBody:
        content: { application/json: { schema: { type: object, properties: { reason: { type: string, maxLength: 280 } } } } }
      responses:
        '200': { description: Rejected, content: { application/json: { schema: { $ref: '#/components/schemas/Enrollment' } } } }
        default: { $ref: '#/components/responses/Problem' }

components:
  securitySchemes:
    enrollProof:
      type: apiKey
      in: header
      name: Tailvault-Enroll-Proof
      description: Ed25519 proof of possession of the enrolled key (v1 ts=…,sig=…). Not a bearer secret; it is bound to the request id, method, path and time.
  schemas:
    EnrollmentStatus: { type: string, enum: [pending, approved, rejected, expired] }
    EnrollmentAccess:
      type: object
      required: [kind, name]
      properties:
        kind: { type: string, enum: [profile, same_as, template] }
        name: { type: string, maxLength: 64 }
        params: { type: object, additionalProperties: true, description: 'Template parameters, validated per template' }
    EnrollmentRequest:
      type: object
      required: [name, host, reason, access, public_key, ts, signature]
      properties:
        name: { type: string, pattern: '^[a-z0-9-]{1,64}$' }
        host: { type: string, maxLength: 128 }
        reason: { type: string, maxLength: 280 }
        access: { $ref: '#/components/schemas/EnrollmentAccess' }
        public_key: { type: string, format: byte }
        join: { type: object, properties: { recipient: { type: string } } }
        ts: { type: integer, format: int64 }
        signature: { type: string, format: byte }
    Enrollment:
      type: object
      required: [id, status, expires_at, fingerprint]
      properties:
        id: { type: string }
        status: { $ref: '#/components/schemas/EnrollmentStatus' }
        expires_at: { type: string, format: date-time }
        poll_after_s: { type: integer }
        fingerprint: { type: string }
        agent_id: { type: string }
        join_required: { type: boolean }
        join_available: { type: boolean }
        reason: { type: string, description: "Operator rejection reason, if any" }
    EnrollmentAdminView:   # Enrollment plus requester identity and the plan; operator only
      allOf:
        - { $ref: '#/components/schemas/Enrollment' }
        - type: object
          properties:
            requester: { type: object, properties: { node_id: {type: string}, node_name: {type: string}, login: {type: string}, tags: {type: array, items: {type: string}}, addr: {type: string} } }
            declared: { type: object, properties: { name: {type: string}, host: {type: string}, reason: {type: string} } }
            access: { $ref: '#/components/schemas/EnrollmentAccess' }
            plan: { $ref: '#/components/schemas/EnrollmentPlan' }
    EnrollmentPlan:
      type: object
      properties:
        plan_digest: { type: string }
        policy_version: { type: integer }
        policy_sha256: { type: string }
        mode: { type: string, enum: [attach, copy] }
        exclude_services: { type: array, items: { type: string } }
        access_override: { $ref: '#/components/schemas/EnrollmentAccess' }
        profile: { type: string }
        action: { type: string, enum: [create_profile, attach_profile] }
        summary: { type: array, items: { type: string }, description: 'Human-readable lines' }
        widens: { type: array, items: { type: string }, description: 'Flags, see ADR 4.3' }
        diff: { type: array, items: { type: object }, description: Structured rows; empty on attach }
    EnrollmentApproval:
      type: object
      required: [plan_digest, policy_version, policy_sha256]
      properties:
        plan_digest: { type: string }
        policy_version: { type: integer }
        policy_sha256: { type: string }
        mode: { type: string, enum: [attach, copy], default: attach }
        exclude_services: { type: array, items: { type: string }, description: 'Narrowing only; only when the approval creates a profile' }
        access_override: { $ref: '#/components/schemas/EnrollmentAccess' }
    EnrollmentJoin:
      type: object
      required: [sealed_key, expires_at, tags]
      properties:
        sealed_key: { type: string, description: 'age ciphertext, armored, to join.recipient' }
        expires_at: { type: string, format: date-time }
        tags: { type: array, items: { type: string } }
```

`CapAgentGrant` (the value of `tailvault.local/cap/agent`) gains one optional field, `enroll: bool`. `Caller.MayEnroll()` reads it. `profiles` keeps its meaning for existing setups.

### 3.9 Error codes (contract change)

Added to `internal/contract/errors.go` (`ErrorCodes()`, `codeTable`, the OpenAPI `ErrorCode` enum, SPEC §7's "closed set", `cmd/tailvault/testdata/stability/error-codes.golden` and the `10`–`31` range sentence in `docs/stability.md`). Exit codes continue the stable sequence and are never reused. Review M7 cut the original five new codes to two: the other three situations already have codes with the same meaning, retryability and next step.

| Code | HTTP | Retryable | CLI exit | When |
|---|---|---|---|---|
| `profile_unknown` | 404 | no | 32 | `access` names no existing profile or built-in template, or a template expansion names a missing service (at create, preview or approval) |
| `join_unavailable` | 503 | no | 33 | Path B join asked for but the vault has no join credential configured |

Existing codes, reused with fixed enrollment messages (§8):

| Situation | Code (exit) | Why it fits |
|---|---|---|
| Request `pending` (session, agent call or `enroll --resume`) | `enrollment_pending` (12, retryable) | Same meaning as for the legacy flow: enrolled key awaiting operator approval |
| Request `rejected` | `approval_denied` (20) | The operator denied it; the next step is to stop |
| Request `expired` | `not_enrolled` (11) | The key is not enrolled; the next step is to run `tailvault enroll` again |
| Operator approves or rejects a request that is not `pending` or is past `expires_at` | `conflict` (29) | Lost the race to expiry or another decision; the console reloads |

Also reused as they are: `not_agent_node` (31), `not_granted` (10), `not_found` (26: unknown id, wrong node or bad proof on poll/join), `conflict` (stale plan digest, second join claim, key or signature reuse, concurrent bind), `step_up_required` (27), `rate_limited` (18), `invalid_request` (25), `bad_signature` (14), `upstream_error` (22, Tailscale API failure at join), `sealed` (23).

`GET /v1/whoami` without a cookie must keep answering 401 for untagged callers (the console router treats only 401 as signed out); no change in this ADR may alter that (m11).

## 4. Presets and templates (D2)

### 4.1 Access kinds

| Kind | Meaning | Effect at approval |
|---|---|---|
| `profile` | An existing profile by exact name | Attach the new agent to it |
| `same_as` | "Same access as `<profile>`" | `mode: attach` (default): attach to the source profile. `mode: copy`: create `<source>--<name>` as a copy and attach to the copy. The copy is verbatim except `enrollment: approve` and `tailnet.tags: [<enrollment tag>]`, which are always set (M1) |
| `template` | A built-in template plus parameters | Create profile `<template>-<name>` from the template, attach to it. If any profile of that name already exists, the plan is `conflict` with a hint to pick another `--name`; the earlier "byte-identical, so attach" rule is removed because it silently shared fate with another agent's profile (m6) |

Agent `name` is unique among pending requests and non-revoked agents (`conflict` otherwise), so the console never shows two live agents with the same name (m6).

**Why attach is the default for `same_as`:** the operator asked for the same access. Attaching means a later edit to the source profile applies to both, which is what "same" means, and it creates no second 80-path document to maintain. The cost is shared fate; the console says so, and `copy` is one click for operators who want isolation. A later policy edit to a shared profile goes through the normal step-up policy apply, whose diff already lists the change; the Policy screen additionally names the agents attached to each changed profile (m7).

**Pinned profiles (M1).** A profile may pin `tailnet.tags`. Pins are only read by the legacy `POST /v1/enroll` (tag match and `enrollment: auto`); they are not checked per request. Enrollment-origin agents are tied to the enrollment tag by the authn rule in §3.6 instead. So **attaching never edits the profile**: no pin is widened, and the plan's `action` is always `create_profile` or `attach_profile`, never an update. When the target profile pins tags that do not include the enrollment tag, the plan carries the widening flag `pin_bypass` and the summary line "profile pinned to `<tags>`; this agent will use it from `tag:tailvault-agent`". The earlier design added the enrollment tag to the shared pin, which widened legacy enrollment into that profile for every enrollment-tagged node and was unnecessary.

### 4.2 Built-in templates

Templates are Go values in a new `internal/enrollment/templates` package, versioned (`name@1`), expanded to an ordinary `ProfileSpec`. They do not extend `api/policy.schema.json`; the resulting profile is validated by the existing policy validator, so a bad template cannot produce an invalid policy.
Every expansion sets `enrollment: approve` and pins `tailnet.tags: [tag:tailvault-agent]`. A template can never produce `enrollment: auto`, `allow_reveal: true`, a `static` lease or `ssh_cert` lease; an operator who wants those edits policy normally, with step-up.

| Template | Parameters | Expands to |
|---|---|---|
| `builder-namespace-only` | `namespace` (default `agents/<name>`) | `secrets.create`, `rotate`, `use` on `<namespace>/**` only; kinds `api_key`, `password`, `generic`; rate 60/h; `max_secrets` 100. No services, no leases |
| `hermes-like` | `services` (default: every service currently defined) | Builder namespace as above, plus on each listed service: `GET /**` allowed, `POST`/`PUT`/`PATCH` on `/**` allowed at 600/h, `DELETE /**` under `approve`. No leases, no reveal |
| `ci` | `services` (required), `namespace` (optional) | Per listed service: `GET`/`POST` on `/**`, rate 300/h; dynamic leases only for the listed lease names (≤ 30 min TTL, max 4 h); `key_ttl: 24h`; no secret writes unless `namespace` is given |

`hermes-like` is deliberately a **generator over the current service list**, not a copy of anyone's profile: it covers the common read-widely, write-with-approval shape. An operator who wants "exactly like ops-agent" asks for `same_as: ops-agent`. If a template's expansion references a service that does not exist (for example `params.services` names one that was removed), the plan fails with `profile_unknown` and nothing is applied.

### 4.3 Approval screen: summary and diff

The console renders the server's `EnrollmentPlan`; it does not compute anything itself, so what is shown is what `plan_digest` covers.

```
Request enr_7K2…                                   expires in 12:41
Who        alice@example.com on node devbox (100.64.0.12), user-owned, not tagged
Declares   host "devbox" · name "claude-devbox"          (self-declared, untrusted)
Reason     "Build and review PRs for the acme org"       (agent-written text)
Key        SHA256:Q3v1…  (also printed in the agent's terminal; compare them)
Access     Template hermes-like → new profile hermes-like-claude-devbox
           • Create/rotate/use secrets under agents/claude-devbox/**
           • github: read all paths; write (POST/PUT/PATCH) 600/h; DELETE needs approval
           • No leases, no reveal, no auto-enrollment
Widens     + 1 new profile   + 1 service reachable   + secret writes
           (3 flags; see list)             [ show raw policy diff ]
Node       will create a private agent node tag:tailvault-agent (one-time join key)
                                      [ Reject ]   [ Approve with passkey ]
```

- **Summary lines** come from a pure function `Summarize(ProfileSpec) []string` (one line per capability class: services with methods and rate, leases with mode and TTL, secret paths, reveal, enrollment mode, key TTL). It is also used by the policy screen, so the wording is shared.
- **Completeness is tested, not promised (M6).** A reflection test walks every field of `contract.ProfileSpec` (recursively, including service rules, lease specs, secrets and `use` blocks) and fails when a field has no `Summarize` rendering and no widening-flag rule. Adding a field to `ProfileSpec` without teaching `Summarize` and `widens` about it turns CI red, so a future capability can never be granted by an approval screen that does not show it. A second test asserts, for every template and for `same_as` on the seeded fixtures, that the profile written by approval is byte-identical to the profile in the plan the console rendered.
- **Diff** is `Diff(base, target)` over the effective access. `base` is: the source profile for `copy` (the diff shows only the forced `enrollment`/`tailnet.tags` lines and any excluded services), the existing profile for `attach` (empty diff; the screen says "no change to the profile; this agent gets all of it"), or *nothing* for a new template profile (everything is "added"). For an attach, the full effective access of the profile is listed in the summary, because the agent is new to it.
- **Widening flags** (`widens`) are computed as the set of: new profile; new service reachable; write methods on a service; `DELETE`/`**` path patterns; any rule without `approve`; secret create/rotate/use; lease modes; `allow_reveal`; `pin_bypass` (M1); `shared_profile` (attach to a profile other agents use); `operator_override` (m13); more than 5 services. Any flag, or a first approval at all, needs step-up. There is no flag-free approval in v1 (a new agent is always a widening from nothing).
- **Path and competing requests (M2).** The card shows which path the request is on ("node already tagged" vs "will create a private agent node"). If another pending request has the same declared `name` or `host`, or the same requester login filed more than one request in the TTL, the card shows a warning chip, so a look-alike request filed by another node is visible next to the real one.
- **Raw policy diff** is the same view the Policy screen shows (existing diff component), one click away, for operators who want to read the YAML. It is never required.
- `reason` and `host` are rendered as plain text with no links, truncated with a "show more" control, and visually separated from verified fields (`Who`, `Key`). If the declared `host` differs from the WhoIs node name, the screen shows a warning chip.

## 5. Why not extend `/v1/enroll`

`POST /v1/enroll` creates an `agents` row (a key bound to a profile that must already exist). The new flow needs a thing that can exist before any profile or agent does, expire, be rejected, carry a plan, and be polled by the requester node before a tagged agent node exists (on path B the agent's own node only appears after approval and binds through a normal session). Forcing that into the agent row would make the agent table hold unapproved, profile-less rows. A separate `enrollment_requests` table (migration, owned by the new `internal/enrollment` module) keeps `agents` clean. Reuse is at the edges: `KeyFingerprint`, the signing/skew helpers, `stepUp`, the audit module, the policy store.

## 6. Tailnet side (D3)

### 6.1 What the ACL says after this change

Today the ACL grant names profiles per tag, so the ACL is a second gate on *what* an agent may use. With one shared tag that cannot work. The new rule, stated plainly:

- **Tailnet policy answers "may this node knock?"** The grant value `{"enroll": true}` lets a node file and poll requests. It authorises no data access whatsoever.
- **Vault policy and the agent record answer "what may it do?"** An agent row binds one Ed25519 key to one node ID and one profile. On every request the vault still resolves WhoIs, requires the enrollment tag and the `enroll` grant, requires the node ID and signature to match the row, and evaluates the profile deny by default. The exact rule, keyed on `agents.origin`, is in §3.6 (B3).
- Existing deployments that use `profiles: [...]` grants keep working unchanged; for those (`origin = 'legacy'`) agents the ACL profile list is still checked.

### 6.2 Options compared

| | Standing grant, **fixed set of tags** | Standing grant, **`autogroup:tagged`** | **One dedicated tag** `tag:tailvault-agent` | **(b) vault edits ACL and mints keys** | **(b′) vault mints keys only, one tag** |
|---|---|---|---|---|---|
| Operator ACL edits per agent | 0 after setup, but a new tag when the set is outgrown | 0 | 0 | 0 | 0 |
| Who may file requests | Nodes with one of N tags | **Every tagged node**: the vault, keyd, every server | Only nodes with that tag | n/a | Only nodes with that tag |
| Blast radius if a tagged node is compromised | One of N tags may file requests | Any compromised server can file requests and, with join, mint identity | An **unbound** node may file requests (rate-limited, needs passkey approval). A bound agent node cannot file at all (M2) and reaches only its own profile with its own key. Reads nothing else | n/a | Same as one tag |
| Credential the vault holds | none | none | none | Tailscale API credential with **policy write**: a vault compromise or bug can grant itself any access in the tailnet, defeating "identity comes from the tailnet" | OAuth client `auth_keys` only, one tag. It cannot read or change the ACL, devices or DNS |
| Conflicts with SPEC | no | no | no | **Yes, and unacceptable** | Yes, narrow (§6.4) |
| Verdict | Rejected: N tags to maintain, buys nothing | **Rejected**: grants the knock to unrelated infrastructure | **Chosen** | **Rejected** | **Adopted as an optional, opt-in exception for path B only** |

Rejection of (b) in one line: the trust root of the whole product is that the tailnet defines identity and the vault only consumes it (`docs/threat-model.md` §1). A vault that can edit the ACL can mint its own identities, so a vault bug or host compromise becomes a tailnet-wide compromise, and no passkey step-up can undo that. (b′) keeps the vault from ever *defining* who may do what; it can only add nodes that carry a tag whose entire grant is "may knock".

### 6.3 The one-time tailnet setup step

One documented procedure, `docs/tailnet-policy.md#agent-enrollment-setup`, produced by `tailvault policy generate --enrollment` (a new flag; golden-file tested like the existing output). The operator pastes this block into the tailnet policy, once, ever:

```hujson
"tagOwners": { "tag:tailvault-agent": ["autogroup:admin"] },
"grants": [
  { "src": ["tag:tailvault-agent"], "dst": ["tag:tailvault"], "ip": ["tcp:8443", "tcp:8080"],
    "app": { "tailvault.local/cap/agent": [{ "enroll": true }] } }
]
```

That is the whole required setup. The tag is granted nothing but the vault's two ports. Review notes (B1, M4):

- The block must **not** be accompanied by any rule with `tag:tailvault-agent` (or `*`) as a destination. Agent nodes need no inbound traffic, and §7.3 runs them shields-up regardless. A tailnet that still has the default allow-all rule (`"src": ["*"], "dst": ["*:*"]`) lets every enrollment node reach everything else on the tailnet; `tailvault policy generate --enrollment` prints that warning, and `docs/tailnet-policy.md` says to replace allow-all before enabling enrollment.
- `tag:tailvault-agent` must not appear as an owner in any other `tagOwners` entry. A Tailscale OAuth client may mint keys for the tags it is assigned **and** the tags those tags own, so an owned tag would silently extend what the vault's join credential can mint (§6.4).
- The generator also emits a Tailscale policy `tests` entry asserting that `tag:tailvault-agent` is accepted to `tag:tailvault:8443` and denied to `tag:tailvault-keyd:8443`, so a later ACL edit that widens the tag fails the admin console's policy check.

**Path B needs one more one-time action in the same sitting**, only if the operator wants hosts that cannot be tagged to join themselves: create an OAuth client in the Tailscale admin console with scope `auth_keys` (write) only, assigned exactly one tag, `tag:tailvault-agent` (R8), and paste its credentials once into Settings → Agent enrollment (passkey step-up; the vault validates the scope, §6.4). I state this honestly: it is **one procedure, two actions** for user-owned hosts, and **one action** where hosts are already tagged (path A). I found no way to fold the second into the policy block: Tailscale OAuth clients are not created by policy. Without it, `tailvault enroll` on an untagged host fails with `join_unavailable`, and the operator can still use the existing manual auth-key flow.

### 6.4 How a host gets a tagged node identity without a per-agent key

Alternatives considered for the credential that lets a new userspace node join as `tag:tailvault-agent`:

| Approach | Verdict |
|---|---|
| Operator mints a pre-authorised key per agent and delivers it (today) | The problem we are removing |
| One reusable key shared by all hosts | Secret on every host; Tailscale keys expire in ≤ 90 days, so rotation is a recurring operator chore; a leak lets anyone with the key join forever until it lapses |
| An OAuth client secret on each host | Worse: a long-lived minting credential on every machine |
| `tailscale up` with a login URL the operator opens | An extra manual step per agent in a different UI |
| Workload identity federation | Tailscale must fetch the issuer's JWKS from a public URL; the vault is tailnet-only (SPEC non-goal: no public listener) |
| Treat the user-owned node itself as the agent (drop `not_agent_node`) | Reopens ONBOARD-1's decision: every process on the operator's own device would share the operator node's network identity; separation would rest on one key file only. Not adopted; revisit only as its own ADR |
| Embed `tsnet` in the CLI | See §7.1 |
| **Vault-held OAuth client, `auth_keys` scope, one tag; mint one single-use key per approved host** | **Chosen (opt-in)** |

How it works (path B):

1. The host reaches the vault over its **existing** tailnet connectivity (a plain HTTPS call; it does not touch `tailscaled` config). WhoIs identifies an untagged node whose login is an operator, so the request is accepted (§3.1).
2. The operator approves. Nothing is minted yet.
3. The CLI calls `POST …/join` with key proof. The vault re-checks the operator login, exchanges its stored OAuth client for a short-lived Tailscale API token (fixed destination, through the egress guard), and creates one auth key: `reusable: false`, `ephemeral: false`, `preauthorized: true`, `tags: [tag:tailvault-agent]`, expiry 15 minutes. It seals the key with age to the request's `join.recipient`, returns the ciphertext, records only the Tailscale key id, and discards the plaintext.
4. The CLI decrypts in memory and hands it to its own `tailscaled` (§7.3). The key is now spent.

I did not verify the exact Tailscale API paths and field names against current docs while writing this; the implementation card must check them (`oauth/token`, `tailnet/-/keys`) and pin them in tests with a fake server. (Review checked the Tailscale docs: `POST https://api.tailscale.com/api/v2/oauth/token` with client credentials and optional `scope`/`tags`; `POST /api/v2/tailnet/-/keys` with `capabilities.devices.create.{reusable,ephemeral,preauthorized,tags}` and `expirySeconds`; keys created by an OAuth client must carry the client's tags or tags those tags own; the `auth_keys` scope also allows `DELETE` of keys. The implementation still pins these with a fake server.)

Required guards on the join credential (M5):
- **Configure validates scope.** Settings → Agent enrollment exchanges the pasted client for a token *without* narrowing `scope`, and refuses to store it (`invalid_request`, audited `join.configure` deny) unless the scopes Tailscale reports are exactly `auth_keys` (optionally plus `auth_keys:read`). A client with `all`, `devices:core`, `policy_file` or any other scope is never stored, because the client secret itself, not the narrowed token, is what sits in the vault. If the token response does not list scopes, configuration fails closed.
- **Every mint asks for exactly the enrollment tag** (`scope=auth_keys`, `tags=<enrollment tag>` on the token request, `tags: [<enrollment tag>]` on the key) and checks that the key Tailscale returns carries exactly that tag set; anything else is deleted by id and the join fails with `upstream_error`, audited.
- **Mint cap.** At most one key per approved request (compare-and-set on `join_claimed_at`), and at most 20 mints per hour vault-wide; beyond that `rate_limited`, audited, and an alert through the existing ntfy/webhook path. Every mint also emits an `enrollment.join` notification so an unexpected mint is visible.
- **Storage.** Not a secret path. A path-addressed secret can be matched by policy globs (`secrets.use` on `**`, `allow_reveal`, raw release, importer/export), so the credential is one row in a dedicated `settings` record, sealed with the master key like secret versions, with AAD bound to the record name (`join-credential/v1`). There is no API that returns it, no reveal, no export, no lease; backups carry the sealed row. `join.remove` overwrites and deletes the row.

Properties:
- **No operator-minted key, no key delivery, one key per approved host, single use, 15-minute life.** A stolen ciphertext is useless without the recipient private key, which never leaves the host's state directory; a stolen plaintext is single-use.
- **Non-ephemeral node.** Ephemeral nodes are garbage-collected by Tailscale after being offline, which would silently kill agents on laptops and hosts that restart. Cost: revoked agents leave a dormant node in the Tailscale device list. It carries only the knock grant and its key no longer authenticates anything; the operator can clean up in the Tailscale console, and `tailvault agents` shows which node IDs are dormant. Accepted (§10, R3).
- **Scope of the SPEC exception.** The SPEC rule "the vault does not hold a Tailscale API credential" becomes: *"holds at most one OAuth client whose only scope is `auth_keys`, assigned only the enrollment tag, and only when the operator opts in; never a credential with policy, device, DNS or settings scope."* SPEC §1/§3, the threat-model hardening table (which today says "grant `cap/agent` only to the agent tags that need it, scoped to profiles") and `docs/threat-model.md` get that amendment in the implementation card. (SPEC has no verbatim "never holds the tailnet API key" sentence; today the design holds no Tailscale credential beyond the first-boot `TS_AUTHKEY`, which SPEC says to delete. The card states the rule that way, so this ADR treats it as a SPEC rule.) **Justification:** path B otherwise needs an operator-minted key delivered per host, which is the exact chore this ADR removes, and every alternative in the table above puts a minting credential somewhere worse (on hosts) or needs a public listener. The exception is scoped (one scope, one tag, validated at configure time), revocable in two places, opt-in, and every use is audited and notified.
- **Revocable:** Settings → Agent enrollment → Remove join credential deletes the sealed row (step-up, audited `join.remove`); revoking the OAuth client in Tailscale kills it at the source.
- **Stored as** a dedicated sealed settings row, not a secret (see guards above).
- **Audited:** `join.configure`, `join.remove`, `enrollment.join` (with the Tailscale key id).
- **Blast radius if the vault host is compromised:** the attacker can add nodes tagged `tag:tailvault-agent` (up to whatever Tailscale allows; the mint cap is enforced by the compromised process and does not bind an attacker). Those nodes can reach the vault's two ports and file requests. They cannot read anything without a key bound by a passkey approval. The OAuth client cannot read or change the ACL, devices, DNS or settings. Vault root compromise is already out of scope for the product (SPEC §1); the incremental loss is "attacker can add powerless nodes", which the operator undoes by revoking the client in Tailscale.
- **Failure mode:** Tailscale API down or key creation refused returns `upstream_error` (retryable) at claim time. The approval stays valid until `bind_until`. The claim is serialised per request (a `claiming` compare-and-set with a 60 s lease); `join_claimed_at` is set only after the sealed key is ready to return, so a failed mint can be retried, and a concurrent second claim gets `conflict` (m10).

## 7. Host bootstrap (D4)

### 7.1 Design

`tailvault enroll <vault-url> [--template N | --same-as P | --profile P] [--reason TEXT] [--name N] [--no-wait] [--json]` does the whole thing. It supervises a private userspace `tailscaled` so the host's own `tailscaled` is never read, configured, restarted or logged out. The private daemon uses its own state, socket and port, and never passes `--cleanup`, `up`, `set` or `logout` to anything but its own socket.

The binary used is `tailscaled` from `$TAILVAULT_TAILSCALED` or `PATH`. `enroll` does not install software (that would need root and a network fetch). If it is missing the CLI prints a local error and exits 1 (not a server code).

Rejected: embedding `tsnet` in each CLI call. It needs no second binary, but every `tailvault curl`/`run` would pay a cold start and re-register or reuse state concurrently across processes. Revisit if a persistent in-binary daemon (`tailvault ts`) is built later; the state layout below would not change.

### 7.2 File layout

Paths follow the existing config conventions (`internal/cli/config.go`: `~/.config/tailvault/agent.key`, 0600), with XDG overrides.

```
~/.config/tailvault/                  0700
├── agent.key                         0600  Ed25519 private key (existing file, unchanged)
└── agent.json                        0600  {vault_url, agent_id, request_id, name, transport: "host"|"private"}   (no secrets)

~/.local/state/tailvault/             0700   ($XDG_STATE_HOME)
├── enroll/                           0700
│   └── <request_id>.join.key         0600  age identity for the sealed join key; deleted on claim, rejection or expiry
└── ts/                               0700   private userspace tailscaled (path B only)
    ├── tailscaled.state              0600   node identity (machine key); created by tailscaled
    ├── tailscaled.sock               0600   LocalAPI socket: the only way in (B1)
    ├── tsd.lock                      0600   flock held by the supervisor; prevents double start
    └── tailscaled.log                0600   tailscaled stderr; truncated on each supervised start (m12)
```

- On every start the CLI refuses (exit 1, names the path, never the contents) any of these paths that is a symlink, is not owned by the current user, or is group/world readable, and offers to chmod only paths it created. This reuses the "file-permission checks" from the secure-by-default first-run work. Files are created with `O_CREATE|O_EXCL|O_NOFOLLOW` and mode 0600 under a 0700 directory, never chmod-after-write.
- The auth key is **never written to disk**. The age identity file is the only enrollment secret at rest; it is useless after the join key is claimed and is deleted then. `tailscaled` does not persist or log the auth key (review checked `ipn/ipnlocal` at the pinned `tailscale.com` v1.106.3: only the key length is ever logged, and only for the syspolicy path).

### 7.3 Lifecycle

1. **Preflight.** Create dirs 0700; load or create `agent.key` (0600; `tailvault enroll` never prints it); compute the fingerprint.
2. **File the request** over the host's normal network path to the vault URL (plain HTTPS with a MagicDNS name; if the host has no route to the tailnet, print the local error "this host cannot reach the vault URL" and stop). The request always carries a join recipient (§3.2); the server's `join_required` decides path A or B (m8).
3. **Wait.** Print the request id, fingerprint and expiry, plus the fixed sentence for the agent to relay (below). Poll `GET /v1/enrollments/{id}` every `poll_after_s` (default 3 s) until `approved`, `rejected` or `expired`, or return immediately with `--no-wait` (resume with `tailvault enroll --resume <id>`). On `rejected` or `expired` delete `enroll/<id>.join.key`.
4. **Join (path B).** `POST …/join`, decrypt the age ciphertext in memory with the identity from `enroll/<id>.join.key`, then remove that file. Path A stops here: it writes `agent.json` with `transport: "host"`, creates its first session over the host network, and never starts a private daemon (m8).
5. **Start the private daemon (B1):** `tailscaled --tun=userspace-networking --statedir=<ts> --socket=<ts>/tailscaled.sock --port=0`, detached (`setsid`, stderr to `tailscaled.log`), under `tsd.lock`, with a minimal environment (`HOME`, `PATH`, nothing else; in particular no `TS_*` and none of the agent's own variables, m12). **No `--socks5-server` and no `--outbound-http-proxy-listen`:** a loopback proxy would let any local user, and any tailnet peer that can reach the node (see below), act as the agent node.
6. **Authenticate the node over LocalAPI, not argv or env.** Using `tailscale.com/client/local` against the 0600 private socket, call `Start` with the auth key and prefs `Hostname = tailvault-<name>`, `AdvertiseTags = [<enrollment tag>]`, **`ShieldsUp = true`**, `RunSSH = false`, no advertised routes or exit node, `RouteAll = false`, `CorpDNS` untouched (B1). The key lives only in this process's memory and the socket write. It is not in `argv`, `environ`, a file, `--json`, a log or an error string. No `--authkey` flag and no `TS_AUTHKEY` reading exists in the CLI. After `Running`, the CLI reads the prefs back and refuses to continue (stops the daemon, local error) unless `ShieldsUp` is true; `ensureDaemon()` repeats that check on every start.
7. **Verify and bind.** Wait for the node to reach `Running`, then create a session over a connection opened with `local.Client.DialTCP` (LocalAPI `/localapi/v0/dial`) on the 0600 socket. This first signed call from the tagged node is the bind (§3.6). `tailvault whoami` should now show the tags and profile.
8. **Persist.** Write `agent.json` with `transport: "private"`. From now on every agent command on this host calls `ensureDaemon()`: if `tsd.lock` is free and the socket does not answer, restart `tailscaled` with the same flags and environment; state is already authenticated, so no key is needed again. Optional `tailvault enroll --install-service` writes a systemd **user** unit `tailvault-tsd.service` for start-at-login (no root; opt-in) with the same flags.
9. **Other callers** (`tailvault curl`, `run`, MCP) dial the vault in-process through `DialTCP` on the private socket when `transport` is `private`, and over the host network when it is `host`. Nothing is exported to child processes (no `ALL_PROXY`/`HTTP_PROXY`).

**Why B1 is a blocker in the original text.** In userspace mode `tailscaled`'s netstack forwards every inbound TCP connection to the node's Tailscale IP onto `127.0.0.1:<port>` of the host (`wgengine/netstack/netstack.go`, `case isTailscaleIP: dialIP = ipv4Loopback`, pinned v1.106.3). Any tailnet peer allowed to reach `tag:tailvault-agent` (every peer, on a tailnet that still has the default allow-all rule) could therefore reach every loopback service on the agent's host, including the original design's unauthenticated SOCKS5 port, and through it act as the agent node towards the vault. `ShieldsUp` drops all inbound connections in the packet filter before netstack, and removing the SOCKS listener means the only way to use the node is the 0600 LocalAPI socket. A test starts the private daemon against `tstest/integration` testcontrol with a peer that is allowed to reach the agent tag and asserts that a connection to a loopback listener through the agent node's IP is refused.

The vault sees the new node's real tailnet address on the server side (the loopback issue in `docs/tailscale-sidecar.md` concerns the *server* side only).

Teardown: `tailvault enroll --leave` calls `Logout` on the **private** socket (so the node key is invalidated at the control plane), stops the private daemon and deletes `ts/` and the key files after confirmation; it does not touch the vault (revocation is an operator action) and says so (m12).

### 7.4 Secrets out of args and output

- Args hold only non-secrets: vault URL, template/profile names, reason text. Each is visible in `ps`; the doc for `--reason` says so.
- Output (human and `--json`) holds only: request id, fingerprint (public), status, expiry, node name and tags. A canary test (AGENTS.md style) enrolls with a canary key and join key, and asserts neither appears in stdout, stderr, `tailscaled.log`, the process environment, the audit log or any file other than the 0600 key file.
- The sealed ciphertext returned by the server is not printed.
- A supervisor test asserts the private `tailscaled` opens no listening TCP socket on the host (only its UDP port and the 0600 unix socket), and that its `/proc/<pid>/environ` holds only the minimal environment (B1, m12).

## 8. Agent-readable errors (D5)

Rules:
- Messages are **fixed strings in `internal/contract`**, selected by the server per situation (a closed map keyed by code plus situation, because three enrollment states reuse existing codes, M7). Each is carried as the problem `detail` **and** `next_action.message` (plus `next_action.command` where one exists): today's CLI prints `detail`, not `next_action` (see `contract.NotAgentNodeDetail`). `<id>`, `<vault-url>` and `<time>` are the only interpolations. The CLI and MCP print the message verbatim and add nothing; `llms.txt` tells agents to relay it unchanged.
- Each message ends the agent's initiative: it states the single next step and names what **not** to do. None tells an agent to ask the operator to edit YAML, edit the ACL, mint a key or move a file, because none of those is ever a correct next step in this flow.
- None names an existing profile, secret or service, and none distinguishes "unknown id" from "not your request" (`not_found` for both, §3.1). `profile_unknown` is only returned to callers already allowed to file a request (§3.3), and with M2 a bound agent node is no longer one of them.

| Code | Situation | `next_action.kind` | Message |
|---|---|---|---|
| `not_agent_node` | any | `enroll` | "This node is not a tagged agent node. Run `tailvault enroll <vault-url>` on the host that will run the agent; it creates its own agent node. Do not tag this machine, edit the tailnet policy, or ask for an auth key." |
| `not_granted` | any | `stop` | "This node has no Tailvault grant. Tell the operator in one sentence that this node was refused, then stop. Do not edit the tailnet policy or try other nodes." |
| `profile_unknown` | any | `retry` | "No such profile or template. Retry with `--template builder-namespace-only`, `--template hermes-like`, `--template ci`, or `--same-as <profile name the operator gave you>`. Do not write policy YAML." |
| `enrollment_pending` | enrollment request pending | `poll_approval` | "Ask the operator to approve request <id> in the Tailvault console; do not ask them to edit YAML. Then run `tailvault enroll --resume <id>`. It expires at <time>." |
| `approval_denied` | enrollment request rejected | `stop` | "The operator rejected request <id>. Report that to the operator and stop. Do not file another request or work around it." |
| `not_enrolled` | enrollment request expired | `enroll` | "Request <id> expired before it was approved. Run `tailvault enroll <vault-url>` again to file a new request. Do not ask the operator for anything else." |
| `join_unavailable` | any | `stop` | "This vault is not set up to create agent nodes for untagged hosts. Tell the operator that and stop. Do not mint auth keys or run `tailscale up` yourself." |

Existing codes keep their messages in their existing situations (legacy `enrollment_pending`, broker `approval_denied`). `not_enrolled` gains the same discipline in the same implementation card ("run `tailvault enroll <vault-url>`") so that no code leaves the agent without a next step.

## 9. Happy-path transcript

Operator to agent: "enroll with Tailvault at https://vault.example.ts.net:8443, same access as ops-agent".

```
$ tailvault enroll https://vault.example.ts.net:8443 --same-as ops-agent --reason "Build and review PRs for the acme org"
✓ vault reachable (vault.example.ts.net, tailvault 1.x)
✓ this host: devbox, user-owned node (alice@example.com); will create a private agent node
✓ key created at ~/.config/tailvault/agent.key (0600)
  fingerprint  SHA256:Q3v1…
✓ request enr_7K2M filed, expires 15:42:10 (15 min)

  Tell the operator: approve request enr_7K2M in the Tailvault console.
  It shows this host, "same access as ops-agent", and fingerprint SHA256:Q3v1….

… waiting for approval (Ctrl-C is safe; resume with: tailvault enroll --resume enr_7K2M)
✓ approved
✓ starting private tailscaled (~/.local/state/tailvault/ts, shields up, no local listeners); system tailscaled untouched
✓ joined tailnet as tailvault-devbox (tag:tailvault-agent)
✓ bound agent agt_4F9 to profile ops-agent
enrolled. try: tailvault whoami
```

Operator, in the console, one action:

1. A card appears in Agents → Requests (and a notification through the existing ntfy/webhook path, event `enrollment.requested`).
2. Reads the screen in §4.3, compares the fingerprint with the terminal, presses **Approve with passkey**, touches the key. Total: one passkey assertion.

`tailvault whoami` afterwards:

```
agent   agt_4F9   node tailvault-devbox (tag:tailvault-agent)   profile ops-agent   key SHA256:Q3v1…
```

Rejected and expired variants (each is an e2e case):

```
✗ approval_denied: The operator rejected request enr_7K2M. Report that to the operator and stop. Do not file another request or work around it.   (exit 20)
✗ not_enrolled: Request enr_7K2M expired before it was approved. Run `tailvault enroll https://vault.example.ts.net:8443` again to file a new request. Do not ask the operator for anything else.   (exit 11)
```

## 10. Threat model for the security review

Assets: access to the vault's brokered credentials; the policy; the agent table; the Tailscale join credential (if configured). Trusted: the tailnet control plane and admins (`docs/threat-model.md` §1), the operator's passkey and the operator's own device. Attackers: any other tailnet node; a prompt-injected agent; a compromised agent host; a malicious request text; a network observer on the host.

| ID | Threat | Mitigation in this design | Test (must exist) |
|---|---|---|---|
| T1 | Untagged or ungranted node files a request | §3.1 matrix; `not_granted` before any row is created; WhoIs on the real source address | Table test over caller kinds |
| T2 | Attacker node polls or claims another's request | Every read/claim needs an Ed25519 proof by the enrolled key bound to vault, id, method, path, time, **and** must come from the requester node (M3); all failures are one `not_found` | Wrong key, wrong id, replay outside skew, other node, same node with another key |
| T3 | Fingerprint substitution (attacker swaps the key in transit or in a re-POST) | Request is immutable; key and whole body are in the signed string and in `plan_digest`; a signature is accepted once (m3); operator compares the fingerprint printed by the CLI with the console; look-alike pending requests get a warning chip (M2); the session must verify under the enrolled key | Re-POST with different key → `conflict`; replay of a rejected body → `conflict` |
| T4 | Approving something different from what was shown | Operator approves `plan_digest` (covering options, profile YAML, policy version and SHA) obtained from the server preview; server recomputes under `policyMu` and refuses on mismatch; the policy insert is version-unique (B2, B4) | Policy edited between display and approve → `conflict`, nothing applied; `mode`/`exclude_services`/`access_override` changed after preview → `conflict`; `exclude_services` on attach → `invalid_request` |
| T5 | `same_as`/template grants more than displayed | Summary and diff are server-computed from the same plan object that is applied; templates cannot emit reveal, static/ssh_cert leases, or `auto`; copies are forced to `approve`; attaching never edits the profile (M1); narrowing only at approval, except an explicit operator override that is itself previewed and digested (m13); reflection test ties every `ProfileSpec` field to `Summarize` and `widens` (M6) | Golden templates; fuzz template params; assert applied == displayed byte for byte; reflection coverage test |
| T6 | Race: approve vs expire vs reject vs second approve; bind vs bind; claim vs claim | Compare-and-set on `status = pending` and `expires_at`; CAS on `agents.node_id = ''`; claim lease + CAS on `join_claimed_at` | Concurrent decisions, binds and claims (`-count=20`), exactly one wins |
| T7 | Widening without step-up | Approve always requires a ≤ 5-minute passkey assertion; reject does not widen | Missing/stale step-up → `step_up_required`; no state change |
| T8 | A compromised tagged node abuses the standing grant | The grant is "may knock"; a node that has any agent row cannot knock at all (M2); requests are rate-limited, capped and need approval; no data path | Flood test; cap enforcement; bound node files → `not_granted` |
| T9 | Stolen or leaked join key | Single-use, 15-min, non-reusable, pre-authorised for one tag, tags verified on the returned key, age-sealed to a host-held key, never stored in clear or audited, minted only on a proof-bearing claim from the requester node after approval; unused keys deleted at bind expiry | Canary absent from DB, logs, audit; second claim `conflict`; returned key with extra tag → deleted, `upstream_error` |
| T10 | Agent binds to a different node or a second node reuses the key | `node_id` written once (CAS) at first signed session from an enrollment-tagged node with no other agent, only after the join was claimed and inside the bind window; later sessions require the same node ID (M8) | Second node with same key refused; concurrent binds; bind from a node that already has an agent refused |
| T11 | Approved but never used | `bind_until` 1 h then revoked, minted key deleted, audited | Clock-driven test |
| T12 | Prompt injection through `reason`/`host`/`name` | Plain-text rendering, length-capped, never sent to an LLM, visually separated from verified fields; declared-vs-WhoIs host warning | UI test with markup and bidi characters |
| T13 | Existence oracle for profiles or requests | `profile_unknown` only to callers allowed to file requests (bound nodes excluded by M2); no names listed; rate-limited; request state only after signature verification from the requester node (m1) | Caller-matrix test; unknown-key session with a public fingerprint → plain `not_enrolled` |
| T14 | Secret exposure on the host | Key never in argv/env/files/log/output; LocalAPI over a 0600 socket; 0700 state dirs; symlink/ownership checks; `O_EXCL|O_NOFOLLOW` creation; minimal daemon env | Canary test across all channels |
| T15 | Local process or tailnet peer uses the agent's node | No SOCKS/HTTP proxy listener; `ShieldsUp` on, verified on every start; LocalAPI only over the 0600 socket (B1) | Inbound-to-loopback refused through the agent node IP; no TCP listener opened by the daemon |
| T16 | System `tailscaled` disturbed | Private socket/state/port; no command touches the default socket | Test asserts the default socket path is never opened |
| T17 | Vault compromise via the join credential | Scope exactly `auth_keys`, one tag, validated at configure time; opt-in; removable; audited; mint cap and notification (M5) | Config validation rejects other scopes and fails closed when scopes are not reported; SPEC amendment |
| T18 | Audit gaps | Every transition, including denials, refused requests (coalesced), refused binds, system actions and failed approvals, has an event (§3.7); approval is audit-first, fail closed (B4) | Table test: each transition emits exactly its event, none carry secrets; audit append failure → nothing applied |
| T19 | Replay of an approval | Approval is CAS on status; a replayed request after `approved` is `conflict` | Replay test |
| T20 | Request spam fills storage | Body cap, per-node and global caps, 7-day retention for dead rows | Cap tests |
| T21 | Agent authenticates without the right ACL basis | Rule keyed on `agents.origin`: legacy rows need the `profiles` grant, enrollment rows need the enrollment tag + `enroll` grant + node match; neither grant satisfies the other rule (B3) | Matrix: {legacy, enrollment} × {profiles grant, enroll grant, both, none} × {matching, other node}; mutate each condition |
| T22 | Join credential broader than `auth_keys` | Configure-time scope check, fixed tag on every mint, returned tags checked, sealed settings row outside the secret namespace (M5) | Fake Tailscale returning `all` / `devices:core` → refused; `secrets.use` on `**` cannot reach it |

**Residual risks** (as proposed by the design; the review's accepted list, which supersedes this one, is §12.4):
- R1: Anyone with the tag-granted knock can see `profile_unknown` vs not for names (low; rate-limited, names only).
- R2: ~~Local processes on an agent host can use the SOCKS port~~ Removed by B1: there is no SOCKS port.
- R3: Non-ephemeral nodes remain in the Tailscale device list after revoke (dormant, powerless).
- R4: The ACL is no longer a second gate on per-profile data access for enrollment-created agents; the vault's agent record plus WhoIs node ID, tag and key are. This is deliberate (§6.1) and the main thing for the reviewer to weigh.
- R5: Step-up is session-level (5-minute freshness), not a challenge bound to one `plan_digest`. The digest still binds what is applied. Binding the WebAuthn challenge to the digest is a possible hardening, not in v1 because it changes the step-up contract.

## 11. Implementation split

Two cards, one interface. Neither depends on the other's internals; the CLI card builds against `internal/fakes` and the OpenAPI document.

### 11.1 Interface (the contract both sides code to)

| Item | Where it lives |
|---|---|
| The seven operations and schemas in §3.8 | `api/openapi.yaml` (source of truth), mirrored in `internal/contract/dto.go` |
| Signing strings `EnrollRequestSigningString` (v2, over `vault_authority` + canonical-body hash) and `EnrollProofSigningString` (v1, with `vault_authority`); the `PlanBinding` struct and its digest function | `internal/contract/wire.go`, with shared test vectors |
| Two new error codes, HTTP status, exit codes 32–33, and the fixed enrollment messages keyed by code + situation | `internal/contract/errors.go` |
| `CapAgentGrant.Enroll`, `Caller.MayEnroll()`; `Agent.Origin` (`legacy` \| `enrollment`) | `internal/contract/caller.go`, `internal/contract` agent type |
| Sealed join format: age (X25519), armored, recipient in the request | §3.2, §6.4 |
| States, TTL, bind window, `join_required` | §3.4, §3.6 |
| `Enrollments` service interface (`Create`, `Get`, `List`, `Preview`, `Approve`, `Reject`, `ClaimJoin`) and a fake | `internal/contract` and `internal/fakes` |

This contract change is the **first commit of the first implementation card** and is deliberately small: the interface, DTOs, two codes, one capability field, the agent `origin` field, the OpenAPI block, signing and digest helpers, and the fake. Commit message explains each addition per `AGENTS.md`, including why three situations reuse existing codes (M7).

### 11.2 Server and console card

- Migration and store: `enrollment_requests` (id, status, requester node/login/tags/addr, declared fields, access, plan JSON, plan_digest, fp, pubkey, signature hash, join recipient, join claim lease, timestamps, decided_by, applied policy version and sha256), plus `agents.origin` (backfilled `legacy`), `agents.bind_until`, and the partial unique index on `agents(node_id)` for enrollment-origin rows (M2). The join credential lives in a sealed `settings` row (M5).
- `internal/enrollment`: request creation (check order m1, signature dedupe m3), plan builder and `Preview`, templates, `Summarize`/`Diff`/widening flags with the reflection coverage test (M6), approval under `policyMu` with audit-first (B4), reaper (expire, bind expiry with key deletion), rate limits.
- `internal/authn`: the origin-keyed rule of §3.6 (B3), bind-on-first-session with CAS (M8), request-state lookup for unknown keys only after signature verification (m1). Legacy `POST /v1/enroll` unchanged.
- `internal/api`: the seven handlers, security scheme `enrollProof`, requester-node check (M3), step-up on approve, audit, and no change to the cookie-less `/v1/whoami` status (m11).
- Join broker: sealed-settings storage, configure-time scope validation, fixed-tag minting with returned-tag check, mint cap and notification, key deletion, through a fake-able client with a fixed destination, age sealing, `join.configure`/`join.remove` (M5).
- Console UI: Agents → Requests list, the §4.3 card (path, warning chips, `pin_bypass`/`shared_profile` flags), option changes re-fetched from `previewEnrollmentPlan` (B2), step-up flow, Settings → Agent enrollment; Playwright journeys for approve, reject, expired, stale-plan `conflict`, option change after preview. The UI mock must implement the preview route and digest refusal like the Go handler.
- `tailvault policy generate --enrollment` plus golden file, the allow-all and tag-ownership warnings and the policy `tests` block (§6.3); docs in `docs/tailnet-policy.md`; SPEC and threat-model amendments; `/llms.txt` bootstrap section updated.
- Tests: T1–T13, T17–T22 above; e2e with the fake Tailscale API; real-tailnet e2e gated by `TAILVAULT_E2E_TAILNET=1`.

### 11.3 CLI and host-bootstrap card

- `tailvault enroll` new flags, `--resume`, `--leave` (with private-socket `Logout`), `--install-service`, `--json`; legacy `--profile` path preserved.
- Key handling, request signing, proof header, polling with backoff, age identity generation and sealed-key decrypt.
- Private daemon supervisor: file layout and permission checks (§7.2), `tsd.lock`, start/restart with the minimal environment, **no SOCKS/HTTP proxy listener, `ShieldsUp` set and re-verified on every start** (B1), LocalAPI `Start`, `DialTCP` transport, readiness wait, optional systemd user unit; `transport: host` for path A.
- Printing: the fixed messages, the §9 transcript, exit codes 32–33 plus the reused 11, 12, 20 and 31.
- Tests: T14–T16 (canary across stdout, stderr, log, env, files; no TCP listener; inbound-to-loopback refused through the node IP using `tstest/integration` testcontrol); permission/symlink table tests; supervisor tests with a fake `tailscaled` binary; transcript golden test against the fake server; real e2e gated by `TAILVAULT_E2E_TAILNET=1`.

### 11.4 Rollout order

1. Contract commit (§11.1) merged first.
2. Server card and CLI card then run in parallel against it.
3. One joint e2e (server + CLI, fake Tailscale API) as the merge gate for the second of the two; real-tailnet run before release.

Out of scope here and tracked separately: the stale-policy-apply revert (v11 reverted by v12) from the parent card; it must be fixed before this ships because step 5 of §3.5 depends on the policy version rule being sound.

## 12. Review and sign-off

Reviewer: adversarial security and design review 2026-12-11. Reviewed commit 48dd6c6 (the same patch as 1ce26bc, rebased onto c4562e8).
Method: read the ADR cold, then checked every claim it makes about existing code against `main` and every claim about Tailscale against the pinned `tailscale.com` v1.106.3 source and the current Tailscale docs. No implementation exists yet, so nothing was executed beyond source reading.

Verified against code:
- `internal/authn/agent.go` `resolveGranted` requires the agent's profile in the node's `cap/agent` grant on **every** session and request; `CreateSession` and request auth then compare `NodeID` (basis for B3).
- `internal/api/admin.go` `applyPolicy`/`applyPolicyDoc` hold `s.policyMu` across version read → **audit append (separate module, fail closed)** → `Store.Tx` → `Policy.Load`; the policy ETag is the document SHA-256; `InsertPolicyDoc` is version-unique (basis for B4).
- Profile `tailnet.tags` pins are read only in legacy `Enroll` (`tagMatch`, `auto`) (basis for M1).
- `agents.fingerprint` is `UNIQUE`; `agents.node_id` is a plain indexed column defaulting to `''` (basis for M2, M8).
- `contract.ErrorCodes()` already has `enrollment_pending` (12), `approval_denied` (20), `not_enrolled` (11), `not_found` (26); exit codes run 10–31 and are golden-tested (basis for M7). The CLI prints `detail`, not `next_action` (`NotAgentNodeDetail`).
- Tailscale v1.106.3: userspace netstack forwards inbound connections on the node's Tailscale IP to host `127.0.0.1:<port>` (`wgengine/netstack/netstack.go`, `case isTailscaleIP`); `ShieldsUp` installs `filter.NewShieldsUpFilter` (rejects incoming); `local.Client.DialTCP` exists and is marked stable; `ipnlocal` never logs the auth key (only its length on the syspolicy path) (basis for B1, §7.2).
- Tailscale docs (OAuth clients, tags, trust credentials): an `auth_keys` client must be assigned tags; keys it creates must carry those tags or tags they own; `auth_keys` allows key deletion (basis for M4, M5, m9).

### 12.1 Findings

| ID | Sev | Finding | Change made in this doc |
|---|---|---|---|
| B1 | **blocker** | The private userspace `tailscaled` exposed the agent host's loopback to the tailnet. Netstack forwards inbound connections on the node IP to `127.0.0.1:<port>`, and the design left inbound open and added an unauthenticated SOCKS5 listener. On a tailnet with allow-all (the default), any peer could reach the host's local services and, through the SOCKS port, act as the agent node towards the vault; any local user could too. R2 understated this. | D4, §7.2, §7.3 steps 5–9 and the "Why B1" paragraph, §7.4, T15, §11.3: `ShieldsUp = true` verified on every start, no SOCKS or HTTP proxy listener, vault reached only through `LocalAPI /dial` on the 0600 socket, `RunSSH` off, no routes; R2 removed |
| B2 | **blocker** | The approval body carried `mode` and `exclude_services`, which change what is applied, but `plan_digest` did not cover them, and the console had no way to get a digest for its chosen options. `exclude_services` on an attach was undefined: it would either be ignored or silently narrow a shared profile for other agents. | §3.3 `PlanBinding` digest (options, profile YAML, policy version and SHA, `join_required`); new `previewEnrollmentPlan` operation; §3.5 `exclude_services` only where a profile is created, `invalid_request` on attach; §3.8 schemas; T4 |
| B3 | **blocker** | Agent authentication for enrollment-created agents was unspecified and contradictory. Today every session and request needs the profile in the `cap/agent` grant, which a `{"enroll": true}` grant never has; §11.2 said an enroll-only caller "may only reach the enrollment endpoints", so either bound agents could never authenticate or an implementer would relax `resolveGranted` for everyone, removing the ACL gate from legacy agents too. | §3.6 origin-keyed rule (`agents.origin`, legacy unchanged, enrollment = exact enrollment tag + `enroll` grant + node match, neither grant satisfies the other rule, legacy `/v1/enroll` still needs `profiles`); §6.1; T21; §11.1 `Agent.Origin` |
| B4 | **blocker** | "Append the audit events in the same transaction" is not implementable (the audit chain is a separate module, appended outside `Store.Tx`), and the steps described a second policy writer outside `policyMu`, which reintroduces the store-then-activate race (engine on an older version than the store). The binding used `policy_version` only, while the policy ETag is the SHA-256. | §3.5 steps 1–7 follow `applyPolicyDoc`: `policyMu`, audit first and fail closed, one Tx (CAS on request, version-unique policy insert, agent row), `Policy.Load` after commit, deny audit on Tx failure; `policy_sha256` added to body and digest; §3.7 uses the real `policy.apply` event |
| M1 | major | Attaching to a pinned profile added `tag:tailvault-agent` to the shared pin. Pins only drive legacy enrollment, so this widened legacy (including `enrollment: auto`) enrollment into that profile for every enrollment-tagged node and served no purpose. Copies kept `enrollment: auto`. | §4.1: attach never edits a profile; `pin_bypass` flag instead; copies forced to `enrollment: approve` and the enrollment tag; plan `action` loses `update_profile` |
| M2 | major | A compromised, already-bound agent node (it carries the knock grant) could file a new path-A request for wider access, e.g. `same_as: ops-agent`, and rely on the operator approving a plausible-looking card. Revoked and bind-expired nodes could knock again. | §3.1 "one node, one enrollment agent" (any agent row in any status, partial unique index); §4.3 path label and look-alike warning chips; §6.2 blast radius; T8 |
| M3 | major | Poll and join accepted any allowed node holding a valid proof; errors distinguished unknown ids from foreign ones. | §3.1/§3.6: requester node only; one `not_found` for wrong node, unknown id or bad proof; `vault_authority` in the proof string |
| M4 | major | Blast radius of the single tag depended on tailnet preconditions the design did not state: allow-all rules make every enrollment node reach the whole tailnet, and any tag owned by `tag:tailvault-agent` is mintable by the join credential. | §6.3 preconditions, generator warnings and a policy `tests` block |
| M5 | major | Join credential stored as a path-addressed secret (reachable by `**` globs, raw release, importer/export paths); no check that the pasted client is really `auth_keys`-only; no check on the tags of minted keys; no mint cap. | §6.4 guards: configure-time scope validation failing closed, fixed-tag mint with returned-tag check, cap + notification, sealed `settings` row with its own AAD; SPEC exception text tightened and justified; T17, T22 |
| M6 | major | "Applied == displayed" rested on `Summarize` covering every capability, with nothing to stop a future `ProfileSpec` field from being granted invisibly. | §4.3 reflection coverage test plus applied-equals-rendered test; T5 |
| M7 | major | Five new error codes where three situations already have codes with the same meaning, retryability and next step (`enrollment_pending`, `approval_denied`, `not_enrolled`); AGENTS.md asks for the minimal contract change. The stability golden and `docs/stability.md` range were not mentioned. | D5, §3.9 (two new codes, exit 32–33, reuse table), §8 messages keyed by code + situation and carried in `detail`, §9 transcript exits |
| M8 | major | Bind was "first signed session from an enrollment node": no CAS, no requirement that the join was claimed, no exclusion of nodes that already have an agent, refused binds not audited. | §3.4, §3.6 bind rule with CAS on `node_id = ''`; §3.7 `agent.bind` deny; T6, T10 |
| m1 | minor | Lookups by fingerprint before signature verification turned a public fingerprint into a request-status oracle (create, and session for unknown keys). | §3.1 check order; §3.6 lookup only after signature + requester node; T13 |
| m2 | minor | The v2 signing string listed fields by hand, leaving `name` and `reason` unsigned and `params` canonicalisation undefined. | §3.2 signature over `vault_authority` + hash of the canonical typed body; typed params with unknown fields refused |
| m3 | minor | A captured signed body could be replayed inside the skew window after a rejection to create a fresh request. | §3.2 signature accepted once |
| m4 | minor | "`join.recipient` present only on path B" contradicted the CLI's inability to tell the paths apart without the system `tailscaled`. | §3.2 always sent, server reports `join_required` |
| m5 | minor | Refused requests were not audited. | §3.7 coalesced deny events |
| m6 | minor | Template name collision attached to a byte-identical existing profile, silently sharing fate with another agent; agent names could collide. | §4.1 collision → `conflict`; agent names unique among live rows |
| m7 | minor | Later edits to a shared (`same_as` attach) profile widen every attached agent. | §4.1 Policy screen names attached agents; edits stay step-up gated |
| m8 | minor | Path A had no defined transport (§7.3 implied every host runs the private daemon). | §7.2 `transport` in `agent.json`; §7.3 step 4 |
| m9 | minor | A claimed but unused join key stayed valid until its 15-minute expiry after bind expiry. | §3.4 reaper deletes it by id |
| m10 | minor | Claim semantics on a failed mint were undefined (stuck or double mint). | §6.4 claim lease; `join_claimed_at` set only on success |
| m11 | minor | New agent-auth answers could change the cookie-less `/v1/whoami` status, which the console router depends on. | §3.9 note |
| m12 | minor | Daemon environment inherited the agent's, log rotation was unspecified, `--leave` did not log the node out, and files were chmod-after-write. | §7.2, §7.3 steps 5 and teardown, §7.4 |
| m13 | minor | The server implementation card requires the operator to be able to change the preset or profile before approving; the ADR allowed only narrowing, so the card could not follow it. | §3.3 operator override, previewed by the server and inside the digest; `operator_override` flag; audited as requested vs approved |

### 12.2 Answers to the card's questions

- **Create, approve or hijack a request; attach to an existing profile.** Only the §3.1 callers can create; approval needs an operator session plus step-up; poll and join need the requester node and the enrolled key (M3); bind needs the enrolled key, an unbound enrollment node and a claimed join (M8); a bound node cannot knock (M2). An agent can only *ask* for an existing profile, and only an approval attaches it. Spoofing: identity is WhoIs on the real source address. Fingerprint substitution: the key is inside the signed body and the digest, and the operator compares fingerprints. Replay: skew, single-use signatures (m3), CAS everywhere. TOCTOU on profile creation: `policyMu`, version + SHA binding, version-unique insert, collision → `conflict` (B4, m6).
- **`same_as` and templates vs. what was shown.** The diff and summary are computed server-side from the same `PlanBinding` that is applied. Options are inside the digest (B2). Attach never edits a profile (M1). Completeness is enforced by test (M6). Approval is atomic with respect to the policy and agent rows and version/ETag-checked (B4).
- **Tailnet option.** One dedicated tag with a knock-only grant (not `autogroup:tagged`). A compromised tagged node: if it is a bound agent, it keeps exactly its own profile and cannot knock; if it is unbound, it can file rate-limited requests that still need a passkey approval. Preconditions are in M4. The vault edits no ACL. It may hold one opt-in `auth_keys`-only OAuth client. That deviation is justified, scoped, revocable and audited (§6.4, M5).
- **Host bootstrap.** Auth key: memory and LocalAPI socket only, never argv, env, file or log (verified in tailscaled source). State: 0700/0600 with `O_EXCL|O_NOFOLLOW` and ownership checks. The system `tailscaled` is never opened. The private node is shields-up with no local listener (B1).
- **Error messages.** Fixed contract strings, one next step each, no profile, secret or service names, one `not_found` for foreign ids, and no state for unverified keys (m1, M3, M7).
- **Expiry, rejection, revocation.** Every transition, including refusals, system expiry, bind expiry, failed approvals and join configuration, has an audit event (§3.7). Bind expiry revokes the agent and deletes the unused key. Revocation burns the node (M2).
- **Contract minimal.** Seven experimental operations; two new codes (M7); one cap field; one agent field. Legacy `/v1/enroll` is unchanged.

### 12.3 Verdict: approved with changes

All four blockers and all majors are resolved **in this document** (the changes in §12.1 are already applied above). Nothing in the design is left for the implementation cards to decide. Both implementation cards (§11.2, §11.3) must implement the doc as amended and carry the tests named in §10 (T1–T22). The reviewer of each implementation card should mutate, at minimum: the `ShieldsUp` setting and the readback check (B1); the digest's option fields (B2); each condition of the origin-keyed authn rule on its own (B3); the `policyMu` acquisition and the audit-first ordering (B4); the one-node-one-agent check (M2); and the requester-node check (M3).

Preconditions before this ships (not blockers for starting implementation): the stale-policy-apply revert fix (§11.4); the SPEC/threat-model amendment text of §6.4 landing in the same release.

### 12.4 Accepted residual risks

| ID | Risk | Why accepted |
|---|---|---|
| R1 | A caller allowed to file requests (an operator's own device, or an **unbound** enrollment-tagged node) can tell whether a profile name exists via `profile_unknown` | Names only, rate-limited (10/h per node), audited; bound agent nodes are excluded by M2 |
| R3 | Revoked or bind-expired path-B agents leave a dormant, non-ephemeral node in the Tailscale device list | It holds only the knock grant, and M2 refuses it; the console lists dormant node IDs for cleanup. Ephemeral nodes would break laptops |
| R4 | For enrollment-origin agents the tailnet ACL is no longer a second gate on *which profile*; the agent row (node ID + key + origin rule) and the vault policy are | Inherent in "no per-agent ACL edits"; B3 confines it to enrollment-origin rows; legacy agents keep the ACL gate; every grant of a profile is a step-up approval |
| R5 | Step-up is a 5-minute session freshness, not a WebAuthn challenge bound to `plan_digest` | The digest still binds exactly what is applied; binding the challenge changes the step-up contract and is a later hardening |
| R6 | During the 1-hour bind window, whoever holds the enrolled private key chooses which unbound enrollment-tagged node to bind from; the vault cannot map a minted auth key to the node it created | Requires the host's 0600 key; that node must have no other agent (M8); the bind is audited with the node ID, and the console shows it |
| R7 | A vault-host compromise with the join credential configured can mint enrollment-tagged nodes beyond the mint cap | Those nodes can only knock (rate-limited, approval needed); the OAuth client has no ACL, device or DNS scope; vault root compromise is out of scope (SPEC §1); the operator revokes the client in Tailscale |
| R8 | If the operator assigned the OAuth client extra tags in the Tailscale console, an honest vault still only mints the enrollment tag, but a compromised vault could mint the others | Not detectable through the `auth_keys` API; the setup doc says to assign exactly one tag; the returned-tag check covers the honest path |
| R9 | Any device owned by an operator login can file path-B requests, so a compromised operator device can create look-alike requests | It still needs a passkey approval; fingerprint comparison plus look-alike chips (M2); requests are rate-limited and audited |
| R10 | Polls are not audited | Read-only, requester-node and key-proof gated, rate-limited; every state change is audited |
| R11 | The SPEC rule "the vault holds no tailnet API credential" gets a narrow, opt-in exception (one `auth_keys` client, one tag) | Justified in §6.4: the alternative is per-host operator-minted key delivery, which this ADR exists to remove. Scoped, validated, revocable, audited |

Sign-off: **approved with changes**, no unresolved blockers.

### 12.5 Where the implementation card bodies predate this review

The two implementation cards were written before this review. Where a card body and this document disagree, this document wins:
- CLI card, "a SOCKS/HTTP proxy for vault traffic": **no proxy listener**. Vault traffic goes through `local.Client.DialTCP` on the 0600 private socket, and the node runs with `ShieldsUp` (B1, §7.3).
- CLI card, "read [secrets] from files or stdin": path B needs no secret input at all. The join key arrives age-sealed from the vault and lives only in memory (§6.4, §7.3). There is no auth-key file or stdin path.
- Both cards, `request_pending/rejected/expired`: these are `enrollment_pending`, `approval_denied` and `not_enrolled` with the fixed enrollment messages. The only new codes are `profile_unknown` and `join_unavailable` (M7, §3.9, §8).
- Server card, "profile creation or attachment and the identity binding happen in one transaction": they share one `Store.Tx`. The audit entry is appended first, outside that transaction, and fails closed, and all of it runs under `policyMu` (B4, §3.5).
- Server card, "the operator can change the preset/profile before approving": supported as an operator override that the server previews and that is covered by the digest (m13).

### 12.6 Implementation notes

- **Pins are read per request, not only at legacy enroll.** `policy.Compiled.Decide` and `DecideSecret` deny a caller whose node tags do not include one of the profile's `tailnet.tags`. M1 assumed pins were read only by legacy `Enroll`. So an enrollment-origin agent attached to a pinned profile would be denied on every call. Fix, no pin is edited: authn marks the resolved caller `EnrollmentOrigin` (set only after the enrollment-tag, `enroll`-grant and node-match rule in §3.6 passes), and both `Decide` paths skip the tag-pin check for that caller. Copies still pin the enrollment tag. Covered by `TestEnrollmentEndToEnd` (brokered call through an attached, pinned profile).
- **Preview query encoding** used by the console: `GET /v1/enrollments/{id}/plan?mode=copy&exclude=<svc>&access_kind=<kind>&access_name=<name>&param=services:<svc>&param=namespace:<ns>&param=leases:<name>`. Approval echoes `plan_digest`, `policy_version`, `policy_sha256`, `mode`, `exclude_services`, `access_override` from the preview.
- **Not implemented in this card:** CLI `tailvault enroll` (separate card), console UI (follow-up card), Settings → Agent enrollment, the Tailscale OAuth `JoinBroker` (the interface and `join_unavailable` path exist; no broker is wired, so path B answers `join_unavailable`).
- **Rework after review.**
  - *Bind (M8, §3.6).* `AgentAuth.CreateSession` binds a node-less enrollment agent (`bindFirstSession`). Refusals, each audited as `agent.bind` `deny` with the problem code and each leaving `node_id` empty: caller untagged or without the enrollment tag or the `enroll` grant; bad signature; agent not active; the request's `join_claimed_at` unset; `now >= bind_until`; the node is the requester node, already has any agents row, or has a pending request. The write is `Store.BindAgentNode` (compare-and-set on `node_id = ''`, `origin = 'enrollment'`) plus the request's `bound_at`, in one transaction; a lost race gets `not_granted`.
  - *Join window (§3.6).* `ClaimJoin` refuses unless the request's agent is active, unbound and `now < bind_until` (`not_enrolled` with the expired message, or `conflict` when already bound), so a reaped or revoked agent's requester cannot mint a key.
  - *ci lifetime (§4.2).* The 24 h bound is `Template.AgentTTL`, applied as `agents.expires_at = approval + 24h`, shown by `SummarizeAgent` and covered by the plan digest (`PlanBinding.AgentTTLS`). It is not a profile `key_ttl`, which is an `enrollment: auto` setting.
  - *Create (§3.2).* A path-B request without `join.recipient` is `invalid_request` at create.
  - *MK rotation (SEC-9).* `rotate mk` re-seals the `join-credential/v1` system row in the same transaction as the secret versions.
  - *Summarize and AUTH-6.* Main's new `secrets.use.from_profiles` had no rendering; the M6 reflection test caught it after the rebase. `Summarize` now renders it and `Widens` flags it as `secret_write`.
  - *SEC-12.* Every enrollment route sits behind the tailnet-only source gate (INPUT-4), which runs before routing; the bind's session nonce goes through the per-agent replay quota (AUTH-4). Passkey ceremony limits (AUTH-5) already cover the operator routes' step-up.
  - *§6.3.* `tailvault policy generate --enrollment` is implemented. The console's "show raw policy diff" link (§4.3) is implemented; see the next note.
  - *Raw policy diff (§4.3).* `EnrollmentPlan.profile_yaml` carries the one-profile YAML approval writes (`resolved.profYAML`, the same bytes bound into `plan_digest` as `ProfileYAML`) on `GET …/plan` and the list view's `plan`. It is set only for `create_profile` plans and omitted for attach plans (no policy change, so no raw change). It is the expanded profile only: nothing from the request beyond what the digest already binds, no secret values, no other profiles or services. The card shows it read-only behind a toggle next to the summary; the toggle renders only when the server sent the field, so the client computes nothing.

## 13. Acceptance evidence

What proves each acceptance criterion, with the test or document. "E2E" is `e2e/suite/enroll_test.go` (the real CLI on a clean host
against the real server, in `make test`); "journey" is `ui/e2e-journey/enrollment-journey.spec.ts` (the real CLI binary against a
throwaway real vault, with a real WebAuthn ceremony on a virtual authenticator, in `make ui-test`); "T15" is
`internal/hostnode/shields_testcontrol_test.go` (in `make test`, not gated).

### The draft acceptance criteria of the original task

| Criterion | Evidence |
|---|---|
| From a clean host, a new agent goes from "enroll" to working with at most one operator action (passkey approval) | E2E `TestEnrollE2EHappyPathCleanHost`: the host is asserted clean (no config or state dir), one command, exactly one pending request in the console, a refused approval without a fresh step-up changes nothing, one approval, then `whoami`, an allowed `run --secret` read, a refused one, a brokered call. Journey: one passkey assertion (`signCount` rises by at most 1) approves it. Docs: `operator.md` §2 "Per agent" has exactly two rows and one operator action, enforced by `cmd/tailvault/docs_enroll_test.go` `TestOperatorDocShowsOneSetupAndOneApprovalPerAgent` |
| ...plus at most one one-time tailnet setup step that is documented | `operator.md` §2 "One-time setup": one block to paste, `tailvault policy generate --enrollment`, checked against the generator's output by the same docs test; detail in `docs/tailnet-policy.md#agent-enrollment-setup`. For hosts that cannot be tagged, the same sitting has one more action, the OAuth client (§6.3 above, "one procedure, two actions"); the docs say so. A host that already carries the tag needs only the block |
| E2E covers the flow, including a rejected or expired request | E2E `TestEnrollE2ERejected` (exit 20, fixed message, nothing created, no daemon, join identity removed, `enrollment.reject` audited), `TestEnrollE2EExpired` (TTL, approve-after-expiry is `conflict`, exit 11 and fixed message with the vault URL, a new request gets a new id, `enrollment.expire` audited); journey: reject (exit 20) |
| The stale-apply revert is reproduced in a test and fixed | Reproduced and fixed: `ui/src/routes/policy-stale.test.tsx` (failed 2/2 before the fix), `internal/api` `TestPolicyPutIfMatch`, `TestPolicyIfMatchLostUpdate`. For enrollment approval specifically: E2E `TestEnrollE2EConcurrentPolicyEditIsNeverReverted` (stale approval is 409, the edit survives, the fresh plan applies on top, both are in the final policy) and `internal/api` `TestApprovalNeverRevertsAConcurrentPolicyEdit`, `TestApprovalRacingAPolicyEdit` |

### The goal and constraints of the original card

| Statement | Evidence |
|---|---|
| The operator never hand-writes or merges policy YAML, edits the ACL per agent, mints an auth key, or passes files between machines | Per-agent flow: `operator.md` §2 (docs test above). Agent side: `docs/guide/agent-enrollment.md`, `llms.txt` section 0; `TestAgentInstructionsNeverInventYAMLACLOrAuthKeySteps` fails if the snippet, section 0 or any fixed message tells an agent to do one of those things. E2E: the rejected, expired, not_granted, profile_unknown and not_agent_node paths assert the CLI output contains none of those steps |
| The console shows who, which host, which access, key fingerprint | E2E happy path asserts the admin view; journey asserts the card text, the fingerprint the CLI printed, the "unverified" label on agent-written text and the path |
| Presets: "same as `<profile>`" | E2E `TestEnrollE2ESameAsEqualsSourceProfile`: attach leaves the policy byte-identical and the agent's `whoami` access equals a legacy agent's on the source profile; copy produces `<source>--<name>` with the same access; behaviour (secret allowed and denied) matches too |
| Readable errors, one next step | E2E `TestEnrollE2EUnauthorisedAndNonAgentNodes`: `not_granted` (untagged non-operator device, tagged node without the grant), `profile_unknown`, `not_agent_node` (with `next_action` kind `enroll`), `join_unavailable`, each with the exit code and the fixed ADR §8 text, spelled out in the test. `TestAgentEnrollmentDocQuotesTheCLIMessages` ties every row of the agent doc to what the CLI prints |
| Host bootstrap: the agent never touches the host's tailscaled | E2E happy path: one daemon spawn, minimal environment, shields before `Start`, only the private socket, the `TS_AUTHKEY` in the environment is never forwarded. T15: with the real `tailscaled` joined to an in-process control server, a tailnet peer cannot reach a loopback service through the node IP; the control (shields down) can, so the test cannot pass for the wrong reason; mutating `ShieldsUp` in `Join` and in the readback turns it red |
| Identity from the tailnet, deny by default, passkey step-up for widening, everything audited, secrets never in argv or output | Step-up: E2E (`step_up_required`, no state change) and journey (a real assertion). Audit: each test asserts its transitions in order (`enrollment.request`, `.approve`, `.reject`, `.expire`, `agent.approve`, `agent.bind`, `policy.apply`, and the denied approval with its code). Secrets: `noSecretsAnywhere` scans CLI output, server logs, the audit chain, daemon argv and environment and the state directory for the join key, the secret values and the agent key; the journey scans CLI output, host files and the audit for the agent key and a `TS_AUTHKEY` canary |

### Known limits of this evidence

- The Tailscale side is simulated: the join broker seals a canary key, tailscaled is faked in E2E, and T15 uses a testcontrol server, not Tailscale's
  control plane. The Tailscale OAuth API (`TAILVAULT_E2E_TS_OAUTH=1`) and a live path-B enrollment have not been run. T15 found that `Join` never left
  `NeedsLogin` against any control server (it needed `StartLoginInteractive`); that is fixed, and it shows the real path had not been exercised before.
- The browser journey covers path A (a tagged node). Path B runs in E2E with the real private-node supervisor and a fake daemon, not in a browser.
- The "Add agent" wizard in the console still produces the legacy flow and its prompt; the docs call it legacy.

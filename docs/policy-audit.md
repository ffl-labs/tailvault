# Policy audit: page, schema, and linking (as of branch base `da55a10`)

Purpose: a map of how policy works today, so a structured editor can replace
hand-typed YAML. Audit only; no behaviour was changed.

## 1. Summary

- There is **one policy**: a single YAML document, versioned as a whole. There
  are no per-policy objects, IDs, or CRUD resources.
- The UI is a Monaco YAML editor (`/policy`). Users type or paste the whole
  document, see client-side schema errors, a semantic diff, and a "dry run",
  then Apply (passkey step-up).
- "Linking" is **by name string inside the document**, resolved at compile and
  request time: profile → service names, service/lease → secret *paths*,
  profile → Tailscale tags. Nothing is stored as a link row.

## 2. Frontend

| Concern | File |
|---|---|
| Route/nav (`/policy`, label "Policy") | `ui/src/nav.ts`, `ui/src/routes/index.ts` |
| Page: `PolicyScreen`, `Changes` (diff/dry-run/warnings card) | `ui/src/routes/policy.tsx` |
| Monaco YAML editor (lazy chunk, markers from issues) | `ui/src/routes/yaml-editor.tsx` |
| Client validation | `ui/src/routes/policy-schema.ts` (+ `policy-schema.test.ts`) |
| API client (`policy`, `diffPolicy`, `dryRunPolicy`, `applyPolicy`) | `ui/src/routes/api.ts` (≈ lines 80–103, 276–279) |
| Hint text pointing users at YAML | `ui/src/routes/agents.tsx` ("Allow it under profiles.X.secrets in policy") |
| Related, structured form for stored services (not policy) | `ui/src/routes/services.tsx` |
| E2E | `ui/e2e/screens.spec.ts`, `ui/e2e/shell.spec.ts` |

### Current flow
1. `GET /v1/policy` loads the active YAML. On `not_found` the editor is seeded
   with `version: 1\nprofiles: {}\nservices: {}`.
2. Every keystroke runs `validatePolicy` (client): YAML parse errors, then
   validation against `api/policy.schema.json` (via `@cfworker/json-schema`),
   plus one cross-field rule (profile references an undeclared service).
3. When client-valid, after 500 ms the page calls `POST /v1/policy/diff` and
   renders widened/narrowed/changed entries plus missing-secret warnings.
4. **Dry-run** button = `PUT /v1/policy?dry_run=true`: compiles and diffs, stores
   nothing. It does **not** replay audit traffic (see gaps).
5. **Apply** = `PUT /v1/policy` wrapped in `withStepUp` (fresh passkey).
   On success the editor is reloaded from the server.
6. Server validation failures (`ValidationFailure`) are mapped to editor
   markers as `path: message` at `line` (falls back to line 1).

The user must know the schema from memory or docs: there is no field palette,
no autocomplete from the schema, no pickers for services, secrets, tags, or
methods. The only form-style editor is for *stored services* (`services.tsx`),
which is a separate mechanism (§5).

## 3. Backend

| Concern | File |
|---|---|
| Frozen types (`Policy`, `ProfileSpec`, `ServiceSpec`, `LeaseSpec`, `SecretRules`, `Rate`, `Duration`, `ValidationError`) | `internal/contract/policy.go` |
| Strict YAML parse (unknown fields, dup keys, anchors/aliases/merge keys, multi-doc, size, line map) | `internal/policy/parse.go` |
| Semantic validation + normalisation + glob compile | `internal/policy/compile.go` |
| Secret-write rules validation (`secrets:`) | `internal/policy/secrets.go` |
| Glob matcher (`*` one segment, `**` many) | `internal/policy/glob.go` |
| Decision engine, rate limiter | `internal/policy/engine.go`, `ratelimit.go` |
| Semantic diff (widened/narrowed/changed) | `internal/policy/diff.go` |
| Missing-secret warnings | `internal/policy/warnings.go` |
| Replay of recorded actions (library only) | `internal/policy/dryrun.go` |
| HTTP handlers: `getPolicy`, `putPolicy`, `diffPolicy`, `syncProfiles`, `secretInUse` | `internal/api/admin.go`; routes in `internal/api/api.go` (≈ lines 238–240) |
| Persistence: `policy_docs` table, `InsertPolicyDoc/GetPolicyDoc/LatestPolicyDoc/ListPolicyDocs`, `Profile` rows | `internal/store/entities.go`, `internal/store/migrations/0001_init.sql`, `internal/store/queries/queries.sql`; interface in `internal/contract/store.go` |
| JSON Schema (UI-side enforcement) | `api/policy.schema.json` |
| OpenAPI | `api/openapi.yaml` (`/v1/policy`, `/v1/policy/diff`, `PolicyApplyResult`, `PolicyChange`, `PolicyWarning`) |
| CLI | `internal/cli/admin.go` (`tailvault policy apply|diff -f FILE [--dry-run]`) |
| Enrolment tag check | `internal/authn/agent.go` (≈ lines 172–210) |
| Examples/fixtures | `internal/policy/testdata` |

### Lifecycle
- **Parse** (`policy.Parse`): strict; errors carry JSON-pointer path + 1-based line.
- **Compile** (`CompileDoc`): semantic checks, collects *all* errors; assigns rule
  IDs `<profile>/<service>/<allow|approve>/<i>`, fills defaults.
- **Warn** (`MissingSecrets`): non-fatal `secret_missing` for service/lease secrets
  absent from the secret store.
- **Apply** (`putPolicy`): step-up → read body (≤ 1 MiB) → `policyMu` lock →
  diff/warn → audit event `policy.apply` first (fail closed) → DB tx
  (`InsertPolicyDoc` version = latest+1, `syncProfiles`) → `Policy.Load` swaps
  the active compiled policy atomically. A concurrent apply yields `invalid_request`
  "policy changed concurrently".
- **Store**: the raw YAML bytes per version (`version, yaml, sha256, applied_by,
  applied_at`). The structured form is never stored; it is recompiled from YAML at boot/apply.
- **Apply to requests**: `Compiled.Decide` (HTTP/lease/reveal), `DecideSecret`
  (agent secret writes). Deny by default; before any policy is applied, everything is denied.

## 4. Field-by-field schema

Notation: *req* = required by compile; "default" = value applied when omitted.
YAML keys come from the `yaml:` struct tags; unknown keys are rejected anywhere.
Names (`<name>`) are map keys, not fields. Name regex `nameRe` =
`^[a-z0-9][a-z0-9_-]{0,62}$`.

### 4.1 Document root (`Policy`)

| Field | Type | Req | Constraints / default |
|---|---|---|---|
| `version` | integer | yes | `>= 1`, "positive integer". Document schema version; **not** the stored version (the server numbers stored versions itself). |
| `profiles` | map name → Profile | one of profiles/services | keys match `nameRe` |
| `services` | map name → Service | one of profiles/services | keys match `nameRe`. At least one of `profiles`/`services` must be non-empty ("policy defines no profiles and no services"). |

Whole-document limits: ≤ 1 MiB; non-empty; single YAML document; top level must
be a mapping; anchors, aliases, `<<` merge keys, and null list items are rejected.

### 4.2 Profile (`profiles.<name>`)

| Field | Type | Req | Constraints / default |
|---|---|---|---|
| `tailnet` | object | yes | see below |
| `tailnet.tags` | list of string | yes, ≥ 1 | each matches `^tag:[A-Za-z][A-Za-z0-9-]{0,62}$` |
| `enrollment` | enum | no | `approve` (default) or `auto` |
| `key_ttl` | duration string (Go, e.g. `30m`, `24h`) | required iff `enrollment: auto` | must be > 0; **rejected** unless `enrollment: auto`; negative rejected. Schema pattern `^([0-9]+(\.[0-9]+)?(ns\|us\|µs\|ms\|s\|m\|h))+$` (no `d`). |
| `allow_reveal` | bool | no | default false; needed for `--reveal` leases |
| `services` | map service-name → ServiceRules | no | each key must exist under root `services` ("service %q is not defined under services") |
| `leases` | map name → Lease | no | key matches `nameRe` |
| `secrets` | SecretRules | no | omitted/empty = agents may not write secrets (deny by default) |

### 4.3 ServiceRules (`profiles.<p>.services.<svc>`)

| Field | Type | Req | Constraints / default |
|---|---|---|---|
| `allow` | list of Rule | no in compile (but a profile service without rules grants nothing) | rules, see 4.4 |
| `approve` | list of Rule | no | requests matching are held for operator approval; **approve beats allow** when both match |
| `rate` | string `N/unit` | no | `N` positive int, unit `s`,`m`,`h`,`d` (`600/h`); unset = no limit |

### 4.4 Rule (`allow[i]` / `approve[i]`)

| Field | Type | Req | Constraints |
|---|---|---|---|
| `methods` | list of enum | yes, ≥ 1 | each one of `DELETE GET HEAD OPTIONS PATCH POST PUT`, **upper case only** |
| `paths` | list of glob | yes, ≥ 1 | must start with `/`; schema: no `? [ ] \ { }` or whitespace, ≤ 1024; `*` = one segment, `**` = any number; compile via `CompileGlob`. Matching is case-sensitive and on the canonicalised path; approve rules also match a case-folded, `;param`-stripped path. |
| (computed) `id` | string | n/a | not writable; `<profile>/<service>/<allow|approve>/<index>`. Audit/decisions reference this, so **reordering rules changes IDs**. |

### 4.5 Lease (`profiles.<p>.leases.<name>`)

| Field | Type | Req | Constraints / default |
|---|---|---|---|
| `mode` | enum | yes | `dynamic` (Postgres role), `ssh_cert`, `static` |
| `secret` | secret path | per mode (admin DSN for dynamic; CA for ssh_cert; value for static) | matches `secretRe` (`^[A-Za-z0-9][A-Za-z0-9._-]*(/…)*$`); not checked for existence at validate time (warning only) |
| `role` | string | required for `dynamic`; forbidden otherwise | `^[A-Za-z_][A-Za-z0-9_]{0,62}$` |
| `principals` | list of string | required (≥ 1) for `ssh_cert`; forbidden otherwise | each `^[a-z_][a-z0-9_-]{0,31}$` |
| `ttl` | duration | yes | `> 0`; for `ssh_cert` ≤ 10m |
| `max_ttl` | duration | no | `>= ttl`; for `ssh_cert` ≤ 10m; unset means `ttl` is also the ceiling |
| `approve` | bool | required `true` for `static` | default false; true ⇒ decision is `needs_approval` |
| (request-time only, not YAML) `public_key`, `reason` | | | |

### 4.6 SecretRules (`profiles.<p>.secrets`, agent secret writes)

| Field | Type | Req | Constraints / default |
|---|---|---|---|
| `create.paths` | list of secret-path glob | no | new secrets only; a create on an existing path is a conflict |
| `create.activate` | enum `auto`\|`approve` | no | default `approve`; error "activate has no effect without paths" if paths empty |
| `rotate.paths` | list of glob | no | new version of an EXISTING secret (even operator-owned) |
| `rotate.activate` | enum `auto`\|`approve` | no | default `approve` |
| `use.paths` | list of glob | no | agent-written secrets injectable via `tailvault run --secret` |
| `use.from_profiles` | list of profile names | no | (SEC-10, AUTH-6) other profiles whose agent-written secrets this profile may also inject. Default: `use.paths` releases only values written by the caller's own profile. Each name must be an existing profile other than this one. Applying a policy warns when a `use.paths` glob overlaps another profile's create/rotate globs and that profile is not listed here. |
| `use.operator_paths` | list of glob | no | operator-imported secrets; each needs ≥ 2 literal segments, only a final `*` may be wild, `**` rejected. Was missing from `api/policy.schema.json` at the audit base, so the YAML editor blocked the documented Hermes setup; fixed in `9c9a734` (§4.9 #1). |
| `use.approve_operator_paths` | list of glob | no | (added after this audit, MIG-4) same shape rules as `operator_paths`; a match is released only after an operator approves. Wins over `operator_paths` for the same path, so removing an entry that `operator_paths` still covers releases the secret without approval (a widening). |
| `kinds` | list of enum | no | `api_key password db_admin ssh_ca generic`; default `api_key, password, generic` (`db_admin`, `ssh_ca` must be listed explicitly) |
| `rate` | `N/unit` | no | default 60/h |
| `max_secrets` | int | no | 1..10000; default 100; caps secrets under the create paths |

Secret path glob: ≤ 200 bytes, chars `[A-Za-z0-9._*-]` and `/`, no leading `/`
(`api/policy.schema.json` `secretPattern`; `secrets.go` messages).

### 4.7 Service (`services.<name>`)

| Field | Type | Req | Constraints / default |
|---|---|---|---|
| `upstream` | URL string | yes | absolute; no userinfo, query, fragment; scheme `https`, or `http` only with `internal: true` |
| `hosts` | list of hostname | no | lower-case `hostRe`; **must include the upstream host** when set; default = upstream host |
| `inject.header` | string | exactly one of header/query | valid HTTP token; not `host content-length transfer-encoding connection upgrade te trailer` |
| `inject.query` | string | exactly one of header/query | no `& = # ?` or whitespace; ≤ 128 chars |
| `inject.format` | string | yes | must contain `{{secret}}` exactly once; no control characters (e.g. `Bearer {{secret}}`) |
| `secret` | secret path | yes | `secretRe`, no `..` segment. This is the **link to the secret store** (§5). |
| `internal` | bool | no | default false; allows private/100.x targets and plain HTTP |
| `log_bodies` | bool | no | default false; opt-in redacted body audit |
| `deny_query` | list of string | no | non-empty names; nil ⇒ default `[_method]`; a non-empty list **replaces** the default |

### 4.8 Cross-field rules that a structured editor must replicate or defer to the server
- profile service key ∈ root `services` (client already checks);
- `enrollment`/`key_ttl` coupling; lease mode/role/principals/approve coupling; `hosts` ⊇ upstream host;
- exactly-one `inject.header|query`; one `{{secret}}`;
- `max_ttl >= ttl`; ssh_cert TTL ceiling;
- name/tag/role/principal regexes duplicated in Go (`compile.go`) and JSON Schema.

### 4.9 Schema-vs-Go divergences (`api/policy.schema.json` vs `internal/policy`)

The UI validates only against the JSON Schema before enabling Dry-run/Apply
(`ui/src/routes/policy-schema.ts`, `policy.tsx`: both buttons are disabled while
`clientIssues.length > 0`); Go (`compile.go`, `secrets.go`) is authoritative.
Found by reading both side by side. `operator_paths` was reproduced against the
schema; the rest are read from the code, not executed.

**Schema rejects, Go accepts (UI blocks a valid policy):**

| # | Case | Effect |
|---|---|---|
| 1 | `secrets.use.operator_paths` absent from the schema | any policy using it is blocked in the UI (CLI only). **Fixed** in `9c9a734` (schema now lists `operator_paths` and `approve_operator_paths`). |

**Schema accepts, Go rejects (error appears only after Dry-run/Apply):**

| # | Case | Go error |
|---|---|---|
| 2 | `key_ttl` set while `enrollment` is omitted or `approve` (schema only requires `key_ttl` when `auto`) | "key_ttl only applies to enrollment: auto" |
| 3 | `enrollment: auto` with `key_ttl: 0s` (pattern allows zero) | "enrollment: auto requires a positive key_ttl" |
| 4 | lease `ttl: 0s` (pattern allows zero) | "ttl must be positive" |
| 5 | lease `max_ttl` < `ttl` | "max_ttl must be at least ttl" |
| 6 | `ssh_cert` lease `ttl`/`max_ttl` > 10m | "ssh_cert ttl and max_ttl must be 10m or less" |
| 7 | `role` on a non-`dynamic` lease; `principals` on a non-`ssh_cert` lease | "role only applies to mode: dynamic" / "principals only apply to mode: ssh_cert" |
| 8 | `profiles.<p>.services.<svc>` where `<svc>` is not under root `services` | "service %q is not defined under services" (the UI re-implements this one in TS) |
| 9 | `services.<s>.hosts` that omits the upstream host | "hosts must include the upstream host" |
| 10 | `http://` upstream without `internal: true` | "upstream scheme must be https (http requires internal: true)" |
| 11 | `inject.header` naming a broker-managed header (`host`, `content-length`, …) | "header %q is managed by the broker" |
| 12 | `inject.format` with `{{secret}}` twice (schema pattern only requires at least one) | "format must contain {{secret}} exactly once" |
| 13 | `profiles: {}` and `services: {}` (satisfies schema `anyOf required`) | "policy defines no profiles and no services" |
| 14 | `create`/`rotate` `activate` with empty or absent `paths` | "activate has no effect without paths" |

YAML-level rules (1 MiB, one document, no anchors/aliases/merge keys, no null
list items) are enforced by the Go loader before compile and are not in the schema.

## 5. The linking model

There is no link table and no policy ID. All links are **string references
inside the one document**, checked at different times:

| Link | Written as | Checked | Resolved |
|---|---|---|---|
| Profile → Service | key under `profiles.<p>.services` equal to a key under root `services` | compile (error), client (cross-field rule) | `cProfile.services[name]` at request time; unknown service ⇒ deny |
| Service → Secret | `services.<s>.secret: <path>` | format at compile; **existence only as a warning** (`secret_missing`) at diff/dry-run/apply | broker reads the secret by path at request time; a missing secret fails the call |
| Lease → Secret | `leases.<l>.secret: <path>` | same as above | lease provider at issue time |
| Profile → Tailnet nodes (tags) | `tailnet.tags: [tag:…]` | regex only | Agent enrol: node must carry one tag (`authn/agent.go`). Request: caller tags ∩ profile tags (`engine.go` `Decide`), else `not_granted`. Tags come from the Tailscale ACL, not from Tailvault. |
| **Node → Profile (Tailscale grant)** | `tailvault.local/cap/agent: [{"profiles": ["<name>"]}]` in a grant in the **Tailscale tailnet policy** (`internal/contract/names.go:9` `CapAgent`; example `deploy/tailnet-policy.hujson:25`) | never by Tailvault; the profile name is just a string in another system | `authn/agent.go` `resolveGranted` (:134-145) reads the WhoIs CapMap via `Identity.Resolve` and requires `GrantedProfiles()` to contain the profile. Called on enrol (:170) and on every authenticated request (:381, :556). Missing or mismatched ⇒ `not_granted`. |
| Agent → Profile | agent record stores profile *name* + `profile_id` | enrol: profile must exist in the active policy | `Policy.Current().Profiles[name]`; `Profile` rows (`prf_…` IDs) are created/updated by `syncProfiles` on apply, keyed by name |
| Secret rules → secret paths | globs in `secrets.create/rotate/use` | syntax only | glob match against the path an agent asks for |
| Reverse (secret → policy) | none stored | `secretInUse` (`admin.go:720`) scans active policy services, leases and stored services at secret delete time; it does **not** check `secrets.*` globs | blocks deletion by name |

Other facts:
- **A node reaches a profile only if BOTH links hold:** the Tailscale grant
  names the profile (`cap/agent`) AND the node carries one of the profile's
  `tailnet.tags`. The profile name must be typed identically in the Tailscale
  ACL and the Tailvault policy, and the tags in both; Tailvault neither checks
  nor lists the grants side.
- **Stored services (`PUT/DELETE /v1/services/{name}`, `services.tsx`) are not a
  parallel source that profiles can use: no profile can be granted one.**
  `compile.go:178` rejects a `profiles.<p>.services` key that is not under the
  document's root `services`, and `admin.go:787` (`putService`) rejects a stored
  service whose name is in the document ("defined in the policy document; edit the
  policy instead"). `engine.go:137` returns `service_unknown` when the profile has
  no rules for the service. So a stored service is visible (`serviceCaps`,
  `broker.lookupService`) but every agent call to it is denied; I found no path
  that attaches one to a profile. `docs/guide/operator.md` §3 ("You can
  alternatively declare services in the policy document") implies the two are
  interchangeable, which is wrong for agent access. Policy-defined services also
  cannot be edited from the services page.
  **Resolved:** the Services page no longer creates stored services and
  carries a notice pointing to Policy → Services; enforcement is unchanged (no spec
  change). Existing stored services stay listed so they can be tested or deleted.
- Renaming a profile/service/secret path is a **text edit with no
  cascade**; dangling references are found only by compile errors (profile →
  service) or warnings (secret paths).
- Agents are linked by profile *name*; removing a profile from YAML leaves existing agent rows referencing a profile name no longer in the active policy (not verified how each path handles this; enrolment rejects it, `Decide` denies `not_granted`).

## 6. Existing endpoints (policy)

All require an operator session; PUT (non-dry-run) needs step-up.

| Operation | Endpoint | Status |
|---|---|---|
| Read active document (YAML body, `X-Tailvault-Policy-Version`, `ETag`=sha256) | `GET /v1/policy` | exists |
| Validate + diff candidate, nothing stored | `POST /v1/policy/diff` | exists |
| Validate only (`dry_run=true`) | `PUT /v1/policy?dry_run=true` | exists (returns same shape as diff, plus `version` = next) |
| Replace whole document (create the first, update later) | `PUT /v1/policy` | exists (YAML in, `PolicyApplyResult` out) |
| Raw validation errors without diff | none (diff/PUT return `invalid_request` with `errors[]`) | covered indirectly |

**CRUD summary**

| Operation | Exists? |
|---|---|
| Create | Only as "apply the first document" (`PUT /v1/policy`) |
| Read | Active document only (`GET /v1/policy`) |
| Update | Whole-document replace only |
| Delete | **Missing** (no way to clear/disable policy; you can only apply a different doc) |
| List | **Missing** at API level, although the store has `ListPolicyDocs` and `GetPolicyDoc(version)` |
| Get by version / history / rollback | **Missing** at API level (store supports it) |
| Per-entity CRUD (profile, service, lease, rule) | **Missing**: there are no sub-resources |
| Structured (JSON) read/write | **Missing**: everything is YAML text; `GET` returns bytes, not the compiled model |
| Schema endpoint | **Missing**: the schema is baked into the UI bundle from `api/policy.schema.json`, not served |
| Replay dry-run against recent audit traffic | **Missing** over the API: `internal/policy/dryrun.go` exists but nothing but tests calls it (the UI hint text promises it) |
| Lookup for linked things (service names, profile names, secret paths, node tags) | Partial: `GET /v1/secrets`, `GET /v1/services`, `GET /v1/agents` exist; no list of profiles or tags |

Also: `PUT` uses no `If-Match`; `GET` emits an `ETag` that the UI does not send
back, so lost-update protection is only the server's `latest+1` conflict check.

## 7. Gaps and pain points

1. **Whole-doc YAML only.** Adding one rule means finding the right indent in a
   large file; the editor disables auto-indent/auto-close by design.
2. **No discoverability**: no autocomplete, hover docs, enum pickers
   (methods, enrollment, mode, kinds, activate), or templates (only a 3-line starter).
3. **Names typed by hand**: service names in `profiles.*.services`, secret paths
   in `secret:` and in `secrets.*.paths`, and `tailnet.tags`. No pickers backed
   by `/v1/secrets`, `/v1/services`, or the tailnet.
4. **Secret existence is only a warning**, shown after the diff/dry-run call (not
   inline in the editor, no line marker, and only the summary text).
5. **Errors are positional, not structural.** Server errors map to
   `line`/`path`; when no line is known the marker lands on line 1. Client and
   server messages differ (schema messages like `profiles.x.tailnet: Property "tags" not found` vs
   Go messages) and the same problem can appear twice.
6. **Two validators that have already drifted** (Go in `compile.go`/`secrets.go`,
   JSON Schema in `api/policy.schema.json`); see §4.9. Worst case at the audit
   base: the schema rejected `use.operator_paths`, so the UI blocked Dry-run and
   Apply for the documented Hermes setup (fixed since, §4.9 #1). Most cross-field rules are Go-only; the UI re-implements one in TS.
7. **Case-sensitive HTTP methods**: `get` is an error rather than normalised.
8. **Rule IDs are positional**, so reordering rules rewrites audit IDs; the editor gives no warning.
9. **"Dry-run" is misleading**: it validates and diffs, it does not replay traffic.
10. **Diff is gated on client-valid**, so structural errors hide the semantic diff; apply is disabled with any client issue.
11. **No history/rollback UI** though versions are stored.
12. **Services split across two places** (policy YAML vs stored services) with different editing flows; a service in YAML cannot be edited in the services page, and a stored service cannot be granted to any profile, so agent calls to it are always denied (§5). `docs/guide/operator.md` §3 misleads on this.
17. **Node→profile link lives in the Tailscale ACL** (`cap/agent` grant). Profile name and tags are typed in two systems; a mismatch surfaces only as `not_granted` at enrol/request time, and Tailvault offers no view of the grants.
13. **No impact view**: you cannot see which agents/profiles use a service or secret until you grep the YAML; deleting a secret is blocked by `secretInUse` only by name.
14. **Step-up at Apply only** means a passkey prompt after the user has finished a long edit; failure at apply time after step-up costs another prompt.
15. **Duration format** is Go-style text (`30m`, `720h`); no `d` unit although rates use `d`.
16. **Empty-state copy duplicated** in `nav.ts` and `policy.tsx`.

## 8. Implications for a structured editor

- The source of truth should stay the YAML document (store, diff, CLI, audit
  all assume it). A structured editor can read via a new JSON model endpoint
  (or parse client-side) and serialise back to YAML.
- Reuse `policy.CompileDoc` for authoritative validation; return per-field
  errors by JSON pointer (`ValidationError.path`) so forms can attach them to inputs.
- Provide pickers from existing list endpoints; add a profiles/tags lookup.
- Keep step-up on apply, `ETag`/`If-Match` for edits, and the diff/warning panel.
- Preserve the CLI (`tailvault policy apply -f`) and the 1 MiB / no-anchors rules.
- Version history (`ListPolicyDocs`) is a cheap, store-ready addition.

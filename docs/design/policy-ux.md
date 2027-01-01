# Design: policy as something you click, not something you write

Status: **Proposed, for the operator to read before implementation cards are cut.** **Design only: no code, no
OpenAPI or schema edit accompanies this document.** Every contract and OpenAPI change below is *proposed*; the implementation cards
make them under `AGENTS.md` ("make the minimal change and explain it in the commit message").
Read with `docs/policy-schema.md`, `docs/SPEC-addendum-on-demand-use.md`, `docs/SPEC-addendum-agent-writes.md`,
`docs/design/agent-enrollment-one-request.md` (the ADR whose plan/approve machinery this reuses) and `docs/policy-ux-review.md`.
All names, paths and hosts are fake (`example-ref`, `vault.example.ts.net`), per `AGENTS.md`. No secret value appears anywhere in
this design: every object below carries paths, versions, counts and fingerprints only.

## 0. Summary and decisions

The operator should say *what they want* ("let ops-agent use these DNS keys, but ask me each time") and see *what that means* in plain
English. They should not edit a document. The YAML stays the stored, audited, diffable source of truth; the console and API
compile intents into it.

| # | Question | Recommendation | Main rejected alternative |
|---|---|---|---|
| P1 | How do clicks become policy? | **Server-side intents.** The console sends a small typed intent (`grant`, `revoke`, `same_as`, `own_folder`); the server computes the new document, the diff and a `plan_digest`; one passkey assertion applies exactly that plan. Same pattern as `GET /v1/enrollments/{id}/plan` + `approve` | The console edits YAML or profile JSON itself and PUTs it (that is today's form; it is how the wrong-profile and wrong-tier edits happened) |
| P2 | Release tier | Three words everywhere: **immediately** (`operator_paths`), **ask me each time** (`approve_operator_paths`), **no** (in neither). Never preselected for an unprotected path; preselected *ask* for a protected one | Keep two field names in the UI; default to *immediately* |
| P3 | "Who can use this?" and "what can this agent reach?" | One server-side resolver (`policy.Reach`) over *(caller, secret metadata)*, built on the same release resolution `secretwrite` runs for `tailvault run --secret` (§9, `Reach`), not on bare `DecideSecret`. Both views read it | Each view re-implements glob matching in TypeScript; or define reach as `DecideSecret(profile, path)`, which misses origin, kind and tags |
| P4 | Dedupe the 80-line lists | **Named secret sets**: new additive top-level `secret_sets` and `use.sets` in schema **v1**, expanded at compile time. Engine unchanged | Whole-profile inheritance (`extends`); a v2 schema bump (§6.4) |
| P5 | Guardrails | Protected paths (T0) default to *ask*; widening to many secrets needs a typed confirmation; server enforces on the intent API, flags (does not block) on raw YAML writes | UI-only warnings |
| P6 | `If-Match` | **Required** on every policy-document write (`PUT /v1/policy`, structured profile/service writes, the new intent apply), new error `precondition_required` (HTTP 428). The CLI binds the ETag to the diff it just showed | Keep optional and fix with docs |
| P7 | Agent-requested access | New **access request** object modelled on the enrollment request. The agent names exact secret paths and a reason, never policy text. The operator picks the tier and approves with one passkey | Agent calls `PUT /v1/policy`; or reuse `POST /v1/approvals`, which is per-action and never edits policy |

Items that need the operator's decision are collected in §13. Where a card is blocked on one, it proceeds on the recommendation and
says so in its handoff (same working rule as the OSS-3 spec).

## 1. What went wrong, and which part of the design answers it

| Evidence (2026-12-09 to 12-13) | Root cause | Answered by |
|---|---|---|
| "Same access as ops-agent" = a generated profile of dozens of paths, checked by a throwaway Go test, Taildropped for import | No operation "same as" on an *existing* agent; secret lists are copied by value | §3.2 same-as, §6 secret sets |
| `agents/prod/<folder>/*` added in the form landed in `operator_paths` and released at once (policy v22); the operator meant approval | Two near-identical list fields, no visible tier choice, nothing says "released with no human" | §2 (tier words), §3.1 (explicit tier, no default for unprotected), §7.1 (protected default), §5 (tier chip) |
| A wildcard edit went into ops-agent instead of builder-agent (v14) | Two profiles with near-identical long lists; the form does not say which agents a profile serves | §4 and §5 ("editing: *profile* (N agents)" header, per-line profile in every diff row), §6 (one list, edited once) |
| `PUT /v1/policy` accepts a write with no `If-Match` | Precondition optional (CLI, scripts, tests never send it) | §7.3 |

## 2. Vocabulary: tiers and what they mean in the stored policy

This is the whole mental model the operator needs. Everything else is hidden.

| Words in the console | Stored as (`profiles.<p>.secrets.use`) | Runtime |
|---|---|---|
| **Immediately** | `operator_paths` | Released on `tailvault run --secret`, one audited `secret.use` per call |
| **Ask me each time** | `approve_operator_paths` | `202 pending_approval`; released once after the operator's passkey decision, bound to paths and versions |
| **No** | in neither list | `path_not_allowed` (deny by default) |
| *Its own and shared agent-written secrets* (a fourth row, shown read-only in the views) | `use.paths` and `use.from_profiles` | Releases **agent-written** secrets (origin `agent`) with no per-use approval: same profile, or a profile listed in `from_profiles`; current version written by the agent (v2 AAD) and not operator-rotated (`agentVersionReleasable`) |

The three tiers apply to **operator-imported** secrets only. The engine picks the grant class by the secret's **origin**
(`secretwrite.go`, the `use` / `use_operator` pair): an agent-written secret is released through `use.paths` + `use.from_profiles`;
an operator-imported one only through `operator_paths` / `approve_operator_paths`, followed by a kind filter *outside the engine* that
refuses `ssh_ca` and `db_admin`. The views show both classes. The `use.paths` row is not editable from the tier dialog: its source is
the §3.3 own-folder action and the advanced form.

Facts the UI must get right, because the YAML rules force them:

1. **Approval wins.** A path in both lists needs approval. So "ask" on a secret that a broader *immediate* entry already covers is
   stored as an extra `approve_operator_paths` entry, and the secret view shows "immediately via `shared/*`, overridden to *ask*
   by `shared/dns/TOKEN`". "Immediately" on a secret currently *ask* removes that approve entry, and only if no immediate entry
   covers it does it also add one.
2. **A folder entry covers direct children only.** `shared/dns/*` is one segment deep; `**` is rejected. Granting a folder in the tree
   therefore means "the N secrets directly in it". Subfolders are listed ("3 subfolders are *not* included") with an *include subfolders*
   checkbox, which expands to **one literal entry per existing subfolder at apply time**. New subfolders created later are *not*
   covered. The confirmation says so.
3. **Entries need two literal segments** and no entry may cover a whole project (compiler rules today). **`restricted/` is documented
   as un-grantable but is *not enforced* by the compiler or engine at 6624880**: `CompileDoc` with `operator_paths: ["restricted/prod/*"]`
   returns no error, and `DecideSecret(use_operator, restricted/prod/A)` returns `allow`. This is an existing gap, filed as
   an existing task; enforcing it is a **prerequisite** of this design (card C0, §12). Until C0 ships, the intent resolver refuses
   `restricted/` targets itself, so the new surface is safe on its own, but raw YAML and the form editor can still write them.
   `ssh_ca` and `db_admin` secrets are never released via `operator_paths`: the barrier is a kind filter in `secretwrite`, not policy.
   The UI disables the grant for those kinds and says why, and does not offer "ask me each time", because even approval cannot release them.
4. **There is no deny rule.** "No" cannot carve a hole in a broader entry. Revoking `shared/dns/TOKEN` while `shared/dns/*` is
   granted offers: *replace the folder entry with the other N-1 secrets as literal entries* (cap 25 entries; above the cap the action is
   refused and the operator is told to narrow the folder entry by hand). The diff states that future secrets in the folder will not be
   covered.
5. **Scope of this design: secret paths**, plus the whole-profile shortcuts in §3.2 and §3.3. HTTP service rules (`allow`/`approve`) and
   leases keep today's editor; a later card can give them the same three-word treatment. Moving secrets-use out of the YAML first is where
   the pain and the incidents were.

## 3. Task-shaped actions

All four are *intents*. One flow, one passkey:

```
console                                     server
  | POST /v1/access/changes/preview  ---->  resolve intent against the active policy (pure, no writes, no step-up)
  |  { intent }                       <----  { plan_digest, policy_version, policy_sha256, diff[], diff_text, reach, affects, flags[] }
  | show diff_text (policy.FormatDiff), reach, affected agents, flags
  | operator confirms (typed confirmation when flags demand it) + ONE passkey assertion
  | POST /v1/access/changes/apply    ---->  step-up, policy-apply lock, re-resolve, digest + version + sha must still match,
  |  { intent, plan_digest, ... }            audit first (fail closed), one store Tx, engine load
  |                                   <----  { version, sha256, diff[] }   (409 conflict if anything moved: reload the preview)
```

* The server, not the console, writes the document. The intent carries no YAML and no glob the operator did not pick from the tree.
  Paths are validated by the same compiler rules as today (`CompileDoc`); the result is applied through the existing
  `applyPolicyDoc` path, so validation, diff, `policy.apply` audit and profile sync are not reimplemented.
* `diff_text` **is `policy.FormatDiff(changes)`** over `policy.Diff(active, next)`, unchanged. Its sentences already say "may now inject
  operator-imported secrets ... at: ..." and mark direction with `+` / `-`. Two additions, both additive: `Change.Via` (§6.3), and a
  `reach` block (§3.5) that names secrets, which the pattern-level diff cannot. The existing `Summary` strings do not change: audit
  entries, goldens and the CLI print them.
* Preview needs no step-up and stores nothing (as `dry_run=true` and the enrollment plan do). Apply needs a **fresh** step-up, checked
  in the handler *and* in the module, like every other widening.
* Narrowing-only intents (*no*, removing an entry, moving *immediately* to *ask*) also require the passkey. Nothing in the console
  changes policy without one. This is deliberately stricter than "widening only": it costs one tap and keeps a single rule.

### 3.1 "Give agent X access to folder/secret Y"

Entry points: Agent screen "Add access" (§5), Secrets tree "Who can use this" (§4), and an incoming access request (§8). All produce
the same intent.

```json
{ "action": "grant",
  "profile": "ops-agent",                       // resolved from the agent on the agent screen; shown as "ops-agent (2 agents)"
  "targets": [ { "path": "shared/dns", "kind": "folder", "include_subfolders": false } ],
  "tier": "immediate" | "ask" | "none",
  "acknowledge": [ "protected_immediate", "wide_reach" ]   // only the flags the operator ticked on this preview
}
```

Dialog, in this order:

1. **Target** picked from the Secrets tree (a path field with autocomplete; no free-typed globs). A folder shows "N secrets directly
   inside, M subfolders".
2. **Tier**, three large radio choices with one sentence each (*Immediately: the agent can use it whenever it asks, and it is audited.
   Ask me each time: I approve every use. No: the agent cannot use it.*). **No tier is preselected for an unprotected path** and the
   button stays disabled until one is chosen, which is the direct fix for the v22 incident. A protected path preselects *Ask* (§7.1).
3. **Plain-English diff**, e.g.

   ```
   + ops-agent may now request approved injection of operator-imported secrets at: shared/dns/*
   Reach: 12 secrets become usable by ops-agent (ask each time). 0 become usable immediately.
   Also affects: builder-agent (shares profile ops-agent)   [Give only to this agent]
   ```
4. **Confirm with passkey.** A confirmation line repeats the tier in words ("Confirm: ops-agent can use 12 secrets, asking you each time").

Edge cases:

* **Shared profile.** If the profile serves several agents the preview lists them in `affects.agents`. The default is "applies to all
  of them", because that is what the policy does. A button *Give only to this agent* offers a split (create a profile for X, copy the
  rest, re-point X) **only when X is enrollment-origin**, because its binding is a database row (`resolveAgent`, ADR §3.6). A legacy
  agent's binding is a `cap/agent` grant in the tailnet ACL that names the profile, which the vault cannot edit (D3 of the enrollment
  ADR). For those, the button is replaced by the existing ACL grant snippet (`policy-grant.tsx`) and a one-line explanation. Split is an
  `action: "split_profile"` plan of its own with the same flow; it changes no effective access for any agent, and the plan asserts that
  with `ReachDiff == ∅` for every affected agent.
  **Split needs a store operation that does not exist today.** Nothing in `internal/` re-points an existing agent row to another
  profile (enrollment `attach` binds only at request approval). Specified here, built in card C4b:
  * New `Store.SetAgentProfile(ctx, agentID, fromProfile, toProfile)`: compare-and-set on `fromProfile` (a concurrent change fails
    rather than overwrites), enrollment-origin rows only.
  * **One transaction** for the policy document write (new profile, `policy_docs` revision, profile sync) **and** the agent row update,
    inside `policyMu`, audit first. `applyPolicyDoc` is document-only today; C4b gives it an optional extra-Tx-step hook rather than
    writing two things non-atomically. Crash behaviour: audit is written first (fail closed), then the Tx. A crash between them leaves
    an "attempted" audit entry and no change, which the existing audit conventions allow; the retry is a fresh preview.
  * New audit event `agent.profile.change` (agent, from, to, plan digest prefix) next to `policy.apply`.
  * **Sessions.** C4b must list every place an agent's profile name is held across requests (sessions, approval rows, in-flight
    leases) and either invalidate it (`DeleteSessionsForPrincipal` for the agent principal) or show it is re-resolved from the row on
    each call (`resolveAgent`). Pending approvals from that agent are handled by the plan's "deny pending" checkbox (§3.4).
* **Already granted at the same tier** is a no-op: `409 conflict` "no change", the dialog says so.
* **Tier change on an existing grant** shows `~` or `-`/`+` rows from the existing `Diff` kinds (`secret_use_approve_required` is a
  narrowing, `secret_use_approve_lifted` a widening).
* **Not granted + tier `none`** is also a no-op. **Path does not exist** is allowed (granting ahead of an import) but flagged
  `grants_missing_path`, and `Reach` counts 0.

### 3.2 "Same access as profile Z"

For an *existing* agent X (the new-agent case is already the enrollment `same_as`). Two modes, chosen explicitly:

* **Share** ("X keeps following Z"). Uses a secret set (§6): the server makes sure Z's secret lists live in a set (extracting
  `z-secrets` from Z if Z has literal lists; Z's effective access is asserted unchanged by a `Reach` equality check), then adds
  `use.sets: [z-secrets]` to X's profile. Later edits to the set change both agents, and the dialog says so ("affects ops-agent and
  builder-agent"). If the operator wants X to be *attached to Z's profile itself* (same services, leases, writes and secrets),
  that is the existing enrollment `attach` mode and stays only on the enrollment flow and the agent screen's "Change profile" action,
  where binding is possible (enrollment-origin agents only, for the reason above).
* **Copy** ("start from Z, then diverge"). Unions Z's *effective* secret entries into X as literal entries, a snapshot that never
  follows Z. Entries X already has keep their tier; where both have a path the *narrower* tier (ask over immediately) wins, and the
  diff says so.

By default only **secret-use entries** are included. Services, leases and agent-write rules appear as separate unchecked rows
("Z also has 3 services, 1 lease, writes under agents/z/**: include?"), because copying an 80-path secret list is the pain and
silently copying a lease is a surprise. For `copy` of write rules the namespace is *re-derived for X* (`agents/<X>/**`), never copied
verbatim, so X cannot be given Z's folder by accident. Reach and flags are computed on the result; a `copy` that gives X more than the
sets in §7.2 thresholds triggers the same warning as any grant.

### 3.3 "Let X write under its own folder"

One checkbox-sized action. The server derives the namespace from the **agent** name (`agents/<agent>/**`, as enrollment's
`namespaceOf` does, not the profile name) and writes the same rules as the enrollment `namespaceRules` template:

```yaml
secrets:
  create: { paths: ["agents/<agent>/**"], activate: approve }
  rotate: { paths: ["agents/<agent>/**"], activate: approve }
  use:    { paths: ["agents/<agent>/**"] }
  kinds: [api_key, password, generic]
  rate: 60/h
  max_secrets: 100
```

The one choice the dialog asks is **when a new secret goes live: after I approve (default) / automatically**. *Automatically* is a
widening and carries the `auto_activate` flag. Rate and max are shown and editable, pre-filled with the **actual defaults, 60/h and
100** (`DefaultSecretRateN`, `DefaultMaxSecrets` in `internal/policy/secrets.go`; `namespaceRules` in
`internal/enrollment/templates.go`, which this action reuses rather than duplicates). The folder name is shown as a plain path, not a
glob. Policy rules are per profile, so for a shared profile the folder is writable and usable by **every** agent of that profile; the
dialog says so, the shared-profile line in §3.1 applies, and the intent never invents a per-agent folder the policy cannot tell apart
(the way to a private folder is the split, §3.1).

#### Any folder, not only `agents/<agent>/`

The same merge takes a chosen folder (intent `write_folder`: `agent_id`, `folder`, optional `activate`; no tier). The agent's own
folder stays the first choice of the picker and still goes through `own_folder`. A chosen folder may already hold secrets, so the
server adds checks a fresh namespace does not need: `restricted/`, a whole project and wildcards are refused; a folder whose
subtree holds a secret written by an operator (origin not `agent`) or covered by the protected list is refused with the count,
because `rotate` has no origin check and would let the agent replace it; the overlap check against every other profile's create,
rotate and use paths is the one `own_folder` uses. The preview names every agent of the profile. An activation other than the one
the profile's existing create and rotate rules carry is refused (one setting per rule).

The check runs when access is granted. A secret created, imported or transferred into such a folder later is warned about with
`policy.OperatorLanding` (the helper create, import and transfer share; a later restore should call it too); a move is refused by
its own access check, since it changes who can rotate the secret.

An agent can ask for the folder with an access request field `write_folder` (one folder, shape-checked only, counted in the 10
entries). The operator's plan adds a "wants to write here" block with the same flags; approval applies the folder and the grants in
one policy version. The agent never sends a tier or an activation.

### 3.4 "Remove access"

Intent `revoke`, from the agent screen row, a tree row or "Remove all access of X to this folder". It is `grant` with `tier: none`.
It resolves exactly which entries to drop and handles the two traps from §2 (approval-wins and no carve-outs):

* Removing the last cover of a path drops entries. Removing a path that a broader entry covers offers *replace with literals* or
  refuses (§2 item 4); it never silently leaves access in place. **The server re-runs `Reach` for the removed targets on the *next
  document* (the one the plan would write), inside `policyMu`, before audit and before the store Tx. If any target is still reachable
  the apply is refused (`409 conflict`, nothing committed).** A check after commit could not fail the apply, so it sits where it can.
  "Removed" in the UI therefore means removed, for the caller classes `Reach` covers (§9).
* Revoking the *last* grant of a profile does not delete the profile, and an agent with no access keeps working for everything it can
  still do (services, leases). It is a normal result, not a warning.
* Revoke of write access (`create`/`rotate`) shows the secrets that agent already wrote: they stay (values are untouched) and become
  unusable through `use`; the diff says "secrets already written stay in the vault".
* It does not revoke approvals already granted: an approved once-use (15-minute window) lapses on its own. The dialog shows "N pending
  approvals from this agent for these paths" with a *deny them* checkbox (default on), which is a separate audited `approval.decide`.

### 3.5 The plan the server returns (shared by every action)

```jsonc
{
  "plan_digest": "...",                // sha256 over canonical(intent) + policy_version + policy_sha256 + next document bytes
  "policy_version": 41, "policy_sha256": "...",
  "action": "grant",
  "diff": [ /* policy.Change rows; unchanged shape, plus optional "via" */ ],
  "diff_text": "+ ops-agent may now request approved injection ... \n",   // policy.FormatDiff(diff), verbatim
  "reach": { "newly_usable": [ { "path": "shared/dns/TOKEN", "tier": "ask" }, ... ],   // capped at 200, then "total" only
             "no_longer_usable": [], "tier_changed": [], "total_newly_usable": 12, "truncated": false },
  "affects": { "profiles": ["ops-agent"], "agents": [ { "id": "...", "name": "ops-agent", "origin": "legacy" } ], "can_split": false },
  "flags": [ "protected_immediate", "wide_reach", "shared_profile", "grants_missing_path" ]
}
```

`reach` names paths, never values and never version bytes. `flags` come from a closed enum, so the console can render each with a
fixed sentence and the audit event can record them.

## 4. Secret-centric view: "who can use this, and how"

Location: the detail pane of `secrets.tsx` for a secret *and* for a folder node in `secret-tree-view.tsx` (the tree from
`docs/ux/secrets-list.md`). A new section "Who can use this", below the metadata and above Versions.

```
Who can use this                                     shared/dns/TOKEN
  Immediately     ops-agent (2 agents)             via shared/dns/*          [Change] [Remove]
  Ask each time   builder-agent (1 agent) via shared/dns/TOKEN      [Change] [Remove]
  Nobody else. 3 other profiles have no access.                                [Give access...]
  Not released to agents under any policy: (shown for restricted/ and ssh_ca / db_admin)
```

* **Source of truth:** `GET /v1/access/secret?path=...` (§9). The server resolves every profile against that *exact* path (`Reach`),
  returns tier, the entry that decides (`via`), the agents bound to each profile and whether the secret is protected. A **folder** row
  shows a count summary ("ops-agent: 12 of 12 immediately; builder-agent: 2 of 12, ask") and expands to the per-secret rows.
* **Grant** opens the §3.1 dialog with the target fixed and the profile as the choice (an agent picker showing profile and agent counts).
  **Change** reopens it with the current tier selected. **Remove** is §3.4. All three go through preview and one passkey.
* **Why a separate list from the agent view:** from a secret you ask "who is exposed if this leaks?" (an audit question); from an agent
  you ask "what can it do?" (a setup question). Same resolver, two projections, no second rules engine.
* A secret that only *used to* be granted is not shown; the Audit link goes to `policy.apply` events filtered by the path.
* Nothing here lists values or reveals. `allow_reveal` is an unrelated, separate profile flag and is not shown as a tier.

## 5. Agent-centric view: one screen per agent

Location: the existing `agents.tsx` agent page grows a section (or tab) **Access**. Reached from the Agents list and from every
"affects" link.

```
ops-agent     Active · node host-a.example.ts.net · profile ops-agent   (shared with: builder-agent)    [Change profile]
Access
  Ask each time (4)      shared/cloudflare/CF_API_TOKEN   protected      via set dns-ops           [Change] [Remove]
  Immediately (83)       shared/notes/*  (11)                       via ops-agent (own entries)
                         shared/tailscale/TS_AUTHKEY                     via set ops-agent-core
                         ... 81 more, grouped by folder, collapsed
  Can write              agents/ops-agent/**   new versions go live after I approve
  Services (3) · Leases (1)   [open in Policy]
Pending: 1 access request from ops-agent (2 min ago)  [Review]
                                                        [Give access...] [Same as profile...] [Let it write under its own folder]
```

* **Grouped by tier first** (ask each time on top, because it is the tier an operator must keep an eye on), then by folder, collapsed by
  default past 10 rows. Each row has `via`: an own entry, a named set, or "profile attach". The user can always see *why* the agent can
  reach something, and a click on `via` shows the entry in the profile, in a read-only YAML pane under "Show the policy text".
* **Profile relationship** is a header line: profile name, **which other agents share it**, and how the agent is bound (enrollment row
  vs `cap/agent` ACL grant). "Change profile" exists only for enrollment-origin agents and goes through the enrollment `attach` plan
  machinery. For legacy agents it shows the ACL snippet. This is the guard against the v14 wrong-profile edit: the three action buttons
  always name their target ("Give **ops-agent** access", "affects 2 agents").
* **Data:** `GET /v1/access/agent/{id}` (§9) returns the resolved rows, set memberships, bindings and pending requests. All server-side
  and tested against the engine (§12 card C1).
* Existing form-editor pages remain as the **advanced** surface. To reduce the v22 risk there, the card for the form (card C9)
  relabels the two lists ("Operator secrets released immediately" vs "...need approval each time") and shows the same tier chip.

## 6. Shared base profiles or groups

### 6.1 The problem

ops-agent and builder-agent carry the same dozens of literal paths in two profiles. Editing one and forgetting the other, or editing the wrong
one, is a structural hazard, and copying (§3.2 *Copy*) makes the duplication worse over time.

### 6.2 Options weighed

| Option | What it is | Against `docs/policy-schema.md` | Verdict |
|---|---|---|---|
| A. Nothing: attach agents to one profile | Agents already can share one profile (enrollment `attach`) | No schema change. But ops-agent and builder-agent differ in services, leases, tags and write rules; sharing the profile gives both everything of both | Keep for *whole-profile* sameness; it does not solve overlap |
| B. **Named secret sets** | Top-level `secret_sets: { name: { operator_paths, approve_operator_paths } }`; profile `secrets.use.sets: [name]`. Union of own + set entries, approval wins, expanded at compile time | Additive optional keys. Rule 1: no version bump | **Recommended** |
| C. Profile inheritance (`extends: base`) | A profile merges a base profile's whole spec | Same additive-key route, but merging tags, enrollment mode, services (`allow` vs `approve` rules), leases, `rate`, write rules needs ordering and override semantics. A mistake in a merge rule silently widens access | Rejected: blast radius far above the problem |
| D. Schema v2 for sets | Same as B, declared `version: 2` | Needs the unbuilt `policy migrate` (`docs/policy-schema.md` migration plan) and a first-ever v2 loader. Gains an explicit "upgrade Tailvault" message on downgrade | Rejected for now (§6.4) |
| E. Groups of *agents* | `groups: { x: [agents] }`, grant to a group | Agent identity is not in the policy document (agents bind to profiles by tag or DB row). Needs a new subject kind in policy | Rejected: duplicates what profiles are |

### 6.3 Shape of B

```yaml
version: 1
secret_sets:
  dns-ops:
    operator_paths: ["shared/notes/*"]
    approve_operator_paths: ["shared/cloudflare/CF_API_TOKEN"]
profiles:
  ops-agent:
    tailnet: { tags: ["tag:agent-ops-agent"] }
    secrets:
      use:
        sets: [dns-ops]
        operator_paths: ["shared/example-ref/*"]    # this profile's extras
  builder-agent:
    tailnet: { tags: ["tag:agent-ccb"] }
    secrets:
      use: { sets: [dns-ops] }
```

Rules (each gets a validator error with a JSON pointer, like every other rule):

* A set holds **only** the two path lists. No `paths`, no `from_profiles`, no write rules, no services. Same per-entry shape rules as
  `operator_paths` (literal segments, final `*`; `restricted/` rejected once C0 lands). No nesting, so no cycles.
* Names are lowercase, share no namespace with profiles, and an undefined `sets:` reference is an error. A set may be unused (it is a
  warning, not an error, so a profile can be deleted before its set).
* **Expansion happens in the compiler**, into the same `SecretRules.Use` slices the engine already reads. `DecideSecret`, rate
  limits, approval binding and every runtime path are untouched. Approval-wins now holds across the union: an ask entry in the set beats
  an immediate entry in the profile, and the reverse.
* **Diff reads the expanded policy**, so editing a set produces one change row per affected profile. `Change` gains an optional
  `via: "set:dns-ops"` (JSON `omitempty`, so existing consumers are unaffected). The structured API refuses to save a set edit unless
  the response `affects` lists all profiles, and the console shows "This changes ops-agent and builder-agent" before the passkey.
* **Every consumer of `SecretUse` must see the expanded policy.** Several read the raw `Use.OperatorPaths` / `ApproveOperatorPaths`
  lists today, so a profile whose secrets come only from `use.sets` would look empty to them. Known consumers (each named in card C7
  with a test):
  * enrollment plan summary and the secret-use *widens* check (`internal/enrollment/summary.go`, raw-list reads near lines 122-132
    and 199). Without expansion an `attach` plan onto a sets-only profile shows **no** secret line and no widening: the ADR's T5 threat
    ("grants more than displayed");
  * enrollment `copy` (verbatim spec copy): copying a profile with `sets:` would copy the reference and quietly turn a copy into a
    share. `copy` must **inline the expanded entries and drop `sets`**; only `attach` shares;
  * `policy/warnings.go` (missing-secret, `use_overlap`) and `overlap.go`;
  * `policy.Diff` (hence `FormatDiff`, `diff_text`, audit `changes`), the structured `GET /v1/policy/profiles*`, and `policy.Reach`;
  * the form model, which round-trips `use`.

  Mechanism: one `policy.Expand(Policy) Policy` returning a set-free policy, applied at the load boundary and by every consumer above,
  plus a **reflection/coverage test** (the pattern of M6 in the enrollment ADR) that walks `contract.SecretUse` and fails when a reader
  of its fields in `policy` or `enrollment` is neither on the expanded form nor on an allow-list with a reason.
* The profile editor shows the set entries as read-only rows tagged with the set name. To change them you *open the set*, which is the
  fix for "an edit went into the wrong profile": the shared part has exactly one home.

### 6.4 Schema-version decision (needs the operator's nod, §13)

Rule 1 of the versioning rules says a version bump is for a change where "an existing valid document could change meaning or stop
validating". Neither happens here: every v1 document stays valid and means the same. So **B stays in schema v1** as additive keys, and
the release notes say it (the rule's own wording: "a document using a newer optional key needs a Tailvault release that knows it").

The real cost is a **downgrade**: an older binary is strict and rejects `secret_sets` as an unknown key, so a stored document that
uses sets makes it run deny-all (`docs/policy-schema.md`: a stored document that is not valid schema 1 is refused). That fails closed,
which is the safe direction, but the message is "unknown key", not "upgrade". Mitigations, in the cards:

1. `GET /v1/policy?expand=1` and `tailvault policy export --expand` emit the same policy with sets inlined into profile lists (still v1,
   valid for the old binary). The upgrade/rollback note tells the operator to export expanded **before** downgrading.
2. The server will not write `secret_sets` until the operator has used the feature once in a deliberate, passkey-protected step; there is
   no automatic migration, and `docs/policy-schema.md` rule 3 ("releases never silently rewrite a stored policy") holds. **Upgrading to
   this release does not touch the stored document**; the console proposes the dedupe (§10 step 3) and the operator applies it.
3. `api/policy.schema.json`, the Go validator and the console's schema coverage test (`policy-schema.test.ts`, which walks every leaf)
   change together; `policy_test` keeps them in agreement.

If the operator would rather have the explicit "unsupported version" message on downgrade, D (v2) is the alternative. Its price is the
unbuilt `policy migrate` command and the first v2 loader. This document recommends not paying that for a feature with an
export-expanded escape hatch.

## 7. Guardrails

### 7.1 Protected (T0) paths default to *ask me each time*

"T0" today is a convention (MIG-5): the operator puts exact paths in `approve_operator_paths`. Nothing marks a secret as sensitive.
Define **protected paths** as the union of:

1. every path or folder in **any** profile's `approve_operator_paths` (inferred, so existing T0 choices count with no setup), and
2. a small operator-maintained **protected list** of path globs (same two-segment shape rules), stored in the vault's `system`
   key/value table (a new key such as `protected_paths`; if C1 prefers a typed table, a new goose migration). There is no "settings
   table" today. It holds paths, not values, so it needs no sealing and `rotate mk` is unaffected; it rides in `backup`/restore with
   the rest of `system`, and the card adds a restore round-trip test. Edited with step-up and
   audited as `policy.protected.update`. It is deliberately **not** part of the policy document: it is a guardrail on how access is
   *granted*, not an authorization rule, so it needs no schema change and cannot be edited by a policy import by accident. The Secrets
   tab gets a "Protected" toggle on a folder or secret.

Behaviour:

* The tier control preselects **Ask me each time** for a protected target, and choosing **Immediately** requires the operator to tick
  "this is protected; release it with no approval" on the preview (`protected_immediate`, in `acknowledge`).
* **Server enforced** on the intent API: `tier: immediate` on a protected target without that acknowledgement is `422 invalid_request`
  with `fields.acknowledge`. The agent-request path (§8) never preselects or allows the agent to ask for *immediate*.
* **Raw YAML and the form editor are not blocked** (the operator with a passkey is the root of trust), but the diff gets a
  `protected_immediate` flag in the response, the console shows the same banner, and the `policy.apply` audit meta records it. That is a visible, audited
  decision, not a silent one.
* `restricted/`, `ssh_ca` and `db_admin` are not protected paths; they are meant to be un-grantable (§2 item 3). `ssh_ca`/`db_admin` are
  refused by the kind filter in `secretwrite`; `restricted/` is **not yet enforced** and depends on C0.

### 7.2 A warning when a change widens access to many secrets

The count the operator cares about is *secrets reachable*, not YAML lines (one `folder/*` entry may be 200 secrets, one 80-path list
may be 80 entries). `Reach` gives `total_newly_usable` per plan.

| Condition | Result |
|---|---|
| ≥ 10 newly usable secrets, or any new folder grant with ≥ 10 direct children | amber banner on the preview: "This lets X use 37 secrets it could not before", with the grouped list |
| ≥ 50, or any protected path made immediate, or `Copy`/`Share` of a profile with protected paths | the apply button requires a typed confirmation ("type the number 37"), `acknowledge: ["wide_reach"]`, enforced server-side like §7.1 |
| a `use` entry that matches 0 existing secrets | `grants_missing_path` info line, not a block |

The thresholds are constants in `internal/policy` with table tests, not settings, to start with. The numbers are a proposal; they are
cheap to change before operators have lived with them (§13). The same `flags` appear in `policy.apply` audit meta so a later audit query can
find "every apply that widened ≥ 50".

### 7.3 `If-Match` required: yes

**Recommendation: require it on every write of the policy document.** Today's state (read from `internal/api/admin.go`,
`policy_crud.go`): `PUT /v1/policy` and the structured writes accept a missing `If-Match`. The console already sends it everywhere
(`policy-etag-origin.test.tsx` pins it, and the first apply sends `If-None-Match: *`). The paths that do not are the CLI
(`tailvault policy apply -f`), scripts, and tests, and the CLI is exactly the lost-update (a300d5e class) risk: an old file silently reverts a
newer console edit.

Proposed rule:

* Writes need exactly one of `If-Match: "<sha256>"` (the ETag of `GET /v1/policy`), `If-None-Match: *` (first apply, as now), or
  `If-Match: *` (explicit "overwrite whatever is there"; audited with `unconditional: true`). **This changes the meaning of an
  existing value:** today `If-Match: *` on `PUT /v1/policy` is compared literally against the SHA-256 and returns `409`; the release
  notes say so. With **no stored policy**, `If-Match: *` fails (RFC 9110: `*` matches only an existing representation), so the first
  apply still needs `If-None-Match: *`.
  With none of them: **`428 Precondition Required`, new error code `precondition_required`**, with `next_action` "GET /v1/policy and
  send its ETag as If-Match". This is the only new error code in the whole design; it is added to `internal/contract`, `api/openapi.yaml`
  and `/llms.txt`, and `cmd/tailvault/docs_drift_test.go` will insist on its `next_action`.
* Applies to: `PUT /v1/policy`; `POST/PUT/DELETE /v1/policy/profiles*` and `/v1/policy/services*`; the new
  `POST /v1/access/changes/apply` (it embeds `policy_sha256` in `plan_digest` and in its body, so the check is the same, via the
  digest). `dry_run=true` and previews stay unconditional.
* Exception for `If-Match: *`: only on `PUT /v1/policy` (whole-document replace), never on the structured or intent endpoints, where a lost update is not an
  intended operation.

**CLI impact.** `tailvault policy apply -f file` today sends the real `PUT` blind and prints the diff only after it has applied (`policy diff`
is a separate command).
New behaviour: it calls the diff endpoint (which now also returns the `ETag` of the active document it diffed against), prints the
diff, and applies with that ETag as `If-Match`: "you applied exactly what you were shown". Flags: `--base <sha256|version>` for scripts that
want true optimistic locking from the file's authoring base (fails with `conflict` if the active policy moved), and `--force` which
sends `If-Match: *`. `policy apply --dry-run` is unchanged.
**Honest limit:** diff-then-apply narrows the race window to seconds and shows a stale-file revert as `-` rows, but it only *prevents* the
revert if the operator reads them; `--base` is the real guard.

**E2E and test impact (counted from the tree at 6624880):** about 42 call sites send `PUT /v1/policy` with no precondition: 7 in
`e2e/suite/*` (`harness_test.go`, `suite_test.go` ×2, `hermes_gateway_test.go`, `hermes_minimal_test.go`, `docexamples_test.go`,
`enroll_helpers_test.go`), 31 in `internal/api/*_test.go` (16 in `admin_test.go`), 4 in `internal/cli`/`internal/mcp` tests. The plan:
one helper per harness (`putPolicy(t, doc)` that sends `If-None-Match: *` when no policy exists, else the current ETag) and a mechanical
replacement; plus new tests: missing header → 428 for each write route; stale → 409; `If-Match: *` honoured only on whole-document
PUT and audited. `e2e/suite/docexamples_test.go` (documented curl-style examples) and `docs/guide/operator.md` /
`agent-quickstart.md` gain the header. Rollout in one release, not two: the affected endpoints are `x-stability: experimental`, the
console already complies, and a warn-only phase would leave the exact hole open. The release note tells script owners to add
`--force` or the header.

**Why not "keep it optional":** the cost of the guard is one header on a handful of callers; the cost of its absence was a reverted
import and is the same hazard at every future non-console writer (including anything that automates §8).

## 8. Agent-requested access

An enrolled agent hits `path_not_allowed` (or just knows it needs `shared/example/TOKEN`). Today it can only tell the human in
prose. This adds a request the console can act on.

### 8.1 Why not reuse `POST /v1/approvals`

`approvals` are *per action, once-scope, and never change policy*: an approved `secret.use` releases values once. An access request
changes **policy**. It must apply under the policy-apply lock, be bound to the active policy version and digest, and produce a
`policy.apply`. That is the shape of the enrollment request (`pending → approved | rejected | expired`, 15 minute TTL, server-computed
plan, `plan_digest`, approve with fresh step-up, audit-first). So the **access request reuses the enrollment machinery** (the
`PolicyHost` lock/State/Marshal/SyncProfiles/Load interface in `internal/enrollment/plan.go`, plan digest, status enum, the console
inbox row, expiry sweep, the audit conventions), not the approvals one.

One property of the enrollment design has to be relaxed deliberately: "**approval never edits an existing profile (M1)**" exists
because a new agent must not widen a *shared* profile. For an access request the operator is *the point*, so approval edits the
requester's profile. The shared-profile rules in §3.1 are the replacement control: the plan lists every other agent the profile serves
and offers the split.

### 8.2 Contract

```
POST /v1/agent/access-requests          (agent auth, signed like other agent calls; Reason header/body required)
  { "paths": [ { "path": "shared/example/TOKEN" } | { "folder": "shared/example" } ],   // 1..10 entries, exact; no globs
    "reason": "string, 8..280 chars, shown to the operator as untrusted text" }
  -> 202 { id, status: "pending", poll_after_s, expires_at }

GET  /v1/agent/access-requests/{id}     agent polls its own (status: pending|approved|rejected|expired; never a plan, never values)
GET  /v1/access/requests                operator inbox (newest first; carries the plan for pending ones)
GET  /v1/access/requests/{id}/plan?tier=ask|immediate     server-computed plan for the operator's chosen tier
POST /v1/access/requests/{id}/approve   operator, fresh step-up; { tier, plan_digest, policy_version, policy_sha256, acknowledge[] }
POST /v1/access/requests/{id}/reject    operator, step-up as for enrollment reject; { reason }
```

What the agent can and cannot do:

* It supplies **syntactically valid paths** and a reason. **The request endpoint does no existence, kind or current-access check.** An
  agent cannot list secrets outside its namespaces (`secretwrite.List` filters by policy), so any answer that differed between an
  existing and an absent path, or that refused `ssh_ca`/`db_admin`/`restricted/` paths by kind, would make this endpoint a vault-wide
  existence and kind oracle. Agent routes today decide policy before they look a path up; this one must not invert that. A valid path
  therefore always gets the same `202` and body shape, whether the secret exists, is absent, is un-grantable or is already granted.
  Validation is lexical only (path grammar, two literal segments, no glob); a malformed path is `invalid_request`, which reveals
  nothing about the vault.
* **Resolution happens in the operator's plan**, which only operators see. Each requested path is resolved there and flagged
  `missing_path`, `ungrantable_kind` (`ssh_ca`/`db_admin`), `restricted` (refused by the resolver; also by the compiler once C0
  lands) or `already_granted`. Flagged entries are shown but cannot be approved; the operator approves the rest or rejects. The agent's
  poll shows only `approved|rejected|expired`, never which paths were dropped.
* **No tier, no glob, no policy text from the agent.** A `folder` request is expanded server-side at approval to the **literal direct
  children that exist then** and stored as literal entries (not `folder/*`), so an approval never covers secrets created later; the
  operator sees the concrete list. An operator who wants the pattern uses the §3.1 grant dialog, whose folder choice stores `folder/*`
  and says that future direct children are covered.
* **Limits:** at most 3 pending requests per agent and 20 per hour per agent (so an agent, or a prompt-injected one, cannot flood the
  operator into rubber-stamping); identical re-requests return the existing pending one; per-agent and global caps are counted in
  tests. A request has no standing effect: it grants nothing until approved.

Operator side: the console's existing **Approvals** inbox and the agent screen (§5) show it as a card: who (agent, profile, nodes that
share it), the exact secrets (paths, folder counts, "protected" chips), the agent's reason in a visibly untrusted quote, a **tier
chooser (default *Ask me each time*; *Immediately* needs the §7.1 acknowledgement for protected paths and is never preselected)**, the §3.5 plan (diff, reach,
flags, affects), and one passkey to approve. Approve = one `apply` of the same `grant` intent as §3.1, under the policy lock, with the
`access.request.approve` audit event, then `policy.apply`. Reject = audit, no policy change. The agent's next poll says approved; the
original call is then retried by the agent (`--wait` can poll it the way `secret-env` polls approvals; the CLI card adds
`tailvault access request`).

**Security notes (checked against the invariants, §11):** request text cannot widen anything by itself; the reason is rendered as
text, never as markup, and truncated in notifications; the plan digest binds the operator's approval to the exact document bytes, so a
policy change between view and tap yields `409 conflict`, never an apply of something unseen; the approve endpoint accepts only
operator sessions (an agent credential on it is refused by the operator-session check, as on every other operator route). **Residual risk, accepted:** an agent induced by prompt injection can ask for
a plausible-looking path and the human may approve it. Mitigations are the default tier (*ask each time*, so approving costs one
approval per use, not an open door), caps, protected-path friction, and a visible audit trail. It is not removable by design.

## 9. API and contract changes (proposed)

All new routes are tagged `admin` (operator session) or `agent`, `x-stability: experimental`, in `api/openapi.yaml`, with schemas that
reuse `PolicyChange`/`PlanDiffRow` where they exist. `internal/contract` gets the new types; `internal/fakes` gets in-memory fakes for
the access-request store; `internal/contract` error enum gets one code. `llms.txt` and the docs-drift test move with them.

| Route | Auth | Purpose |
|---|---|---|
| `POST /v1/access/changes/preview` | operator | Intent → plan (§3.5). No state change, no step-up |
| `POST /v1/access/changes/apply` | operator, fresh step-up, `If-Match` via digest | Apply a previewed plan. 409 on digest/version/sha mismatch |
| `GET /v1/access/secret?path=` | operator | §4: who can use this secret or folder, by profile and agent, with `via` and `protected` |
| `GET /v1/access/agent/{id}` | operator | §5: every reachable secret grouped by tier, set memberships, binding, pending requests |
| `GET/PUT /v1/access/protected` | operator; PUT step-up | §7.1 protected list |
| `POST /v1/agent/access-requests`, `GET /v1/agent/access-requests/{id}` | agent | §8 |
| `GET /v1/access/requests`, `…/{id}/plan`, `…/{id}/approve`, `…/{id}/reject` | operator, approve/reject step-up | §8 |
| `GET /v1/policy?expand=1` | operator | §6.4 sets inlined |
| `POST /v1/policy/diff` | operator | now also returns the `ETag` of the document it diffed against (§7.3) |

Changes to existing contracts:

* `contract.Change` (policy diff row): optional `via string` (`omitempty`). `policy.Diff` fills it when the added or removed entry came from a set.
  Existing kinds, summaries and golden tests are unchanged.
* `contract.SecretUse`: `Sets []string` (`sets,omitempty`); new `contract.Policy.SecretSets map[string]SecretSet`; `SecretSet{OperatorPaths, ApproveOperatorPaths}`.
  `IsZero` updated. `api/policy.schema.json`, the YAML parser (strict), the compiler and the form model (`policy-model.ts`, with its
  schema-coverage test) change together.
* **New package function** `policy.Reach(policy, caller, secrets []SecretMeta) []Reachable{Path, Class, Tier, Via}` and
  `policy.ReachDiff(before, after, caller, secrets)`. Pure.
  * **Inputs.** `caller` is the *agent* (profile **plus tags**, enrollment origin or not): `DecideSecret` checks the caller's tags unless
    the caller is `EnrollmentOrigin`, so reach is per agent and the profile views aggregate it over the profile's agents. `SecretMeta`
    is `{Path, Origin, Kind, CurrentVersionWriter, OperatorRotated}`; a path alone is not enough.
  * **The equivalence target is the release resolution, not `DecideSecret`.** That resolution is in `secretwrite` (the `use` /
    `use_operator` pair, the origin branch, `agentVersionReleasable`, and for operator secrets the `ssh_ca`/`db_admin` kind filter).
    C1 first **extracts it into a pure function** (`secretwrite.ResolveUse(policy, caller, SecretMeta) Release{Class, Tier, Rule}`)
    that the handler also calls, and `Reach` loops over it, so the kind filter and version checks live in one place.
  * **Classes** (§2): `operator` (tier immediate or ask) and `agent_written` (`use.paths` / `from_profiles`).
  * **Property test** (C1): for generated policies, callers and secret metadata, `Reach` equals what the real secret-env handler
    returns (released / pending approval / not found), against a fake store. It covers `ssh_ca`/`db_admin` kinds, agent-written secrets
    with another profile's writer, operator-rotated versions, and a caller with a missing tag. It does **not** assert equality with
    `DecideSecret` alone, which would be wrong in each of those cases.
* **Error code:** `precondition_required` (HTTP 428) with `next_action`. Intent and request errors reuse `invalid_request` (with `fields`),
  `conflict`, `not_found`, `step_up_required` and the existing codes; the closed `flags` enum is a schema `enum`, not an error code.
* **Audit** (all fail closed, audit first, no values; each event's meta holds paths, counts and flags):

  | Event | When | Notable meta |
  |---|---|---|
  | `policy.apply` (existing) | every successful change | add `intent`, `via`, `flags`, `unconditional`, `reach_newly_usable` (counts); keep `changes`, `widened`, `sha256` |
  | `access.change` | preview applied | action, profile, tier, target count, `plan_digest` prefix, acknowledged flags |
  | `access.request.create` / `approve` / `reject` / `expire` | §8 | agent, paths (not values), reason length (the reason itself is stored, shown as text, and redacted from notifications beyond 80 chars) |
  | `policy.protected.update` | §7.1 | before/after counts and entries |

* **Idempotency / races:** apply holds `policyMu` for version read → audit → store Tx → engine load, as `applyPolicyDoc` does, and
  re-runs resolution inside the lock. A stale preview is `409`, never a different apply.
* **No value ever crosses any of these routes** (paths, versions as integers, counts, fingerprints only). A canary test (per
  `AGENTS.md`) asserts a seeded secret value is absent from every new response, every audit event and every log line, and an
  OpenAPI check asserts no new schema has a `value` property.

## 10. Migration plan

Nothing is migrated automatically; every step is an operator action through the normal diffed, step-up-protected apply
(`docs/policy-schema.md` rule 3).

1. **Ship read-only first.** The secret view, agent view and `Reach` land before any write path. They need no schema change and reveal
   the current state in tier words; the first useful result is that the operator can *see* ops-agent paths grouped by tier and by
   whether they overlap builder-agent's.
2. **Ship intents and guardrails** (tier choice, protected paths inferred from `approve_operator_paths`, wide-reach warning,
   `If-Match` required). Existing profiles and tooling are unchanged; the form editor keeps working. No stored document changes.
3. **Ship sets.** A console-proposed, optional "Deduplicate" action: the server finds literal entries shared by two or more profiles,
   proposes one `secret_sets` entry per cluster (the operator names it), and shows the plan with an asserted **`ReachDiff == ∅` for every profile** (effective access
   unchanged, checked server-side before the plan can be applied). One passkey. If the check fails the plan is refused.
4. **`If-Match` cut-over** is in the same release as step 2, as in §7.3: console already compliant; `tailvault policy apply` gains the diff-bound ETag and
   `--base`/`--force`; release note names the 428.
5. **Rollback.** Before sets exist, rollback to a prior binary is unchanged (the only schema difference is absent). After sets exist:
   export expanded first (§6.4). `policy_docs` revisions stay append-only, so the pre-dedupe revision remains and `tailvault policy apply`
   of it is the normal revert.
6. **Docs:** `docs/policy-schema.md` (new keys, the downgrade note), `docs/guide/operator.md` §4 and §5 (task-first rewrite; YAML to an
   "Advanced" appendix), `docs/SPEC-addendum-on-demand-use.md`, `agent-quickstart.md` and `llms.txt` (agent request), `docs/stability.md`,
   `docs/upgrading.md`.

## 11. Invariants check

| Invariant | How it holds |
|---|---|
| Deny by default | No new default grant anywhere. Tier is never preselected for an unprotected path and is preselected *ask* for protected. `none` is the null. A set or an access request grants nothing until applied. The compiler expands sets into the existing deny-by-default engine. |
| Every widening needs a passkey step-up | Preview is read-only. Every apply, approve and protected-list edit needs a fresh step-up, checked in the handler and the module. Narrowing needs it too (one rule). The agent request endpoint can only create a pending row. |
| Audited | Audit first and fail closed on every change (the `applyPolicyDoc` discipline); new events in §9; `policy.apply` meta is extended with intent, flags, reach counts. Unconditional overwrite is recorded. |
| No secret values | Routes carry paths, integer versions, counts and fingerprints. Canary and schema tests (§9). Agent `reason` is untrusted text, not a secret, but is never echoed into logs at length. |
| Identity from the tailnet | Agent routes use the existing agent auth and WhoIs; poll is own-agent only (not-found otherwise), as enrollment M3. |
| Contract changes minimal | One new error code, additive fields, new routes. Each in `api/openapi.yaml` first, `make openapi-lint` and the drift tests in each card. |

## 12. Implementation card breakdown

Each card carries its own tests (AGENTS.md: every behaviour change has a test; secrets absent from output with a canary), and ends with
`go build ./... && go vet ./... && go test -race ./...` (plus `make ui-test` and `make ui` for `ui/` work). Order matters where a
dependency is listed. Estimates are relative (S/M/L).

| Card | Title | Depends on | Content and acceptance |
|---|---|---|---|
| C0 (S) | Enforce `restricted/` in compiler and engine (already filed) | none | Reject `restricted/` in `operator_paths`/`approve_operator_paths` (and set entries once C7 lands) at compile time; engine denies it. Makes §2 item 3 and §8 true. Behaviour change for any stored policy containing it: ships with an `docs/upgrading.md` note and a pre-check that names affected profiles. Until it lands, the intent resolver refuses `restricted/` itself. |
| C1 (M) | Extract `secretwrite.ResolveUse`; `policy.Reach` + `ReachDiff`; protected-path helper | none | Pure release-resolution function used by the handler; `Reach(caller, SecretMeta)` loops over it; property test against the real secret-env resolution (origin, kind, version writer, tags), not `DecideSecret` alone; approval-wins and folder-direct-children cases; thresholds and `flags` enum. No API. |
| C2 (M) | Read APIs: `GET /v1/access/secret`, `GET /v1/access/agent/{id}`, protected list GET | C1 | OpenAPI + contract + handlers; shared-profile and binding (`origin`) data; canary test; drift tests. |
| C3 (M) | Console: secret view and agent view (read-only) | C2 | "Who can use this" and **Access** sections; tier chips; `via` popovers; Playwright + vitest. Ships the "see before change" value alone. |
| C4 (L) | Intent engine and plan/apply API: `grant`, `revoke`, `own_folder` (plan shape of `split_profile`; its store side is C4b) | C1 | `/v1/access/changes/preview|apply`; plan digest; apply through `applyPolicyDoc` under the lock; pre-commit `Reach` assertion on the planned document for revoke (inside `policyMu`, before audit and Tx); carve-out replacement with the 25 cap; server-enforced `acknowledge` for protected and wide reach; `access.change` audit; step-up in handler and module; races (409) tested. |
| C4b (M) | `split_profile`: `Store.SetAgentProfile`, one Tx with the document, `agent.profile.change` audit, session handling | C4 | §3.1 spec: compare-and-set on the old profile, enrollment-origin only, atomic with the policy write, crash/ordering test, audit of cached profile state; legacy agents get the ACL snippet only. |
| C5 (M) | Console: grant, revoke, own-folder dialogs | C3, C4 | No-preselect tier radios, diff text from `diff_text`, typed confirmation, shared-profile list and split/ACL snippet; one passkey per action; Playwright journey including the v22 case (try to pick no tier: button disabled). |
| C6 (M) | `If-Match` required | C4 optional | `precondition_required` code, all write routes, `If-Match: *` rule, `POST /v1/policy/diff` returns `ETag`; CLI `policy apply` diff-then-apply with `--base`/`--force`; helper + mechanical update of the ~42 test call sites; docs. Can ship **first**; it has no dependency on the UI. |
| C7 (L) | Secret sets (schema v1 additive) | C1 | Schema JSON + parser + compiler + `contract` + `Diff` `via` + `?expand=1` and `policy export --expand`; form model + schema coverage test; strict-loader tests (old document unchanged byte for byte); golden tests; `policy.Expand` applied by **every** `SecretUse` consumer in §6.3 (enrollment summary/widens, enrollment `copy` inlining, `warnings.go`, `overlap.go`, `Diff`, structured GET, `Reach`) with a reflection/coverage test that fails on an unexpanded reader; `docs/policy-schema.md`. Security review requested: a mistake here is a silent widening. |
| C8 (M) | Same-as (share and copy) and dedupe plan | C4, C7 | `same_as` and `dedupe` intents with the `ReachDiff == ∅` assertion; extraction of a set from a profile; copy semantics (narrower tier wins, namespace re-derived); console dialog. |
| C9 (S) | Form-editor relabel and tier chip | C3 | Rename the two lists in the profile form, show effective tier and "affects N agents" header. Keeps the form as the advanced surface. |
| C10 (L) | Agent access requests: store, agent routes, operator routes, expiry sweep | C4, C0 | `access_requests` table + migration; limits; digest-bound approve under the policy lock; fakes; `access.request.*` audit; poll isolation (M3-style); request endpoint answers identically for existing, absent, un-grantable and already-granted paths (§8.2, no oracle); security review card. |
| C11 (M) | Console: request inbox cards, agent-screen badge, `tailvault access request` CLI + agent docs | C10, C3 | Reason rendered as text; tier chooser default *ask*; CLI `--wait`; `llms.txt` and quickstart (docs-drift test); E2E agent→request→approve→use. |
| C12 (S) | Docs and operator guide rewrite | C5, C8, C11 | §10 step 6. |
| C13 (S) | E2E and attack suite | C4, C10, C0 | A canary across every new route and audit event; attack cases: stale digest, agent token on operator routes, request for `restricted/`/`ssh_ca`/absent/existing paths (responses must be indistinguishable: existence and kind oracle test), flood limits, approval of a request after the policy moved, forged `acknowledge`. |

Suggested order: **C6, C1 and C0 first** (independent, immediately shrink risk), then C2 → C3, C4 → C5, C7 → C8, C10 → C11, C9, C12 and C13 last.
C3 alone already answers "what can ops-agent reach?" with no write path.

## 13. Open questions for the operator

1. **Sets in schema v1 (recommended) or v2?** (§6.4) The difference is the message an older binary shows after a downgrade.
2. **Per-agent split for legacy agents.** Legacy agents are bound by an ACL grant that names a profile, so the vault cannot split them.
   Is a "migrate this agent to enrollment" action (re-enroll through the one-request flow, then split) wanted, or is the ACL snippet enough?
3. **Thresholds** in §7.2 (10 warn, 50 typed confirm) and the 3-pending / 20-per-hour request caps are guesses.
4. **Protected list in the `system` table, not policy** (§7.1). Trade-off: raw YAML cannot bypass it silently, but it is a second place that holds a
   security-relevant list. The alternative is a `protected_paths` policy key, which needs the schema change this design otherwise avoids.
5. **Services and leases** keep today's editor in this round (§2 item 5). Say so if they should be in the first cut.
6. **`If-Match` for the CLI:** diff-then-apply with `--base`/`--force` (recommended), or require `--base` always (stricter, more friction).
7. **Narrowing needs a passkey too** (§3). Recommended for one simple rule. Say so if narrowing should be one-click.

## Appendix: what this design deliberately does not do

* No free-form YAML or glob from an agent, ever, and no policy edit path that an agent credential can reach.
* No deny rules, no wildcard carve-outs, no recursive (`**`) secret grants: the schema forbids them on purpose and the UI
  works inside those rules instead of hiding them.
* No change to the tailnet ACL, and no per-agent tags: node → profile binding is unchanged.
* No change to enforcement. The engine, rate limits, approval binding and envelope AAD are untouched; only compile-time expansion of sets and read-only
  resolvers are added.

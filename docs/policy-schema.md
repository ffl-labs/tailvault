# Policy YAML schema

A Tailvault policy is one YAML document. This page is the reference for its
shape, the versioning rules, and how a future schema change will reach you.
The machine-readable schema is [`api/policy.schema.json`](../api/policy.schema.json);
`policy_test` keeps it and the Go validator in agreement. For how to *write*
rules, see [the operator guide](guide/operator.md#4-control-who-can-use-what).

## Schema version

| | |
|---|---|
| Current schema version | **1** |
| Key | top-level `version`, an integer |
| Missing `version` | **rejected**: "version is required: add `version: 1` ..." |
| `version: 0` or negative | rejected |
| `version` newer than this build | **rejected**: `unsupported policy schema version N: this Tailvault supports up to version 1 ...` |
| Unknown keys, any depth | **rejected** (strict), with a JSON-pointer path and line number |

`version` is the **schema** version, not a revision counter for your document.
Tailvault numbers stored revisions itself (`tailvault policy apply` reports
them); do not bump `version` when you edit rules.

Why strict: policy is deny-by-default and security relevant. A missing version
could be read under the wrong rules after a schema change, and a silently
ignored misspelled key (`aprove:`) would leave a rule weaker or stricter than
intended. A failed load never replaces the active policy. When the version is
too new, only the version error is reported (not a pile of unknown-key errors
from the newer schema).

Anchors/aliases, merge keys, duplicate keys and multi-document files are also
rejected.

## Reference (version 1)

```yaml
version: 1                      # required, integer, must be 1
secret_sets:                    # optional; named operator-path lists (see "Named secret sets")
  <set-name>:                   # lowercase name; its own namespace, separate from profiles
    operator_paths: ["project/folder/*"]
    approve_operator_paths: ["project/folder/NAME"]
profiles:                       # at least one of profiles / services
  <profile-name>:               # lowercase name
    tailnet: { tags: ["tag:..."] }   # required; which tailnet nodes match
    enrollment: approve         # approve (default) | auto
    key_ttl: 24h                # required with enrollment: auto
    allow_reveal: false
    services:                   # services this profile may call
      <service-name>:
        allow:   [{ methods: [GET], paths: ["/v1/**"] }]
        approve: [{ methods: [DELETE], paths: ["/**"] }]   # needs human approval
        rate: 600/h             # N/s | N/m | N/h
    leases:
      <lease-name>:
        mode: dynamic           # dynamic | static | ssh_cert
        role: <pg-role>         # dynamic
        principals: [<user>]    # ssh_cert
        ttl: 30m
        max_ttl: 4h
        approve: false          # static leases require true
    secrets:                    # agent secret writes, deny by default
      create:  { paths: ["agents/<name>/**"], activate: approve }  # approve | auto
      rotate:  { paths: ["agents/<name>/**"], activate: approve }
      use:     { paths: [...], operator_paths: [...], approve_operator_paths: [...], from_profiles: [...], sets: [<set-name>] }
      kinds: [api_key, password, generic]
      rate: 20/h
      max_secrets: 50
services:                       # upstreams that hold the credentials
  <service-name>:
    upstream: https://api.example.com
    hosts: [api.example.com]    # default: upstream's host
    inject: { header: Authorization, format: "Bearer {{secret}}" }  # header XOR query
    secret: example/api-key     # secret path
    internal: false             # allow private/100.x targets and plain HTTP
    log_bodies: false
    deny_query: []
```

Path globs use `*` (one segment) and `**` (any number); regex is not accepted.
For the authoritative field list and constraints, read the JSON schema.

**List order.** Secret path lists (`create.paths`, `rotate.paths`, `use.paths`,
`operator_paths`, `approve_operator_paths`, and both lists of a secret set) match
if any entry matches, so their order never changes a decision. The console and
the structured API routes write them sorted (segment by segment, case-sensitive,
`*` before `**` before a literal name) with exact repeats removed. A YAML
document applied from the Advanced tab or `tailvault policy apply` is stored as
typed. Service `allow` and `approve` rules are matched in order and are never
reordered.

## Named secret sets

Two profiles that release the same operator secrets (agent-b and
agent-a, say) can share one list instead of each carrying a copy.
A **secret set** is a named pair of the two operator path lists; a profile adds
it with `secrets.use.sets`:

```yaml
version: 1
secret_sets:
  dns-ops:
    operator_paths: ["shared/example-dns/*"]
    approve_operator_paths: ["shared/example-app/EXAMPLE_API_TOKEN"]
profiles:
  agent-b:
    tailnet: { tags: ["tag:agent-b"] }
    secrets:
      use:
        sets: [dns-ops]
        operator_paths: ["shared/example-ref/*"]   # this profile's own extras
  agent-a:
    tailnet: { tags: ["tag:agent-a"] }
    secrets:
      use: { sets: [dns-ops] }
```

Rules (each failure is a validation error with a JSON pointer and line):

- A set holds **only** `operator_paths` and `approve_operator_paths`: no `paths`,
  no `from_profiles`, no write rules, no services, and no nesting (a set cannot
  name another set, so there are no cycles).
- Every entry follows the same rules as a profile's own `operator_paths`:
  literal segments, at least a project and a folder, only a final `*` may be a
  wildcard, **`**` is rejected, and nothing under `restricted/` is accepted**.
  A set cannot carry an entry a profile could not.
- A set name is lowercase (`^[a-z0-9][a-z0-9_-]{0,62}$`) and lives in its own
  namespace: a set and a profile may share a name without ambiguity, because
  `use.sets` only ever names sets.
- `use.sets` must name defined sets, each at most once. An undefined name is an
  error. A set no profile uses is allowed and reported as a `set_unused`
  warning, so a profile can be deleted before its set.

**How it is evaluated.** Sets are expanded when the policy is compiled: a
profile's effective lists are its own entries followed by each named set's
entries (de-duplicated). The engine only ever sees those lists, so
enforcement, rate limits and approval binding are unchanged. An entry in either
approve list still needs an approval each time, wherever it was written: an ask
entry in a set beats an immediate entry in the profile, and the reverse.

**Everything that reads a profile's operator lists reads the expanded form**:
the enrollment plan summary and its widening flags, enrollment `copy` (which
inlines the entries and drops `sets`, so a copy is never a share; only
`attach` shares), the policy warnings, the protected-path set, `Reach` and the
access views, `whoami`, and the semantic diff. The diff compares what each
profile can release, so editing a set shows one row per affected profile, each
tagged `via: "set:dns-ops"` (in the plan rows, the dry run and `POST
/v1/policy/diff`; the `policy.apply` audit event stores only counts, so `via` is
not in it). The access views tag each row that a set grants with `via_set`
(for example `set:dns-ops`; absent when the profile lists the entry itself).
Moving an entry between a profile and a set, or inlining a set,
is not a change. `internal/policy/secretuse_coverage_test.go` fails when a
reader of those lists is added without being accounted for.

**Structured API and console.** `GET /v1/policy/profiles` and
`/v1/policy/profiles/{name}` return `secrets.use.sets` as written and list the
sets in the response's `secret_sets` (read-only; sets are edited in the
document). `?expand=1` on those and on `GET /v1/policy` returns the policy with
the entries inlined and no sets. Do not write an expanded profile back unless
you mean to turn a shared set into a private copy.

**Compatibility.** Sets are an additive, optional key, so the schema stays at
**1**: every existing document stays valid, means the same, and is not
rewritten. Upgrading to a release with sets does not touch the stored
document; nothing creates a set except you, by applying a document that has one
(a passkey step-up like any apply). The cost is on **downgrade**: an older
binary is strict and rejects `secret_sets` and `use.sets` as unknown keys, so
it runs deny-all (it fails closed, with an "unknown field" message, not an
"upgrade" one). Before downgrading a vault whose policy uses sets, export it
expanded and apply that:

```sh
tailvault policy export --expand > policy-expanded.yaml
```

The expanded document is still `version: 1` and is accepted by builds without sets.

## Versioning rules

1. `version` changes **only** when an existing valid document could change
   meaning or stop validating. Additive, optional keys do not bump it... but
   this build rejects unknown keys, so a document using a newer optional key
   needs a Tailvault release that knows it; such releases will say so in the
   changelog. (`secret_sets` and `secrets.use.sets` are such keys.)
2. A release supports every schema version it has ever shipped from v1 on, until
   a removal is announced for at least one minor release and the loader
   warns about the old version first.
3. Releases never silently rewrite a stored policy. Upgrading Tailvault leaves
   your stored document and its active revision untouched.
4. A document with a version newer than the running binary is refused outright.
   Downgrading Tailvault below your document's version requires migrating the
   document back by hand.

### Upgrading from builds that treated `version` as a counter

*This compatibility shim is deprecated.* It exists for stored documents written before the
schema version was enforced. It is accepted, with a warning, until a release lists its removal
in the CHANGELOG under **Removed**, announced at least one minor release ahead per the
[deprecation policy](stability.md#deprecation-policy). Fix a stored document now by applying it
with `version: 1`.

Early builds accepted any positive integer in `version` and the operator guide
showed values like `version: 8`. If your **stored** policy has such a value
(for example `version: 2`), Tailvault still loads it: if the document is a valid
schema-1 document once that number is read as `1`, the server boots with it
active and logs a warning (`pre-schema revision number as version`). Nothing is
rewritten. The next edit through the console or API saves the document with
`version: 1`; you can also set `version: 1` and run `tailvault policy apply`.

New writes are stricter: `policy apply` (including `--dry-run`) and the console reject any
`version` other than `1`, with a message telling you to set `version: 1`. A
stored document that is not valid schema 1 even after that substitution (for
example it carries keys from a newer schema) is refused, and the server runs
deny-all until you apply a valid document. The Tailvault revision number of
your document (`X-Tailvault-Policy-Version`) is separate and unaffected.

## Migration plan (no v2 exists yet)

There is nothing to migrate today, so no `migrate` command ships. When a v2
is introduced, the plan is:

- `tailvault policy migrate -f policy.yaml` prints the document rewritten for the
  newest schema, plus a list of each change. It is a pure function of the file:
  no server or login. `--to <n>` targets a specific version; `--write` rewrites
  in place (keeping a `.bak`); the default writes to stdout.
- `tailvault policy apply --dry-run` on an older-version document keeps working
  and prints a `deprecated schema version` warning with the migrate command.
- The server accepts old versions as long as rule 2 holds, translating them
  in memory. It never auto-upgrades what is stored; the upgrade is a normal,
  diffed, step-up-protected `policy apply` of the migrated file.
- Each migration step (`vN -> vN+1`) is a small, tested function; `migrate` chains
  them, so v1 -> v3 works.

Until then, keep `version: 1` at the top of every policy file.

## Example (placeholders only)

```yaml
version: 1
profiles:
  example-agent:
    tailnet: { tags: ["tag:example-agent"] }
    services:
      example-api:
        allow:
          - { methods: [GET], paths: ["/v1/items/**"] }
        approve:
          - { methods: [DELETE], paths: ["/**"] }
        rate: 600/h
services:
  example-api:
    upstream: https://api.example.com
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: example/api-key
```

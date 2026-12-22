# Secret naming convention

Status: decided. This is the convention Tailvault's examples and tooling assume. The bulk-rename feature that carries a
move out is `tailvault secret move` (see [secret-move.md](secret-move.md)).

Names and paths only; this document contains no secret values.

## 1. Why a convention

A secret path is also a policy key. The grant unit is the folder, so the layout decides how finely you can give an agent
least privilege. A layout that grew organically (an environment layer with one value, top-level folders on different
axes, catch-all folders such as `apis` or `misc`) leads to wide grants and unpredictable lookups.

## 2. Constraints a convention has to fit

- **Grant unit = folder.** `operator_paths` entries need at least a project and a folder, literal segments, and only a
  final `*`. `**` is rejected and `restricted/` is rejected (`docs/policy-schema.md`). `*` is exactly one segment, so
  `x/y/*` grants the secrets directly in `x/y/`, not `x/y/z/NAME`. Every secret must sit at the same depth as the grant.
- **Agent-written namespace.** `agents/<agent>/**` is the only place with `**` (create/rotate/use `paths`). Depth is
  free there.
- **`restricted/`** is a hard-coded never-grantable first segment. Moving a secret into or out of it is a sensitivity
  decision, so it should be a visible, deliberate prefix swap.
- **Console tree.** The secrets page groups by path segment, and folders start closed above 30 secrets. The first two
  levels are what a human browses.
- **A folder is a policy decision.** Merging two folders widens a grant if only one of them is granted today. Never
  merge folders unless both are granted identically.
- **`tv run --secret` takes the last path segment as the environment variable name.** `NAME` is therefore an
  interface, not decoration; do not rename it casually.

## 3. The convention: `<owner>/<system>/<NAME>`

1. **Path = `<owner>/<system>/<NAME>`**, exactly three segments, no environment layer. If you need environments, put
   them in the system folder (`stripe-test`), not in a layer that has one value.
2. **Owner** is who the account belongs to or who pays: a team, business or project, or `shared` for cross-cutting
   infrastructure. Consumers (an agent name) and kinds (`tooling`) are not owners.
3. **System** is the service the credential authenticates to, lowercase kebab-case, never a catch-all (`apis`, `misc`,
   `bots`).
4. **One folder = one grant unit.** Do not merge folders whose grants differ. Do not nest below the system folder.
5. **NAME** is UPPER_SNAKE for operator-imported secrets (it is the env var `tv run` injects). Agent-written secrets
   under `agents/<agent>/**` may use kebab-case and need `=ENV_NAME` when run.
6. **`agents/<agent>/**` is agent-written only.** Operators never import there.
7. **`restricted/<owner>/<system>/NAME`** mirrors rule 1, so promoting or demoting a secret is replacing one prefix and
   the sensitivity change is visible in the path.

Examples: `acme/crm/CRM_API_KEY`, `shared/dns/DNS_API_TOKEN`, `restricted/acme/billing/BILLING_REFRESH_TOKEN`.

Why owner first: "whose is it?" is usually the first thing you know, the tree has few top-level folders, a folder holds
one system's secrets for one owner so a grant reads as "may use system S for owner B", and `restricted/` fits the same
shape. The alternatives (system first; just dropping the environment layer) either leave `restricted/` and `agents/`
without a natural place or leave catch-all folders in place.

## 4. Doing the move

`tailvault secret move` renames secrets in place: id, versions, rotation state and audit history stay, and the policy
that names them (operator paths, sets, use/rotate globs, service and lease references, protected paths) is rewritten in
the same transaction, with one passkey for the batch. The old path keeps working for a grace period (default 7 days)
and every use of it is audited with the caller, so consumers can switch within that window; stragglers show up as
`secret.alias_use`.

For a bulk move, write a file of `OLD NEW` pairs (one per line; extra columns are ignored) and run:

```
tailvault secret move --map mapping.tsv            # dry run: plan, collisions, policy diff
tailvault secret move --map mapping.tsv --apply    # one passkey for the whole batch
```

Generate `mapping.tsv` from your own inventory with whatever rules fit (a small script over `tailvault secret ls`
works). Because `*` is one segment and `**` is rejected, a path move is a grant change: the policy apply is part of
the same batch.

## 5. What else references a path

Before moving, search for the old paths in:

- operator policy (`operator_paths`, sets, `approve_operator_paths`, `services:` entries with `secret:`);
- agent-host map files and `--secrets-from` files;
- scripts, CI jobs and other machines that run `tv run --secret <old path>`. The access log (last-used per secret) is
  the way to find stragglers before deleting old paths.

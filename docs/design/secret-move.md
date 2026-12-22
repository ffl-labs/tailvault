# Secret move: rename secrets without losing anything

Status: implemented. Carries out `secret-naming.md`. A production migration is a separate step run by the operator with their passkey.

A secret's path was its identity, so renaming meant reveal + re-create (new id, no history). `tailvault secret move` renames in place.

## What is kept, what changes

| Kept | Changes |
|---|---|
| secret id, every version (number, status, creator, time, fingerprint), rotation state, audit history | `secrets.path`; each version's envelope and `aad_hash` (re-sealed, see below); the policy text that names the path |

**AAD.** Versions with `aad_version = 2` (migration 0004) bind the path in their AEAD associated data, so an envelope sealed for the old path does not open at the new one. The move opens every version under the old-path AAD and seals it under the new-path AAD, inside the same transaction as the rename. Legacy `aad_version = 1` versions do not bind the path and are left alone. Plaintext lives only in memory for the duration of the re-seal. `rotate mk` and backup/restore see an ordinary secret afterwards (tests: `internal/rotate/secret_move_test.go`, `internal/backup/secret_move_test.go`).

## One atomic transaction

Rename + re-seal + policy rewrite + protected-paths list + stored services + grace aliases + new policy version commit together or not at all. A failure at any point (tested by failing the Nth rename) leaves secrets, envelopes, aliases and the policy byte-identical. The attempt is audited as `secret.move.failed`.

The policy rewrite covers `operator_paths`, `approve_operator_paths`, secret sets, `use.paths` and `rotate.paths` globs, service and lease `secret:` references, and the protected-paths list. **`create.paths` is deliberately not rewritten:** it says where an agent may write NEW secrets, not who can obtain or rotate an existing one, and a move changes nothing there (decision recorded in review round 1; the old path of a live alias refuses agent creates anyway). An operator who wants a new create namespace edits the policy separately.

## Access never changes (proved, not assumed)

After rewriting, the planner compiles the old and the new policy and compares, for every profile, which secret **ids** it reaches and at which tier (immediate / approval). Any difference refuses the whole batch with an `access_change` problem naming the profile. Examples it refuses: moving an ungranted secret into a folder a profile holds a wildcard for; moving a granted secret out of a wildcard that cannot be split. When a wildcard covers only part of what moves, it is split into literal paths. A moved secret is granted by a folder wildcard in its new folder only when every secret that will sit in that folder was already matched by that same entry before the move; otherwise it gets its literal path (a literal grant next to a moved-in folder stays literal, so secrets created there later are not granted). Beyond `use`, the proof also compares the **rotate** decision (effect and activation mode) per profile per secret. Protected-paths guards are never dropped when emptied, may only widen the protected set, and the rewritten list is validated at plan time (an invalid entry falls back to literal paths, or is reported as a problem, never found at apply). A service or lease reference to a path with no secret yet is refused if the move would make it start resolving. Tested against a random oracle (`TestRandomBatchesNeverChangeAccess`).

Other refusals (each is a problem in the plan; any problem means nothing moves): unknown path, new path exists, duplicate source or target, same path, invalid path, a new path that is a live alias of another secret, a version still pending activation, agent-written secrets (`origin=agent`), and anything leaving or entering `restricted/` (`restricted/` to `restricted/` is allowed).

## Dry run, then one passkey

`POST /v1/secrets/move?dry_run=true` (operator session, no step-up) returns every old to new path, collisions and other problems, the semantic policy diff, the entries rewritten, the proof (`access_unchanged`, `profiles_checked`) and a `plan_digest`. It writes and audits nothing.

`POST /v1/secrets/move` needs: a fresh passkey assertion (one for the whole batch), `If-Match` with the policy ETag (428 missing, 409 stale), and the `plan_digest` of the preview. The server checks the digest under the policy lock and then plans AGAIN from reads made inside the transaction that applies the move; if anything differs from the preview (secrets, versions pending, services, protected paths, policy, grace, request) it answers 409 and rolls everything back. Writers that seal a version (operator rotate, agent rotate) re-read the secret inside the transaction that inserts the version, so a rotate racing a move is sealed under the path the secret really has (`TestOperatorRotateRacingAMoveSealsUnderTheNewPath`, `TestAgentRotateRacingAMoveSealsUnderTheNewPath`). A concurrent policy edit and a move on the same ETag: exactly one wins (`TestMoveRacesAPolicyEdit`). The digest covers old to new pairs, base policy, grace and the new document, not version counts, so a rotation between preview and apply does not invalidate it.

Audit: `secret.move` (operator, count, grace, digest prefix, from/to policy version, id + paths) is appended first and fails closed (no log, no move), then `policy.apply` for the new version.

## Grace aliases

Each move writes `secret_aliases(old_path, secret_id, moved_by, created_at, expires_at)` (migration 0007). Default 7 days (`--secret-move-grace` on the server, `grace_days` per request, 0 to 90; 0 keeps no alias).

- **Within grace**, `secret-env` on the old path resolves to the moved secret. Authorisation is decided on the **new** path, so an alias never grants more than the new path does. The use is audited as `secret.alias_use` (allow) with the agent, node, profile and the new path, before any value is released; if the audit log is unavailable the secret is not released.
- **After expiry** the old path is `not_found`. The attempt is audited as `secret.alias_use` (deny, `expired: true`) with the caller, which is how stragglers are found. Expired rows are kept for that reason.
- Aliases follow the secret through further moves (keyed by secret id). A live alias blocks creating a secret at that path; a real secret at the path always wins over an alias; moving a secret back onto its own alias drops the alias.

## CLI and console

```
tailvault secret move OLD NEW                       # dry run
tailvault secret move --map mapping.tsv             # dry run, bulk (generator output works as is)
tailvault secret move --map mapping.tsv --apply [--grace-days N]
```

`--apply` previews, prints the plan, then sends the real run bound to that preview. Operator session cookie required, like `access approve`. The console has **Move secrets** on the Secrets page (paste pairs, Preview, one passkey) and **Move / rename** on a secret.

`GET /v1/secrets/aliases` lists aliases (paths only).

## Out of scope

Updating consumers of old paths (local env maps, skills, runbooks, automation workflows, deploy tooling, other hosts) and deleting anything. Use the access log and `secret.alias_use` events to find old-path users during the grace period.

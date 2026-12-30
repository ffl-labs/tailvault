# Migrating from 1Password

A short runbook. The general shape is in [migrate-from-infisical.md](migrate-from-infisical.md);
the importer's options are in [import-from-vaults.md](import-from-vaults.md#1password).
Examples use `tailvault.<tailnet>.ts.net`.

Create a dedicated vault in 1Password for the machine credentials agents use and move only those
items there. Importing a whole personal vault copies logins no agent needs.

## 1. Prepare

1. Tailvault deployed, passkey registered (two strongly recommended), recovery kit stored and verified
   ([step 1 of the Infisical runbook](migrate-from-infisical.md#1-deploy-tailvault-enroll-yourself-keep-the-kit)).
2. Operator cookie in a 0600 file ([operator guide](operator.md)) and
   `TAILVAULT_URL=https://tailvault.<tailnet>.ts.net:8443`.

## 2. Import

From an export (File → Export → `.1pux`, of the dedicated vault):

```sh
tailvault import 1password --file agents.1pux --dry-run --cookie-file ~/.tailvault-cookie
tailvault import 1password --file agents.1pux --prefix op --cookie-file ~/.tailvault-cookie
```

Or live through the `op` CLI. It needs `op` on `PATH`, signed in, or `$OP_SERVICE_ACCOUNT_TOKEN`
for a service account with read access to that one vault:

```sh
tailvault import 1password --live --vault Agents --dry-run --cookie-file ~/.tailvault-cookie
tailvault import 1password --live --vault Agents --prefix op --cookie-file ~/.tailvault-cookie
```

Secrets land at `1password/<vault>/<item>/<field>` (below `--prefix` if given, e.g. `op/1password/…`): the password,
concealed fields and one-time-password fields. Add `--all-fields` for user names and URLs and
`--notes` for notes. Archived items are skipped. A re-run skips what is already imported.

## 3. Switch agents over

Define a service per imported token, grant it in policy and move one agent host at a time
([step 3 of the Infisical runbook](migrate-from-infisical.md#3-define-services-then-move-agents-one-at-a-time)).
If agents used `op read` or a 1Password service account token, the token is the secret-zero:
remove it from the hosts, and scrub leftovers with the
[scan walkthrough](import-files.md#walkthrough-clean-an-agent-host).

## 4. Rotate and clean up

1. Delete the `.1pux` export and revoke any service account token used for the import.
2. Rotate every imported credential at its provider and store the new value as a new version
   ([operator guide §7](operator.md#7-reveal-and-rotate-a-secret)).
3. Remove the migrated items from 1Password once agents run without them.
4. `tailvault audit verify`, then take a backup.

| Symptom | Fix |
|---|---|
| `op` not found | Install the 1Password CLI, or use `--file`. |
| Nothing imported from an item | Only concealed and one-time-password fields are imported by default; add `--all-fields`. |

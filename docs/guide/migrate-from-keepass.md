# Migrating from KeePass

A short runbook for `.kdbx` (KDBX 4) databases. The general shape is in
[migrate-from-infisical.md](migrate-from-infisical.md); the importer's options are in
[import-from-vaults.md](import-from-vaults.md#keepass-kdbx-kdbx-4). Examples use
`tailvault.<tailnet>.ts.net`.

## 1. Prepare

1. Tailvault deployed, passkey registered (two strongly recommended), recovery kit stored and verified
   ([step 1 of the Infisical runbook](migrate-from-infisical.md#1-deploy-tailvault-enroll-yourself-keep-the-kit)).
2. Operator cookie in a 0600 file ([operator guide](operator.md)) and
   `TAILVAULT_URL=https://tailvault.<tailnet>.ts.net:8443`.
3. Work on a **copy** of the database containing only the groups agents use. KDBX 3 files are
   refused: open them in KeePass and save as KDBX 4 first.

## 2. Import

The master password comes from stdin or a 0600 file, never argv:

```sh
tailvault import keepass --file agents.kdbx --dry-run --cookie-file ~/.tailvault-cookie
umask 077; printf '%s' "$KDBX_PASSWORD" > ./pw
tailvault import keepass --file agents.kdbx --key-file agents.keyx --password-file ./pw --prefix kp --cookie-file ~/.tailvault-cookie
tailvault import keepass --file agents.kdbx --key-file agents.keyx --no-password --cookie-file ~/.tailvault-cookie
```

Secrets land at `keepass/<group path>/<entry title>/password` (below `--prefix` if given, e.g. `kp/keepass/…`), plus every protected custom field. `--notes` adds
notes; `--all-fields` adds unprotected custom fields, user names and URLs. The recycle bin and entry history are
never imported. The database is read completely, with its limits on Argon2 cost and size
enforced, before the vault is contacted. A re-run skips what is already imported.

## 3. Switch agents over

Define a service per imported token, grant it in policy and move one agent host at a time
([step 3 of the Infisical runbook](migrate-from-infisical.md#3-define-services-then-move-agents-one-at-a-time)).
Agents that read the `.kdbx` file from disk hold a secret-zero: remove the file and its key file
from every host, and scrub leftovers with the [scan walkthrough](import-files.md#walkthrough-clean-an-agent-host).

## 4. Rotate and clean up

1. Delete the database copy, the key-file copy and the password file.
2. Rotate every imported credential at its provider and store the new value as a new version
   ([operator guide §7](operator.md#7-reveal-and-rotate-a-secret)).
3. Remove the migrated entries from the original database once agents run without them.
4. `tailvault audit verify`, then take a backup.

| Symptom | Fix |
|---|---|
| `KDBX 3` refused | Save the database as KDBX 4 in KeePass (Database → Database Settings → Security). |
| Wrong password or key file | Nothing is written; check the key file format (XML, raw or hex) and `--no-password`. |
| Argon2 parameters refused | The file asks for more than 1 GiB or 8 GiB-passes of work; lower them in KeePass. |

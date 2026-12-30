# Migrating from Vaultwarden (or Bitwarden)

A short runbook. The general shape is in [migrate-from-infisical.md](migrate-from-infisical.md);
the importer's options are in [import-from-vaults.md](import-from-vaults.md#bitwarden--vaultwarden).
Examples use `tailvault.<tailnet>.ts.net`.

Password managers hold human logins as well as machine credentials. Move only what agents use:
API tokens, service passwords, hidden custom fields. Leave personal logins where they are.

## 1. Prepare

1. Tailvault deployed, passkey registered (two strongly recommended), recovery kit stored and verified
   ([step 1 of the Infisical runbook](migrate-from-infisical.md#1-deploy-tailvault-enroll-yourself-keep-the-kit)).
2. Put your operator cookie in a 0600 file ([operator guide](operator.md)) and set
   `TAILVAULT_URL=https://tailvault.<tailnet>.ts.net:8443`.
3. Put the folder of the items you want in a **new Bitwarden folder** or, better, a throwaway
   export: prefer an export you can delete afterwards over a live login.

## 2. Import

Offline from an export (Tools → Export vault → `.json`, or `.json (Encrypted)` with a password):

```sh
tailvault import bitwarden --file export.json --dry-run --cookie-file ~/.tailvault-cookie
umask 077; printf '%s' "$EXPORT_PASSWORD" > ./export-pw
tailvault import bitwarden --file export-encrypted.json --password-file ./export-pw --prefix bw --cookie-file ~/.tailvault-cookie
```

Or live against your Vaultwarden, with the account API key (Account settings → Security → View API key):

```sh
umask 077; printf '%s' "$API_KEY_SECRET" > ~/.bw-client-secret
printf '%s' "$MASTER_PASSWORD" > ./master-pw
tailvault import bitwarden --server https://vaultwarden.example --client-id user.<uuid> --client-secret-file ~/.bw-client-secret --password-file ./master-pw --dry-run --cookie-file ~/.tailvault-cookie
```

The master password is used locally to decrypt the downloaded vault and is never sent anywhere.
Read the dry run: items land at `bitwarden/<folder>/<item>/password` (plus `totp` and hidden
custom fields), below `--prefix` if you give one (`bw/bitwarden/…`). Organisation-owned items, cards and identities are skipped and counted. Drop `--dry-run`
to import. Re-running is safe.

## 3. Switch agents over

Define a service for each imported API token and grant it in policy, then move one agent host
at a time ([steps 3 of the Infisical runbook](migrate-from-infisical.md#3-define-services-then-move-agents-one-at-a-time)).
Clean agent hosts of leftover files with the [scan walkthrough](import-files.md#walkthrough-clean-an-agent-host).

## 4. Rotate and clean up

1. Delete the export file and the `~/.bw-client-secret`, `export-pw` and `master-pw` files. Rotate the API key
   of the Bitwarden account if you used the live import.
2. Rotate every imported credential at its provider and store the new value as a new version
   ([operator guide §7](operator.md#7-reveal-and-rotate-a-secret)).
3. Remove the migrated items from the password manager once agents work without them.
4. `tailvault audit verify`, then take a backup.

| Symptom | Fix |
|---|---|
| `exports encrypted with the account key` | Re-export with *Password protect*, or use the live import. |
| Items missing | Organisation items, cards and identities are skipped; the report lists them. |
| Plain-http server refused | Use https, or `--allow-http` on a trusted network only. |

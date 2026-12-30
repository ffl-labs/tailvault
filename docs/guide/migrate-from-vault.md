# Migrating from HashiCorp Vault or OpenBao

A short runbook for the KV secrets engine (v1 and v2). The general shape is in
[migrate-from-infisical.md](migrate-from-infisical.md); the importer's options are in
[import-from-vaults.md](import-from-vaults.md#hashicorp-vault--openbao). Examples use
`tailvault.<tailnet>.ts.net`. Dynamic engines (database, AWS, PKI) are not imported: replace them
with Tailvault leases ([operator guide §6](operator.md#6-leases-postgres-ssh-certificate-static)).

## 1. Prepare

1. Tailvault deployed, passkey registered (two strongly recommended), recovery kit stored and verified
   ([step 1 of the Infisical runbook](migrate-from-infisical.md#1-deploy-tailvault-enroll-yourself-keep-the-kit)).
2. Operator cookie in a 0600 file ([operator guide](operator.md)) and
   `TAILVAULT_URL=https://tailvault.<tailnet>.ts.net:8443`.
3. In Vault/OpenBao create a **read-only, short-lived token** limited to the mount you are importing
   (`read` and `list` on `secret/data/*` and `secret/metadata/*` for KV v2). Put it in a 0600 file.

## 2. Import

```sh
umask 077; printf '%s' "$READ_ONLY_TOKEN" > ~/.vault-import-token
export VAULT_ADDR=https://vault.example:8200
tailvault import vault --mount secret --path app/prod --token-file ~/.vault-import-token --dry-run --cookie-file ~/.tailvault-cookie
tailvault import vault --mount secret --path app/prod --token-file ~/.vault-import-token --prefix hv --cookie-file ~/.tailvault-cookie
```

`--kv-version auto` asks the server. KV v2 imports the current version only; `--all-versions`
also brings older non-deleted versions in as `<key>.v<N>`. Use `--namespace` for Vault Enterprise
and `--addr` instead of `$VAULT_ADDR` if you prefer. Secrets land at `vault/<mount>/<path>/<key>`, below `--prefix` if given (`hv/vault/…`).
Repeat per mount. A re-run skips what is already imported.

## 3. Switch agents over

Define a service per imported token, grant it in policy and move one agent host at a time
([step 3 of the Infisical runbook](migrate-from-infisical.md#3-define-services-then-move-agents-one-at-a-time)).
Agents that authenticate to Vault with AppRole or a token hold a secret-zero: remove it from
every host, and scrub leftovers with the [scan walkthrough](import-files.md#walkthrough-clean-an-agent-host).

## 4. Rotate and clean up

1. Revoke the import token and delete `~/.vault-import-token`.
2. Rotate every imported credential at its provider and store the new value as a new version
   ([operator guide §7](operator.md#7-reveal-and-rotate-a-secret)). Keep Vault read-only for 30 days.
3. Revoke the AppRole secret ids and tokens agents held, then decommission Vault when its audit
   log shows no reads.
4. `tailvault audit verify`, then take a backup.

| Symptom | Fix |
|---|---|
| `permission denied` | The token needs `list` on the metadata path and `read` on the data path. |
| Non-string values | They are imported as their JSON text. |
| Empty import | Check `--mount` and `--path`; a KV v2 path has no `data/` segment. |

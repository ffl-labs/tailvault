# Bitwarden fixtures

All secrets, passwords and e-mail addresses in these files are throwaway test data.

| file | what it is | password |
|---|---|---|
| `export-plain.json` | hand-written unencrypted export in the Bitwarden JSON shape (folders, logins with TOTP, hidden/text/boolean fields, notes, a card, duplicate names, a `..` name) | – |
| `export-enc-pbkdf2.json` | the same vault as a password-protected export, PBKDF2-SHA256, 600000 iterations (`kdfType` 0) | `correct horse battery staple (pbkdf2)` |
| `export-enc-argon2id.json` | same, Argon2id 16 MiB / 3 iterations / 2 lanes (`kdfType` 1) | `correct horse battery staple (argon2id)` |
| `bw-cli-plain.json` | **real** unencrypted export made by the official `bw` CLI 2026.11.1 from a throwaway Vaultwarden | – |
| `bw-cli-enc.json` | **real** `encrypted_json` export (password protected) made by the same CLI | `live check export password (throwaway)` |

## Generating them

`export-enc-*.json` are produced from `export-plain.json` by the test generator (it builds the envelope the way
the Bitwarden clients do: master key from PBKDF2/Argon2id, HKDF-Expand to enc/mac keys, `encKeyValidation_DO_NOT_EDIT`,
EncString type 2):

```
TAILVAULT_GEN_FIXTURES=1 go test ./internal/importer/bitwarden -run TestGenerateFixtures
```

`bw-cli-*.json` come from the official client, so the decrypt path is verified against a real implementation, not only
against this repository's own encoder. To regenerate them: run a throwaway Vaultwarden on any Docker host you control
(use an ssh alias of your choice, e.g. `ssh -L 18180:127.0.0.1:18180 user@docker-host`), register an account and seed
a few items through its API, put a self-signed TLS proxy in front (`bw` refuses plain http), then export with the real
CLI (`npm i @bitwarden/cli`, `NODE_EXTRA_CA_CERTS=<proxy CA>`). The generator scripts are not shipped in this repository.

The expected mapping of the real exports is asserted by `TestRealBitwardenCLIExports`.

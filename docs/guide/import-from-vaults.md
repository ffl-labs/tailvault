# Import from other vaults and password managers

`tailvault import <source>` reads another secrets store and writes each secret into the vault
over the operator API (the same console session cookie `tailvault import file` uses). Every source
shares one import core, so every one of them has:

- `--dry-run`: prints the diff with values masked (`****(<length>)` plus a per-path fingerprint) and
  writes nothing;
- idempotent re-runs: a secret whose value is already in the vault is skipped, whatever the mode;
- `--conflict skip|new-version|fail` for a target that already holds a *different* value;
- `--prefix`, `--template`, `--var` and `--kind`, as in [import-files.md](import-files.md).

Rules that hold for all of them:

- The source is read **completely before the vault is contacted**. A wrong password, an unreachable
  source or a corrupt file fails with nothing written (and without asking for an operator cookie).
- Credentials for the source system come from **stdin, a 0600 file or the environment, never argv**.
  Group- or world-readable credential files are refused. They are not stored in Tailvault.
- Values never reach stdout, stderr, logs, errors or the audit log.
- After importing, **rotate what you imported** and delete the source export (SPEC §15).

## Bitwarden / Vaultwarden

```
tailvault import bitwarden --file export.json --dry-run                  # unencrypted export
tailvault import bitwarden --file export-encrypted.json --prefix bw     # password-protected: password on stdin
tailvault import bitwarden --file export-encrypted.json --password-file ./pw
tailvault import bitwarden --server https://vault.example --client-id user.<uuid> --prefix bw
```

Exports: “.json” and “.json (Encrypted)” with *Password protect* (PBKDF2-SHA256 or Argon2id, AES-256-CBC +
HMAC-SHA256). Exports encrypted with the account key cannot be read; use the live import instead.

Live: `--server` is the web-vault URL (`https://vault.bitwarden.com`, `https://vault.bitwarden.eu`, or your
Vaultwarden). Log in with the account's API key (`--client-id`, secret in `$BW_CLIENTSECRET` or
`--client-secret-file`). The vault is downloaded encrypted and decrypted **locally**; the master password is read
from stdin or `--password-file` and is never sent anywhere. A plain `http://` server needs `--allow-http`.
Organisation-owned items are skipped (their keys are RSA-wrapped), and the report says how many.

Mapping: `bitwarden/<folder>/<item>/password` and `…/totp` for logins; each **hidden** custom field becomes
`…/<field name>`; `--notes` adds `…/notes` for secure notes and login notes. Cards and identities are skipped
(and listed as skipped). Items without a folder go under `no-folder`. Two items with the same name in one folder
get the first 8 characters of their id appended.

## 1Password

```
tailvault import 1password --file export.1pux --dry-run
tailvault import 1password --live --vault Private --prefix op
```

`--file` reads the `.1pux` export. `--live` runs `op item list --format json` and `op item get <id> --format json`
as subprocesses with your existing `op` session or `$OP_SERVICE_ACCOUNT_TOKEN`; the importer needs `op` on `PATH`.

Mapping: `1password/<vault>/<item>/<field>` for the password, concealed fields and one-time-password fields
(`…/totp`). `--all-fields` adds plain fields (user names, URLs), `--notes` adds `…/notes`. Archived items are
skipped.

## HashiCorp Vault / OpenBao

```
export VAULT_ADDR=https://vault.example:8200 VAULT_TOKEN=…        # or --token-file (0600)
tailvault import vault --mount secret --path app/prod --dry-run
tailvault import vault --mount kv --kv-version 1 --prefix hv
tailvault import vault --mount secret --all-versions
```

KV v1 and v2 are both supported (`--kv-version auto` asks the server). The tree below `--path` is listed
recursively. For v2 only the current version is read; `--all-versions` also imports older, non-deleted versions as
`<key>.v<N>`. Non-string values are imported as their JSON text.

Mapping: `vault/<mount>/<secret path>/<key>`.

## KeePass (.kdbx, KDBX 4)

```
tailvault import keepass --file db.kdbx --dry-run                 # password on stdin
tailvault import keepass --file db.kdbx --key-file db.keyx --password-file ./pw
tailvault import keepass --file db.kdbx --key-file db.keyx --no-password
```

AES-KDF, Argon2d and Argon2id; AES-256 and ChaCha20 payloads; XML, raw and hex key files. KDBX 3 databases are
refused with a message (save them as KDBX 4 first). Argon2 parameters above 1 GiB of memory or 8 GiB-passes of
work are refused, as are payloads above 256 MiB, so a hostile file cannot exhaust the machine.

Mapping: `keepass/<group path>/<entry title>/password`, plus every **protected** custom field as
`…/<field name>`. `--notes` adds `…/notes`; `--all-fields` adds unprotected custom fields, user names and URLs.
The recycle bin and entry history are never imported; the root group name is not part of the path.

## Doppler

```
export DOPPLER_TOKEN=…
tailvault import doppler --project web --config prd --dry-run
```

Mapping: `doppler/<project>/<config>/<NAME>`.

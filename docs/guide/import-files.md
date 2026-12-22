# Importing secrets from files, and finding the ones you forgot

`tailvault import file` moves the contents of a config file into the vault.
`tailvault import scan` walks a directory, reports what looks like a secret (values masked),
and can import and then scrub them. Both are operator actions: they use your console session
cookie like `tailvault policy` does (see the [operator guide](operator.md)). When a target
already exists, the comparison against the stored value needs a fresh step-up (the server
compares fingerprints; nothing is revealed). Creating a secret with `--import` also needs a fresh
step-up when the target is of kind `db_admin` or `ssh_ca`, or is a path that a policy service injects
or a lease provisions from, and so does `--conflict new-version` (a rotation). If your
step-up is older than 5 minutes, step up again first or the import stops partway.

Values never appear on argv, in logs, in output or in the audit log. Output shows only `****(<length>)`:
no value-derived hash is printed, in text or `--json`, because an unkeyed hash of a low-entropy value is an offline
guessing oracle (STORE-2). The comparison with an existing value happens on the server, behind step-up.

## import file

```sh
tailvault import file .env --prefix myapp --dry-run      # diff, writes nothing
tailvault import file .env --prefix myapp                # do it
tailvault import file k8s/secret.yaml --prefix k8s --template '{namespace}/{secret}/{NAME}'
```

| `--format` | reads | maps to |
|---|---|---|
| `dotenv` (`.env`, `.env.*`, `*.env`) | `KEY=VALUE`, `export`, `'…'` `"…"` `` `…` `` quotes, multi-line, `#` comments | `NAME` |
| `json`, `yaml` | flat or nested; nested keys flatten to paths; arrays use the index | `a/b/NAME` |
| `compose` | `environment:` (map or list) and `env_file:`; **only secret-looking names** unless `--all`; `${VAR}` references are never imported; an `env_file` must stay inside the compose file's directory | `<service>/NAME` |
| `k8s` | `Secret` manifests (also inside a `List`); `data` is base64-decoded, `stringData` wins over `data` | `<namespace>/<secret>/NAME` |
| `tfvars` | string values only (quoted or heredoc); numbers, bools, lists, maps and `${…}` expressions are skipped | `NAME` |
| `generic` | `KEY=VALUE` lines, anything else ignored | `NAME` |
| `auto` (default) | file name first, then content | |

Mapping flags:

- `--prefix p` puts everything under `p/`.
- `--template '{path}/{NAME}'` (default). Variables: `{NAME}`, `{name}` (lower-case), `{path}` (folder
  inside the file), `{file}`, `{format}`, format-specific ones (`{namespace}`, `{secret}`) and any
  `--var key=value`, e.g. `--template '{project}/{env}/{NAME}' --var project=web --var env=prod`.
- Names are normalised: characters outside `[A-Za-z0-9._-]` become `_` (`--no-normalize` rejects
  them instead). `.`/`..` segments are rejected, never rewritten, so a template or a hostile key
  cannot climb out of the prefix.
- `--kind generic|api_key|password` forces the kind; otherwise it is inferred from the name
  (`*PASSWORD*` → password, `*_KEY`/`*TOKEN*`/`*SECRET*` → api_key, known token shapes → api_key).

Conflicts (`--conflict`), decided by fingerprint, never by value:

| mode | target exists with the same value | target exists with a different value |
|---|---|---|
| `skip` (default) | skip | skip |
| `new-version` | skip | add a new version |
| `fail` | skip | refuse the whole import before writing anything |

So re-running an import is always safe: unchanged items are skipped. Each import writes one
`import.summary` audit event plus one `import.secret` event per item, and every created secret
carries `import_origin` (`import:<format>:<file>`) metadata. No value-derived hash is stored in secret metadata or the audit log (it would be an offline guessing oracle); sameness is decided by the step-up check endpoint (`POST /v1/imports/check`), and the audit events are recorded through `POST /v1/imports/events`. Secrets themselves are written with the normal operator endpoint `POST /v1/secrets`.

## import scan

```sh
tailvault import scan ./repo                       # report only
tailvault import scan ./repo --min-confidence high
tailvault import scan ./repo --import --prefix repo          # asks first (or --yes)
tailvault import scan ./repo --import --yes --rewrite --prefix repo
```

The scan skips `.git`, `node_modules`, binaries, files over 1 MiB and lock files, honours
`.gitignore` (pass `--no-gitignore` to include ignored files, which is where `.env` files usually
live) and **never follows symbolic links**.

Detectors, with confidence:

- **high**: GitHub, Anthropic, OpenAI, Slack, Stripe keys, AWS access key IDs, Tailscale
  auth keys, JWTs, PEM private-key blocks.
- **medium/low**: values assigned to `*_KEY`, `*_SECRET`, `*_TOKEN`, `*PASSWORD*`-style names in
  dotenv, tfvars, JSON, YAML, Kubernetes manifests and any other text file, graded by entropy.
  Placeholders (`changeme`, `<token>`, `${VAR}`, `…EXAMPLE…`, a repeated character) are ignored.

Candidates are imported at `<prefix>/<file path>/<NAME>` (token matches without a variable name
get `<detector>_L<line>`).

### --rewrite

After a successful import, `--rewrite` replaces each imported value in its source file with
`tailvault-placeholder` and prints the matching hint (`tailvault run --lease … -- <command>`).
It is off by default and cautious:

- the original is copied **first** to `$XDG_STATE_HOME/tailvault/import-backups/` (default
  `~/.local/state/...`, directory 0700, file 0600, never overwritten; override with
  `TAILVAULT_BACKUP_DIR`). It is deliberately outside the work tree so `git add -A` cannot commit it,
  and the rewrite refuses if the backup directory would be inside the scanned tree. Delete the
  backups once everything works, and rotate the credentials, because they were on disk;
- files **tracked by git are refused** unless `--force` (tracking is read from `.git/index`;
  anything unreadable counts as tracked);
- a file changed since the scan, a path that now goes through a symlink, or a format without an
  exact byte span (YAML/JSON/Kubernetes values found only by the structured parser, heredocs) is
  left untouched and reported;
- the file is replaced atomically with its mode preserved.

This is what makes SPEC §16 true on an agent host: no file there contains a usable credential.

## Walkthrough: clean an agent host

Goal: after this, nothing on the host holds a usable credential, and the agent gets what it needs
from Tailvault. Do it one host at a time.

**Where to run it.** Scan, import and rewrite run on *your own* operator node (untagged), with a
console session cookie ([operator guide](operator.md)). Operator sessions are bound to the node that
created them and are refused from tagged nodes, so running this over ssh on the agent host fails.
**Never copy the cookie file to an agent host.** Reach the host's files through a mount instead:

```sh
mkdir -p /mnt/agent && sshfs agent-host:agent-workspace /mnt/agent
```

The examples below use `/mnt/agent`. Rewrite backups land on your operator machine, not on the
agent host. Unmount with `fusermount -u /mnt/agent` when done.

1. **Stop the agent**, so nothing rewrites files while you work, and make sure the host is
   enrolled (`tailvault whoami --json` on it) before you take its keys away.
2. **Look first.** Report only, values masked. Include ignored files, because that is where
   `.env` files live:

   ```sh
   tailvault import scan /mnt/agent --no-gitignore --min-confidence medium --cookie-file ~/.tailvault-cookie
   ```

   Read the list. Decoys and test fixtures show up here; raise `--min-confidence high` to narrow it.
3. **Import, then scrub.** `--prefix` names where the host's secrets land; `--rewrite` replaces each
   imported value in its file with `tailvault-placeholder` after the import succeeded, and backs the original
   up first:

   ```sh
   tailvault import scan /mnt/agent --no-gitignore --import --rewrite --prefix hosts/build-01 --cookie-file ~/.tailvault-cookie
   ```

   It asks before writing (`--yes` skips the question). Files tracked by git are refused unless you
   add `--force`; a refused or changed file is left alone and listed. A re-run skips what is already
   imported.
4. **Wire the services.** For each imported API key, bind it to a service and grant it to the agent's
   profile ([operator guide §3 and §4](operator.md#3-add-a-service-from-a-preset-and-bind-a-secret)). Database and SSH
   credentials become leases ([§6](operator.md#6-leases-postgres-ssh-certificate-static)). Start the agent and let it work through
   `tailvault curl` or `tailvault run --lease NAME -- command`.
5. **Verify.** Scan again: it must report nothing new, and a grep under `/mnt/agent` for a few characters of an
   old value must find nothing:

   ```sh
   tailvault import scan /mnt/agent --no-gitignore --cookie-file ~/.tailvault-cookie
   ```

6. **Rotate, then delete the backups.** The old values sat on disk and in the backup directory
   (`$XDG_STATE_HOME/tailvault/import-backups/`, or `$TAILVAULT_BACKUP_DIR`). Issue new credentials at the
   providers, store them as new versions ([operator guide §7](operator.md#7-reveal-and-rotate-a-secret)), and only
   then delete the backups.

Shell profiles, systemd units and CI variables are not source files the scanner rewrites for you:
move those secrets by hand with `import file` on a copy, then remove the originals.

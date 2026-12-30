# Migrating from Infisical

The runbook from SPEC §15 with the real commands. Plan for an afternoon per project, plus a
30-day read-only tail. Examples use `tailvault.<tailnet>.ts.net`.

Coming from somewhere else? See the runbooks for
[Vaultwarden/Bitwarden](migrate-from-vaultwarden.md), [1Password](migrate-from-1password.md),
[Vault/OpenBao](migrate-from-vault.md) and [KeePass](migrate-from-keepass.md). Secrets that only live in
files on your hosts (`.env`, compose, Kubernetes manifests) are covered in
[import-files.md](import-files.md).

Why bother: your agents currently hold Infisical Universal Auth client secrets, usually in
`.env` files. That is the secret-zero problem. After migration they hold nothing.

## 1. Deploy Tailvault, enroll yourself, keep the kit

1. Deploy the vault and keyd: [`deploy/RUNBOOK.md`](../../deploy/RUNBOOK.md) and
   [`deploy/KEYD-INSTALL.md`](../../deploy/KEYD-INSTALL.md).
2. Open the UI and register a passkey; a second on a separate device is strongly recommended
   ([operator guide §1](operator.md#1-sign-in-and-step-up)).
3. Store the recovery kit printed by `tailvault server --init` offline, and prove it works:
   `tailvault recovery verify --db vault.db --kit-file kit.txt`.

## 2. Import with a temporary read-only machine identity

In Infisical create a **new** machine identity (Universal Auth) used only for this migration.
Give it read access to the one project and environment you are importing, and nothing else.
Put its client secret in a file readable only by you; do not pass it on the command line or
commit it.

```sh
umask 077
printf '%s' "$CLIENT_SECRET_FROM_INFISICAL_UI" > ~/.infisical-client-secret
export INFISICAL_CLIENT_ID=<machine identity client id>
export INFISICAL_URL=https://infisical.example.internal      # omit for Infisical Cloud (https://app.infisical.com)
export TAILVAULT_URL=https://tailvault.<tailnet>.ts.net:8443
```

The import writes through the operator API, so it needs your console session cookie
(see the [operator guide](operator.md): copy the `__Host-tailvault_session` value into a 0600 file).

Dry run first. It does the same reads and prints what would happen, writing nothing:

```sh
tailvault import infisical --project <project id> --env prod --dry-run \
  --client-secret-file ~/.infisical-client-secret --cookie-file ~/.tailvault-cookie
```

Output is one line per secret: `+` create, `=` already imported, `!` conflict, `-` skipped
(with a reason), `x` failed, then a count summary. Secrets land at
`<name>/<env>/<folder…>/<SECRET_NAME>`, where `<name>` defaults to the project id. Choose a
readable one with `--name`:

```sh
tailvault import infisical --project <project id> --env prod --name acme --dry-run \
  --client-secret-file ~/.infisical-client-secret --cookie-file ~/.tailvault-cookie
```

Then for real (drop `--dry-run`). Other flags: `--path /services/api` imports one folder
(recursively; default is `/`), `--kind api_key|password|generic` sets the kind (default
`generic`), `--site-url` and `--client-id` mirror the environment variables.

```sh
tailvault import infisical --project <project id> --env prod --name acme \
  --client-secret-file ~/.infisical-client-secret --cookie-file ~/.tailvault-cookie
```

Properties you can rely on:

- **Idempotent.** A re-run leaves already-imported secrets alone (`=`).
- **Never overwrites.** If a Tailvault secret already exists at the target path and was not
  imported from the same Infisical secret, it is reported as a `!` conflict and untouched.
  Use `--name` to pick a different prefix.
- **Skips what it cannot read:** values hidden from the identity, empty values, values over
  the size limit, and names with characters outside `[A-Za-z0-9._-]`.
- Values and credentials are never printed. It exits non-zero if any secret failed to write.

Repeat per project and environment (`--env staging`, …).

## 3. Define services, then move agents one at a time

For each imported API key:

1. **Policy → Services → New service** (GitHub, Anthropic, OpenAI, Slack, Cloudflare, Stripe,
   Proxmox API), bound to the imported secret path, for example `acme/prod/GITHUB_PAT`. See
   [operator guide §3](operator.md#3-add-a-service-from-a-preset-and-bind-a-secret).
2. Add the service to the right profile's rules in policy
   ([§4](operator.md#4-control-who-can-use-what)); the grant dialogs show what changes before you
   confirm, or check a YAML document with `tailvault policy diff -f policy.yaml`
   ([Appendix A](operator.md#appendix-a-policy-as-yaml-advanced)) before applying. Start narrow: only the paths the agent really uses.

Then, per agent host (one at a time, so a mistake has a small blast radius):

1. Tag the host, add the tailnet grant, `tailvault enroll`, approve in the UI
   ([§2](operator.md#2-onboard-an-agent-host)). Check `tailvault whoami --json` on the host.
2. Move the agent's calls from Infisical to Tailvault: `tailvault curl`, the MCP bridge,
   `tailvault run --lease`, or a client that signs requests. A stock SDK pointed at a base URL
   with a placeholder key is not enough; the broker also needs the token and signature headers
   (see the caveat in the [agents guide](agent-quickstart.md#wiring-sdks-and-tools-to-the-broker)).
   Run its normal job.
3. Remove the Infisical client id and secret, and every migrated credential, from the host:
   `.env` files, shell profiles, systemd units, CI variables. `tailvault import scan --import --rewrite`
   finds and scrubs the files for you; follow the
   [clean an agent host walkthrough](import-files.md#walkthrough-clean-an-agent-host).
4. Prove it: grep the host for the secret values. It must find nothing.

   ```sh
   grep -rIl --exclude-dir=.git -F "<a few characters of a migrated value>" ~ /etc 2>/dev/null
   ```

   (Do this for a prefix you are comfortable typing, not the whole credential, and clear
   your shell history afterwards.)
5. Look at **Audit** for the agent's calls to confirm they go through the broker.

Agents that need a place to put secrets they create (a generated database password, a rotated
token) get a write namespace, not read access: see
[operator guide §12](operator.md#12-let-agents-create-and-rotate-secrets).

Databases and SSH: replace stored database passwords and SSH keys with leases
([operator guide §6](operator.md#6-leases-postgres-ssh-certificate-static)) and
`tailvault run --lease NAME -- command` on the agent.

## 4. Rotate everything, then decommission Infisical

The imported credentials lived in `.env` files and in Infisical. Treat all of them as
exposed.

1. **Rotate every imported credential** at its provider (new GitHub PAT, new API keys, new DB
   passwords), then store each new value as a new version in Tailvault
   ([operator guide §7](operator.md#7-reveal-and-rotate-a-secret)). Services pick it up
   without touching any agent.
2. **Delete the Infisical machine identities and their client secrets**, including the
   temporary import identity and the ones agents used. Delete `~/.infisical-client-secret`.
3. Keep Infisical **read-only for 30 days** as a fallback. Take all write access away from
   everything that still has it.
4. After 30 days of no reads in Infisical's audit log, decommission Infisical, including
   its Postgres and Redis, and keep a final encrypted backup of its database if you need one
   for compliance.
5. Run `tailvault audit verify` and take a manual backup of the vault.

## If something goes wrong

| Symptom | Fix |
|---|---|
| `this command needs an operator session` | The cookie is missing or expired. Sign in again and refresh the cookie file. |
| `step_up_required` | Do a passkey step-up in the UI, then retry. |
| Conflicts in the dry run | Existing secret at that path; choose `--name` or delete/rename the old one in the UI. |
| `skip: value hidden by Infisical` | The machine identity lacks permission to read secret values. Grant read access to that environment. |
| Agent gets `path_not_allowed` after the swap | The profile's rules do not cover the call. Read the `allowed` list in the error and widen policy narrowly. |

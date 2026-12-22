# GitHub Actions: secrets into one step with `tailvault run`

`secrets-via-tailvault.yml` joins the runner to your tailnet as `tag:agent-ci`, installs
`tailvault`, enrols the runner **inside the job** and runs one command with secrets in its
environment (`tailvault run --secrets-from`). Replace every `<PLACEHOLDER>`; `example.map` shows the
map file format. `tailvault skill install --framework github-actions` prints the workflow.

**No Tailvault key goes into GitHub secrets.** An agent key is bound to the tailnet node that
enrolled it (any other node gets `not_granted`, "key is enrolled on a different node"). An
ephemeral runner is a new node on every run, so a key enrolled elsewhere and copied into a secret
can never work. Each run enrols itself instead.

## How it works

1. `tailscale/github-action` joins the runner to the tailnet as an ephemeral node tagged
   `tag:agent-ci`, authenticated by OIDC workload identity federation (no stored secret) or by an
   OAuth client.
2. The tailnet policy grants that tag the `tailvault.local/cap/agent` capability for one profile.
3. That profile has `enrollment: auto`, a `tailnet.tags` pin and a `key_ttl`, so the runner's
   enrolment is active immediately (no human approval) and the key expires by itself.
4. The job runs `tailvault enroll --profile <CI_PROFILE> --url <TAILVAULT_URL>`, then
   `tailvault run --secrets-from <MAP> --reason ... -- <COMMAND>`.

**Why the legacy enroll form.** `enroll --profile P --url U` is the one that enrols automatically
when the profile says `enrollment: auto`: no human is involved. The newer one-request form,
`enroll <url> --template ci`, files a request that a human approves, so it would stop every run
until someone clicks. Do not add `--reason` (or `--template` or `--same-as`) to the enroll line in
the workflow: any of them switches the CLI to the one-request flow. Keep the URL in `--url`, not
positional. A test in this repository fails if the workflow's enroll line changes shape.

The binary comes from the vault's own `/download` route (`tailvault-linux-amd64` plus
`SHA256SUMS`), so the job needs neither Go nor a pinned build. The runner is already on the
tailnet when the step runs.

## One-time setup

Tailnet policy (`tag:agent-ci` must be listed in `tagOwners`, owned by the OAuth client or
federated identity that applies it):

```json
{
  "src": ["tag:agent-ci"],
  "dst": ["tag:tailvault"],
  "ip":  ["tcp:8443"],
  "app": { "tailvault.local/cap/agent": [{ "profiles": ["<CI_PROFILE>"] }] }
}
```

Vault policy (check with `tailvault policy diff -f policy.yaml`, then `tailvault policy apply -f
policy.yaml`). The `tailnet.tags` pin is required: auto-enrolment without it stays pending and
needs approval.

```yaml
profiles:
  <CI_PROFILE>:
    tailnet: { tags: ["tag:agent-ci"] }
    enrollment: auto
    key_ttl: 1h                 # required with enrollment: auto; keep it short
    secrets:
      use:
        operator_paths:         # exact paths; one-level folder wildcards at most, never **
          - example-project/prod/app/EXAMPLE_TOKEN
```

GitHub settings (Settings, Secrets and variables, Actions): create an environment named as in
`<GITHUB_ENVIRONMENT>` with required reviewers and branch restrictions. For OIDC federation set the
variables `TS_OAUTH_CLIENT_ID` and `TS_AUDIENCE` (a federated identity created in the Tailscale
admin console for your repository, with the `auth_keys` scope and `tag:agent-ci`); the job needs
`permissions: id-token: write`. For an OAuth client instead, store its secret as `TS_OAUTH_SECRET`
and pass `oauth-secret`; that is a Tailscale credential, not a Tailvault one.

## Blast radius

Anyone who can run the workflow can read what `<CI_PROFILE>` may use, for as long as the job runs.
Mitigate:

- One profile per repository, with exact `secrets.use` paths.
- Protected environment with required reviewers; never run it on forks or `pull_request_target`.
- Short `key_ttl`. Each run creates one agent record that lapses on its own.
- If a workflow was compromised, revoke the agent in the UI (Agents) and remove the tag grant from
  the tailnet policy.

## Flags used (see `tailvault run --help`)

`--secrets-from FILE` (lines of `ENV_NAME=path`), `--reason TEXT`, `--retry-for DURATION`, then
`-- COMMAND [ARGS...]`. Without `--lease` the command replaces the `tailvault` process. If any secret
is denied or missing, the command does not start. Keep `--retry-for` short: it waits through a sealed
or unreachable vault; a denial fails at once. (`tv` is a common shell alias for `tailvault`; the
template uses the real binary name.)

## Notes

- GitHub masks secret values in logs, but a command that prints its environment defeats that. Do
  not echo or `env` in the injected step.
- Reaching the vault through a public funnel or proxy is deliberately not covered.
- Linting: `actionlint secrets-via-tailvault.yml` v1.7.12 passes.

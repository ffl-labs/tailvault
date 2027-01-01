<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/tailvault-wordmark-dark.svg">
    <img src="docs/assets/tailvault-wordmark-light.svg" alt="Tailvault" width="320">
  </picture>
</h1>

![status: alpha](https://img.shields.io/badge/status-alpha-orange) ![license: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)

Tailvault is a secrets vault for AI agents on a [Tailscale](https://tailscale.com) network. Agents
call upstream APIs through it, so the credential stays in the vault. It is one Go binary
(`tailvault`): the server, the key daemon (`keyd`) and the CLI. Status: **alpha**, see
[Status](#status-alpha).

## How secrets are handled

**Default and recommended: a brokered call.** The agent sends its request to the vault, not to the
API. The vault checks policy, asks a human if the rule says so, adds the credential, forwards the
request to the upstream API and returns the response. The agent does not receive the credential.
The operator first binds a secret to a service (an upstream host plus how to inject the credential).

```text
agent ──request──▶ VAULT ──▶ 1. policy check (deny by default)
                             2. ask a human, if the rule requires it
                             3. add the credential
                             4. forward to the upstream ─────▶ upstream API
agent ◀──response── VAULT ◀── redact known forms of the credential ◀── response
                             5. write one audit event
```

**Exceptions.** Two other ways to use a secret do put the real value on the agent's host:

- `tailvault run --secret` puts the real value in the environment of the program it starts. An agent
  that controls that program can read it.
- **Leases** hand over the credential itself: a short-lived Postgres role, an SSH certificate or a
  static secret. `tailvault run --lease` injects it into a child process; `tailvault lease --reveal`
  prints it (the profile also needs `allow_reveal`).

Both need an explicit grant in the agent's policy, and both are audited. Operator-imported secrets
used with `run --secret` can require approval for every use (`approve_operator_paths`), and a lease
rule can require approval too.

| Way to use a secret | What the agent receives | When to use it |
|---|---|---|
| **Brokered call** (`tailvault curl`, or HTTP to `/b/<service>/…`) | The upstream response. Known forms of the credential are replaced with `[REDACTED]`. Not the credential. | Any HTTP API. This is the default. |
| **`tailvault run --secret`** | The real value, in the child process environment. The CLI does not print it. | A program that must read the secret from its environment and cannot be brokered. |
| **Lease** (`run --lease`, `lease --reveal`) | The credential itself, short-lived where the lease type allows (Postgres role, SSH certificate), or a static secret. | Databases and SSH, which do not speak HTTP. |
| **Operator reveal** (console) | Nothing. A human sees the value. | You need to read a value yourself. |

**Operator reveal.** An operator can show a secret in the console after a fresh passkey step-up
(less than 5 minutes old). The reveal is audited before the value is read.

**Limits.**

- Hiding the key does not limit what the agent can do with it. Policy does: per-service method and
  path rules, rate limits and approval rules. An agent that is allowed `DELETE` on a path can
  delete there.
- If an upstream response echoes the credential, the broker replaces it with `[REDACTED]` in the
  response headers and body. It matches the raw value and its URL-encoded, JSON-escaped,
  HTML-escaped, hex and base64 forms. It does not match nested encodings, or a value the upstream
  has hashed, split or otherwise transformed. It refuses upstream bodies with a content encoding it
  cannot scan (only gzip is unpacked and scanned).
- Redaction applies to brokered responses only. It does not apply to the output of a `run` child.

**At rest.** Each secret version is encrypted with AES-256-GCM under its own data key. The data
keys are wrapped by one master key. The master key is stored only in wrapped form: once by `keyd`'s
key, and once under the recovery kit (an offline age key, printed once by `--init`). `keyd` runs on
a separate host, keeps its key in a TPM or in a passphrase-protected file, and has no database or
secret values. The server starts **sealed**: it refuses requests until `keyd` unwraps the master
key (or you paste the recovery kit). While **unsealed**, the master key is in the server's memory.
A stolen database file or backup is not enough by itself. Secret paths, policy and audit metadata
are not encrypted in the live database; backups are. Details:
[`docs/threat-model.md`](docs/threat-model.md), [`docs/keyd.md`](docs/keyd.md).

## Status: alpha

> **Alpha software. Do not rely on it for production secrets yet.**
>
> - Until 1.0, minor releases may contain breaking changes to the CLI,
>   `--json` output, HTTP API, MCP tools, policy schema, configuration and on-disk format.
> - Surfaces marked *experimental* in [`docs/stability.md`](docs/stability.md) can change in any
>   release without a deprecation window. Pin an exact version if you build on one.
> - The design has had internal security review only. No independent audit has been done.
> - Single operator, single vault: one human (several passkeys and devices allowed) plus agent
>   profiles. No multi-user roles, approver groups, two-person rule, SSO or HA clustering. A team
>   shares one operator identity at its own risk; see
>   [`docs/threat-model.md` §5.9](docs/threat-model.md#59-multi-operator-and-multi-tenant-use) and the
>   [roadmap](docs/roadmap.md). Approvals can be announced by webhook, ntfy, Telegram or email
>   ([`docs/notifications.md`](docs/notifications.md)) and the audit log streamed to syslog
>   ([`docs/audit-forwarding.md`](docs/audit-forwarding.md)).

## Threat model

Full write-up: [`docs/threat-model.md`](docs/threat-model.md) (assets, adversaries, what is and is
not protected, operator duties). Summary of [`docs/SPEC.md` §1](docs/SPEC.md#1-threat-model); the
spec is authoritative. How a secret moves is in [How secrets are handled](#how-secrets-are-handled).

- **Protects against a prompt-injected or compromised agent leaking credentials,** for brokered
  calls: the agent does not hold the value and responses are scanned and redacted. It does not
  cover `run --secret` or leases, where the agent's host holds the value.
- **Limits, but does not remove, misuse of access an agent was granted.** Method and path
  allow-lists, rate limits, approvals for destructive verbs and the audit log bound what an
  injected agent can do. The spec accepts and documents that residual risk.
- **Protects secrets at rest and in backups,** as described above. Compromising `keyd` alone is
  not enough.
- **Trusts your tailnet, Tailscale and the vault host.** Node identity (WhoIs) and your tailnet
  access policy decide which nodes may reach the vault. The spec recommends tailnet lock, a
  protected Tailscale admin console, a passkey-authenticated operator on their own device and host
  disk encryption.
- **Out of scope:** root on the vault host (as with any vault), a compromised Tailscale account or
  control plane, a public-internet listener (there is none) and multi-tenant or HA deployments.
  Short leases and rotation runbooks limit the blast radius.

## Quickstart (about 10 minutes once your tailnet is ready)

### Let your agent set it up

Paste this into a coding agent (Claude Code, Codex or similar) that can reach your hosts. The agent asks
how you want your secret folders organized, does the setup with you, and finishes by installing a skill
so your other agents know how to use the vault. Steps that need your hands, such as the tailnet policy,
the auth key, the recovery kit and passkeys, stay with you.

```text
Help me set up Tailvault, a secrets vault for AI agents on my Tailscale network:
https://github.com/ffl-labs/tailvault

First read the README Quickstart, docs/deploy.md and deploy/RUNBOOK.md, then follow this plan.
Stop and ask me whenever a step needs my hands. Never show, log or commit a secret, auth key,
passphrase or recovery kit, and never put one on a command line.

1. Before you change anything, ask me these in one message:
   - Which machines to use: the vault host, the keyd host (a different machine) and the agent
     hosts. Should the vault join the tailnet on its own (tsnet, the default) or use an existing
     tailscaled (sidecar)? Does the keyd host have a TPM?
   - How I want my secret folders organized. Offer these, and let me pick one or describe my own:
       a) by agent:            agents/<agent>/<NAME>     e.g. agents/builder/GITHUB_TOKEN
       b) by project and env:  <project>/<env>/<NAME>    e.g. shop/prod/STRIPE_KEY
       c) by scope and group:  <scope>/<group>/<NAME>    e.g. shared/github/TOKEN, personal/email/APP_PASSWORD
     Paths are slash-separated segments of letters, digits, '.', '_' and '-'. Show me 5 to 10
     example paths in my layout and which agent may write or use each folder, then wait for my OK.
   - Which agent frameworks need the skill: Claude Code, Codex or something else.
2. Install the tailvault binary on each host (README step 1).
3. Write the tailnet policy changes for my hosts (README step 2) as a snippet for me to paste into
   the Tailscale admin console. Do not edit the tailnet policy yourself. Tell me which tag-scoped
   auth key to create and have me save it to a mode-0600 file. Never ask me to paste it to you.
4. Set up keyd (README step 3), either with the TPM or with a passphrase you generate straight into
   a mode-0600 file without printing it. Run it as a service (deploy/systemd or deploy/compose).
5. Prepare the server (README step 4), but let me run `tailvault server --data <dir> --init` myself.
   It prints the recovery kit and a one-time setup code, once. Both are for me, not for your context.
   Then start the server as a service and have me register a passkey at https://<vault-host>:8443/ui/,
   where the console asks for that setup code.
   Strongly recommend that I add a second one on another device.
6. Enroll each agent host (README step 5b) and tell me which request to approve.
7. Give each agent access that matches my folder layout: the folders it may create secrets in and
   the folders it may use. Either walk me through Agents > Access in the console, or write a policy
   file (README step 5) and show it to me. I run `tailvault policy diff` and `apply` on my own
   device, because those commands need my console session. You do not run them.
8. Smoke test on one agent host: create a generated secret at a path in my layout, then confirm that
   `tailvault run` injects it (README step 6). Use `--wait` on `secret create`, and tell me to
   approve the new secret under Approvals in the console. Print only "set", never the value.
9. Install the skill on each agent host: `tailvault skill install --framework <claude-code|codex>`
   (add --global for all projects). Then create a second small skill, `tailvault-layout`, next to
   it (for AGENTS.md readers, a "Tailvault secret layout" section outside the tailvault:begin/end
   markers), so a reinstall never erases it. It should say:
   - when to use it: before creating, rotating or looking up a secret;
   - the folder pattern, with real example paths from my layout;
   - which folders this agent may create in and which it may only use;
   - the naming rule for the last segment (for example UPPER_SNAKE_CASE, matching the env var name);
   - that new secrets go in the right folder with --generate or --from-stdin, never by pasting a value.
10. Finish with a short report: what runs where, my folder layout, and what is still left for me.
```

### Manual setup

A real deployment has two tailnet nodes (the vault and `keyd`) plus an agent host.
[`docs/deploy.md`](docs/deploy.md) helps you pick a layout; [`deploy/RUNBOOK.md`](deploy/RUNBOOK.md) is the full
sidecar procedure. Hostnames and addresses below are
placeholders; substitute your own.

> **Status.** Tsnet mode, its MagicDNS certificate, the vault and keyd systemd units, passkey sign-in,
> one-request enrollment and `tailvault run` were run on a real tailnet with the 0.1 releases. Not
> covered: the Helm chart, and the server on Headscale (it does not run there,
> [`docs/headscale.md`](docs/headscale.md)). Backups and restores in tsnet mode need extra steps:
> [`docs/backup.md`](docs/backup.md). The sidecar mode in [`deploy/RUNBOOK.md`](deploy/RUNBOOK.md) is the
> better-trodden path. Please report anything that does not match.

**Prerequisites**

- A Tailscale account with MagicDNS and HTTPS certificates enabled, and permission to edit the
  access policy and create tags.
- Two Linux hosts on the tailnet, one for the vault and one for `keyd` (a different machine, so
  that compromising one yields only ciphertext or a sealed vault), plus an agent host.
- Three tag-scoped, preauthorized auth keys, one per node role: the vault (`tag:tailvault`), keyd
  (`tag:tailvault-keyd`) and each agent host (its agent tag, unless it is already a tagged node).
  Create them in the Tailscale admin console once the policy in step 2 is in place.
- Go (version in [`go.mod`](go.mod)) to build from source.

**1. Install** (on each host)

```sh
# A release archive (linux/amd64 shown; other platforms are in the release assets).
# Verify it first: docs/VERIFYING.md.
VERSION=0.4.0
curl -fsSLO "https://github.com/ffl-labs/tailvault/releases/download/v${VERSION}/tailvault_${VERSION}_linux_amd64.tar.gz"
tar -xzf "tailvault_${VERSION}_linux_amd64.tar.gz" tailvault
./tailvault version

# Or with Go:
go install github.com/ffl-labs/tailvault/cmd/tailvault@v0.4.0

# Or from a checkout:
git clone https://github.com/ffl-labs/tailvault && cd tailvault
CGO_ENABLED=0 go build -trimpath -o tailvault ./cmd/tailvault
./tailvault version
```

The container image is `ghcr.io/ffl-labs/tailvault:X.Y.Z` (tag without the `v`, for example
`ghcr.io/ffl-labs/tailvault:0.4.0`; see [`docs/deploy.md`](docs/deploy.md)). Verify it by digest as
described in [`docs/VERIFYING.md`](docs/VERIFYING.md). The steps below call the binary as `./tailvault` (or
`tailvault` once it is on your `PATH`).

**2. Tailnet policy.** Merge into your access policy (full file:
[`deploy/tailnet-policy.hujson`](deploy/tailnet-policy.hujson)). Tags do not support wildcards, so
add one tag and one `tagOwners` line per agent host.

```hujson
{
  "tagOwners": {
    "tag:tailvault":      ["autogroup:admin"],
    "tag:tailvault-keyd": ["autogroup:admin"],
    "tag:agent-example":  ["autogroup:admin"],
  },
  "grants": [
    // agent -> vault
    {"src": ["tag:agent-example"], "dst": ["tag:tailvault"], "ip": ["tcp:8443", "tcp:8080"],
     "app": {"tailvault.local/cap/agent": [{"profiles": ["example-profile"]}]}},
    // you -> operator console
    {"src": ["autogroup:member"], "dst": ["tag:tailvault"], "ip": ["tcp:8443"]},
    // vault -> keyd: the only path allowed to unwrap the master key
    {"src": ["tag:tailvault"], "dst": ["tag:tailvault-keyd"], "ip": ["tcp:8443"],
     "app": {"tailvault.local/cap/keyd": [{"unwrap": true}]}},
  ],
}
```

**3. Start keyd** (key host, joined as `tag:tailvault-keyd`). This uses the passphrase-file KEK
backend. With a TPM, drop `--kek-backend` and `--passphrase-file`
([`deploy/KEYD-INSTALL.md`](deploy/KEYD-INSTALL.md)). The passphrase is generated straight into the
file; copy the file to offline storage, because keyd cannot unseal without it.

```sh
umask 077
head -c 32 /dev/urandom | base64 > keyd-passphrase
./tailvault keyd init --kek-backend age --passphrase-file keyd-passphrase --data ./keyd-data
./tailvault keyd --kek-backend age --passphrase-file keyd-passphrase --data ./keyd-data \
  --listen <keyd-tailnet-ip>:8443
```

If you use tag names other than `tag:tailvault` and `tag:tailvault-keyd`, set `TAILVAULT_TAG_SERVER` and
`TAILVAULT_TAG_KEYD` in keyd's environment too, to the same values as on the vault
([`docs/configuration.md`](docs/configuration.md#tailnet-names)); otherwise keyd refuses the vault.
For more than a try-out, run keyd from the shipped systemd unit
([`deploy/systemd/`](deploy/systemd/README.md)). It starts after `tailscaled`; a unit without that
ordering can leave the vault sealed after a cold boot.

**4. Start the server** (vault host). The default tailnet mode is `tsnet`: the vault joins the tailnet
itself as its own node, so it needs a tag-scoped Tailscale auth key (a tagged, reusable-or-one-off key
for `tag:tailvault`; delete it from the environment once the node appears). For an existing host
`tailscaled` use `--tailnet-mode sidecar --ts-socket <path>` instead ([`docs/deploy.md`](docs/deploy.md#tsnet-or-sidecar)).
Run `--init` once: it creates the master key and prints the **recovery kit once**. Store it offline.
It also prints a one-time **setup code**, which the console asks for when you register your first passkey.

Read the auth key with a hidden prompt, so it never appears in a command or in shell history. Use
bash or zsh: `read -rs` is not available in Debian's `sh`.

```sh
umask 077
printf 'Auth key: '; read -rs TSKEY; echo; printf '%s\n' "$TSKEY" > ts-authkey; unset TSKEY
export TAILVAULT_KEYD_URL=http://<keyd-tailnet-ip>:8443 TAILVAULT_OPERATORS=you@example.com
export TAILVAULT_TS_AUTHKEY_FILE=$PWD/ts-authkey TAILVAULT_TS_TAGS=tag:tailvault
./tailvault server --data ./vault-data --init
./tailvault server --data ./vault-data --listen :8443
```

Keep `TAILVAULT_TS_TAGS` set on every later start, for the life of the node. Only the auth key is
first-join only. (On Headscale leave it empty and put the tag on the pre-auth key.)

> **Warning: the tsnet state is the vault's identity.** keyd binds the wrapped master key to the vault's
> tailnet node. Keep `<data>/tsnet` (here `./vault-data/tsnet`) and never delete the vault's device in the
> Tailscale admin console. If either is lost, the vault rejoins as a new node and keyd refuses to unseal
> it (sealed reason `keyd refused unwrap: invalid_request`). Keep the recovery kit safe for that case.
> Recovery and backups in tsnet mode: [`docs/backup.md`](docs/backup.md).

The first HTTPS request after the first start can hang or fail for about a minute while the MagicDNS
certificate is issued; retry. Then open `https://vault.example.ts.net:8443/ui/` from a tailnet device and
register a passkey with the setup code from `--init`. Setup needs one; a second on another device is strongly recommended. For a container deployment, systemd units or Helm, see [`docs/deploy.md`](docs/deploy.md)
(reference files in [`deploy/compose/`](deploy/compose/README.md), [`deploy/systemd/`](deploy/systemd/README.md),
[`deploy/helm/`](deploy/helm/README.md)).

**5. Let an agent write secrets.** In the console, open **Agents**, pick the agent and choose **Let this agent
write here** on its **Access** section (its own folder, or any folder you pick). The dialog previews the change in plain words and
asks for one passkey touch; to let the agent use secrets you already stored, use **Add access** on the
same section or **Who can use this** on a secret ([operator guide §4](docs/guide/operator.md#4-control-who-can-use-what)).
(An agent that is refused a secret can also ask you for it, or ask for a folder to write in; the request waits under **Approvals**.)

The same result as a document, for scripts and review (**Advanced** in the console, or the CLI
below; every policy write needs the `ETag` of the policy you read as `If-Match`, or `428
precondition_required`, which the console and `tailvault policy apply` handle for you). To use the CLI, run it on your own device, not on the vault
host: operator commands borrow your console session, so sign in to the console, save the
`__Host-tailvault_session` cookie value to a mode-0600 file, and do a step-up in the console less
than 5 minutes before `apply` ([operator guide](docs/guide/operator.md#appendix-a-policy-as-yaml-advanced)).

```yaml
# policy.yaml
version: 1
profiles:
  example-profile:
    tailnet: { tags: ["tag:agent-example"] }
    enrollment: approve
    secrets:
      create: { paths: ["agents/example-profile/**"], activate: auto }
      use:    { paths: ["agents/example-profile/**"] }
      kinds:  [api_key, password, generic]
```

```sh
export TAILVAULT_URL=https://vault.example.ts.net:8443
tailvault policy diff -f policy.yaml --cookie-file ~/.tailvault-cookie
tailvault policy apply -f policy.yaml --cookie-file ~/.tailvault-cookie
```

**5b. One-step enrollment (recommended; replaces the profile and tag per agent of step 5).** Once per
tailnet, merge the output of `tailvault policy generate --enrollment` into your tailnet policy (see the
[operator guide](docs/guide/operator.md#2-onboard-an-agent-host)). If an agent host's tag is not
`tag:tailvault-agent`, set `TAILVAULT_ENROLL_TAG` on the vault to that tag
([`docs/configuration.md`](docs/configuration.md)). Then, per agent, tell it the vault URL
and approve one request in the console with one passkey touch. The agent's side is one command
([instructions for the agent](docs/guide/agent-enrollment.md)):

```sh
tailvault enroll https://vault.example.ts.net:8443 --template builder-namespace-only --name example-profile --reason "quickstart"
```

**6. Store and use a secret** (agent host). The `secret` commands never print a value. You store
one, then hand it to a child process. This is the `run --secret` exception from
[How secrets are handled](#how-secrets-are-handled); prefer a brokered call where the API is HTTP. With the template from
step 5b the new secret waits under **Approvals**: approve it in the console and the `--wait` command
finishes.

```sh
# LEGACY enrollment (needs step 5's tag, tailnet grant and profile):
# tailvault enroll --profile example-profile --url https://vault.example.ts.net:8443
# an operator approves the key in the console, then:
tailvault whoami --json

tailvault secret create agents/example-profile/db-password --generate --reason "quickstart" --wait
tailvault secret ls agents/example-profile --json

# the value is in the child's environment only; this prints "set" and nothing else
tailvault run --secret agents/example-profile/db-password=DB_PASSWORD -- \
  sh -c 'test -n "$DB_PASSWORD" && echo set'
```

Next: broker an upstream API with `tailvault curl` (the default path; see the
[agent guide](docs/guide/agent-quickstart.md) and [operator guide §3](docs/guide/operator.md#3-add-a-service-from-a-preset-and-bind-a-secret)),
import existing secrets, and set up backups. Backup targets, the in-server schedule
(`TAILVAULT_BACKUP_TARGET`) and the `rewrap-keyd` command after a restore onto a new node are in
[`docs/backup.md`](docs/backup.md); the rest is in the [operator guide](docs/guide/operator.md).

## Documentation by role

| If you are… | Read |
|---|---|
| the human operator running the vault day to day | [`docs/guide/operator.md`](docs/guide/operator.md) |
| writing or running an agent that uses the vault | [`docs/guide/agent-quickstart.md`](docs/guide/agent-quickstart.md) |
| an agent enrolling itself with one command (the instructions to give it, and what each error means) | [`docs/guide/agent-enrollment.md`](docs/guide/agent-enrollment.md) |
| moving secrets out of Infisical | [`docs/guide/migrate-from-infisical.md`](docs/guide/migrate-from-infisical.md) |
| importing `.env`/JSON/YAML/compose/k8s/tfvars files, finding forgotten secrets | [`docs/guide/import-files.md`](docs/guide/import-files.md) |
| importing from vault tools, shared options and flags | [`docs/guide/import-from-vaults.md`](docs/guide/import-from-vaults.md) |
| upgrading, downgrade refusal, cutting a release (schema fixtures) | [`docs/upgrading.md`](docs/upgrading.md), [`docs/RELEASING.md`](docs/RELEASING.md) |
| moving secrets out of Vaultwarden/Bitwarden, 1Password, Vault/OpenBao or KeePass | [`vaultwarden`](docs/guide/migrate-from-vaultwarden.md), [`1password`](docs/guide/migrate-from-1password.md), [`vault`](docs/guide/migrate-from-vault.md), [`keepass`](docs/guide/migrate-from-keepass.md) |
| cleaning an agent host of plaintext credentials (`import scan --import --rewrite`) | [`docs/guide/import-files.md`](docs/guide/import-files.md#walkthrough-clean-an-agent-host) |
| letting agents create and rotate secrets | [`operator.md` §12](docs/guide/operator.md#12-let-agents-create-and-rotate-secrets), [`agent-quickstart.md`](docs/guide/agent-quickstart.md#writing-secrets-create-rotate-and-run---secret) |
| deploying it (picking a layout; compose, systemd, Helm; tailnet policy; first boot; backups) | [`docs/deploy.md`](docs/deploy.md), runbook: [`deploy/RUNBOOK.md`](deploy/RUNBOOK.md) |
| installing keyd on the second node | [`deploy/KEYD-INSTALL.md`](deploy/KEYD-INSTALL.md) |
| choosing how keyd protects its key (TPM vs software), or trying Tailvault on one machine (`keyd --eval`, not for production) | [`docs/keyd.md`](docs/keyd.md) |
| curious about the design and trust model | [`docs/SPEC.md`](docs/SPEC.md), plus the addenda: [agent writes](docs/SPEC-addendum-agent-writes.md), [on-demand use](docs/SPEC-addendum-on-demand-use.md), [security hardening](docs/SPEC-addendum-security-hardening.md) |
| building on Tailvault: what is stable, what is experimental | [`docs/stability.md`](docs/stability.md) |
| verify a release (checksums, cosign signatures, SLSA provenance, SBOMs) | [`docs/VERIFYING.md`](docs/VERIFYING.md) |
| reviewing the security posture and known findings | [`docs/security-review-2026.md`](docs/security-review-2026.md) |
| locked out (lost every passkey) | [`operator.md`](docs/guide/operator.md#lost-every-passkey-recovery) |

A running vault also serves `GET /llms.txt` (an operating manual for agents), `GET /openapi.json`
(OpenAPI 3.1, source in [`api/openapi.yaml`](api/openapi.yaml)) and the operator console at `/ui/`.

## Building

```sh
make ci          # fmt, license headers, leak check, build, vet, staticcheck, govulncheck, tests, p95 check, OpenAPI lint
make ui          # rebuild the embedded UI (internal/ui/dist is committed)
make ui-test     # UI typecheck, vitest, Playwright e2e and the passkey journey (needs Chromium)
```

Go version as in `go.mod`, no CGO. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`AGENTS.md`](AGENTS.md) for conventions and the repo layout.

## Project documents

- [`docs/SPEC.md`](docs/SPEC.md): design, trust model and threat model
- [`CONTRIBUTING.md`](CONTRIBUTING.md): how to contribute
- [`SECURITY.md`](SECURITY.md): how to report a vulnerability (privately, never in a public issue)
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md): community standards
- [`CHANGELOG.md`](CHANGELOG.md): release notes

## License

Apache License 2.0 (`Apache-2.0`); see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

## Disclaimer

Tailvault is an independent open-source project. It is not affiliated with, endorsed by, or
sponsored by Tailscale Inc. "Tailscale" is a registered trademark of Tailscale Inc., and is used
here only to describe compatibility.

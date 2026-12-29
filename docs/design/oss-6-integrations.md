# OSS-6: generic agent and CI integrations

Status: implemented. This document records what was built; where the build deviates from a
recommendation it says so (DECIDE 3, 4, 9, 12, 13). Open choices stay marked `DECIDE:` for history,
with the outcome noted in [Decision list](#decision-list).

Outcome summary: templates live in `integrations/` (index: `integrations/README.md`); the written
guides live in `docs/integrations/` (not `docs/guide/`); `tailvault skill install --framework` covers
`claude-code`, `codex`, `mcp-generic`, `github-actions` and `systemd`, the last three print-only;
`deploy/hermes-integration` was deleted (DECIDE 1a).

Hard rule for everything this work produces: no real hostnames, IPs, tailnet names, secret names or
secret values. Placeholders only (see [Placeholder convention](#5-placeholder-convention)).

## 1. Inventory of `deploy/hermes-integration`

The directory is the MIG-2 to MIG-5 cutover kit for one homelab Hermes gateway. It contains no secret
value (the mapping files hold names and paths only), but it does carry real identifiers: UUIDs of a
secrets-manager project, real secret folder names, a real home directory and a real machine layout.

Classes:

- **G** generic: reusable as is, or after wording changes only.
- **H** homelab-specific: the idea is reusable, the content must be parameterized or rewritten.
- **S** secret/host-bearing: contains identifiers of one real environment. Must never go public in its
  current form. Delete, or replace with a synthetic fixture.

| Artifact | What it is | Class | Disposition |
|---|---|---|---|
| `README.md` (44 KB) | MIG-2/4/5 runbook: policy, cutover, rollback, failure modes, residual risks, the lessons | H | Mine for the four generic lessons (section 8). Rewrite as `docs/integrations/hermes-example.md`. The runbook text is not published. |
| `zz-tailvault.conf` | systemd user drop-in: gateway under `tailvault run --secrets-from` | H | Becomes `integrations/systemd/` template. Hard-codes `%h/.local/bin/tv`, a Hermes install path, proxy vars for a userspace tailscaled. |
| `zz-tailvault-dashboard.conf` | system drop-in: dashboard under `tailvault run` with a one-name map | S | Sets a literal HOME and absolute home-directory paths. Lesson kept (section 8, lesson 3), file not published. |
| `hermes.map` | `ENV_NAME=path` map for the gateway (3 names) | S | Real project and secret names. Replaced by `integrations/systemd/example.map` with placeholders. |
| `hermes-dashboard.map` | one-name map | S | Same. |
| `projects.map` | Infisical project UUID to Tailvault project name | S | Real UUIDs and real project names. Delete. |
| `hermes-worker-secrets` | `secrets.command` helper for worker profiles; prints dotenv via `tv run` | H | Pattern is generic (section 8, lesson 2). Becomes the `secrets.command` pattern in `docs/integrations/running-agents.md` section 2 and `hermes-example.md` section 3 (no separate template file). Script hard-codes `~/.local/bin/tv` and a secret path. |
| `hermes-policy.yaml` | generated operator_paths narrowing policy (about 130 real paths) | S | Real secret paths. Delete. A 6-line example policy goes in the guide. |
| `gen-mapping.py` | builds a map from an Infisical source list and inventory | H | Infisical-migration specific. Overlaps `tailvault import`. Moved to the private ops repo (DECIDE 2). |
| `gen-adhoc-policy.py` | policy snippet for ad-hoc folders | H | Same as above. |
| `gen-services.py` | policy snippet presets for brokered services | H | Presets reference real secret paths. Keep the idea (broker presets) for a separate task, not in integrations. |
| `check-hermes-strip.py` | checks Hermes strips mapped names from tool subprocesses | H | Hermes-internal (reads a Hermes source file). Hermes-only; keep under the Hermes example if at all. |
| `check-gateway-env.sh` | after restart, compares names in the unit's process env to the map; names only | G (mostly) | Generic once `HERMES_UNIT` is renamed `UNIT`. Implements lesson 4. Candidate for `integrations/systemd/check-unit-env.sh`. |
| `mig5-cutover.sh` | cutover with backup, restart and automatic rollback | H | One-off migration; paths are Hermes-specific. Delete or archive. |
| `VAULT-section.md` | text for the operator's `~/VAULT.md` | S | Real service names, a real person's initials, Infisical history. Delete; the generic part is the skill text. |
| `vault-skill/SKILL.md` | Hermes skill "vault" | S | Author, real service list, real approver. Replaced by generated skill (section 4). |
| `*_test.go` (cutover, services, minimal, integration, adhoc) | tests of the above | H | Follow whatever they test. They read the real files, so they move or go with them. |
| `testdata/names.txt`, `minimal-names.txt`, `hermes-stripped.txt`, `sources`, `consumers.json` | real name lists, real source folder list | S | `sources` carries project UUIDs and real folders; `names.txt` is the real environment list. Delete or replace with synthetic fixtures. |
| `testdata/hermes-gateway.service` | copy of a real unit file | S | Real home paths and PATH. Replace with a synthetic unit. |

References from outside the directory (must be updated by whichever task moves or deletes it):
`e2e/suite/hermes_gateway_test.go`, `e2e/suite/hermes_minimal_test.go`, `docs/guide/operator.md`,
`docs/guide/agent-quickstart.md`, `docs/SPEC-addendum-agent-writes.md`,
`docs/SPEC-addendum-on-demand-use.md`.

Summary: of 28 files, 1 is generic (`check-gateway-env.sh`), 4 carry reusable patterns
(drop-in, worker helper, README lessons, strip check), and the rest are either one-off migration tooling or
carry real identifiers.

Note on `tv`: the homelab files call a wrapper named `tv`. It is not part of this repo. All public
templates call `tailvault` (the binary built from `cmd/tailvault`).

DECIDE 1: what happens to `deploy/hermes-integration`.
- (a) Delete it from the public tree; keep it in the private homelab repo. History is not rewritten
  here, that is the leak-gate task's job.
- (b) Move to `examples/hermes/` after sanitizing.
- (c) Move to `docs/archive/`.
Recommendation: (a) for the S-class files, with the generic patterns re-authored under `integrations/`
and `docs/integrations/hermes-example.md`. Sanitizing a 44 KB homelab runbook costs more than it is worth, and any
miss is a leak.

DECIDE 2: the Python generators (`gen-mapping.py`, `gen-adhoc-policy.py`, `gen-services.py`).
- (a) Delete with the directory.
- (b) Keep `gen-mapping.py` as `scripts/` tooling for Infisical migrations.
- (c) Replace with a `tailvault policy` or `tailvault import` feature later.
Recommendation: (a). `tailvault import` is the supported route; scripts tied to a private source list
are not a public contract.

## 2. What `tailvault skill install` emits today

Source: `internal/cli/skill.go`, registered in `cmd/tailvault/main.go` (command `skill`, subcommand
`install`). Documented in `docs/guide/agent-quickstart.md` ("Teach Claude Code with `skill install`").

Flags: `--target skill|claude-md|both` (default `skill`), `--global` (user scope), `--dir PROJECT`
(`--global` and `--dir` are mutually exclusive), plus the global `--json`.

| Invocation | Path written |
|---|---|
| `skill install` | `./.claude/skills/tailvault/SKILL.md` |
| `skill install --dir D` | `D/.claude/skills/tailvault/SKILL.md` |
| `skill install --global` | `~/.claude/skills/tailvault/SKILL.md` |
| `--target claude-md` | `./CLAUDE.md` (or `D/CLAUDE.md`, or `~/.claude/CLAUDE.md` with `--global`) |
| `--target both` | both of the above |

Content: one Go constant, `snippetBody`, the operating manual (about 9 numbered rules: `whoami`, `curl`
through the broker, `run --secret` / `--secrets-from`, exit-code table, approvals and `--wait`, the MCP
bridge, writing secrets with `--generate`, operator-only actions, never print a secret).

- `SKILL.md` = YAML front matter (`name: tailvault`, `description: ...`) + `# Tailvault` + `snippetBody`.
- CLAUDE.md = `<!-- tailvault:begin -->` + `snippetBody` + `<!-- tailvault:end -->`, upserted in place.
  Idempotent; an unbalanced marker fails with a local error; the rest of the file is untouched.
- `--json` prints `{"written": [paths]}`.

Properties to preserve: no secret and no host in the text (it is fully static, it does not even interpolate
the vault URL); idempotent re-run; never edits outside its markers; files written 0644/0755.

Gaps for generic use:

1. Claude Code only. No Codex (`AGENTS.md`), no generic MCP config, no CI.
2. It does not write MCP config. Rule 6 only tells the agent to run `claude mcp add tailvault -- tailvault mcp`.
3. The text lives in a Go string constant, so it cannot be reviewed or reused as a file, and `integrations/`
   would duplicate it.
4. It assumes the machine is already enrolled. It does not say how (that is the operator's step).
5. The example paths in the text (`github`, `acme`, `pg-analytics`, `agents/me/...`) are illustrative, which is fine,
   but should be labelled as placeholders.

## 3. `tailvault run --secrets-from`: the real flags

Source: `RunRun` in `internal/cli/lease.go`, parser in `internal/cli/secretsfrom.go`. Templates must use
exactly these.

```
tailvault run [--lease NAME]... [--secret PATH[=ENV_NAME]]... [--secrets-from FILE]
              [--reason TEXT] [--retry-for DURATION] [--keep] [--wait] [--wait-timeout D]
              [--url URL] -- COMMAND [ARGS...]
```

- `--secret PATH[=ENV_NAME]`: repeatable; `ENV_NAME` defaults to the last path segment; needs a
  `secrets.use` rule in policy.
- `--secrets-from FILE`: mapping file, one `ENV_NAME=path` per line. `#` comments and blank lines allowed.
  - Names and paths only. Max 1 MiB; lines max 4096 bytes; must be a regular file (`-` is rejected: stdin belongs to the child).
  - `ENV_NAME` is validated and some names are refused (`checkEnvName`); duplicates are rejected; path
    segments are `[A-Za-z0-9._-]`, no `.` or `..`; an empty mapping is refused.
  - Errors name the file and line only, never the line (so pointing it at a `KEY=VALUE` env file does not leak values).
  - Fails closed with exit 2 before the vault is contacted.
  - Note the direction: the map file is `ENV_NAME=path`, while `--secret` is `PATH=ENV_NAME`.
- `--retry-for D`: while the vault is sealed, rate limiting or unreachable, retry with backoff (2s doubling
  to 30s) up to D. Any other failure (denied, not found) fails at once. The child never starts without every secret. Default 0 (fail at once).
- All secrets in one invocation are one audited call; if any fails, nothing runs.
- With only secrets and no leases, `tailvault run` replaces itself with the child (exec), so a service's
  MainPID is the child (see lesson 4). With leases it stays as a wrapper, because it must revoke on exit.
- Config precedence for the vault: `--url`, `$TAILVAULT_URL`, enrolled config (`$TAILVAULT_CONFIG`, keystore `$TAILVAULT_KEYSTORE`).

Systemd template, using only real flags (placeholders per section 5):

```ini
# /etc/systemd/system/<SERVICE_NAME>.service.d/tailvault.conf   (or ~/.config/systemd/user/...)
[Service]
ExecStart=
ExecStart=/path/to/tailvault run --secrets-from /path/to/<SERVICE_NAME>.map \
  --reason "<SERVICE_NAME> start" --retry-for 10m -- /path/to/<SERVICE_BINARY> <ARGS>
```

CI template (see DECIDE 13 for authentication):

```yaml
- run: tailvault run --secret <SECRET_PATH>=<ENV_NAME> --reason "ci ${{ github.workflow }} ${{ github.run_id }}" --retry-for 2m -- ./deploy.sh
```

## 4. Proposed `integrations/` layout

```
integrations/
  README.md                  index, placeholder table, "which one do I want", links to docs
  _shared/
    agent-instructions.md    the single source of truth: operating manual body (what snippetBody is today)
    mcp-server.json          canonical MCP server entry ({"command":"tailvault","args":["mcp"]})
  claude-code/
    CLAUDE.md.snippet        marker-wrapped agent-instructions
    SKILL.md                 not a file: the CLI builds it from agent-instructions.md plus front matter
    mcp.json                 .mcp.json for project scope
    README.md
  codex/
    AGENTS.md.snippet        marker-wrapped agent-instructions (Codex and other AGENTS.md readers)
    config.toml.snippet      [mcp_servers.tailvault] block for ~/.codex/config.toml
    README.md
  mcp-generic/
    mcp.json                 stdio bridge entry for any MCP client
    README.md                how the bridge signs, why stock clients cannot talk to /mcp directly,
                             tool list, and the "prefer generate, never send a value through MCP" warning
  github-actions/
    secrets-via-tailvault.yml   example workflow (run step with `tailvault run`)
    README.md                   runner reachability, auth, least-privilege policy
  systemd/
    service-dropin.conf         the drop-in from section 3
    example.map                 ENV_NAME=path placeholders
    secrets-command.sh          not built: the helper is documented in docs/integrations (lesson 2)
    check-unit-env.sh           from check-gateway-env.sh, names only (lesson 4)
    README.md
```

Rules for every file in `integrations/`: it is static text, parseable as its format, contains only
placeholders, and has a header comment saying what to replace. A Go test (section 7) enforces this.

Details by directory:

- **claude-code**: `CLAUDE.md.snippet` is what `skill install --target claude-md` writes today.
  `mcp.json` is `.mcp.json` with a `tailvault` server entry; the one-liner alternative
  `claude mcp add tailvault -- tailvault mcp` is in the README.
- **codex**: Codex reads `AGENTS.md` (project) and `~/.codex/AGENTS.md` (user) and configures MCP in
  `~/.codex/config.toml` under `[mcp_servers.<name>]`. Same instruction body, different wrapper and file.
  The exact current file names and TOML keys must be verified against the Codex docs by the build task, not assumed.
  Covers "OpenAI agents" in the sense of Codex CLI and any `AGENTS.md`-reading agent; the OpenAI Agents
  SDK is covered by `mcp-generic` (it launches stdio MCP servers).
- **mcp-generic**: stdio bridge only. Stock clients cannot produce `Tailvault-Signature`, so they must go through `tailvault mcp`.
  Documents the tool list (`whoami`, `list_services`, `describe_service`, `http_request`, `request_approval`,
  `check_approval`, `create_lease`, `revoke_lease`, `create_secret`, `rotate_secret`, `list_my_secrets`).
- **github-actions**: GitHub-hosted runners are not on the tailnet; the example must say how the runner reaches the vault (DECIDE 13).
- **systemd**: user and system unit variants; `--retry-for` rationale; `RestartSec` guidance; MainPID.

DECIDE 3: top-level name and location.
- (a) `integrations/` at repo root.
- (b) `deploy/integrations/`.
- (c) `docs/integrations/`.
Recommendation: (a). It is what the task and the README will link to, it is copy-paste material rather than deployment config, and it is distinct from `deploy/` (compose, units for Tailvault itself).

DECIDE 4: do per-integration READMEs duplicate guide text?
- (a) Short README per directory (what, install, verify) and the long form in `docs/integrations/README.md` and `docs/integrations/running-agents.md`.
- (b) Only a root `integrations/README.md`.
Recommendation: (a).

## 5. Placeholder convention

One convention for every file, doc and test:

| Placeholder | Meaning | Example value (documentation only) |
|---|---|---|
| `<TAILVAULT_HOST>` | vault hostname on the tailnet | `vault.example.ts.net` in prose only |
| `<TAILVAULT_URL>` | full base URL; also the `$TAILVAULT_URL` env var | `https://vault.example.ts.net` |
| `<SECRET_PATH>` | a secret path `project/env/folder/NAME` | `example-project/prod/app/EXAMPLE_TOKEN` |
| `<SECRET_NAME>` | last path segment | `EXAMPLE_TOKEN` |
| `<ENV_NAME>` | env var the child sees | `EXAMPLE_TOKEN` |
| `<SERVICE_NAME>` | systemd unit or brokered service | `myapp` |
| `<SERVICE_BINARY>` | executable path | `/path/to/myapp` |
| `<LEASE_NAME>` | lease | `pg-example` |
| `/path/to/...` | filesystem paths | `/path/to/tailvault` |

Rules:

1. Angle-bracket, upper-snake-case tokens for values the reader must supply. Paths start `/path/to/`.
2. Where a value is runtime-variable and the file format supports it, prefer an environment variable
   (`$TAILVAULT_URL`, GitHub `vars.TAILVAULT_URL`, systemd `%h`) over a placeholder, so the file works unedited.
3. Only reserved example names appear: `example.com`, `*.example.ts.net`, `100.64.0.1` (documentation use only), `example-secret`, `EXAMPLE_TOKEN`. No real-looking names.
4. Templates are valid in their own format with placeholders in place wherever practical (strings, not bare tokens),
   so linters pass on them.
5. A leak/placeholder test fails the build on any `integrations/` file that has a non-reserved host,
   an IP outside documentation ranges and CGNAT examples already allowed by the leak gate, or a `/home/<name>` path.

DECIDE 5: placeholder syntax.
- (a) `<UPPER_SNAKE>` angle brackets.
- (b) `{{UPPER_SNAKE}}` mustache.
- (c) `${UPPER_SNAKE}` shell style.
Recommendation: (a). It reads unambiguously in docs, does not collide with GitHub Actions `${{ }}`, systemd `%h`/`$VAR`, or shell `${}`, and will not be mistaken for something that expands by itself.

## 6. How `skill install` becomes per-framework

Goals: one source of truth for the instruction text, usable both by the CLI and by people who only copy files from `integrations/`; no behaviour change for existing `skill install` users.

### 6.1 Source of truth

- The canonical text moves from the Go constant to `integrations/_shared/agent-instructions.md`.
- The wrapped, framework-specific files in `integrations/<fw>/` are generated from it, committed, and checked for drift (like `internal/ui/dist`: `make integrations` regenerates, CI fails on diff).
- The CLI embeds the `integrations/` tree with `go:embed`. Because `go:embed` cannot reach outside a package directory, either an `integrations/embed.go` package (`package integrations`) exports the `embed.FS` and the CLI imports it, or the build copies files into `internal/cli/`. The first is simpler and has no generated duplicates inside `internal`.
- Static text only. The CLI substitutes nothing today and should keep substituting nothing (so the output is identical on every machine and trivially reviewable), except possibly the vault URL (DECIDE 10).

DECIDE 6: template engine.
- (a) None: files are static, wrapper (front matter or markers) is applied in Go with string concatenation, as today.
- (b) `text/template` with `<TAILVAULT_URL>` style data.
- (c) A third-party engine.
Recommendation: (a). No dependency, no injection surface, output is a pure function of the embedded files. If a value ever needs substituting, add a plain `strings.ReplaceAll` on the documented placeholder tokens.

### 6.2 CLI shape

Keep `tailvault skill install` and its flags working unchanged (default stays Claude Code `skill`). Add framework selection:

```
tailvault skill install [--framework claude-code|codex|mcp-generic|all] [--target skill|claude-md|both] \
                        [--global | --dir PROJECT] [--print]
```

| `--framework` | `--target` meaning | Writes |
|---|---|---|
| `claude-code` (default) | as today: `skill`, `claude-md`, `both` | `.claude/skills/tailvault/SKILL.md`, `CLAUDE.md`; `--mcp` adds `.mcp.json` entry |
| `codex` | `agents-md` (default), `config` | `AGENTS.md` (marker upsert), `~/.codex/config.toml` snippet (global only) |
| `mcp-generic` | not applicable | prints the MCP config to stdout, writes nothing |

`github-actions` and `systemd` are not agent frameworks, and DECIDE 9 recommended keeping them out of
`skill install`. As built they are **print-only** frameworks (`--framework github-actions|systemd`
prints the documented template to stdout and writes nothing; `--target`, `--global` and `--dir` are
usage errors for them). The printed files are the ones in `integrations/`, embedded; there is no second copy.

- `--print` writes the would-be content to stdout and touches no file, so frameworks the CLI does not know are still servable.
- Config-file edits (`config.toml`, `.mcp.json`) are the risky part: structured merge needs a TOML parser and JSON rewriting, and a bad merge breaks the user's client. Initial version: print the block and the exact command, never rewrite those files; only the marker-based Markdown files are upserted (that code already exists).
- `--json` output stays `{"written": [...]}`; adding `"framework"` is backward compatible.

DECIDE 7: how the framework is chosen.
- (a) Explicit `--framework NAME`, default `claude-code`.
- (b) Auto-detect from the directory (`.claude/`, `AGENTS.md`, `~/.codex/`) when the flag is omitted.
- (c) Explicit flag, and `--framework auto` as an opt-in that detects.
Recommendation: (c). Explicit is predictable and keeps current behaviour; auto-detect is opt-in and prints what it chose and what it wrote. Silent detection that writes into a project is the wrong default for a tool that edits instruction files.

DECIDE 8: flag naming.
- (a) `--framework <name>` (names: `claude-code`, `codex`, `mcp-generic`).
- (b) `--agent <name>`.
- (c) Extend `--target` with new values (`codex-agents-md`, ...).
Recommendation: (a). `--target` already means "which file" and would become a cross product. `--framework` matches the task wording and the `integrations/<framework>/` directory names, which makes docs and CLI line up.

DECIDE 9: should the CLI also print non-agent templates?
- (a) No: only agent frameworks in `skill install`; CI and systemd are file copies.
- (b) Add `tailvault integration print github-actions|systemd`.
- (c) Add `--framework github-actions|systemd` to `skill install`.
Recommendation: (a) now, because those templates need editing anyway, and `skill install` is the wrong name for them.
**Built: (c), print-only.** Deviation from the recommendation: `skill install --framework github-actions|systemd` prints the template, so the CLI is the one place a user can get the text matching their installed version. Nothing is written to disk.

DECIDE 10: should the instruction text inline the vault URL?
- (a) No. Static text; the machine already has its enrolled config or `$TAILVAULT_URL`.
- (b) Yes, substituted at install time from the enrolled config.
Recommendation: (a). It keeps the text free of any host (the hard rule), identical everywhere, and testable by the existing leak checks.

## 7. Tests and gates for the build tasks

- `integrations/` files carry no non-placeholder host, IP, tailnet name, home path or secret-looking token (extend the leak-gate generic check to the tree; add a canary-style test).
- Every file parses in its format (JSON, TOML, YAML, systemd unit via `systemd-analyze verify` when available, shell via `sh -n`). Skip with a message if the verifier is missing; never fake a pass.
- Drift test: embedded/generated files equal `_shared` plus wrapper.
- Golden tests for `skill install` for each framework; the existing claude-code output must be byte-identical to today unless a diff is intentional (the current `docs_*_test.go` and `cli_cmds_test.go` stay green).
- A test that every flag used in a template exists in `tailvault run --help` (keeps the templates on real flags as the CLI changes).
- `make ci` stays green; `internal/cli` docs-drift tests updated for the new flag.

## 8. Generic lessons to document

These are the transferable results of MIG-2 to MIG-5, stated without Hermes specifics. Each gets a short
section in `docs/integrations/README.md` and `docs/integrations/running-agents.md` (DECIDE 11) and is referenced from the relevant `integrations/` README.

1. **Minimal startup secrets.** Give a long-running process only what it needs to boot (typically a model credential and a chat token), not every secret it might ever use. Everything else is fetched on demand through the broker or `tailvault run` for one command, audited. Why: a process environment is readable by same-user processes (`/proc/<pid>/environ`), inherited by every child and crash dump, and secrets that were never loaded cannot leak from it. Narrow the policy (`secrets.use.operator_paths`) to the exact paths and one-level folder wildcards, never `**`. Apply the new map first, narrow policy after it works, because the old map needs the old grants.
2. **Multiplexed workers need their own secret source.** If one supervisor process runs workers on behalf of other profiles or tenants, a worker does not inherit the supervisor's environment. Each profile needs its own secret source (a `secrets.command`-style helper that calls `tailvault run --secret <SECRET_PATH>=<ENV_NAME> --reason ... -- sh -c 'printf ...'` and prints dotenv to a pipe, so nothing touches disk). Give the reason a per-profile string so the audit log says who asked. Never run such a helper by hand in a terminal: it prints the value.
3. **The model credential is needed wherever agents run in-process.** A UI or dashboard process that serves a chat or websocket and runs an agent in-process needs the model credential, even though it is "just a dashboard". Wrap it with `tailvault run` and a one-name map; an empty map fails at first chat, not at start. Keep the map a subset of the main service's map, and have the host framework strip the name from tool subprocesses.
4. **Verify the systemd `MainPID`, not its descendants.** With secrets only (no leases), `tailvault run` execs the child, so MainPID is the service. Check the process you started: MainPID's environment has the mapped names. Descendants (tool subprocesses) have had names stripped, so the deepest process is the wrong one to judge; with leases `run` stays as a wrapper and MainPID is the wrapper. Compare names only, never print values (`integrations/systemd/check-unit-env.sh`). This is also why a unit using `ExecStop`, `ExecReload` or `$MAINPID` keeps working after the switch.
5. (Supporting, cheap to include) **Fail closed and retry before start.** Use `--retry-for` so a sealed or unreachable vault delays the service instead of starting it with a partial environment. Do not stretch `RestartSec`: systemd's `RestartSteps` counter does not reset after a healthy run, so self-restarts (updates, watchdogs) would climb to minutes.
6. (Supporting) **Strip proxy variables for the child.** If the `tailvault` call needs a proxy (a userspace tailscaled), `env -u HTTPS_PROXY -u HTTP_PROXY ...` before the real command so the child does not inherit it.
7. (Supporting) **Names and paths only in maps.** A mapping file must never hold values; the parser refuses to echo a line for that reason.

DECIDE 11: lesson 5 to 7 inclusion.
- (a) Document only the four requested lessons.
- (b) Document all seven, with 5 to 7 as short notes.
Recommendation: (b). They come from the same incident history, are two sentences each, and lesson 5 prevents a real boot-loop trap.

## 9. Where the Hermes example lives

Hermes is one framework among others, and its details (config keys, strip list, gateway layout) change independently of Tailvault.

- **Guide**: `docs/integrations/hermes-example.md`, written from the generic lessons plus the Hermes-specific wiring (secrets command in the profile config, the unit drop-in, the dashboard map). Uses placeholders only. Linked from `docs/integrations/README.md` and `docs/integrations/running-agents.md` under "Worked example: a multi-profile agent gateway".
- **Not** under `integrations/` as a first-class directory: it is not a framework Tailvault ships text for. The systemd template and the `secrets.command` pattern in `integrations/systemd/` and `docs/integrations/` are what the Hermes guide links to.
- **Not** under `deploy/`.
- The Hermes skill text is not shipped; the generic `skill install` output replaces it.

DECIDE 12: Hermes example location.
- (a) `docs/integrations/hermes-example.md`, with no extra files.
- (b) `examples/hermes/` containing sanitized templates plus a README.
- (c) Keep it out of the public repo.
Recommendation: (a). One document, placeholders only, links to `integrations/systemd/`; there is nothing left to leak and nothing to keep in sync.

## 10. CI authentication (GitHub Actions)

The runner must (1) reach the vault and (2) hold an enrolled identity that can sign requests. `tailvault run` and `curl` need an enrolled agent key (keystore) and a vault the runner can reach.

**An agent key is bound to the node that enrolled it** (`internal/authn/agent.go`: `not_granted`, "key is enrolled on a different node"; `TestTokenReplayFromOtherNodeFails`). An ephemeral runner is a new node every run, so a key enrolled elsewhere and stored in a GitHub secret can never work. The supported path is SPEC section 4 item 4 (ephemeral or CI agents, `TestAutoEnrollWithKeyTTL`): the runner enrols itself inside the job.

As built:

- **Tailnet reach and node identity**: `tailscale/github-action` joins the runner as an ephemeral node tagged `tag:agent-ci`, authenticated by an OAuth client or by OIDC workload identity federation. Pin the action by SHA like the repo's own workflows.
- **Tailnet policy**: a grant from `tag:agent-ci` to the vault with `tailvault.local/cap/agent` for exactly the CI profile.
- **Vault policy**: the profile has `enrollment: auto`, a `tailnet.tags` pin (`tag:agent-ci`; without a pin auto-enrolment stays pending) and a `key_ttl`.
- **In the job**: `tailvault enroll --profile <CI_PROFILE> --url <TAILVAULT_URL>`, then `tailvault run --secrets-from`. No Tailvault key, token or config goes into GitHub secrets.
- **Not supported**: a Tailvault identity from a GitHub OIDC token. The server has no OIDC verification path and does not need one for CI, since node identity comes from the tailnet.

DECIDE 13: CI auth method.
- (a) Token: enrolled agent key as a GitHub secret. Rejected: keys are node-bound, so it cannot work on an ephemeral runner.
- (b) OIDC identity: a new Tailvault feature to accept GitHub OIDC. Not needed.
- (c) In-job auto-enrolment through the tailnet (above).
Outcome: (c). This replaces the earlier recommendation (token first, OIDC "planned"), which rested on the wrong premise that a key could be copied to the runner.

DECIDE 14: should the CI template depend on the tailnet at all?
- (a) Yes: runner joins the tailnet (the product is Tailscale-native).
- (b) Also document reaching a vault through a tailscale funnel or an authenticated reverse proxy.
Recommendation: (a) only. (b) widens the exposed surface of a secrets service and contradicts the threat model; add it only if the threat model is updated.

## 11. Build task breakdown

Built as in the layout above, with the written guides in `docs/integrations/` (`README.md`, `running-agents.md`, `hermes-example.md`) instead of `docs/guide/`.

The work was split into these parts and reconciled into one tree:

1. `integrations/` tree, `_shared` text, placeholders, leak/format tests (DECIDE 3 to 5).
2. `skill install --framework` plus embed and drift check (DECIDE 6 to 10).
3. `github-actions` template and guide, CI auth (DECIDE 13, 14).
4. `systemd` templates and `check-unit-env.sh` (generic lessons).
5. Docs: `docs/integrations/` (`README.md`, `running-agents.md`, `hermes-example.md`); remove `deploy/hermes-integration` and fix the references listed in section 1 (DECIDE 1, 2, 11, 12).

## Decision list

| # | Topic | Options | Recommendation |
|---|---|---|---|
| 1 | `deploy/hermes-integration` | delete / move to `examples/hermes/` / archive | delete from public tree; re-author generic parts |
| 2 | Python generators | delete / keep `gen-mapping.py` / replace with CLI feature | delete |
| 3 | Directory location | `integrations/` / `deploy/integrations/` / `docs/integrations/` | `integrations/` at root |
| 4 | Per-directory READMEs | short README each plus guide / root README only | short README each plus `docs/integrations/README.md` and `docs/integrations/running-agents.md` |
| 5 | Placeholder syntax | `<UPPER>` / `{{UPPER}}` / `${UPPER}` | `<UPPER_SNAKE>` |
| 6 | Template engine | none (static) / `text/template` / third-party | none; static text, wrappers in Go |
| 7 | Framework selection | explicit default / auto-detect / explicit plus opt-in `auto` | explicit, default `claude-code`, `--framework auto` opt-in |
| 8 | Flag name | `--framework` / `--agent` / extend `--target` | `--framework` |
| 9 | Non-agent templates in CLI | none / `integration print` / `--framework github-actions\|systemd` | none for now; **built: `--framework github-actions\|systemd`, print-only** |
| 10 | Vault URL in instruction text | static / substituted | static |
| 11 | Lessons scope | four / seven | seven (four requested plus three notes) |
| 12 | Hermes example location | `docs/integrations/hermes-example.md` / `examples/hermes/` / private | `docs/integrations/hermes-example.md` |
| 13 | CI auth | stored token / OIDC identity / in-job auto-enrolment | **in-job auto-enrolment** (`enrollment: auto`, `tag:agent-ci`, `key_ttl`); a stored key cannot work because keys are node-bound |
| 14 | CI reachability | tailnet only / plus funnel or proxy | tailnet only |

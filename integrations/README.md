# Tailvault integrations

Copy-paste templates for wiring agents and automation to Tailvault. Every file is static text with
placeholders only; the long-form guidance is in [`docs/integrations/`](../docs/integrations/).

| Directory | For | Contents |
|---|---|---|
| [`claude-code/`](claude-code/) | Claude Code | `CLAUDE.md.snippet`, `.mcp.json` entries |
| [`codex/`](codex/) | Codex CLI and other `AGENTS.md` readers | `AGENTS.md.snippet`, `config.toml.snippet` |
| [`mcp-generic/`](mcp-generic/) | any stdio MCP client | `mcp.json` entries (the `tailvault mcp` bridge) |
| [`github-actions/`](github-actions/) | CI on GitHub Actions | workflow that enrols the runner in-job; no stored key |
| [`systemd/`](systemd/) | long-running services | template unit, drop-in, map file, `check-unit-env.sh` |
| `_shared/` | source text | `agent-instructions.md` and `mcp-server.json`, embedded in the binary |

`tailvault skill install --framework claude-code|codex` writes the instruction text, and
`--framework mcp-generic|github-actions|systemd` prints the template to stdout (nothing is written;
edit the placeholders). `tailvault skill install --list` shows them all. The `*.snippet` files are
byte-equal to what the CLI writes; a test fails if they drift.

## Placeholders

| Placeholder | Meaning | Example value (documentation only) |
|---|---|---|
| `<TAILVAULT_HOST>` | vault hostname on the tailnet | `vault.example.ts.net` |
| `<TAILVAULT_URL>` | full base URL; also `$TAILVAULT_URL` | `https://vault.example.ts.net:8443` |
| `<SECRET_PATH>` | secret path `project/env/folder/NAME` | `example-project/prod/app/EXAMPLE_TOKEN` |
| `<SECRET_NAME>` | last path segment | `EXAMPLE_TOKEN` |
| `<ENV_NAME>` | environment variable the child sees | `EXAMPLE_TOKEN` |
| `<SERVICE_NAME>` | systemd unit or brokered service | `myapp` |
| `<SERVICE_BINARY>` | executable | `/path/to/myapp` |
| `<LEASE_NAME>` | lease | `pg-example` |
| `<CI_PROFILE>` | agent profile the CI runner enrols as | `ci-example` |
| `<GITHUB_ENVIRONMENT>`, `<COMMIT_SHA>`, `<VERSION>` | GitHub Actions workflow values | pin your own |
| `/path/to/...` | filesystem paths | `/path/to/tailvault` |

Rules: replace every `<UPPER_SNAKE>` token; only the reserved names `example.com`,
`*.example.ts.net`, `100.64.0.1` and the documentation IP ranges appear in these files. A test
fails the build on any other host, IP or `/home/<name>` path.

## Which one do I want?

Defaults: `tag:tailvault`, `tailvault.local/cap/agent` and port 8443 are the defaults. They come
from the server's configuration (OSS-5); substitute your own values if you changed them.

- A coding agent on a machine you control: `claude-code/`, `codex/` or `mcp-generic/`.
- A CI job: `github-actions/`. Agent keys are bound to the node that enrolled them, so the runner
  enrols itself in the job.
- A service that needs secrets at boot: `systemd/`. Enrol on the service host itself.

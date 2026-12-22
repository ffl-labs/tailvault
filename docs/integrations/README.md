# Integrating agents and automation with Tailvault

Tailvault gives agents secrets through a broker and short, audited, on-demand use. This section
collects the copy-paste material and the operating guidance for wiring it into the tools you run.

Placeholders are written `<UPPER_SNAKE>` and filesystem paths start `/path/to/` or `/opt/<app>`.
Replace them with your own values. Nothing here contains a real host, secret name or value.

| Placeholder | Meaning |
|---|---|
| `<TAILVAULT_HOST>` | Vault hostname on your tailnet (for example `vault.example.ts.net`) |
| `<TAILVAULT_URL>` | Full base URL, also `$TAILVAULT_URL` |
| `<SECRET_PATH>` | Secret path `project/env/folder/NAME` |
| `<SECRET_NAME>` | Last path segment of a secret |
| `<ENV_NAME>` | Environment variable the child process sees |
| `<SERVICE_NAME>` | A systemd unit or brokered service |
| `/opt/<app>` | Install directory of the application being wired up |

## Ready-made templates

Each directory under [`integrations/`](../../integrations/) has a short README, install steps and
config snippets.

| You use | Directory |
|---|---|
| Claude Code | [`integrations/claude-code/`](../../integrations/claude-code/) |
| Codex CLI and other `AGENTS.md` readers | [`integrations/codex/`](../../integrations/codex/) |
| Any MCP client (stdio bridge) | [`integrations/mcp-generic/`](../../integrations/mcp-generic/) |

`tailvault skill install` writes the Claude Code and Codex instruction text for you (and prints the
GitHub Actions workflow, the systemd unit and the MCP entry with `--framework`); see the
[agent quickstart](../guide/agent-quickstart.md). The files it emits are the ones in this tree.

| You run | Directory |
|---|---|
| A CI job on GitHub Actions | [`integrations/github-actions/`](../../integrations/github-actions/) |
| A long-running service under systemd | [`integrations/systemd/`](../../integrations/systemd/) (including [`check-unit-env.sh`](../../integrations/systemd/check-unit-env.sh), the names-only MainPID check used by the guide) |

The [index](../../integrations/README.md) lists everything with the placeholder table.

## Guides

- [Running agents with tailvault: lessons learned](running-agents.md): the generic rules for
  long-running agents, workers and services, and a troubleshooting checklist.
- [Worked example: Hermes-style multi-agent deployment](hermes-example.md): those rules applied to a
  multi-profile agent gateway, with placeholders only.

## Which one do I want?

- An interactive coding agent on a machine you control: the framework directory above, then
  `tailvault whoami` to check enrolment.
- A long-running service that needs a few secrets at boot: `tailvault run --secrets-from`; read the
  guide.
- A supervisor that spawns workers for several profiles: give each its own secret source; read the
  guide, section 2, and the worked example.

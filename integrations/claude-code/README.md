# Tailvault for Claude Code

Files:

- `CLAUDE.md.snippet`: operating manual for the agent, wrapped in `<!-- tailvault:begin/end -->` markers.
- `mcp.json`: project-scope `.mcp.json` registering the stdio bridge `tailvault mcp`.
- `mcp.with-url.json`: same, with an explicit `--url <TAILVAULT_URL>`.

## Prerequisites

- `tailvault` on `PATH` (or use an absolute path in the config).
- The machine is on the tailnet and enrolled: `tailvault enroll`, then an operator approves it.
  The vault URL comes from `--url`, `$TAILVAULT_URL`, or the enrolled config.

## Install

Easiest, and the text always matches your installed version:

```sh
tailvault skill install --target both            # .claude/skills/tailvault/SKILL.md + ./CLAUDE.md
tailvault skill install --global --target skill  # user scope, ~/.claude
```

Manual alternative: append `CLAUDE.md.snippet` to your `CLAUDE.md`, then register MCP with

```sh
claude mcp add tailvault -- tailvault mcp
```

or copy `mcp.json` to `.mcp.json` in your project root (merge into `mcpServers` if the file exists).

The bridge signs each request with this machine's enrolled key. Stock MCP clients cannot sign, so do
not point Claude Code at the vault's `/mcp` URL directly.

## Verify it works

```sh
tailvault whoami --json
```

Then in Claude Code run `/mcp`, check that `tailvault` is connected, and ask it to call `whoami`.

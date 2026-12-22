# Tailvault for Codex and AGENTS.md agents

Files:

- `AGENTS.md.snippet`: operating manual, wrapped in `<!-- tailvault:begin/end -->` markers.
- `config.toml.snippet`: `[mcp_servers.tailvault]` block for `~/.codex/config.toml`.

## Prerequisites

- `tailvault` on `PATH`; machine enrolled and approved (`tailvault enroll`).
- The vault URL via `--url`, `$TAILVAULT_URL`, or the enrolled config.

## Install

1. Append `AGENTS.md.snippet` to `AGENTS.md` in your project (or `~/.codex/AGENTS.md` for all projects).
   Any agent that reads `AGENTS.md` can use it. To update, replace the text between the markers.
2. Register the MCP bridge, either by appending `config.toml.snippet` to `~/.codex/config.toml`, or:

   ```sh
   codex mcp add tailvault -- tailvault mcp
   ```

   The TOML key names belong to Codex, not Tailvault. Check them against the Codex documentation for your version.

For the OpenAI Agents SDK, launch `tailvault mcp` as a stdio MCP server (see `../mcp-generic/`).
Without MCP, the agent can use the CLI through its shell tool.

## Verify it works

```sh
tailvault whoami --json
```

Then start `codex` in the project and ask it to run the same command.

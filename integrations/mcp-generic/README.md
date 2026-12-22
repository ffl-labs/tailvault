# Tailvault for any MCP client

`mcp.json` is the common `mcpServers` shape accepted by most clients. `mcp.with-url.json` adds
`--url <TAILVAULT_URL>`. Some clients use another top-level key or file format (for example TOML);
the server entry is always: command `tailvault`, args `["mcp"]`.

## Prerequisites

- `tailvault` installed on the machine that runs the client; machine enrolled and approved.
- The vault URL via `--url`, `$TAILVAULT_URL`, or the enrolled config.

## Transport: stdio vs network

- **stdio (supported):** the client spawns `tailvault mcp`, which speaks MCP on stdin/stdout and signs
  each request to the vault's `/mcp` endpoint with the enrolled agent key. Use this.
- **Network (not directly usable):** the vault serves MCP at `<TAILVAULT_URL>/mcp`, but every request
  must carry a `Tailvault-Signature` that stock clients cannot produce, so they are refused. If a
  client only supports HTTP transports, run it where it can spawn the bridge instead.

## Tools

`whoami`, `list_services`, `describe_service`, `http_request`, `request_approval`, `check_approval`,
`create_lease`, `revoke_lease`, `create_secret`, `rotate_secret`, `list_my_secrets`.
Leases return metadata, not values. Prefer generating secrets: a `value` sent through MCP lands in
model context.

## Install

Merge the `tailvault` entry of `mcp.json` into your client's MCP config. Use an absolute path for
`command` if the client does not inherit your `PATH`.

## Verify it works

```sh
tailvault whoami --json
```

Then ask the client to list its tools and call `whoami`.

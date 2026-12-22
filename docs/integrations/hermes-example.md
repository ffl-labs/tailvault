# Worked example: Hermes-style multi-agent deployment

A "Hermes-style" deployment is one long-running **gateway** process that talks to a chat platform and
runs agents for several **profiles**, plus an optional **dashboard** with an in-process chat tab. This
page applies the rules in [Running agents with tailvault: lessons learned](running-agents.md) to that
shape. It uses placeholders only:

| Placeholder | Meaning |
|---|---|
| `/opt/<app>` | install directory of the gateway |
| `<TAILVAULT_HOST>` | vault host on your tailnet |
| `<SECRET_PATH>` | `project/env/folder/NAME` |
| `<SECRET_NAME>` | last path segment |
| `<ENV_NAME>` | env var the process reads |
| `<PROFILE>` | a worker profile name |

Treat names such as the model credential and chat token below as roles. Your names will differ.

## The shape

| Process | Needs at boot | Secret source |
|---|---|---|
| Gateway (systemd `MainPID`) | model credential, chat-platform token, chat allow-list | `tailvault run --secrets-from` in a unit drop-in |
| Worker for `<PROFILE>` (spawned by the gateway) | model credential only | its own secrets command, not the gateway's environment |
| Dashboard (separate unit) | model credential only | `tailvault run --secrets-from` with a one-name map |
| Everything else (API tokens, infrastructure credentials) | nothing at boot | fetched on demand: broker, or `tailvault run --secret` for one command |

An earlier setup of this kind loaded over a hundred values into the gateway at start. The deployment
now boots with three and fetches the rest when a task needs them, each fetch audited.

## 1. Enrol the gateway and write the policy

Enrol the gateway host as its own agent identity (for example tagged `tag:agent-<app>`), approve it,
and check with `tailvault whoami`. Then allow exactly the boot paths:

```yaml
profiles:
  <app>:
    secrets:
      use:
        operator_paths:
          - "<PROJECT>/prod/<SECRET_NAME_MODEL>"
          - "<PROJECT>/prod/<SECRET_NAME_CHAT>"
          - "<PROJECT>/prod/<SECRET_NAME_ALLOW>"
```

Review it with `tailvault policy diff -f policy.yaml`, apply it, and keep the old grants until the new map works.

## 2. Gateway unit drop-in

Mapping file `/opt/<app>/gateway.map` (names and paths, no values):

```text
<ENV_NAME_MODEL>=<PROJECT>/prod/<SECRET_NAME_MODEL>
<ENV_NAME_CHAT>=<PROJECT>/prod/<SECRET_NAME_CHAT>
<ENV_NAME_ALLOW>=<PROJECT>/prod/<SECRET_NAME_ALLOW>
```

Drop-in `…/<app>-gateway.service.d/zz-tailvault.conf` (the `zz-` prefix sorts it after any older
drop-in, so this one file is the whole cutover and deleting it is the whole rollback):

```ini
[Service]
# Drop any old "wait for an env file" pre-start check.
ExecStartPre=

ExecStart=
# env -u strips the proxy variables tailvault may use for its own traffic, so the gateway does not inherit them.
ExecStart=/path/to/tailvault run --secrets-from /opt/<app>/gateway.map \
  --reason "<app>-gateway start" --retry-for 10m -- \
  /usr/bin/env -u HTTPS_PROXY -u HTTP_PROXY -u ALL_PROXY -u NO_PROXY -u TAILVAULT_URL \
  /opt/<app>/bin/<app> gateway run
```

What this gives you:

- **No partial environment.** If the vault is sealed or unreachable, `tailvault run` retries for ten
  minutes and then exits non-zero before the gateway starts. A missing or unlisted path fails at
  once. There is no fallback to the old source.
- **The gateway stays `MainPID`.** With secrets only, `tailvault run` execs the child, so
  `ExecStop`, `ExecReload` (`kill -USR1 $MAINPID`) and the gateway's own restart exit codes behave as
  before.
- **`RestartSec` is left alone.** Do not stretch it; see the guide.

## 3. Worker profiles get their own source

The gateway starts workers for other profiles. Whether a worker inherits the gateway's environment
depends on the framework: it does **unless** the framework routes workers to per-profile processes or
multiplexes them with their own environment. In Hermes, managed and kanban workers inherit the
gateway environment byte for byte when routing or multiplexing is off. Do not assume; check on a
running worker by comparing the **names** (never values) in `/proc/<worker>/environ` with
`gateway.map`:

```sh
tr '\0' '\n' < /proc/<worker-pid>/environ | cut -d= -f1 | sort
```

If a worker does inherit them, it holds every gateway secret, which defeats the narrow boot set.
Where it does not, give each profile its own secrets command. The exact key depends on your
framework version (Hermes-style frameworks use `secrets.command`); the command is this:

```sh
#!/bin/sh
# /opt/<app>/bin/worker-secrets <PROFILE>
# Called by the framework, which reads stdout through a pipe. Never run it in a terminal.
exec /path/to/tailvault run --secret <PROJECT>/prod/<SECRET_NAME_MODEL>=<ENV_NAME_MODEL> \
  --reason "profile ${1:-worker} model credential (gateway start)" --retry-for 50s \
  -- sh -c 'printf "<ENV_NAME_MODEL>=%s\n" "$<ENV_NAME_MODEL>"'
```

Grant each worker identity only that one path. The profile name in `--reason` shows in the audit log.

Keep `--retry-for` below the framework's helper timeout. Hermes kills a `secrets.command` helper at
`helper_timeout_seconds`, which defaults to **3 s**; with that default a vault outage makes the
profile start with no credential, silently. Set `helper_timeout_seconds` to 60 and keep
`--retry-for 50s`.

## 4. Dashboard gets the model credential too

The dashboard serves a chat tab and runs the agent in its own process, so it needs the model
credential even though it is "just a dashboard". Mapping file `/opt/<app>/dashboard.map`:

```text
<ENV_NAME_MODEL>=<PROJECT>/prod/<SECRET_NAME_MODEL>
```

```ini
# …/<app>-dashboard.service.d/zz-tailvault.conf
[Service]
ExecStart=
ExecStart=/path/to/tailvault run --secrets-from /opt/<app>/dashboard.map \
  --reason "<app>-dashboard start" --retry-for 10m -- /opt/<app>/bin/<app> dashboard
```

Without this the dashboard starts fine and fails at the first chat message.

## 5. Everything else is on demand

For a task that needs, say, an infrastructure token, the agent does not read it from its
environment:

```sh
tailvault run --secret <SECRET_PATH>=<ENV_NAME> --reason "<what and why>" --wait -- <command>
```

or it calls a brokered service so the value never reaches the agent. Both are audited, and secrets
that need approval wait for it. See the [agent quickstart](../guide/agent-quickstart.md).

Also make sure the framework strips the mapped names from tool subprocesses, so a tool call does not
inherit the model credential in its environment. Verify that in the framework's own tests; it is not
something Tailvault can do for you.

Stripping covers inheritance only. Any process of the same user, a tool subprocess included, can
read `/proc/<gateway-pid>/environ` and see the gateway's secrets. If that matters, run the gateway
as its own user (or under `ProtectProc=invisible` and a separate uid for tools) so tools cannot read
its `/proc` entry, and keep the boot set small.

## 6. Verify after every restart

1. `systemctl show -p MainPID --value <app>-gateway.service`, then confirm the process is alive and
   not restarting.
2. Compare the **names** in that PID's `/proc/<pid>/environ` with `gateway.map`. Use the script in
   the guide ([section 4](running-agents.md#4-verify-the-systemd-mainpid-not-its-descendants)).
3. Do not check the newest descendant. Tool subprocesses are stripped on purpose, so they say nothing
   about the gateway, and a healthy child can mask a failed parent.
4. Repeat for the dashboard unit.
5. Send one test message through each profile, and open the dashboard chat once.
6. Check the audit log for one `secret.use` event per start, naming the paths, and none for the
   worker profiles beyond the model credential.

## Rollback

Delete the `zz-tailvault.conf` drop-ins, `systemctl daemon-reload`, restart. Keep the old grants in
policy until you are sure you will not roll back, then remove them.

# Running agents with tailvault: lessons learned

These rules come from moving real multi-agent deployments off a single shared secrets file and onto
Tailvault. They apply to any agent framework. Placeholders: `<TAILVAULT_HOST>`, `<SECRET_PATH>`,
`<SECRET_NAME>`, `<ENV_NAME>`, `<SERVICE_NAME>`, `/opt/<app>`.

## 1. Give a process only the secrets it needs to boot

A long-running process should start with the minimum: typically a model credential and one chat or
API token. Everything else is fetched later, when a task needs it, through the broker or through
`tailvault run` for a single command. Each fetch is audited.

Why:

- A process environment is readable by other processes of the same user (`/proc/<pid>/environ`), is
  inherited by every child, and ends up in crash dumps. A secret that was never loaded cannot leak
  from there.
- A narrow boot set makes the policy reviewable: the list of names is the list of things that can
  leak from that process.

How:

- List the boot names in a mapping file, one `<ENV_NAME>=<SECRET_PATH>` per line. The file holds
  names and paths only, never values.
- Narrow the policy to exactly those paths. Use one-level folder wildcards at most, never `**`.

```yaml
# policy fragment: the profile may use exactly these paths
# (check it with: tailvault policy diff -f policy.yaml)
profiles:
  <PROFILE_NAME>:
    secrets:
      use:
        operator_paths:
          - "<PROJECT>/prod/<SECRET_NAME_A>"
          - "<PROJECT>/prod/<SECRET_NAME_B>"
```

- Roll out in this order: new mapping first, narrowed policy after it works. The old environment
  still needs the old grants until you cut over.
- Fail closed. Use `--retry-for` so a sealed or unreachable vault delays the start instead of
  starting the process with a partial environment.

```ini
# /etc/systemd/system/<SERVICE_NAME>.service.d/tailvault.conf
[Service]
ExecStart=
ExecStart=/path/to/tailvault run --secrets-from /opt/<app>/<SERVICE_NAME>.map \
  --reason "<SERVICE_NAME> start" --retry-for 10m -- /opt/<app>/bin/<SERVICE_NAME> <ARGS>
```

Do not stretch `RestartSec` to cover vault outages. systemd's restart-step counter does not reset
after a healthy run, so ordinary self-restarts (updates, watchdogs) would climb to minutes.
`--retry-for` already handles the wait.

If `tailvault` itself needs a proxy to reach `<TAILVAULT_HOST>` (a userspace tailscaled, for
example), strip the proxy variables for the child: `env -u HTTPS_PROXY -u HTTP_PROXY -- <command>`.

## 2. Multiplexed or forked workers need their own secret source

If one supervisor runs workers on behalf of other profiles, tenants or tasks, do not assume a worker
sees the supervisor's environment. Frameworks commonly start workers with a clean or per-profile
environment, so a secret that the parent has is missing in the child, and the failure shows up late.

Give each worker profile its own secret source. A common shape is a command the framework runs to
obtain dotenv text for that profile:

```sh
#!/bin/sh
# /opt/<app>/bin/worker-secrets  (the framework calls this; do not run it in a terminal, it prints a value)
exec /path/to/tailvault run --secret <SECRET_PATH>=<ENV_NAME> \
  --reason "profile ${1:-worker} model credential" --retry-for 50s \
  -- sh -c 'printf "<ENV_NAME>=%s\n" "$<ENV_NAME>"'
```

- Keep `--retry-for` below the framework's helper timeout. If the framework kills the helper first,
  the retry never finishes and the profile silently starts with no credential during a vault
  outage. Raise the framework's timeout to match: for example Hermes `helper_timeout_seconds`
  defaults to 3 s, so set it to 60 when the helper uses `--retry-for 50s`.
- The output goes to a pipe owned by the framework, so nothing touches disk.
- Put the profile name in `--reason` so the audit log says who asked.
- Grant the worker's policy only the paths it needs (usually just the model credential).

## 3. Dashboards and UIs that call the model need the model credential too

This is easy to miss. A dashboard, web UI or websocket gateway that runs an agent in-process, such as
a chat tab, calls the model from its own process. Wrapping only the main service leaves the UI
process without a credential, and the failure appears at the first chat message rather than at start.

- Wrap the UI process with `tailvault run` and a one-name mapping file holding the model credential.
- Keep that map a subset of the main service's map.
- Have the host framework strip the name from tool subprocesses where it can.

```ini
# /etc/systemd/system/<SERVICE_NAME>-ui.service.d/tailvault.conf
[Service]
ExecStart=
ExecStart=/path/to/tailvault run --secrets-from /opt/<app>/<SERVICE_NAME>-ui.map \
  --reason "<SERVICE_NAME>-ui start" --retry-for 10m -- /opt/<app>/bin/<SERVICE_NAME>-ui <ARGS>
```

An empty map is refused. A UI that never calls the model needs no credential and no wrapper.

## 4. Verify the systemd MainPID, not its descendants

With secrets only (no leases), `tailvault run` replaces itself with the child (exec), so the unit's
`MainPID` is the service. That is also why `ExecStop`, `ExecReload` and `$MAINPID` keep working. With
leases, `run` stays as a wrapper to revoke on exit, and `MainPID` is the wrapper.

When checking that a restart picked up the right environment:

1. Read `MainPID`, then its state (the process exists and is not a zombie or a restart loop) and
   its environment. Compare names only, never print values.
2. Do not judge by the deepest or newest descendant. Frameworks deliberately strip secret names from
   tool subprocesses, so a descendant looks clean even when the parent is broken, and looks broken
   when everything is right. A healthy child can also mask a dead parent.

The repository ships a names-only check,
[`integrations/systemd/check-unit-env.sh`](../../integrations/systemd/check-unit-env.sh). It prints
MainPID, its state and, for each name in the map, `ok` or `MISSING`; it never prints values:

```sh
sudo ./check-unit-env.sh <SERVICE_NAME>.service /opt/<app>/<SERVICE_NAME>.map          # system unit
./check-unit-env.sh <SERVICE_NAME>.service /opt/<app>/<SERVICE_NAME>.map --user        # user unit
```

Run it as the same user as the service, or as root for a system unit.

## 5. Keep mapping files to names and paths

A mapping file never holds values, and you must never point `--secrets-from` at a file that does
(such as a `KEY=VALUE` env file). Only lines that cannot be parsed are reported, by file and line
number and without echoing the line. A line whose value merely looks like a secret path (letters,
digits, `.`, `_`, `-` and `/`) parses fine: the value is sent to the vault as a secret path, recorded
in the audit log, and echoed back in the "no usable secret at ..." error.

## Troubleshooting checklist

Work top to bottom; each step names what it rules out.

1. **Is the machine enrolled and the vault reachable?** `tailvault whoami`. Failure here means
   enrolment, tailnet reach to `<TAILVAULT_HOST>`, or a sealed vault. Exit codes are in the
   [agent quickstart](../guide/agent-quickstart.md).
2. **Is the vault sealed or rate limiting?** The service waits with `--retry-for` and the journal
   shows a retry message. A unit that shows `active (running)` while waiting has not started the
   service yet.
3. **Does the mapping file parse?** Errors name the file and line. Check the direction: the file is
   `<ENV_NAME>=<SECRET_PATH>`, while `--secret` is `<SECRET_PATH>=<ENV_NAME>`.
4. **Does policy allow the paths?** A denied or unlisted path fails at once with no retry. Check the
   `secrets.use` rule for that identity and the audit log for the denial.
5. **Is approval pending?** Paths that need approval block until approved; use `--wait` for
   interactive runs.
6. **Which process am I looking at?** Check `MainPID`, its state and its environment (section 4), not
   a child.
7. **Does a forked worker have its own source?** If the main service works but a profile or worker
   does not, it is running without the parent's environment (section 2).
8. **Does a UI or dashboard fail on first chat only?** It is missing the model credential (section 3).
9. **Did a proxy leak into the child?** Unset proxy variables for the child (section 1).
10. **Is the unit in a restart loop with growing delays?** `RestartSec` was stretched (section 1).
11. **Did you print a value while debugging?** Rotate it. Compare names, not values.

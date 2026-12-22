# systemd: run a service under `tailvault run --secrets-from`

Files (replace every `<PLACEHOLDER>`; paths starting `/path/to/` are yours to set):

| File | Purpose |
| --- | --- |
| `tailvault-app@.service` | full hardened template unit; instance name is `<SERVICE_NAME>` |
| `service-dropin.conf` | alternative: a drop-in that wraps an existing unit's `ExecStart` |
| `example.map` | `ENV_NAME=path` map file (names and paths, never values) |
| `check-unit-env.sh` | checks MainPID's state and that the mapped names are in its environment |

The wrapper line is:

```
ExecStart=/path/to/tailvault run --secrets-from /etc/tailvault/%i.map \
  --reason "%i start" --retry-for 10m -- /path/to/<SERVICE_BINARY> <ARGS>
```

Flags: `--secrets-from FILE`, `--reason TEXT`, `--retry-for DURATION`, then `--` and the
command. Without `--lease` the command replaces `tailvault` (exec), so the service's MainPID is
the service itself. The map file direction is `ENV_NAME=path` (the `--secret` flag is
`PATH=ENV_NAME`). `-` is not accepted as the map file. The binary is `tailvault`; `tv` is only
a shell alias.

## Setup

1. Enrol an agent profile for the service **on the service host itself**, and approve it. Use the
   legacy form explicitly (`tailvault enroll --profile <PROFILE> --url https://vault.example.ts.net:8443`):
   the one-request flow (`enroll <url> --template ...`) can create a private userspace node, and
   copying `config.json` + `agent.key` (step 2) does not carry that node with it. Agent keys are
   bound to the node that enrolled them: a key enrolled on another machine and copied here is
   refused (`not_granted`, "key is enrolled on a different node"). The host must be on the tailnet
   and match the profile's `tailnet.tags`.
2. Copy `config.json` and `agent.key` from the enrolled config directory (on that same host) to
   `/etc/tailvault/<SERVICE_NAME>/` (`root:root`, mode 0600). The unit loads them with
   `LoadCredential=` and points `TAILVAULT_CONFIG` at the credentials directory, so the
   dynamic service user never owns the key on disk.
3. Write `/etc/tailvault/<SERVICE_NAME>.map` from `example.map`.
4. Install the unit, `systemctl daemon-reload`, `systemctl enable --now tailvault-app@<SERVICE_NAME>.service`.

The unit has `DynamicUser=yes`, `NoNewPrivileges=yes`, a strict filesystem view and a syscall
filter. If your service needs to write state, add `StateDirectory=<SERVICE_NAME>`; widen other
settings only as the service requires. `MemoryDenyWriteExecute=yes` breaks JIT runtimes (Node,
JVM): remove it for those. `Restart=on-failure` with `StartLimitBurst=5` stops a crash loop.

## Keep startup secrets minimal

Give a long-running process only what it needs to boot (typically one model credential and one
chat token), not every secret it might ever use. A process environment is readable by
same-user processes (`/proc/<pid>/environ`), inherited by every child and appears in crash
dumps. Secrets that were never loaded cannot leak from it. Fetch the rest on demand through the
broker or a one-command `tailvault run`, which is audited. Narrow the policy's `secrets.use`
paths to exact paths or one-level folder wildcards, never `**`. Apply the smaller map first and
narrow policy after it works, because the old map needs the old grants.

## Give forked or multiplexed workers their own secret source

If the service starts workers (a process pool, a gateway that spawns per-profile children, a
tool runner), do not rely on them inheriting the parent's environment. Descendants may have
the names stripped, and inheriting spreads the parent's secrets to code that does not need
them. Give each worker kind its own map file and its own wrapper, for example a worker
command of:

```
/path/to/tailvault run --secrets-from /etc/tailvault/<WORKER_NAME>.map \
  --reason "<WORKER_NAME> start" --retry-for 2m -- /path/to/<WORKER_BINARY>
```

If a framework wants a command that prints an environment file, wrap it the same way and give
that worker its own map.

## Verify health on MainPID, not descendants

```
systemctl show -p MainPID -p ActiveState <SERVICE_NAME>.service
sudo ./check-unit-env.sh tailvault-app@<SERVICE_NAME>.service /etc/tailvault/<SERVICE_NAME>.map
```

Judge the process systemd started: its state (`/proc/<MainPID>/status`) and whether the mapped
names appear in `/proc/<MainPID>/environ`. The script prints names only, never values. Do not
judge by the deepest descendant: tool subprocesses legitimately have the names removed. If you
use `--lease`, `tailvault run` stays as a wrapper (it must revoke on exit), so MainPID is the
wrapper and the child is one level below. `ExecStop`, `ExecReload` and `$MAINPID` keep working
in the no-lease case because MainPID is the service.

## Retry and restart

`--retry-for` makes a sealed, rate-limited or unreachable vault delay the start instead of
launching with a partial environment; denied or missing secrets fail at once. Keep
`RestartSec` small: systemd's `RestartSteps` counter does not reset after a healthy run, so a
large value grows with every self-restart (updates, watchdogs).

## Linting

`systemd-analyze verify` (systemd 257) passes on the template after substituting existing
executables for the `/path/to/...` placeholders and a real instance name, for example:
`sed 's#/path/to/[^ ]*#/bin/true#' tailvault-app@.service > tailvault-app@example.service &&
systemd-analyze verify tailvault-app@example.service`. On the unmodified template it reports only that
`/path/to/tailvault` does not exist. `shellcheck` was not available, so
`check-unit-env.sh` was checked with `sh -n` only.

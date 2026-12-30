# Tailnet policy generator

Tailvault relies on three things in your tailnet policy: tags for the vault, keyd and
agent hosts, rules that let them reach each other, and app-capability grants that carry
the profile and unwrap permissions. `tailvault policy generate` prints all three as a
HuJSON snippet that you merge into your policy file. It makes no network calls and needs
no vault.

```sh
tailvault policy generate
```

With no flags it prints the default setup (`tag:tailvault`, `tag:tailvault-keyd`,
`tailvault.local/cap/*`, ports 8443 and 8080, one placeholder agent tag
`tag:agent-example`). See [configuration.md](configuration.md) for what each name does.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--vault-tag` | `$TAILVAULT_TAG_SERVER` or `tag:tailvault` | tag of the vault server node |
| `--keyd-tag` | `$TAILVAULT_TAG_KEYD` or `tag:tailvault-keyd` | tag of the keyd node |
| `--client-tag` | `tag:agent-example` | tag of an agent host; repeat or comma-separate. One `tagOwners` entry and one `src` entry each |
| `--cap-prefix` | `$TAILVAULT_CAP_PREFIX` or `tailvault.local/cap` | capabilities become `<prefix>/agent` and `<prefix>/keyd` |
| `--port` | port of `$TAILVAULT_LISTEN`, else 8443 | vault HTTPS port |
| `--broker-port` | port of `$TAILVAULT_BROKER_HTTP`, else 8080 | plain-HTTP broker port; `0` leaves it out |
| `--keyd-port` | 8443 | keyd port |
| `--profile` | `example-profile` | profile name in the agent grant; edit it afterwards for real profiles |
| `--owner` | `autogroup:admin` | who may own the tags |
| `--headscale` | off | emit the Headscale variant (below) |

Example, a custom setup:

```sh
tailvault policy generate \
  --vault-tag tag:example-vault --keyd-tag tag:example-keyd \
  --client-tag tag:ci --client-tag tag:builder \
  --cap-prefix example.com/cap --port 9443 --broker-port 0 --keyd-port 9444 \
  --profile builder --owner group:example-admins
```

The output is deterministic and covered by golden files in
`internal/tailnetpolicy/testdata/`.

## What it contains

- `tagOwners` for the vault, keyd and every client tag.
- A `grants` entry from client tags to the vault on the vault port (and the broker port),
  carrying `<prefix>/agent` with the profile list. This is the grant the vault checks
  before it lets an agent enrol or call anything.
- A `grants` entry from `autogroup:member` to the vault port for the operator console.
- A `grants` entry from the vault tag to the keyd tag on the keyd port, carrying
  `<prefix>/keyd: [{"unwrap": true}]`.

Tailscale tags have no wildcards, so add one `--client-tag` per agent host.

## Headscale

`--headscale` emits a variant with a `groups` block, `acls` (host:port destinations
instead of `grants` `ip` lists) and the capability `grants` unchanged.

**Verified against Headscale v0.29.8** (`make headscale-test`; results, setup and limits in
[`headscale.md`](headscale.md)): the policy is accepted, and `grants` with `app` reach the
vault's `WhoIs` `CapMap`. Other releases are untested; if one does not deliver the values, the
vault resolves every agent as `not_granted`.

This covers identity and policy only. The server itself does not run on Headscale today, because it
needs a MagicDNS HTTPS certificate at start; see [`headscale.md`](headscale.md).

- Replace the placeholder `admin@example.com` group member with your Headscale users
  (`name@` or the user's email). The group is the owner of the generated tags and the source
  of the console rule (the Tailscale variant uses `autogroup:member` there).
- Give nodes their tags with `headscale preauthkeys create --tags`. Tags a client requests
  itself are refused with a pre-auth key in v0.29.8.
- `--enrollment` is not available with `--headscale`.

## Keeping the policy and the vault in step

The generator and the server read the same `TAILVAULT_*` variables, so exporting them
once for both is enough. After a rename, merge the new snippet, remove the old entries,
and restart the vault and keyd together. The shipped example `deploy/tailnet-policy.hujson`
is the default output with extra comments.

## Agent enrollment setup

One-request enrollment (`tailvault enroll <vault-url>` on the agent host, approval with a passkey in
the console) needs a one-time setup in the tailnet. Design and threat analysis:
[`docs/design/agent-enrollment-one-request.md`](design/agent-enrollment-one-request.md).

**1. The knock grant (once, for every enrolling host).** `tailvault policy generate --enrollment`
prints this block (with the warnings below as comments and a policy `tests` entry that fails the admin
console's check if a later edit widens the tag; `--enroll-tag` or `TAILVAULT_ENROLL_TAG` changes the tag,
and the vault tag, ports and capability prefix follow the same flags and environment as the base
snippet; it is not available with `--headscale`). Add it to the tailnet policy. The tag may
only knock: it reaches the vault's two ports and carries `{"enroll": true}`, which authorises no data
access.

```hujson
"tagOwners": { "tag:tailvault-agent": ["autogroup:admin"] },
"grants": [
  { "src": ["tag:tailvault-agent"], "dst": ["tag:tailvault"], "ip": ["tcp:8443", "tcp:8080"],
    "app": { "tailvault.local/cap/agent": [{ "enroll": true }] } }
]
```

Use your own tags and capability prefix if you changed them (`TAILVAULT_ENROLL_TAG`,
`TAILVAULT_CAP_PREFIX`, see [configuration](configuration.md)). Before enabling enrollment:

- Replace the default allow-all rule (`"src": ["*"], "dst": ["*:*"]`). With it, every enrollment
  node can reach everything else on the tailnet.
- Add no rule that has the enrollment tag (or `*`) as a destination. Agent nodes need no inbound traffic.
- Do not make the enrollment tag an owner in any other `tagOwners` entry: an OAuth client may mint keys
  for the tags it is assigned **and** the tags those tags own.

Hosts that already carry the enrollment tag (path A) need nothing more.

**2. The join credential (once, only for hosts you cannot tag).** An untagged, user-owned host, such as
a server of yours that also runs other services, cannot become an agent node by itself. For those the
vault mints one single-use auth key per approved host. That needs one Tailscale OAuth client:

1. In the Tailscale admin console, Settings → OAuth clients, create a client with the **`auth_keys`
   (write) scope only** and assign it **exactly one tag: the enrollment tag** (`tag:tailvault-agent`).
   Do not give it `all`, `devices`, `policy_file` or any other scope, and no other tag.
2. In the vault console, Settings → Agent enrollment → Tailscale join credential, paste the client id
   and secret and confirm with your passkey. (API: `PUT /v1/enrollment-join-credential`.)

What the vault does with it:

- It asks Tailscale for the client's scopes **before** storing it and refuses anything other than
  `auth_keys` (optionally plus `auth_keys:read`), or a client whose scopes Tailscale does not report.
- It stores the client in a dedicated sealed settings row, never as a secret path. No route, export,
  lease or reveal returns it; the console shows only whether one is configured. Replace it by pasting a
  new one; Remove credential deletes it. Both need a fresh passkey assertion and are audited
  (`join.configure`, `join.remove`).
- Each mint asks Tailscale for exactly the enrollment tag, one key, `reusable: false`,
  `ephemeral: false`, `preauthorized: true`, 15-minute expiry, and deletes and refuses a key that
  comes back with any other tag set. At most 20 keys per hour vault-wide (`rate_limited` beyond that,
  announced through ntfy/webhook), and one per approved request.
- The key is age-sealed to the `join.recipient` the CLI sent with its request. It is never logged, put
  in argv or returned in plain text. The audit record (`enrollment.join`) and the notification carry
  the Tailscale key id only.

Without the credential, `tailvault enroll` on an untagged host fails with `join_unavailable`, and the
manual auth-key flow still works. To stop minting, remove the credential in the console, and revoke the
OAuth client in Tailscale to cut it off at the source.

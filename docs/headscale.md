# Running Tailvault on Headscale

Tailvault identifies callers through the tailnet: `WhoIs` gives it the node, its tags and its
owner, and application-capability grants (`grants` with `app`) tell it which profile an agent
may use. This page records what was tested against [Headscale](https://github.com/juanfont/headscale)
and what does not work.

> **The Tailvault server does not run on Headscale today.** At start, `tailvault server` (and
> `server --init`) asks the tailnet for a MagicDNS HTTPS certificate name, because the operator
> console and passkeys need a secure origin. Headscale has no certificate service, so the server
> exits with `no MagicDNS cert domains (enable MagicDNS and HTTPS in the tailnet admin console)`.
> This holds in both tsnet and sidecar mode. There is no setting for plain HTTP or for your own
> domain and certificate. Use Tailscale to run the server. The harness below covers identity and
> policy only, and never starts the real server.

**Tested release: Headscale v0.29.8** (linux/amd64), with Tailscale client code 1.106 (tsnet and
`tailscaled`). Nothing here is claimed for other Headscale releases. Re-run the harness
(below) when you upgrade, and treat an untested release as untested.

## Support matrix

Verdicts are from `make headscale-test` (`internal/tailnet/headscale_test.go`) against v0.29.8.
"tsnet" is `--tailnet-mode=tsnet` (the vault is its own node, driven through `tailnet.Start`);
"sidecar" is a real `tailscaled` driven over its LocalAPI socket the way sidecar mode does.

| Capability | tsnet | Sidecar | Notes |
|---|---|---|---|
| `WhoIs` returns node identity (name, stable ID) | PASS | PASS | Node name carries Headscale's `base_domain`. |
| `WhoIs` returns the owner of an untagged node | PASS | not run | `Login` is the Headscale **user name** (for example `alice`), not an email address. |
| Tags assigned by a tagged pre-auth key are visible in `WhoIs` | PASS | PASS | The supported route. |
| Tags requested by the client (`TAILVAULT_TS_TAGS` / `--advertise-tags`) with a pre-auth key | **FAIL** | not run | Refused at registration ("requested tags ... are invalid or not permitted"), with or without `tagOwners`, and also when the key already carries the same tag. See [Tags](#tags). |
| ACLs restrict access to the vault port | PASS | PASS | Allowed tag reaches the port; other ports and other tags are dropped. Operators in the generated group reach the console port only. |
| App-capability grants delivered to the vault and parsed | PASS | PASS | Present in `WhoIs` `CapMap`; `identity.Resolve` filters and parses `tailvault.local/cap/agent` (`profiles`). |
| Vault → keyd grant (`unwrap`) delivered to keyd | PASS | not run | keyd's `WhoIs` of the vault sees `{"unwrap": true}`; vault reaches only the keyd port. |
| `tailvault policy generate --headscale` output accepted by Headscale | PASS | n/a | Accepted via `headscale policy set` (database policy mode), including multiple client tags, custom tags/ports/capability prefix. |
| `policy generate` default (Tailscale) output accepted by Headscale | FAIL (expected) | n/a | `autogroup:admin` is not a valid tag owner in Headscale. Use `--headscale`. |
| `policy generate --enrollment` | PARTIAL | n/a | `grants` with `ip` + `app` parse. The block's policy `tests` entry is rejected because Headscale evaluates tests against existing nodes and none carries the knock tag yet. `--enrollment --headscale` stays refused; one-request enrollment is not verified on Headscale (its join credential design assumes Tailscale OAuth keys). |
| Tailscale-issued HTTPS certificates (`CertPair`) | not tested | not tested | Headscale does not provide the Tailscale certificate service. The server needs this certificate to start, so it cannot run on Headscale. |

The `FAIL` rows for requested tags describe Headscale's behaviour; the harness asserts that
behaviour, so a Headscale release that changes it fails the harness and tells you to update this page.

## Degraded behaviour and fallback

* **Grants are the whole profile story.** If a Headscale release does not deliver
  `grants` with `app` to the node's `CapMap`, `identity.Resolve` returns `not_granted` for every
  tagged agent (a tagged node with no `tailvault.local/*` capability is refused). This was not
  reproduced here because v0.29.8 delivers them; older releases were not tested.
* **Tag-only authorisation is not offered.** Mapping a tag to a profile in the vault's own
  configuration would work without grants, but it moves the access decision out of the tailnet
  policy and makes it easy to widen by editing a tag. Recommendation: require a Headscale that
  delivers grants (v0.29.8 verified) and do not add a tag-only fallback unless a user needs an
  older release; if one is added, make it an explicit opt-in per profile.

## Setting up the test environment

This is how the harness sets up Headscale, for testing identity and policy. It does not give you a
working Tailvault server: `tailvault server` and `server --init` exit on Headscale (see the notice at
the top of this page). You need Headscale v0.29.x and a Headscale user to own the nodes.

1. **Users.** `headscale users create tailvault` (any name). Operators would sign in as their own
   Headscale users and be listed in `TAILVAULT_OPERATORS` by **user name**, as that is the `Login`
   the vault sees.
2. **Policy.** Generate the Headscale variant with your names and merge it into the Headscale
   policy (`headscale policy set -f policy.hujson`, or the policy file in file mode, which needs
   a reload):

   ```sh
   tailvault policy generate --headscale --client-tag tag:agent-ci > headscale-snippet.hujson
   ```

   Replace the placeholder `admin@example.com` in the `groups` block with your operator users
   (`name@` or the user's email). Other rules in your policy are untouched by the snippet, so merge
   rather than replace.
3. **Pre-auth keys carry the tags.** Create one key per role, with the tag on the key:

   ```sh
   headscale preauthkeys create --user <user-id> --tags tag:tailvault          # the vault node
   headscale preauthkeys create --user <user-id> --tags tag:tailvault-keyd     # keyd
   headscale preauthkeys create --user <user-id> --tags tag:agent-ci           # an agent host
   ```

   Keys are secrets: keep them in a mode-0600 file, never on a command line or in the environment.
4. **Control server.** tsnet joins with `TAILVAULT_TS_CONTROL_URL=https://headscale.example.com`,
   `TAILVAULT_TS_AUTHKEY_FILE` and no `TAILVAULT_TS_TAGS` (the key already carries the tag, see
   [Tags](#tags)). A sidecar `tailscaled` joins with
   `tailscale up --login-server https://headscale.example.com --auth-key file:<path>` and no
   `--advertise-tags`. The harness uses plain HTTP on loopback only; use HTTPS on a real Headscale.

## Tags

In v0.29.8 tags reach a node through its pre-auth key (`--tags`). The client's own request for
tags (`tailscale up --advertise-tags`, or tsnet's `AdvertiseTags`, which is what
`TAILVAULT_TS_TAGS` sets) is accepted only from a user-owned node that `tagOwners` authorises;
with a pre-auth key it is refused, even when the key already carries the same tag.
So on Headscale: put the tag on the key and leave `TAILVAULT_TS_TAGS` empty.

A key's `--tags` are not checked against `tagOwners` at registration in this release (the test
registers a tagged node under the generator's placeholder owner), so `tagOwners` does not
limit who can mint a key; whoever can run `headscale preauthkeys create` controls tags. Protect
that access like the policy itself.

## Known limitations

* Tested on **one release** (v0.29.8). Grant delivery and tag handling changed across 0.2x
  releases; do not assume them for older or newer versions.
* HTTPS certificates through the Tailscale cert service are not available, so the server cannot
  start on Headscale (see the notice at the top).
* `--enrollment` is not generated for Headscale (see the matrix).
* The harness uses Headscale's embedded DERP on loopback and userspace networking, so it does not
  cover NAT traversal, subnet routers, exit nodes, or OIDC login. Operator `Login` values from
  an OIDC-backed Headscale (email vs. user name) were not tested.
* `ACL` tests use the host-and-port `acls` the generator emits. `grants` with `ip` were not
  used for access control in the Headscale variant.
* The compose file in `test/headscale/compose.yaml` is a convenience for manual experiments and was
  not run where this was written (no container runtime); the harness does not use it.

## Reproducing the results

```sh
make headscale-test          # or: test/headscale/run.sh
```

The script downloads the pinned Headscale release (`test/headscale/version.env`), refuses it
unless the SHA-256 matches, then runs the tests tagged `headscale`. Everything is local and
throwaway: Headscale binds loopback ports in a temp directory, pre-auth keys are minted at run
time and never printed, and nothing touches a real tailnet. Sidecar checks run when `tailscaled`
and `tailscale` are on `PATH` (userspace networking; no root or TUN) and are skipped otherwise.
Use `HEADSCALE_BIN=/path/to/headscale` to test another build. The lines starting with the Headscale
version are the matrix verdicts.

Run time is a few minutes. The harness is not part of `make ci` because it downloads a release.

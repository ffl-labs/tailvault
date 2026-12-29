# Security Policy

Tailvault is a secrets vault. A vulnerability here can expose credentials that
protect other systems, so **security reports are treated as top priority** and
handled ahead of all other work.

## Reporting a vulnerability

Report privately through GitHub private vulnerability reporting (Security Advisories) for
[`ffl-labs/tailvault`](https://github.com/ffl-labs/tailvault):

1. Open the repository's **Security** tab (or go straight to
   [Report a vulnerability](https://github.com/ffl-labs/tailvault/security/advisories/new)).
2. Choose **Report a vulnerability**.
3. Describe the issue, the affected version, and steps to reproduce.

If you cannot use GitHub, use the contact address on the
[Tailvault GitHub organization profile](https://github.com/ffl-labs) and ask for a private channel; do not
put details in that first message.

**Do not open a public issue, discussion, or pull request for a suspected
vulnerability**, and do not post details anywhere public until a fix or advisory
has been published.

Never include real secrets, tokens, private keys, or production hostnames in a
report. Use throwaway values and a test deployment.

## Supported versions

Tailvault is pre-1.0. Only the latest minor release receives security fixes.

| Version                                            | Supported |
| -------------------------------------------------- | --------- |
| `0.1.x`                                            | Yes       |
| Release candidates (`-rc.N`) and unreleased `main` | No        |

When a new `0.x` minor is released, only that minor is supported; upgrade to receive fixes.

## Response targets

| Stage                        | Target                 |
| ---------------------------- | ---------------------- |
| Acknowledge your report      | within 3 business days |
| Triage and severity decision | within 7 days          |
| Fix or published advisory    | within 90 days         |

These are targets, not guarantees; we will keep you updated if one slips. We
follow coordinated disclosure: we work with you on a fix and a disclosure date,
and publish an advisory (with a CVE where appropriate) once a fix is available.
If a fix cannot ship within 90 days, we will agree an extension or disclosure
plan with you.

## Scope

In scope:

- The vault server, including the broker, policy engine, leases and approvals
- The `tailvault` CLI and the stdio MCP bridge
- Cryptography: key hierarchy, encryption at rest, audit-log integrity, recovery kit
- Authentication and authorization: node identity, request signing, operator
  sessions, passkeys, step-up approvals
- Storage: the database, snapshots, backups, and secret redaction
- The operator console web UI and HTTP API

Out of scope:

- The Tailscale product and service itself (report those to Tailscale)
- Issues that require a misconfigured or deliberately weakened deployment (for
  example an exposed port, a permissive tailnet policy, or disabled authentication)
- Compromise of the host, the operator's device, or a tailnet node that policy
  already fully trusts
- Denial of service by an already-authorized party, and volumetric attacks
- Findings in third-party dependencies with no demonstrated impact on Tailvault
  (please report those upstream)

If you are unsure whether something is in scope, report it privately anyway.

No independent security audit has been done yet; the review so far was internal
([`docs/security-review-2026.md`](docs/security-review-2026.md)). An external review is planned before 1.0.

## Credit

Reporters are credited in the published advisory and the changelog unless they
ask to remain anonymous. There is no paid bounty program.

## Safe harbor

Good-faith security research that follows this policy is considered authorized. We will not initiate
legal action against it, and if a third party does, we will make clear that the research was
authorized. Good faith means: test only against your own deployment, do not access or keep other
people's data, do not degrade a service you do not own, and give us the time described above before
disclosing.

# Roadmap and non-goals

## Non-goals for v1

- **Multi-operator.** v1 has one human operator (several passkeys and devices allowed) plus agent
  profiles. There are no roles, approver groups, two-person rule, per-operator notification routing,
  OIDC/SSO or SAML. `TAILVAULT_OPERATORS` accepts several logins, but they are equal and see the
  same notifications. See [threat model §5.9](threat-model.md#59-multi-operator-and-multi-tenant-use).
- Multi-tenant orgs and HA clustering ([SPEC](SPEC.md)).

## Possible after v1 (not promised)

- Per-operator roles, approver groups and a two-person rule.
- Notification routing rules and a config file with `notify:` and `audit:` sections (v1 uses
  environment variables).
- OTLP logs and a verifiable audit export for forwarding; Slack as a notification channel.
- A registered private enterprise number for the syslog structured-data ID.

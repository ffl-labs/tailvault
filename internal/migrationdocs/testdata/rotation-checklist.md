# Rotation checklist (FIXTURE)

> **Names only.** Fake names; nothing here is real. This is the fixture for the consistency test in `internal/migrationdocs`.

## Summary

| Tier | Count |
|---|---|
| T0 | 8 |
| T1 | 2 |
| T2 | 9 |
| T3 | 7 |
| RETIRED | 2 |
| **Total** | **28** |

## Order of operations

1. **Rotate T0 first, one at a time**, verifying the consumers after each.
2. **Update the value in Tailvault with a new version** from the console. The old version is kept 30 days for rollback.
3. **Revoke the old credential at the provider** once consumers are verified on the new one.
4. **Timing.** Anything still loaded from a legacy source (for example a timer that writes an env file) keeps the old value until MIG-2 cuts it over; entries flagged `>MIG-2` wait for it.
5. **Then T1 > T2.** Retired entries: revoke at source, then delete. T3 entries need no rotation.

## Checklist

| Path | Tier | Provider | >MIG-2 | Status |
|---|---|---|---|---|
| `shared/prod/example-mesh/EXAMPLE_MESH_API_KEY` | T0 | Tailscale API access token | yes | |
| `shared/prod/example-deploy/EXAMPLE_DEPLOY_TOKEN` | T0 | Deploy platform API key | yes | |
| `shared/prod/example-deploy/EXAMPLE_DEPLOY_URL` | T3 | config | no | |
| `shared/prod/example-forge/EXAMPLE_FORGE_TOKEN` | T0 | Forge API token | yes | |
| `shared/prod/example-forge/EXAMPLE_FORGE_URL` | T3 | config | no | |
| `shared/prod/example-virt/EXAMPLE_VIRT_ID` | T3 | config | no | |
| `shared/prod/example-virt/EXAMPLE_VIRT_SECRET` | T0 | Hypervisor API token | yes | |
| `shared/prod/example-hypervisor/EXAMPLE_HYPERVISOR_TOKEN` | T0 | Hypervisor API token | yes | |
| `shared/prod/example-dns/EXAMPLE_DNS_API_KEY` | T0 | Cloudflare API token | yes | |
| `shared/prod/example-cloud/EXAMPLE_CLOUD_TOKEN` | T1 | DigitalOcean API token | yes | |
| `shared/prod/example-cdn/EXAMPLE_CDN_API_TOKEN` | T2 | CDN API key | yes | |
| `shared/prod/example-automation/EXAMPLE_AUTOMATION_API_KEY` | T2 | Automation API key | yes | |
| `shared/prod/example-photos/EXAMPLE_PHOTOS_API_KEY` | T2 | Photo service API key | yes | |
| `shared/prod/example-mail/EXAMPLE_SMTP_PASSWORD` | T2 | SMTP account | yes | |
| `shared/prod/example-kb/EXAMPLE_KB_API_KEY` | T2 | Knowledge base API | yes | |
| `example-agents/prod/example-bots/EXAMPLE_BOT_TOKEN` | T2 | Chat bot platform | yes | |
| `example-project/prod/crm/EXAMPLE_CRM_API_KEY` | T2 | CRM API | yes | |
| `example-project/prod/crm/EXAMPLE_CRM_URL` | T3 | config | no | |
| `example-project/prod/billing/EXAMPLE_BILLING_SECRET` | T1 | Payments API | yes | |
| `example-agent/prod/EXAMPLE_MODEL_TOKEN` | T2 | Model provider | yes | |
| `example-agent/prod/EXAMPLE_CHAT_BOT_TOKEN` | T2 | Chat platform | yes | |
| `example-agent/prod/EXAMPLE_CHAT_ALLOWED_USERS` | T3 | config | no | |
| `example-agent/prod/EXAMPLE_LEGACY_KEY` | RETIRED | Retired service | no | |
| `shared/prod/example-network/EXAMPLE_NETWORK_KEY` | T0 | Network controller API key | no | |
| `shared/prod/example-network/EXAMPLE_NETWORK_SITE` | T3 | config | no | |
| `example-project/prod/legacy/EXAMPLE_OLD_TOKEN` | RETIRED | Retired service | no | |
| `restricted/prod/identities/hermes-agent/EXAMPLE_HERMES_AGENT_CLIENT_ID` | T3 | config | no | |
| `restricted/prod/identities/hermes-agent/EXAMPLE_HERMES_AGENT_CLIENT_SECRET` | T0 | Secret-manager machine identity | yes | |

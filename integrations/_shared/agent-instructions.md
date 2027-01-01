## Using Tailvault for credentials

This machine is enrolled with Tailvault, a broker-first secrets vault. You do
not hold API keys or passwords. Ask Tailvault to make the call, or to hand a
credential only to the process that needs it.

1. See what you may do: `tailvault whoami --json` (services, allowed calls, leases,
   the secret folders you may write or use) and `tailvault secret ls --json` (the
   secrets you may write or use: names and metadata, never values).
2. Call an API through the broker (the credential is injected server-side):
   `tailvault curl github /repos/acme/x/pulls --reason "why"`
3. Prefer the broker. If a tool really needs a secret in its environment, inject it
   into that one command (the value never comes back to you):
   `tailvault run --secret shared/dns/CF_API_TOKEN --reason "why" -- ./update-dns.sh`
   `PATH=ENV_NAME` picks the variable name (default: the last path segment);
   `tailvault run --secrets-from ./names.map -- ./svc` takes ENV_NAME=path lines.
   Operator-imported secrets work only where the operator allowed their folder; if
   the operator wants a human to approve each use you get exit 19, re-run with `--wait`.
   Database or SSH credential? Run the command under a lease; the value
   exists only in that child's environment:
   `tailvault run --lease pg-analytics --reason "why" -- psql -c 'select 1'`
4. Add `--json` for machine output. Errors carry a stable `code` and a
   `next_action`; the process exit status identifies the code (10 not_granted,
   11 not_enrolled, 12 enrollment_pending, 13 session_expired, 14 bad_signature,
   15 service_unknown, 16 method_not_allowed, 17 path_not_allowed, 18 rate_limited,
   19 pending_approval, 20 approval_denied, 21 upstream_blocked, 22 upstream_error,
   23 sealed, 24 lease_unavailable, 25 invalid_request, 26 not_found, 27 step_up_required,
   28 internal, 29 conflict, 30 schema_too_new, 31 not_agent_node, 32 profile_unknown,
   33 join_unavailable, 34 precondition_required).
5. Exit 19 (pending_approval) means a human must approve. Re-run with `--wait`
   to block until they decide, or tell the user the approval id.
5b. Exit 17 (path_not_allowed) on `run --secret` for a secret you need to use? Do not stop or guess other paths:
   `tailvault access request shared/dns/TOKEN --reason "why" --wait`
   files a request (exact paths; a trailing / is a folder), prints the id and the one
   sentence to tell the operator (approve it in the console under Approvals), then waits.
   Exit 17 on a secret create or rotate is different: a request for paths cannot fix it. Either ask for a folder to write in,
   `tailvault access request --write-folder team/builds --reason "why" --wait` (one folder, no wildcard; the operator decides
   the tier and when new versions go live), or tell the operator.
6. MCP clients: Tailvault also serves MCP. Stock clients cannot sign requests, so
   run the stdio bridge, which signs with this machine's enrolled key:
   `claude mcp add tailvault -- tailvault mcp`
   It exposes whoami, list_services, describe_service, http_request,
   request_approval, check_approval, create_lease, revoke_lease, create_secret,
   rotate_secret and list_my_secrets.
7. Need to store a secret you are building (a generated password, a token you
   created)? You may WRITE secrets, never read them back. whoami lists the
   namespaces you may write (secrets.create / secrets.rotate). Let the vault
   generate the value so it never enters your context:
   `tailvault secret create agents/me/db-password --generate --length 32 --reason "why"`
   or pipe a value in (never put it in argv):
   `some-command | tailvault secret create agents/me/token --from-stdin --reason "why"`
   New versions: `tailvault secret rotate PATH --generate`. Exit 19 means a human must
   activate it; exit 29 (conflict) means the path already exists (use rotate).
   Use it later through a service or inject it into one command:
   `tailvault run --secret agents/me/db-password=DB_PASSWORD -- ./migrate`
   Over MCP prefer generate: a `value` sent through MCP appears in model context.
   Generate, don't paste: never type or echo a value yourself, and never put one in argv.
   Rotating an operator's secret needs a rotate rule and usually approval (exit 19):
   `tailvault secret rotate github/pat-acme --from-file ./new-token --wait`
8. Importing secrets (`tailvault import ...`) and changing policy are operator-only: ask the user.
9. Never print, log, commit or ask the user for a credential. Never use
   `tailvault lease --reveal` unless the user explicitly asks for it.

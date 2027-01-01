# Approval notifications

Tailvault can tell the operator about new pending approvals, new agent access requests, agent secret writes and security
alerts (passkey added, passkey removed, sign-out everywhere, break-glass recovery and failed recovery attempts, enrollment, tailnet join). Channels are configured
with environment variables ([`configuration.md`](configuration.md)); set any combination and
restart. A notification is a prompt, not an approval: deciding needs a passkey in the console.

**What a notification carries:** approval id, agent id, node id, action (method, service, path),
rule id, the agent's reason (control characters stripped, length-capped), expiry, and a console deep
link. It never carries a secret value, a request body or a query string; the notifier type has no
field for them (tests plant a canary in the body preview and query and assert it never reaches any
channel or the audit log).

## Channels

| Channel | Variables | Notes |
|---|---|---|
| Webhook | `TAILVAULT_WEBHOOK_URL`, `TAILVAULT_WEBHOOK_SECRET` | JSON POST, signed when a secret is set |
| ntfy | `TAILVAULT_NTFY_SERVER`, `_TOPIC`, `_TOKEN` | plain-text body, `Click` header is the deep link |
| Telegram | `TAILVAULT_TELEGRAM_BOT_TOKEN`, `TAILVAULT_TELEGRAM_CHAT_ID` | plain text (no markup parsing) |
| Email | `TAILVAULT_SMTP_ADDR` (`host:port`), `_FROM`, `_TO`, `_USER`, `_PASSWORD`, `_TLS` | STARTTLS by default; `tls` for implicit TLS; `none` only for a relay you trust |

Notifiers dial through the same outbound dialer as the broker, so a self-hosted ntfy, webhook
receiver or SMTP relay on your tailnet is reachable in the default (embedded tsnet) mode. Redirects
are never followed. Error messages never include URLs, tokens or bot credentials.

## Delivery, retry and audit

Each notification is tried up to 4 times with exponential backoff (1s, 2s, 4s, plus jitter), within
2 minutes. HTTP 4xx (except 408 and 429) is treated as permanent and not retried. A failure never
affects the approval itself. Every notification ends in one audit event:

```
action: notify.delivery   actor: system/notifier   target: <channel>
decision: allow | deny    meta: {channel, event, attempts, outcome: delivered|failed,
                                 approval_id?, http_status?}
```

## Webhook schema `tailvault.notification/1`

```json
{
  "schema": "tailvault.notification/1",
  "event": "approval.requested",
  "approval_id": "ap_1",
  "agent_id": "agent-1",
  "node_id": "node-1",
  "kind": "http",
  "action": "DELETE github /repos/example/x",
  "service": "github",
  "rule_id": "r1",
  "reason": "cleanup",
  "expires_at": "2026-12-03T12:15:00Z",
  "url": "https://vault.example.ts.net/ui/approvals?id=ap_1"
}
```

An access request alert has `event` `access.requested`. It names the agent (`agent_id`, and
`agent_name` as the agent declared it), `node_id`, `path_count` (how many paths, never the paths),
`expires_at` and a `url` that opens the Approvals screen. `reason` is cut to 80 characters. Agent
name and reason are untrusted plain text in every channel. One alert is sent when a request is first
stored; an identical repeat of a pending request sends none. The other fields (`approval_id`,
`action`, `service`, `rule_id`) are empty. `agent_name` and `path_count` appear only on this event.

Other `event` values: `secret.written`, `secret.export` (a folder was exported for another vault: the text carries the number of
secrets and the folder, never a path list or a value) and the audit action name of a security alert (for example
`operator.recovery` or `operator.passkey.added`). Fields are only ever added within `/1`; a removal or type change bumps the
version. `internal/approval/testdata/webhook_v1.golden.json` pins the shape.

### Verifying the signature

Headers: `Tailvault-Timestamp: <unix seconds>` and
`Tailvault-Signature: sha256=<hex>` where the value is `HMAC-SHA256(secret, timestamp + "." + raw body)`.
Verify over the raw bytes, compare in constant time, and reject timestamps older than a few minutes
(replay).

```python
import hmac, hashlib, time

def verify(secret: bytes, ts: str, body: bytes, sig: str) -> bool:
    if abs(time.time() - int(ts)) > 300:
        return False
    want = "sha256=" + hmac.new(secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, sig)
```

Without `TAILVAULT_WEBHOOK_SECRET` the webhook is unsigned; only do that on a private network.

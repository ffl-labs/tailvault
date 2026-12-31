# Audit forwarding

The console's **Export JSONL** button (Audit page) downloads the log on demand, and `tailvault audit tail`
streams recent events from the CLI. Forwarding streams it to a
syslog collector (RFC 5424) as it is written. Set `TAILVAULT_AUDIT_SYSLOG_ADDR` (`host:port`),
optionally `TAILVAULT_AUDIT_SYSLOG_PROTO` (`tcp+tls` default, `tcp`, `udp`) and
`TAILVAULT_AUDIT_SYSLOG_HOSTNAME`, and restart.

Like notifications, the collector connection uses the vault's outbound dialer, so a collector on
the tailnet is reachable in the default tsnet mode. Prefer `tcp+tls`; `tcp` and `udp` are for a
collector on a network you trust. UDP is best effort and can lose events.

## Delivery semantics

At-least-once. The forwarder keeps a cursor (last forwarded `seq`) in the data directory
(`audit-forward-syslog.cursor`) and advances it only after a successful write. After a crash or a
collector outage events are re-sent from the cursor, so **de-duplicate on `seq`**. On first start
the whole existing log is forwarded. Failures back off up to 60 seconds and are logged without event
content. The tamper-evident hash chain is not verified by the collector; use `tailvault audit verify`
on the vault.

## Message format

```
<PRI>1 TIMESTAMP HOSTNAME tailvault - ACTION [tailvault@32473 seq="N" schema="tailvault.audit/1"] JSON
```

- Facility 13 (log audit). Severity 4 (warning) for denials and failed outcomes, else 5 (notice).
- Events such as `operator.session.create` (each operator sign-in) and `operator.passkey.added` arrive like any
  other action.
- Over TCP/TLS each message is framed by octet counting (RFC 6587): `<length> <message>`.
- `MSGID` is the audit action. The structured-data ID uses 32473, the IANA documentation PEN;
  a registered number is on the [roadmap](roadmap.md).

## Event schema `tailvault.audit/1`

The JSON message body. Optional fields are omitted when empty.

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | always `tailvault.audit/1` |
| `seq` | integer | position in the hash chain; unique, increasing |
| `ts` | string | RFC 3339, UTC, nanosecond precision |
| `actor_type` | string | `agent`, `operator`, `system` |
| `actor_id` | string | agent id, operator login, or component name |
| `node_id` | string | tailnet node of the caller |
| `action` | string | dotted action name, for example `broker.request`, `approval.decide`, `notify.delivery` |
| `target` | string | what was acted on (service and path, approval id, channel) |
| `decision` | string | `allow`, `deny` or `needs_approval` |
| `rule_id` | string | policy rule that decided |
| `status` | integer | HTTP status returned |
| `latency_ms`, `bytes` | integer | request timing and size |
| `meta` | object | action-specific metadata; never secret values |
| `hash` | string | hex chain hash of the event |

Compatibility: fields may be added within `/1`. Removing or retyping one, or changing the meaning of
an existing field, bumps the schema to `/2`. The set of `action` names grows over time; treat
unknown actions as opaque. `internal/auditfwd/testdata/syslog_v1.golden` pins the exact wire format.

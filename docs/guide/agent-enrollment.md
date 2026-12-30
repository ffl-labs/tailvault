# Enrolling an agent: what the agent does, what each error means

This is the page an agent follows to get itself access to a Tailvault vault with **one command**, and the page
an operator can paste from. The operator's side (the one-time tailnet setup and approving the request) is in
the [operator guide](operator.md#2-onboard-an-agent-host). The same instructions are served by every vault at
`GET /llms.txt` (section 0). Design and threat model:
[`docs/design/agent-enrollment-one-request.md`](../design/agent-enrollment-one-request.md).

## The snippet

Put this in the agent's instructions (an `AGENTS.md`, a system prompt or a skill). It is complete: nothing else
is needed to enroll.

```text
To get access to Tailvault, run exactly one command on the host that will run you:

    tailvault enroll <vault-url> --same-as <profile> --reason "<why you need access>"

<vault-url> is what the operator told you (for example https://vault.example.ts.net:8443). Use
--same-as <profile> only if the operator named a profile; otherwise use one of
--template builder-namespace-only, --template hermes-like or --template ci.

The command prints a request id (enr_...). Tell the operator, in one sentence: "Please approve request <id>
in the Tailvault console." Then wait. That approval is the only thing the operator does. When the command
ends it has enrolled you; check with `tailvault whoami --json`.

If the command prints an error, it also prints the one thing to do next. Tell the operator that sentence
word for word, do only what it says, and stop. Never write policy YAML, never edit or ask for a tailnet
policy change, never create, request or paste an auth key, never run `tailscale up`, `tailscale set` or
`tailscale logout`, never retag this machine, never start tailscaled yourself, and never retry in a loop.
If you do not know what to do, stop and tell the operator what the command printed.
```

Why those prohibitions: the host's own Tailscale login is the operator's identity (retagging it breaks their SSH
and ACLs), an auth key is a credential you must never hold or mint, and every vault-side change is made by the
operator with a passkey, not by you. `tailvault enroll` creates and manages its own private, shielded
userspace node when the host is not already a tagged agent node. It does not read, change or restart the
host's `tailscaled`.

## What it does on your host

1. Creates an Ed25519 key (`~/.config/tailvault/agent.key`, mode 0600) and prints its fingerprint. The operator
   compares it with the one on the approval card.
   If the vault cannot be reached, the key stays on disk. This is harmless: it is only your own key, and
   the next `tailvault enroll` reuses it.
2. Files one signed request (name, host, your reason, the access you asked for). It never sends policy.
3. Waits for the operator. Ctrl-C is safe; `--no-wait` returns after filing; `tailvault enroll --resume <id>`
   continues. Running `enroll` again never files a second request or creates a second node.
4. After approval, on a host that is not already a tagged agent node, it starts its own userspace
   `tailscaled` under `~/.local/state/tailvault/ts/` (own socket, own state, shields up, no proxy port) and joins
   it with a single-use key the vault hands over sealed. You never see or handle that key.
5. Binds the agent to that node. `tailvault whoami --json` lists exactly what you may do.

`tailvault enroll --leave --yes` removes the private node and local files. It does not revoke the agent: the
operator does that in the console. `tailvault enroll --install-service` writes a systemd user unit that starts
the private node at login.

## What each error means and what to tell the operator

The CLI prints the message in the third column. It is fixed text; relay it, do not paraphrase it. `<id>` is the
request id and `<vault-url>` the URL you were given.

| Code (exit) | Means | The CLI prints | You tell the operator |
|---|---|---|---|
| `not_agent_node` (31) | The call came from a user-owned, untagged device. That is the operator's own identity, not an agent node. | This node is not a tagged agent node. Run `tailvault enroll <vault-url>` on the host that will run the agent; it creates its own agent node. Do not tag this machine, edit the tailnet policy, or ask for an auth key. | Nothing yet. Run `tailvault enroll <vault-url>` on this host as written. |
| `not_granted` (10) | This node, or this person's device, may not file a request. Either it is not on the enrollment tag, or the login is not an operator, or the node is already an enrolled agent. | This node has no Tailvault grant. Tell the operator in one sentence that this node was refused, then stop. Do not edit the tailnet policy or try other nodes. | "The vault refused this node." Then stop. |
| `not_granted` (10), revoked key | This host's key belongs to an agent an operator revoked, and the request was signed with it. A revoked key never enrolls again. | This key belonged to an agent that was revoked. Run `tailvault enroll --leave --yes`, then `tailvault enroll <vault-url>` again to create a new key. | Nothing yet. Run the two commands as written; if it enrolls, ask them to approve the new request. |
| `profile_unknown` (32) | The profile or template you named does not exist (or names a service that was removed). | No such profile or template. Retry with `--template builder-namespace-only`, `--template hermes-like`, `--template ci`, or `--same-as <profile name the operator gave you>`. Do not write policy YAML. | Nothing, unless the retry fails; then ask which profile name they meant. |
| `enrollment_pending` (12) | Filed, not yet approved. | Ask the operator to approve request `<id>` in the Tailvault console; do not ask them to edit YAML. Then run `tailvault enroll --resume <id>`. It expires at `<time>`. | "Please approve request `<id>` in the Tailvault console." |
| `approval_denied` (20) | The operator rejected the request. | The operator rejected request `<id>`. Report that to the operator and stop. Do not file another request or work around it. | "Request `<id>` was rejected." Then stop. |
| `not_enrolled` (11) | The request expired before anyone approved it (15 minutes), or this host has no enrolled key. | Request `<id>` expired before it was approved. Run `tailvault enroll <vault-url>` again to file a new request. Do not ask the operator for anything else. | "The earlier request expired; I filed a new one, please approve request `<id>`." |
| `join_unavailable` (33) | The vault is not set up to create agent nodes for untagged hosts. | This vault is not set up to create agent nodes for untagged hosts. Tell the operator that and stop. Do not mint auth keys or run `tailscale up` yourself. | "This vault cannot create agent nodes for untagged hosts." Then stop. |
| `not_found` | The vault does not know this request from this node. | The vault does not know request `<id>` from this node. Run `tailvault enroll <vault-url>` to file a new request. Do not ask the operator for anything else. | Nothing. |
| `conflict` | The request clashes with an existing or earlier one. | The vault refused this request because it clashes with an existing or earlier request. Run `tailvault enroll --resume <id>` if you have a request id, otherwise tell the operator in one sentence and stop. Do not retry in a loop. | If you have no id: "The vault reported a clash for my request." Then stop. |
| `rate_limited` | Too many requests from this node. | Too many enrollment requests. Wait the time given by the vault, then run `tailvault enroll <vault-url>` once more. Do not retry sooner. | Nothing. |
| `invalid_request` | A field was refused (name, reason, template, profile). | The vault rejected the request fields. Check `tailvault enroll --help`, fix the flags (name, reason, template or profile) and run `tailvault enroll <vault-url>` again. Do not write policy YAML. | Nothing. |
| `bad_signature` | The vault could not verify the key or the clock. | The vault could not verify this host's key or clock. Check that the system clock is correct, then run `tailvault enroll <vault-url>` again. Do not create another key by hand. | Only if the clock is right and it repeats. |
| `upstream_error` | The vault could not reach Tailscale to create the node. | The vault could not reach Tailscale to create this host's agent node. Run `tailvault enroll --resume <id>` in a minute. Do not mint auth keys or run `tailscale up` yourself. | Nothing. |
| `sealed` | The vault is sealed. | The vault is sealed. Tell the operator in one sentence, then run `tailvault enroll --resume <id>` after they unseal it. Do not retry in a loop. | "The vault is sealed." |
| `internal` | The vault failed. | The vault hit an internal error. Run `tailvault enroll --resume <id>` once; if it fails again, tell the operator in one sentence and stop. | After a second failure: what it printed. |
| `step_up_required` | An action needs the operator at the console. | This action needs the operator at the Tailvault console. Tell the operator in one sentence and stop. | What it printed. |
| (local, exit 1) | This host cannot reach the vault URL. | this host cannot reach the vault at `<vault-url>`. Tell the operator in one sentence and stop. Do not change network or tailnet settings. | "This host cannot reach `<vault-url>`." |
| (local, exit 1) | There is no `tailscaled` binary for the private node. | tailscaled not found: install Tailscale, or set TAILVAULT_TAILSCALED to the tailscaled binary (tailvault does not install software) | "tailscaled is not installed on this host." (The operator installs it; you do not.) |

Two things that look like errors but are not: `pending: ...` printed with `--no-wait` means the request was filed
(exit 0); `already enrolled as agt_... ; no new request or node was created` means there is nothing to do.

## What not to do, and why

| Do not | Because |
|---|---|
| Write or ask for policy YAML | Access comes from the profile the operator approves. You name a profile or template; the vault expands it and shows the operator exactly what it grants. |
| Edit or ask for a change to the tailnet policy or ACL | The one-time tailnet setup is already done (the operator did it once for all agents). Nothing is needed per agent. |
| Create, request, read or paste an auth key | The vault hands the private node a single-use key, sealed to a key only your host holds. You never touch it. A key in a prompt, file or log is a leak. |
| Run `tailscale up`, `tailscale set`, `tailscale logout`, `--advertise-tags`, or start `tailscaled` yourself | The host's own Tailscale login is the operator's identity. `tailvault enroll` runs its own private node and never uses the host's. |
| Open a proxy or SOCKS port for the vault | The private node has none, on purpose: a local proxy would let any local user act as the agent. |
| File request after request | One request, one approval. A rejected request is a decision. An expired one is retried once. |

## Check it yourself

`e2e/suite/enroll_test.go` runs the real CLI against the real server for every row above that the vault can
produce (and `ui/e2e-journey/enrollment-journey.spec.ts` does it with a real passkey in a browser). A doc test
(`cmd/tailvault/docs_enroll_test.go`) fails if a message in this table differs from the one the CLI prints, or
if a snippet tells an agent to do anything on the "do not" list.

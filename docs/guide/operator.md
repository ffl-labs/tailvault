# Operator guide

For the human who runs a Tailvault vault. Examples use `tailvault.<tailnet>.ts.net`;
substitute your own tailnet. Deployment itself (picking a layout, keyd install, first boot)
lives in [`docs/deploy.md`](../deploy.md), [`deploy/RUNBOOK.md`](../../deploy/RUNBOOK.md) and
[`deploy/KEYD-INSTALL.md`](../../deploy/KEYD-INSTALL.md). This guide starts after the
vault is up and unsealed.

Two ways to act as operator:

- **The web UI** at `https://tailvault.<tailnet>.ts.net:8443/ui/`. Everything is here.
- **A few CLI commands** (`approve`, `policy`, `audit`, `secret move`, `secret delete`, `secret export-folder`, `transfer keygen`, `rewrap-keyd`, `import infisical`, `import file`, `import scan`, `import transfer`, `import bitwarden|1password|vault|keepass|doppler`). They cannot do a
  passkey assertion, so they borrow your console session: sign in to the UI, copy the
  `__Host-tailvault_session` cookie *value* from your browser, and put it in a file
  (mode 0600) or the environment:

  ```sh
  umask 077; pbpaste > ~/.tailvault-cookie        # or any way you like to write the file
  export TAILVAULT_URL=https://tailvault.<tailnet>.ts.net:8443
  tailvault audit verify --cookie-file ~/.tailvault-cookie
  ```

  `TAILVAULT_OPERATOR_COOKIE` holds the same value if you prefer an environment variable.
  Treat the cookie like a password: it expires (12 h idle, 24 h absolute) and sensitive
  actions still need a fresh step-up (below).

Actions that need step-up (a passkey assertion less than 5 minutes old): reveal a secret,
delete secrets (one or a batch), move or rename secrets, apply policy (including every change made with the access dialogs, removals
included, and approving an agent's access request), approve an agent enrollment, approve or deny a pending approval, create or delete a service, rotate a
secret, roll a secret back to an earlier version, set or remove the Tailscale join credential (Settings → Agent enrollment),
let an import compare its values with ones already stored (`tailvault import ...`), re-wrap the master key through keyd (`rewrap-keyd`),
add, rename or remove a passkey, sign out everywhere, and export the audit log (`format=jsonl`; the on-screen list needs only a session). A dry run or preview of any of these
changes (policy, delete, move) needs only a signed-in session. Creating a secret needs it too when the kind is `db_admin` or
`ssh_ca`, or when the path is one that a policy service injects or a lease provisions from.
Storing any other secret, revoking an agent and verifying the audit chain need only a signed-in
session.

## 1. Sign in and step up

1. Use a device that is on your tailnet and signed in with a login listed in
   `TAILVAULT_OPERATORS`. A request from any other node is refused before the passkey is
   even asked for.
2. Open `https://tailvault.<tailnet>.ts.net:8443/ui/` and sign in with a passkey.
3. The first time (right after `tailvault server --init`) register a passkey. `--init` prints a
   **one-time setup code** next to the recovery kit; the register screen asks for it. Type or paste it
   into the **Setup code** field (it is sent in the request body, never in a URL). It is stored only
   as a hash, is checked in constant time, wrong attempts are limited per device, and the first
   stored passkey uses it up, so keep it with the kit until then. One passkey is enough to sign
   in and no hardware key is needed, but **we strongly recommend a second** on a separate device (a
   phone, another computer or a hardware key): with only one, losing it means using the recovery kit.
   The setup screen offers this right away: you sign in with the first passkey and land on
   **Settings → Passkeys**, where you add the second (now or later). The first passkey closes first-run
   registration, so adding any other needs you signed in.
4. When an action needs step-up, the UI asks for your passkey again. The assertion is good
   for 5 minutes. If the page shows `step_up_required`, just repeat the action after the prompt.

The seal chip on **Pulse** shows `Sealed: <reason>` or `Unsealed`. Sealed means every API
route answers `sealed`; see [break-glass](#11-break-glass-with-the-recovery-kit) and
[keyd reboot](#10-day-2-operations).

### Manage passkeys (Settings → Passkeys)

The table lists each passkey's name, authenticator model (when its AAGUID is known), created and
last-used times, a short fingerprint and a **this device** marker for the passkey behind your
current session. It never shows public keys or credential IDs.

- **Add** a passkey from a new authenticator (step-up). An authenticator that already holds a Tailvault
  passkey is refused.
- **Rename** needs step-up.
- **Remove** asks you to confirm, then needs a fresh step-up made with a **different** passkey than the one
  you are removing, so a stolen key cannot delete your others. The last passkey can never be removed, and
  the UI warns when fewer than 2 would remain. Removing a passkey ends every session that was signed in or
  stepped up with it (if that includes the one you are using, you are sent to the sign-in page).
- **Sign out everywhere** (step-up) ends every other session of your login; the current one stays.

Every add, rename, remove, sign-out-everywhere and recovery writes an audit event
(`operator.passkey.added`, `operator.passkey.renamed`, `operator.passkey.removed`,
`operator.sessions.revoked_others`, `operator.recovery`). Every sign-in writes `operator.session.create`
(login, node and passkey ID; never the session cookie). Adding a passkey, removal, sign-out-everywhere
and recovery also send a notification on every channel you configured ([Notifications](#notifications-and-audit-forwarding)).

### Security alerts (inbox)

Removing a passkey, signing out everywhere and every recovery attempt also raise an entry in the
console's **Security alerts** inbox (`GET /v1/operator/alerts`, acknowledged with
`POST /v1/operator/alerts/ack`). The inbox is built from the audit events `operator.passkey.removed`,
`operator.sessions.revoked_others` and `operator.recovery` (wrong kit or good kit); it is not stored
separately. Acknowledging clears what you have seen, per operator. An acknowledgement never covers a
row the list did not show (a long feed is truncated and `ack_through` says how far an ack may go), and
a successful recovery with the kit is always listed until you acknowledge it. If you see an entry you
did not cause, treat it as an incident: check **Audit**, then [replace the kit](#11-break-glass-with-the-recovery-kit).

### Which authenticators work

Tailvault asks for a **discoverable credential with user verification** (passkey sign-in has no username),
so an authenticator must be:

- FIDO2 / CTAP2 with resident (discoverable) credentials, and
- able to verify you (PIN, biometric or device unlock). For a hardware key, **set a PIN first**
  (for example `ykman fido access change-pin`); without one the key cannot do user verification and
  registration or sign-in fails.

**U2F-only keys (older FIDO U2F security keys) will not work**: they have no discoverable credentials and
no user verification.

One is required. Strongly recommended: register **at least two**, ideally one **roaming hardware key** (YubiKey 5 / Bio, Feitian, Token2
and similar) and one **platform passkey** (Windows Hello, Touch ID / iCloud Keychain, Android / Google
Password Manager). The hardware key survives the loss of a laptop or phone; the platform passkey is the
everyday one. Keep a third on a second hardware key in a safe if you can.

### Lost every passkey: recovery

If no passkey is left, use the recovery kit (the one `tailvault server --init` printed; see
[§11](#11-break-glass-with-the-recovery-kit)):

1. From a device on your tailnet owned by an operator login (tagged nodes and other users are refused),
   open the console sign-in page and choose **Lost all passkeys?**.
2. Paste the kit. The server unwraps `mk_wrapped_recovery` and compares the result with the vault key in
   constant time. At most 5 attempts per minute per device (like unseal). The vault must be unsealed.
3. On success **all of your passkeys and sessions are revoked** and a **one-time, 15-minute registration
   window** opens for your login on **that node only**. Register a new passkey on that device. The window
   closes after that registration or 15 minutes, whichever comes first; if it lapses unused, run recovery
   again. Then sign in and add a second passkey.
4. The attempt is audited (`operator.recovery`, decision `deny` for a wrong kit, `allow` for a good one, with
   node and peer) and, on success, an alert goes to every notification channel you configured. If you did not do it, treat the
   vault as compromised and [replace the kit](#11-break-glass-with-the-recovery-kit).

The same route works when no passkey was ever registered. Use it if you lost the setup code, or if
the vault was initialised by an older version that did not print one: such a vault refuses the first
passkey with a message that points here, and the kit opens the window. No setup code is needed inside
a recovery window. The same applies to a second operator login that has no passkey yet: the setup code
is spent by the first operator, so that login opens its registration window with the kit.

No other path opens registration once passkeys exist. This replaces the old manual database edits
(the operator-recovery flow replaced it).

## 2. Onboard an agent host

Short version: set up your tailnet **once**, then for every agent **tell it the vault URL and approve one
request**. You never write YAML, edit the tailnet policy per agent, create an auth key or move a file between
machines. Design and threat model:
[`docs/design/agent-enrollment-one-request.md`](../design/agent-enrollment-one-request.md).

### One-time setup (once per tailnet, not per agent)

Merge the block that `tailvault policy generate --enrollment` prints into your tailnet policy (Tailscale
admin console, Access controls). That is the whole step:

```hujson
"tagOwners": { "tag:tailvault-agent": ["autogroup:admin"] },
"grants": [
  { "src": ["tag:tailvault-agent"], "dst": ["tag:tailvault"], "ip": ["tcp:8443", "tcp:8080"],
    "app": { "tailvault.local/cap/agent": [{ "enroll": true }] } }
]
```

The one tag may only *knock*: it reaches the vault's two ports and carries `{"enroll": true}`, which grants no
data access. Everything an agent can do comes from the vault profile you approve. Before you paste it, read
the three warnings in
[`docs/tailnet-policy.md`](../tailnet-policy.md#agent-enrollment-setup): replace the default allow-all rule,
add no rule that has the tag as a destination, and do not make the tag an owner of another tag.

**If your agents run on machines that are not already tagged nodes** (your laptop, a server you also use), the
same sitting has one more action, because such a host cannot tag itself and you must not retag it: create a
Tailscale OAuth client with the `auth_keys` scope only and exactly one tag (`tag:tailvault-agent`), and paste
it once into **Settings → Agent enrollment** (passkey step-up). The vault then mints one single-use key per
approved host. Without it, those hosts get `join_unavailable` and nothing else changes. Steps and what the vault
does with the client: [`docs/tailnet-policy.md`](../tailnet-policy.md#agent-enrollment-setup). Hosts that
already carry the tag need nothing beyond the block above.

### Per agent: two steps, one of them yours

| # | Who | What |
|---|---|---|
| 1 | You, to the agent | Tell it the vault URL, and the access if you care: "Enroll with Tailvault at `https://vault.example.ts.net:8443`, same access as `hermes`." |
| 2 | **You (the only operator action)** | Agents → **Enrollment requests**: check the card, press **Approve with passkey**, touch your key. |

That is all. The agent runs `tailvault enroll <url>` itself (its instructions are in
[Enrolling an agent](agent-enrollment.md) and `GET /llms.txt`), prints a request id and waits; when you
approve it finishes alone, including its own private network node if its host is not already tagged.

**What the card shows** (computed by the server, so what you read is what is applied): who asked (login and
node, from the tailnet, not from the agent), the host name, name and reason the agent wrote (labelled
*unverified*), the key fingerprint, the access, a plain-language summary of what it grants, and warning flags
(new profile, write methods, shared profile, profile pinned to other tags, look-alike requests). Compare the
**fingerprint** with the one in the agent's terminal.

**Access presets.** The agent asks for one of: `--same-as <profile>` (it attaches to that profile; a later edit
to the profile applies to both, and the card says so; choose **Own copy** on the card to give it its own copy),
`--template builder-namespace-only | hermes-like | ci` (a new profile generated from a built-in template), or
`--profile <name>`. **Change access** on the card replaces what was asked for; the card shows
*requested X, approving Y*. Templates never grant reveal, auto-enrollment, static or SSH-certificate leases.

**Other outcomes.** **Reject** (no passkey needed) tells the agent to stop. A request nobody decides expires
after 15 minutes (`TAILVAULT_ENROLL_TTL`); the agent files a new one. If someone edits the policy while your
card is open, approval is refused with a conflict and the card reloads; nothing is applied over the edit. Each
step is on the audit chain (`enrollment.request`, `.approve`, `.reject`, `.expire`, `agent.bind`). Once an agent
is bound to its node, that node cannot file another request. To remove an agent, revoke it under Agents.

A node that is refused is told so in fixed words, and nothing it prints suggests editing the policy or
minting a key. The messages and what each error means: [Enrolling an agent](agent-enrollment.md#what-each-error-means-and-what-to-tell-the-operator).

### Legacy: tag, grant, profile, enroll, approve (four steps by hand)

> **Legacy.** This is how agents were onboarded before one-step enrollment. It still works, and
> `enrollment: auto` fleets of already-tagged hosts still use it, but it needs a tailnet edit per agent tag, a
> hand-written profile, a hand-made auth key for untagged hosts and a separate approval. Prefer the section
> above. The console's **Policy → Profiles → Add agent** wizard produces exactly this flow.

**Fastest legacy path: Policy → Profiles → Add agent.** Enter the agent's name and the services (GET
paths) and secret folders it may use. The console creates a minimal profile (enrollment needs
your approval, one tag `tag:agent-<name>`, GET only, no leases, no reveal; passkey step-up), then
shows the tailnet policy to paste (tagOwners and the grant), the steps to create a one-off
pre-authorised auth key for that tag in the Tailscale admin (the vault never holds your
tailnet API key), and a ready prompt for the agent. The agent follows `/llms.txt` section 0
(its LEGACY block): it downloads the CLI from the vault (`/download/tailvault-<os>-<arch>`, checked against
`/download/SHA256SUMS`) and runs as its own userspace Tailscale node, so your own machine is
never retagged. A call from an untagged, user-owned device to an agent endpoint is answered
`not_agent_node`. The manual steps below are what the wizard automates.

Four things have to line up: a tailnet tag, a grant, an enrollment, and your approval.

1. **Tag the host.** In the Tailscale admin console policy (tagOwners), add one tag per agent
   host or class, for example `tag:agent-claude`, owned by `autogroup:admin`. Join the host
   with it: `sudo tailscale up --advertise-tags=tag:agent-claude`. Only do this on a machine
   that is dedicated to the agent: it stops being your user device (your SSH access and ACLs
   for it change). For a machine you use yourself, give the agent a separate userspace node
   with a tagged auth key instead (see the [agent guide](agent-quickstart.md#setting-up-a-new-host)).
2. **Grant it.** Merge a grant like this into your tailnet policy (see
   [`deploy/tailnet-policy.hujson`](../../deploy/tailnet-policy.hujson) for the full
   snippet). `profiles` names the vault profile(s) this tag may enroll as:

   ```json
   {
     "src": ["tag:agent-claude"],
     "dst": ["tag:tailvault"],
     "ip":  ["tcp:8443", "tcp:8080"],
     "app": { "tailvault.local/cap/agent": [{"profiles": ["claude-code-builder"]}] }
   }
   ```

   Tailscale tags do not support wildcards, so list each agent tag in `src`.
3. **Define the profile** in the vault policy (section 4) so that `claude-code-builder` exists
   and its `tailnet.tags` includes the tag.
4. **Enroll** on the agent host:

   ```sh
   tailvault enroll --profile claude-code-builder --url https://tailvault.<tailnet>.ts.net:8443
   ```

   This generates the Ed25519 key (a 0600 file under `~/.config/tailvault/`, or the
   keychain with `--keystore keychain`), submits the public key, and exits with
   `enrollment_pending` until you act.
5. **Approve** in the UI: **Agents → enrollment queue → Approve enrollment** (check the node,
   tags and key fingerprint match the host you just enrolled, then pass the passkey step-up).
   CLI equivalent, from the operator machine:

   ```sh
   tailvault approve --cookie-file ~/.tailvault-cookie           # list pending
   tailvault approve --agent agt_123 --cookie-file ~/.tailvault-cookie
   ```

   Profiles with `enrollment: auto` skip this step (use only for tagged, ephemeral fleets).
6. On the agent host, `tailvault whoami --json` now lists its services.

A node without a grant gets `not_granted`; a granted node that never enrolled gets
`not_enrolled` with the exact `tailvault enroll` command in the problem body.

## 3. Add a service from a preset and bind a secret

A *service* is one upstream API plus how the credential is injected. A *secret* is the value
that gets injected. The service points at the secret by path.

1. **Secrets → New secret.** Choose the kind (`api_key`, `password`, `generic`; `db_admin`
   and `ssh_ca` are for leases), a path such as `github/pat-acme`, and paste the value. It is
   encrypted immediately and never shown again except by an explicit reveal. If the path is in a
   folder an agent may write new versions to, the console warns that the agent could replace
   the secret; it is created either way.
2. **Policy → Services → New service.** Presets: GitHub, Anthropic, OpenAI, Slack, Cloudflare,
   Stripe, Proxmox API. A preset fills in the upstream, allowed host and injection rule. For
   GitHub that is `Authorization: Bearer {{secret}}` to `https://api.github.com`. Pick the
   secret path you just created and create the service (passkey step-up). (The Proxmox
   preset ships a placeholder host: edit it to your own PVE address and tick the service as
   `internal`.)
3. **Test.** Use the test-call button on the service's card on the **Services** page, or from
   an enrolled agent: `tailvault curl github /user --reason "smoke test"`. The call fails with
   `service_unknown` until a profile is granted the service, then with `path_not_allowed` or
   `method_not_allowed` until its rules allow the call (section 4).

Only services defined in the policy document can be granted to a profile (the profile
editor's service picker lists exactly those), so create services under Policy → Services or in
the `services:` block below. The **Services** page lists what the broker serves and offers
test call; it does not create services. A *stored* service saved earlier through
`PUT /v1/services/{name}` still shows there, marked **Stored only**, but no profile can be granted
it and every agent call to it is denied: recreate it under Policy → Services, then delete the
old one (Delete appears only on stored-only cards; policy services are removed under Policy →
Services, since `DELETE /v1/services/{name}` returns 404 for them). The APIs
behind this are `POST /v1/policy/services` and `POST /v1/secrets`.

### The secrets tree

**Secrets** shows every secret as a tree of folders built from the `/`-separated path
(`github/pat-acme` is `pat-acme` in the folder `github`). Single-segment paths sit in an
*Ungrouped* bucket at the end. Folders open and close with a click or the arrow keys, the
search box (focus it with `/`) filters by path and opens the matching folders, *Expand all* /
*Collapse all* act on the whole tree (your open folders are remembered per browser), and *Group
by None* shows a flat list. Selecting a secret opens its versions, author, rotation and
rollback. Agent-written secrets are marked. Nothing in the list shows a value; reveal is an
explicit step-up action ([§7](#7-reveal-and-rotate-a-secret)).

## 4. Control who can use what

Policy is deny by default: an agent can use only what a profile lists. You change that list by
clicking, not by writing YAML. Each change is shown as a preview in plain words (who gains or loses
which secrets, and whether each use asks you or goes through at once), and applying it takes one
passkey touch. Nothing is stored until you confirm. The YAML document is still the source of truth
and you can still edit it directly; that is the **Advanced** editor and [Appendix A](#appendix-a-policy-as-yaml-advanced).

Two words you will see everywhere:

- **Ask me each time**: every use of the secret waits in the Approvals inbox for you. This is the
  recommended tier.
- **Immediately**: the agent gets the value whenever it asks, and each use is audited.

There is no default tier. A secret under `restricted/`, and any `ssh_ca` or `db_admin` secret, can
never be granted this way. (They are reached through a service or a lease, [§6](#6-leases-postgres-ssh-certificate-static).)

### Who can use this

Open **Secrets**, select a secret (or a folder), and read **Who can use this**: one row per profile
that reaches it, the tier (*Ask me each time* or *Immediately*, or *Agent-written* for a secret an
agent created), the entry in the policy that decides, whether the path is protected, and the agents
that sit on that profile. On **Agents**, an agent's **Access** section answers the opposite question:
everything this agent can reach, grouped by tier, and the other agents that share its profile.
These views read the policy and change nothing; they never show a value.

For scripts and tests, the same answers are three operator-session GETs (an agent credential is
refused, nothing is audited):

- `GET /v1/access/secret?path=shared/dns/TOKEN` (add `&scope=folder` for a folder's direct
  children): per profile, the tier, the deciding entry (`via`), `protected`, and the bound agents.
- `GET /v1/access/agent/{id}`: what the agent reaches, the agents that share its profile, and how it
  is bound (`enrollment` row, or `legacy` ACL grant).
- `GET /v1/access/protected`: the protected list kept in the vault's `system` table, plus the
  entries inferred from every profile's `approve_operator_paths`.

Node tag gating is enforced at sign-in and is not part of these views.

### Grant and Remove

**Give access.** There are two ways in.

- *From a secret or folder* (*Who can use this* → **Give access**): choose how they may use it
  (**Immediately** or **Ask me each time**; a protected path starts on ask, and on any other path
  nothing is chosen for you), then tick one or more profiles. A profile applies to all of its
  agents; profiles that already have access are shown ticked and disabled. Under each ticked
  profile, **Show change** opens the change in words, for example "reporting may now request
  approved injection of …" and "reporting can use 1 secret, asking you each time". Read it, then **Grant access**. Each profile is its own grant: the server
  previews and checks it separately and you confirm each with its own passkey, one prompt per
  profile, in order. The results list one row per profile: *Granted*, *Already had it*, *Failed*
  (with the reason), or *Not applied*. While it runs the dialog cannot be closed.
  - A plan that needs an acknowledgement or a typed number (a protected path made *Immediately*, or
    50 or more secrets at once) is never applied in the batch. It is marked *Not applied*; its
    **Review and grant** opens the full dialog for that profile, where you tick and type as usual.
  - Each profile is applied only if the plan at the moment of the click still says what you read.
    If the policy moved in between (including after an earlier profile in the same batch), that
    profile is *Not applied* with "The policy changed since you looked"; **Back to the list**
    shows its new preview so you can read it and grant again. Nothing is applied as something other
    than what you read.
  - A profile that already has access shows **Change how it is used**, which opens the full dialog
    to switch between *Immediately* and *Ask me each time*.
- *From an agent's Access section* (**Add access**): pick the secrets or folders and a tier for
  that agent's profile. The dialog shows the change in words, for example "idle gains 2 secrets,
  asking you each time", plus the agents that share the profile. Read it, then **Confirm with
  passkey**.

**Remove access.** **Remove access** on a row takes that access away and the secret stays; it is the same dialog with the tier set to
none. Removing needs a passkey too: narrowing is a change like any other. It never deletes the secret; the
confirm line says "The secret stays".

**Delete secret.** **Delete secret** on a secret page is a different action: the secret and all its versions are gone for
every agent. It first asks you to confirm, showing the secret path and that it is gone for every agent, and then needs a
passkey. Use **Remove access** instead to keep the secret and take access from one profile. A secret that a service or lease
still uses refuses the delete. Bulk delete is below.

What the server enforces, whatever the console does:

- **Preview stores nothing and needs no step-up.** Apply needs a fresh passkey assertion for every
  change, narrowing included, and re-resolves your change under the policy lock. If the policy moved
  since you looked (another operator, a request approved a minute ago), apply is `409 conflict`, nothing
  is written, and the console shows the new preview to confirm again. A plan is never applied as
  something other than what you read.
- **Guardrails you must acknowledge.** A plan that makes a protected path *Immediately* raises
  `protected_immediate`; a plan that opens 50 or more secrets at once raises `wide_reach` and the
  console asks you to **type the number** to confirm (10 or more shows a warning only). Sharing a
  profile with other agents raises `shared_profile`, which is informational: you may acknowledge it, and
  it is never required. The server checks the acknowledgements against the flags it raised for exactly
  this plan: a missing required one (`protected_immediate`, `wide_reach`), one the plan did not raise, or
  a wrong count is
  `400 invalid_request` and nothing is applied.
- **No deny rule.** Removing one secret that a folder entry covers replaces the entry with the other
  secrets as literal entries (at most 25, otherwise the change is refused and you narrow it by hand);
  later additions to that folder are not covered. A removal that would leave the secret reachable
  through another rule is refused, and the message names the rule.
- **Own folder.** **Let it write in its own folder** (`own_folder`) gives an agent `agents/<name>/**` with the enrollment template's rules
  (writes need your approval by default). It is refused when that folder overlaps another profile's
  create, rotate or use paths, because agent names are not unique.
- **Write folder.** **Let this agent write here** is one picker for both: the agent's own folder (the first choice), a folder picked
  from the secrets tree, or a folder typed in. One passkey touch sets create, rotate and use for `<folder>/**` together, with the
  enrollment template's defaults, and you choose when new versions go live: after you approve them (the default) or at once. The
  preview says it in words and names **every** agent that shares the profile, because rules belong to the profile, not to one agent.
  It is refused (`400`, naming the field) when the folder is `restricted/` or under it, is a whole project, has a wildcard, overlaps
  another profile's create, rotate or use paths, or already holds secrets written by an operator or protected: a rotate rule lets an
  agent put a new version on any existing secret, so those must be moved out first (the message gives the count, never a path or
  value). The profile keeps one activation setting per rule: a profile that already writes elsewhere with the other activation is
  refused with a message to change it in the policy editor. Activation is never chosen by the agent. Use does not widen: it releases
  only agent-written secrets, not operator ones. The raw create, rotate and use lists stay available in the policy editor.
  The guard runs when access is granted. A secret an operator creates, imports (including an encrypted folder transfer) or moves into
  such a folder later would be rotatable by the agent, so **create** and **import** still succeed and say so in a warning that names
  the profile, and **move** is refused, as it is for any move that changes who can rotate a secret. Keep operator secrets out of
  folders an agent writes to unless you want the agent to replace them. `tailvault import` prints the warning for each created secret.
  The preview also names any service or lease (policy or stored) whose secret path is under the folder, whether or not the secret
  exists yet: the agent could create or replace the value it sends. That is a note; it does not stop the grant.
- **Audit.** `access.change` (action, profile, tier, counts, flags, digest prefix, never a value), then
  `policy.apply`. Both are written before the policy changes; if the audit write fails, nothing changes.
  For a write folder the event also carries the folder, the agent and the activation.

The API behind the dialogs is `POST /v1/access/changes/preview` and `POST /v1/access/changes/apply`
with a small typed intent (`grant`, `revoke`, `own_folder`, `write_folder`, `same_as`, `dedupe`, `split_profile`).
A `write_folder` intent is `{action, agent_id, folder, activate?}`; a tier in it is refused.
Apply takes the same intent plus the `plan_digest` from the preview.

### Same access as…

On an agent's **Access** section, **Same access as…** gives that agent what another profile has. Pick
the profile, then one of two modes (nothing is preselected):

- **Keep following it.** The agent's profile uses the same named list of secrets as the other profile. If
  the other profile holds the entries directly, they are first moved into a list (a *secret set*,
  named `<profile>-secrets` unless you rename it) that both use; the other profile's own reach is
  asserted unchanged. A later edit to the list changes every profile that uses it, and the preview says
  which ones.
- **Start from it, then diverge.** The agent's profile gets a one-time snapshot of the other profile's effective secrets
  (set entries included) that never follows later changes. Where both have a path, the narrower tier
  (*Ask me each time*) wins and the preview names it.

By default only the secret lists move. The change can also include services, leases and writes. Writes are
re-derived as the agent's own `agents/<name>/**`; the other profile's folder is never copied, and the
change is refused if that folder overlaps another profile's rules. The guardrails of a grant apply.

### Tidy up: share a list

When two profiles list mostly the same secrets, the profile form offers **Tidy up: share a list**. You
name the list; the secrets every chosen profile already has move into that list and each profile uses
it. It is a pure refactor: before anything is written the server asserts that **no listed profile can
reach anything it could not reach before, and loses nothing, and no tier changes**. If the planned
document would change anyone's reach, the change is refused (`409 conflict`, nothing written). The
preview reads "No agent's access changes". Profiles that share nothing in the same list are refused.

### Give this agent its own copy (split)

When several agents share one profile, an agent's **Access** section offers **Give this agent its own
copy**: it creates a new profile that starts as an exact copy and moves only this agent to it, so you
can then change one agent without touching the others. No agent's access changes, and the preview
says so. Constraints:

- Only agents enrolled through the one-step flow ([§2](#2-onboard-an-agent-host)). An agent bound by a
  tailnet grant (legacy) is refused, and the console shows the tailnet snippet to change instead.
- It is refused (`409 conflict`) while this agent has anything waiting for approval (a service call, a
  lease or use approval, or its own secret write; decide it first). Another agent's pending write on the
  same profile does not block it. It is `400 invalid_request` when the new profile name already exists.
- The profile row and the agent row change in one transaction, after the audit events `access.change`,
  `agent.profile.change` and `policy.apply`. The agent's running session continues on the new profile
  on its next call.
- State keyed by profile name does not move with the agent: an approval granted before the split no
  longer matches, so the agent asks again (fail closed), and its write and service rate windows start
  fresh.

### Access requests from agents

An agent that is refused a secret path asks you instead of giving up:
`tailvault access request shared/dns/TOKEN --reason "..." --wait` (exact paths, or `folder/` for the
secrets directly inside it; at most 10 entries; reason 8 to 280 plain characters, shown to you as
untrusted text). Requests wait on the **Approvals** screen, in a section headed **Access requests
(n)**; the Agents list marks agents with a request waiting. A request expires after 15 minutes, so each
new one also sends one alert on every notification channel you configured (agent, node, number of paths,
expiry and a link to the Approvals screen; the paths are not sent, and the reason is cut to 80
characters). Re-filing an identical pending request sends nothing. The alert is a prompt only:
approving still needs your passkey.

Each card shows the agent, its reason, and the **plan**: which exact secrets approval would grant,
which of them are protected, which cannot be granted and why, and the same preview a grant shows. You
choose the tier (*Ask me each time* is preselected), read the plan, and **Approve with passkey**, or
**Deny**. What to know:

- **The agent never learns what exists.** Filing is checked for shape only. A path that exists, one
  that does not, `restricted/`, an `ssh_ca` secret and a path the profile already has all get the same
  answer, so a request cannot be used to probe the vault. Everything that depends on the vault is in your
  plan, which only you can read.
- **Approval is a grant, digest-bound.** Approving applies the plan on screen as one access change
  (audited as `access.request.approve` then `policy.apply`). If the policy moved after you opened the card,
  or the secrets under a folder changed, approval is `409 conflict`, nothing is granted, and the card
  shows a fresh plan. A folder is expanded to the secrets directly inside it at the moment of
  approval, as literal entries. A request with nothing grantable, or more than 25 secrets, cannot be
  approved: deny it and ask for fewer, or grant the folder yourself.
- **The agent cannot pick the tier**, and cannot acknowledge a guardrail for you. The same
  acknowledgements as a grant are needed, checked against the plan.
- **Write folder requests.** An agent may also ask for one folder where it may create, rotate and use secrets:
  `tailvault access request --write-folder team/builds --reason "..."` (alone, or with paths; it counts as one of the 10 entries;
  no wildcard, a folder inside a project). The card gets a second block, **Wants to write here**, with the folder, every agent that
  shares the profile and the same checks as the picker: `restricted/`, operator-written or protected secrets already under it (the
  count), an overlap with another profile, a different activation than the profile already has. A flagged folder is left out and the
  rest of the request can still be approved. You choose the activation (new versions go live after you approve them, by default);
  the agent cannot. Approval applies the folder and any grants as one policy version with one passkey touch. Filing is shape-only
  as for paths, so the answer does not tell the agent whether the folder exists or conflicts. An older server answers `400` to the
  new field, and the CLI says so.
- **Limits.** An agent may have 3 requests waiting and 20 in an hour; over that it gets
  `rate_limited` with `retry_after_s`. An identical request while one is pending is the same request.
  Requests expire after 15 minutes (`access.request.expire`) and are kept for a week. Denying
  (`access.request.reject`) or letting one expire changes no access.
- Approve, deny and the list need an operator session; an agent credential is refused on all of them,
  and approving needs a fresh passkey.

### Writes to policy need a precondition

Every write of the policy document (the dialogs above, the Advanced editor, `PUT /v1/policy`, the
structured profile and service routes) is compare-and-set. Reads return an `ETag`; a write must
send it as `If-Match`. A write with no precondition is `428 precondition_required` (reload with
`GET /v1/policy` and send its `ETag`); a stale one is `409 conflict`. The console and `tailvault policy
apply` do this for you. Scripts that call the API must send it themselves, or `If-None-Match: *` for the
very first policy.

### Secret sets

A **secret set** is a named list of operator secret paths that several profiles can use, so a change to
the list reaches all of them. You create one with **Same access as… → Keep following it** or **Tidy up**, or in
YAML (`secret_sets:` and `secrets.use.sets:`; see
[the policy schema](../policy-schema.md#named-secret-sets)). A set holds only the two operator lists.
Editing a set changes every profile that uses it, so the preview names those profiles. Sets are a
schema-1 addition: a release that predates them refuses a document that has one and runs deny-all. Before
downgrading, run `tailvault policy export --expand` and apply that document (the same meaning, sets
inlined) to the older server; see [upgrading](../upgrading.md#3-rollback-limits).

## 5. Approvals inbox

**Approvals** lists pending requests: the exact HTTP line (method, path, body preview with
secrets masked), the agent and node, the matched rule, and the agent's stated reason
(`X-Tailvault-Reason`). Choose:

- **Approve once**: exactly this request, one use.
- **Approve 15m** (a window): the same agent and rule for that long.
- **Deny**.

Keyboard: `A` approves, `D` denies. Approving or denying needs the passkey step-up. Approvals expire
after 15 minutes. CLI:

```sh
tailvault approve --cookie-file ~/.tailvault-cookie                          # list pending
tailvault approve apr_123 --once --cookie-file ~/.tailvault-cookie
tailvault approve apr_123 --window 15m --cookie-file ~/.tailvault-cookie
tailvault approve apr_123 --deny --cookie-file ~/.tailvault-cookie
tailvault approve --all --cookie-file ~/.tailvault-cookie                    # every status
```

Before approving a destructive call, read the agent's reason and the request body. Tailvault
cannot tell a good reason from a prompt-injected one. The approval is the control.

**Approvals for secret use and secret writes.** Three kinds of request land here besides
brokered calls. A **secret use** (`tailvault run --secret` on a path under
`approve_operator_paths`) shows the secret paths and versions, the agent's reason and no value;
approving is *once* scope and bound to exactly that set of versions, so a rotation in between,
or a different set, asks again. A **secret write** (`activate: approve`) shows the path, a keyed
fingerprint and the reason. An **enrollment** shows the agent's key and node. Denying or letting
any of them expire releases nothing.

## 6. Leases: Postgres, SSH certificate, static

Leases are for credentials that cannot be injected into an HTTP call. Agents get them with
`tailvault run --lease NAME -- command`; the value lives in the child's environment only. They
are declared per profile under `leases:`, each naming a `secret:` path:

```yaml
profiles:
  claude-code-builder:
    leases:
      pg-analytics: { mode: dynamic, secret: pg/analytics-admin, role: readonly, ttl: 30m, max_ttl: 4h }
      ssh-prod:     { mode: ssh_cert, secret: ssh/ca, principals: [deploy], ttl: 10m, approve: true }
      legacy-smtp:  { mode: static, secret: smtp/relay-password, ttl: 15m, approve: true }
```

- **Postgres (`dynamic`).** Store an admin connection string as a `db_admin` secret (a Postgres
  URL such as `postgres://admin@db.<tailnet>.ts.net/analytics`, with the admin password in
  it). Tailvault creates a role named `tv_` plus random characters, with `VALID UNTIL`, `IN ROLE <role>`, and drops
  it at expiry or on revoke. The agent child gets `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`,
  `PGPASSWORD`. The `role` you name (`readonly`) must already exist in the database with the
  privileges you want agents to have.
- **SSH certificate (`ssh_cert`).** Create an Ed25519 CA key yourself
  (`ssh-keygen -t ed25519 -f ssh-ca -N ""`), store the private key file contents as an `ssh_ca`
  secret, then delete the local copy. Publish `ssh-ca.pub` on each target host:
  `TrustedUserCAKeys /etc/ssh/tailvault-ca.pub` in `sshd_config`. Certificates last 10 minutes
  or less, carry the listed `principals`, and are restricted to the agent's tailnet address.
  The agent passes its own ephemeral public key (`tailvault lease ssh-prod --pubkey key.pub`);
  under `tailvault run` the certificate is written to `$TAILVAULT_LEASE_DIR`;
  `TAILVAULT_SSH_CERT_FILE` holds only the file name, so the full path is
  `$TAILVAULT_LEASE_DIR/$TAILVAULT_SSH_CERT_FILE`.
- **Static.** Releases a stored value for a TTL, with approval and the agent's reason in the
  audit log. Last resort, for legacy systems that only take a fixed password.

Watch and cut them off: **Pulse** shows lease countdowns. The agent side has
`tailvault lease list` and `tailvault lease revoke lse_123`. `POST /v1/leases` is the API behind this; `DELETE /v1/leases/{id}` revokes.

## 7. Reveal and rotate a secret

- **Reveal** (Secrets → pick secret → Reveal value): needs passkey step-up, is written to the
  audit log *before* the value is returned, and the plaintext hides itself after 30 seconds.
  API: `POST /v1/secrets/{id}/reveal`. Agents can never do this.
- **Last use** (Secrets → pick secret → Last used): shows when a secret was last used, by which agent and how
  (`run` for `tailvault run`, `reveal` for an operator reveal, labelled as such), and how many times in the last 90 days.
  It is read from the audit log: nothing is stored and nothing extra is written when a secret is used. Only released
  uses count (`secret.use` with decision `allow`); a request that is merely waiting for approval, a denial and an
  old-path marker do not. A moved secret keeps its history, and a secret created again at an old path does not inherit
  the earlier secret's use. A secret that a service or lease references is used through the broker, which the audit log
  records by service name only, so it shows **Used by a service** and is never listed as unused. This also holds for
  a secret that a service or lease referenced at any time in the period (earlier policy versions and stored-service
  changes are checked, and a moved secret is followed to its new path; the secret page labels these as earlier references).
  Stored-service changes and removals are audited before they are made and refused if that fails. A stored service removed before the audit log recorded its secret cannot be known, so such a
  secret can still appear in the filter. If the reference lookup fails the report fails instead of guessing. The **Not used in 90
  days** filter in the secret list shows the rest (a secret created less than 90 days ago is not listed). If the audit log is younger than 90 days the console says
  "no use recorded since <date>" instead. API: `GET /v1/secrets/use` (`?idle_days=N` for the idle list; operator session only).
- **Copy value** (next to Reveal): same passkey step-up and audit entry as Reveal, but the value goes straight to the
  clipboard and is never rendered on the page.
- **Rotate** (Secrets → Rotate): needs passkey step-up. Paste the new value; it becomes a new version and the old
  versions are kept for 30 days for rollback. Services bound to that path use the new
  version. API: `POST /v1/secrets/{id}/versions`. Rotating at the upstream provider (issuing the new token) is still your job; do that first.

- **Move secrets** (Secrets → **Move secrets**; or **Move / rename…** on one secret): operator-only. Tick the secrets in
  the list (the box next to a folder ticks everything in it; the filter box narrows the list), then in
  step 2 choose a destination folder or **A new folder…** and type its path. With exactly one secret ticked, step 3
  offers an optional new name. Leave it empty to keep the name. **Type or paste paths instead** switches to a box
  with one `old new` pair per line (a `mapping.tsv` works as it is). Set how many days the old paths keep working
  (0 to 90; empty uses the server default). **Preview** shows every old → new path, the policy entries that will be
  rewritten and a check that each profile keeps exactly the access it had. **Move N secrets with one passkey**
  applies the whole batch with one step-up.
  CLI: `tailvault secret move --map mapping.tsv` (or `secret move OLD NEW`). The default is a dry run;
  `--apply` needs the step-up. `--grace-days` sets the grace period (0 to 90). The policy is
  rewritten in the same transaction, ids and versions are kept, and old paths keep working for the grace period
  (default 7 days, set on the server with `--secret-move-grace`), each use audited as `secret.alias_use`.
  Design: [secret-move.md](../design/secret-move.md).
- **Bulk delete** (Secrets → **Delete secrets**, or `tailvault secret delete PATH|FOLDER/ ... [--file LIST] [--apply]`): operator-only,
  all or nothing. In the console, tick the secrets to delete (a folder box ticks everything in it; the filter narrows the list;
  nothing under `restricted/` is offered), or choose **Type or paste paths instead** and list one path or `folder/` per line.
  Then press **Preview**. A path ending in `/` selects every
  secret below that folder. Preview lists what would go and anything blocking it (an unknown secret, or one still used by a
  policy service, a lease or a stored service). For each secret the preview also shows its last use and the profiles that
  can use it now, and warns when a profile can use it or it was used in the last 30 days. Warnings do not block: tick
  **Delete anyway** to enable the button. **Delete N secrets with one passkey** (CLI: `--apply`) needs one
  step-up for the whole batch. Each deleted secret is audited as `secret.delete` with `bulk: true`. The audit events are written
  before anything is deleted: if the audit log cannot be written, nothing is deleted. If the delete itself then fails, each event is
  followed by a `secret.delete.failed` event. Once the batch is committed the database's write-ahead log is truncated, so the deleted
  ciphertext does not linger in the `-wal` file (if a reader keeps it busy the server logs a warning and retries on the next
  delete). The same holds for deleting a single secret. A deleted secret is gone for every agent. By default it is moved
  to the trash, not destroyed: see **Trash** below. API: `POST /v1/secrets/delete` (`?dry_run=true` to preview).

  **Trash: deleted secrets wait for 7 days.** A delete moves the secret, with all its versions, into the trash
  (`--trash-retention`, default `168h`; `0` turns the trash off, so a delete destroys at once, as before; a negative
  value is refused at start-up). **Retention 0 also destroys what is already in the trash:** the reaper runs once at boot,
  and with the trash off it empties it, so restore what you need before you restart with `0`. It
  disappears from every list, from agents and from the policy's reach; its value stays sealed in the database and in
  every new backup until it is restored or destroyed. Secrets ▸ **Trash** (API `GET /v1/secrets/trash`; CLI
  `tailvault secret trash ls` or `tailvault secret trash list`) shows each entry with when it was deleted, by whom, when it will be
  destroyed and which policy entries went with it. Names and metadata only; agents cannot see the trash and a trashed
  path answers `not_found` to them.
  - **Restore** (console: **Restore**; CLI: `tailvault secret restore PATH|FOLDER/ ... [--id ID] [--apply]`; API
    `POST /v1/secrets/trash/restore`) puts the secret back at its original path with its id, created time and every
    version, so its use history carries on. It is a dry run first: the preview lists the profiles that can use the secret
    as soon as it is back, and warns when it lands in a folder where an agent may write new versions (the same check as
    create, import and move: an agent could replace an operator's secret there), when it has a version waiting for
    approval, and when it never had an active version. The real run needs one fresh passkey and the preview's
    `plan_digest`, and it plans again inside the transaction. A restore never overwrites: if a live secret now holds the
    path (for instance one created after the delete), it is refused and nothing changes; move or delete the live one
    first. A path that is the grace alias of a moved secret is refused too, in the preview and again inside the
    transaction: callers of the moved secret still resolve that path, so restore it after the alias expires. The grace
    aliases of a move are not restored. The approval of a pending version is checked again once the
    secret is live, so a version whose approval lapsed in the meantime is rejected, never activated.
    **The policy entries that went with the secret come back only if you tick them.** The preview lists each one with a
    tick that is off by default (CLI: `--regrant ENTRY`, repeatable). An entry whose profile or secret set no longer
    exists, that is under `restricted/`, or that the policy already has is shown as unavailable and cannot be ticked. Ticked
    entries are written in the same transaction and the same policy version as the restore, under the same single
    passkey, with the guardrails of any access change: the policy ETag as `If-Match` (`428` when missing, `409` when
    stale), a `plan_digest` that covers the ticks (ticking or unticking means previewing again), the reach check over
    every secret that would exist after the restore, and the `protected_immediate` and `wide_reach` acknowledgements with
    the typed count (CLI: `--acknowledge FLAG`, `--confirm-count N`). Nothing is put back without a tick. A ticked entry that
    would allow immediate use is refused while the entry that used to put the same path behind an approval (on the
    profile or in a set it uses) is not ticked too, so a partial tick cannot bring access back with less approval than it
    had; the console ticks the approval entry along with the immediate one, and the CLI prints the refusal. What counts
    is what applied when the secret was deleted, which each stored entry records (the profiles it applied to): an
    approval that came from a secret set that has since been removed, or that the profile no longer uses, still blocks
    the immediate tick. The refusal then says to untick the immediate entry and grant access from the access page,
    because ticking the approval entry would not bring the approval back. Ticking only the approval entry is allowed. When a ticked rotate entry would let agents write new versions over a restored
    operator secret, the preview says so. Wildcard and
    folder entries that still cover the path apply as they would to a new secret there.
  - **Destroy now** (console and `tailvault secret trash destroy PATH|FOLDER/ ... [--apply]`; API
    `POST /v1/secrets/trash/destroy`) removes entries for good and truncates the write-ahead log, with one fresh passkey
    and `secret.destroy` audited first. The preview returns a `plan_digest` over the entries it listed and the real run
    needs it: a copy trashed after the preview changes the selection, so the run is refused (`409`) instead of
    destroying something nobody saw. The delete dialogs offer **Destroy now** beside **Move to Trash**
    (`tailvault secret delete --destroy`, API `destroy: true`): **use it when a value leaked**, because the trash keeps the
    value in the database and in new backups until it is destroyed. Backups taken earlier keep their copy until they age out.
  - **Retention.** The hourly reaper destroys entries older than the retention and audits `secret.trash.purge` with a count only;
    with no audit log it skips the purge. Creating a secret at a trashed path is allowed, and trashed secrets do not count
    against an agent's `max_secrets`. Import to a path that only the trash holds is an ordinary create; an export carries
    live secrets only; the use report does not list trashed secrets and `policy cleanup` leaves their entries alone.
  - **Audit.** `secret.delete` (with `trashed: true` or `false`), `secret.restore`, `secret.destroy`, `secret.trash.purge`; each
    is written before the change and fails closed, and a change that then fails is followed by a `.failed` event.
  - **Keys and backups.** `rotate mk` re-seals trashed versions too, `backup verify` opens them, and a vault whose every
    secret is in the trash still proves its key at unseal.

  **The policy entries that name a deleted secret go with it.** Before this, a deleted secret left its exact-path entries
  in the policy, and any secret created or moved to that path later was granted again without anyone deciding it. Now the
  preview also lists, per profile and per secret set, every entry equal to a deleted path in `use.operator_paths`,
  `use.approve_operator_paths`, `use.paths`, `rotate.paths`, `create.paths` and the two lists of each secret set. A shared set
  names every profile that uses it. The same passkey touch deletes the secrets and writes the new policy version
  in one transaction. Rules:

  - **Wildcards are never removed unasked.** A folder or `*` entry that the delete leaves covering no secret is listed as
    "now covers no secret" with an untick-by-default box (CLI: `--clear-empty ENTRY`). Tick it to remove it too.
  - **Create entries** go with the secret by default. **Keep the create entries** (CLI: `--keep-create`) leaves them
    alone; it changes the plan, so the console asks for a new preview. Removing the last `create` or `rotate` path
    also clears that block's `activate` setting, which the policy does not allow without paths; the preview says so.
  - **An approval entry that still holds back a wildcard grant stays.** If `approve_operator_paths` lists the path and
    an `operator_paths` wildcard covers it, removing the approval entry would let a secret created there later be used
    without approval. The preview lists it as kept.
  - **Services and leases that name the secret still block the delete.** They are not edited. The protected-paths list is not
    edited either: a leftover protected entry only adds protection.
  - **Nobody gains access.** The server checks, for every profile, that use, create and rotate do not widen, and refuses the
    delete otherwise. The delete does take away the grants of the deleted secret: an agent that used it loses it.
  - **Comments.** The policy is written back as a whole, which drops YAML comments. The preview says so, and only when the
    stored policy has comments. A delete that edits no entry leaves the document (and its comments) alone.
  - **Stale plans.** The real run needs the policy ETag (`If-Match`; `428` when missing, `409` when the policy changed) and the
    preview's `plan_digest`, and plans again inside the transaction, so a policy edit, a service edit or a new secret in the
    folder between the preview and the apply refuses everything. A delete that edits no policy entry needs neither. Deleting one secret
    (`DELETE /v1/secrets/{id}`) takes its entries along the same way and needs `If-Match` when it would edit the policy; the
    console uses the same plan for one secret.
  - **Audit.** Every `secret.delete` event lists the policy entries removed with its secret and the policy versions, then
    the usual `policy.apply` follows.

- **Remove policy entries that point at no secret** (`tailvault policy cleanup`, API `POST /v1/policy/cleanup`): operator-only. For
  secrets deleted before a delete cleaned up the policy. The dry run (the default) lists every literal entry of the
  five lists and the secret sets that matches no secret now, with a tick per entry. An entry is ticked when its path was a
  secret in the audit history. An entry whose path never was, and every create entry, is not ticked: policy may be staged before its
  secrets exist. Wildcards are never listed. `--apply` needs a fresh passkey; `--include ENTRY` and `--exclude ENTRY` change the ticks.
  It has the same `If-Match` and `plan_digest` rules as the delete, and is audited as `policy.cleanup` before `policy.apply`.
- **Move a folder to another vault** (CLI only: `tailvault transfer keygen`, `tailvault secret export-folder`, `tailvault import transfer`).
  An encrypted file carries the current value of every secret in one folder from one vault to another. Nothing is shown,
  printed or logged on the way, the source is not changed, and the operator is the only one who can do it (agents are refused).
  Both vaults need a release that has it. Steps:

  1. **Destination:** `tailvault transfer keygen --out transfer-id.txt`. It writes an age identity file (mode 0600) on your
     machine and prints the public key. Nothing is stored in the vault. Give the public key to the source operator.
  2. **Source:** `tailvault secret export-folder shared/old/ --to age1... --out folder.tvxf` is a dry run: it lists the paths,
     kinds and anything that refuses the export, and reads no value. It refuses the whole folder for a path under `restricted/`,
     a secret with a version waiting for activation, more than 1000 secrets, or values that add up to more than 8 MiB. A secret an
     agent wrote is refused too, unless you add `--include-agent-written` (it then arrives as an operator-owned import and the agent
     that wrote it gets no access; an agent-written `db_admin` or `ssh_ca` secret can no longer be read by agents after the
     transfer, because only agent-written secrets of those kinds are released raw, and the dry run says so). Add `--apply` (with
     `--to` and `--out`; `--expires` sets how long the importer accepts the file, 1 minute to 72 hours, default 24 hours) and a fresh
     passkey to make the file. The vault opens the values and seals them to the destination's key itself, so the CLI only ever sees
     ciphertext. It prints the file's **SHA-256**.
  3. Copy the file to the destination any way you like. It is ciphertext.
  4. **Destination:** `tailvault import transfer folder.tvxf --identity-file transfer-id.txt --strip shared/old/` is a dry run. It
     decrypts the file on your machine and this vault plans the import (paths and kinds only are sent): old path, new path, kind,
     refusals, and a file **SHA-256**. **Compare that SHA-256 with the one the source printed, on the source operator's screen.**
     Do not compare it with a note that came along with the file: the age file stops edits, but it does not prove who made it;
     anyone who knows your public key can make a valid file with other values. The dry run also lists, for every new path, the
     profiles that could use it or rotate (overwrite) it the moment it arrives, and any service or lease that already names it:
     new secrets have no access by default, but a rule already in this vault that matches the new path (a folder wildcard, a
     service, a lease) applies at once. Policy itself is not carried: write the grants for the new paths yourself.
  5. `tailvault import transfer ... --apply --sha256 <digest from the source screen>` creates every secret or none, in one
     transaction, with one fresh passkey. They get origin `import` and the metadata keys `source`, `import_origin` and
     `transfer_id`; version 1 holds the current value (history is not carried). Any collision (an existing path or a live grace
     alias), an invalid path after the folder is removed, a duplicate target or a path under `restricted/` refuses the whole batch.
     On success the CLI deletes the transfer file and the identity file (`--keep-files` keeps them); if the reply is lost, run the
     same command again: when every target already carries the transfer id it answers "already imported" and changes nothing.
     `--apply` plans the import again and applies that fresh plan at once, so read the access lines it prints: a rule added
     since your dry run is shown there but not asked about. The vault reads a whole request within 30 seconds, so a large
     folder over a slow link can be cut off (nothing is written then); split it into smaller folders.

  Audit: the source writes `secret.export` (transfer id, count, folder, recipient fingerprint, paths) before any value is opened
  and `secret.export.sealed` (the file's SHA-256) before the file is sent; if either cannot be written, no file is sent. The
  destination writes `secret.transfer_import` first and fails closed; a failed attempt adds `secret.transfer_import.failed`.
  No value is in either. Your notification channels get an alert when an export happens (count and folder only), because one
  passkey now releases a whole folder. The expiry is checked by the importing CLI after decryption: it guards against importing a
  forgotten file by mistake, not against someone who holds the identity file. **Deleting the identity file is the real protection**;
  the key is made for one transfer so that deleting it ends the matter. API: `POST /v1/secrets/export` and
  `POST /v1/secrets/import-batch` (`?dry_run=true` to preview).

Rotate every credential after a suspected leak, and rotate every imported credential after a
migration (see [migrate-from-infisical.md](migrate-from-infisical.md)).

## 8. Read the audit log and run `audit verify`

**Audit** is a filterable timeline: actor, node, action, target, decision, matched rule,
status, latency and bytes. Request and response bodies are not logged unless a service sets
`log_bodies: true`. **Export JSONL** (needs step-up) produces a file for Loki, Vector or a SIEM
(`GET /v1/audit?format=jsonl`).

The log is hash-chained and checkpoints are signed and witnessed by keyd, so truncation or
edits are detectable:

```sh
tailvault audit verify --cookie-file ~/.tailvault-cookie
tailvault audit tail -n 50 --cookie-file ~/.tailvault-cookie
tailvault audit tail -f --json --cookie-file ~/.tailvault-cookie
```

`audit verify` prints `audit chain ok (head seq N)`, or `audit chain BROKEN at seq N: reason` and
exits **3**. In the UI, **Verify chain** does the same. Run it after restores and as part of
any incident review. Be careful when running a restored copy: it must not checkpoint against the
live keyd; see
[`deploy/RUNBOOK.md`](../../deploy/RUNBOOK.md#backups-hourly-snapshots-restore).

## 9. Revoke an agent

**Agents → pick the agent → Revoke agent.** Its sessions are deleted, so its next request fails. API:
`POST /v1/agents/{id}/revoke`. Revoking also revokes the agent's active leases (Postgres roles
are dropped) and expires its pending and approved approvals. An SSH certificate already issued
cannot be recalled: its lease is marked revoked, but the certificate stays valid until it
expires (10 minutes at most). If a lease cannot be revoked right away (for example the database
is unreachable), the lease reaper finishes it: it ends the leases of any agent that is no longer
active or whose key has expired. As a last resort, drop the Postgres role (`tv_` plus random
characters) in the database by hand. Then:

1. Remove the host's tag grant (or its profile) from the tailnet policy so it cannot enroll
   again.
2. Check **Audit** for what it did in the last 24 hours.
3. Rotate any secret it could reach if you suspect misuse. The agent never held the values,
   but it may have used them.

## 10. Day-2 operations

**Logs.** The server writes JSON log lines to stderr (level `info` by default; set
`TAILVAULT_LOG_LEVEL` to `debug`, `info`, `warn` or `error`). Read them with
`docker logs <project>-tailvault-1` (the name depends on your compose project) or `journalctl`
for a systemd install. Failed audit appends, rejected break-glass attempts and revoked agents
whose leases the reaper still has to finish are logged here.

**Backups.** There are two ways to take scheduled snapshots. Use one of them for a given target, not both.

- **Inside the server (tsnet mode).** Off by default. Set `TAILVAULT_BACKUP_TARGET` (`dir:/path`, `s3://...` or
  `restic:<repo>`) and the server snapshots itself: `TAILVAULT_BACKUP_EVERY` (default `1h`, minimum `1m`),
  `TAILVAULT_BACKUP_RETENTION` (default `720h`, the newest is always kept) and `TAILVAULT_BACKUP_KEEP` (also keep at most
  this many). A bad value stops the server at start. A cycle is skipped while the vault is sealed. The result is the `backup`
  block of `GET /v1/system/status` (`enabled`, `every`, `last_success`, `last_snapshot`, `last_error`, `last_error_at`).
  While the backups fail, the status is `degraded` with the warning `scheduled backup is failing: ...`. Details:
  [`docs/backup.md`](../backup.md#scheduled-backups-inside-the-server-tsnet-mode).
- **A separate process.** `tailvault backup --every 1h`. In the sidecar compose reference, the `backup` service (`deploy/compose/compose.sidecar.yaml`) runs `tailvault backup --every 1h`:
an encrypted `VACUUM INTO` snapshot (`tailvault-<UTC>.tvbk`) per hour into the target (default: the named volume
`tailvault-backups`), kept 30 days (newest always kept). If keyd is down a cycle fails and
retries the next hour. The job mounts `/data` read-only and needs the server running and migrated (compose
`depends_on` starts it after `tailvault`); with the server stopped, or right after an upgrade before the
server has migrated, the open fails and the next try is an hour away. To back up a stopped server run
the offline `tailvault backup --db vault.db ...` on the host. Read `docker compose logs backup`. One-off or off-site:

```sh
tailvault backup --db vault.db --target dir:/backups --keyd http://<keyd tailnet IP>:8443
tailvault backup --db vault.db --target "s3://bucket/tailvault?endpoint=https://s3.example" --keyd http://<keyd tailnet IP>:8443
```

Targets (local directory, S3-compatible, restic, with PBS as one example), retention and the
restore steps for each are in [`docs/backup.md`](../backup.md). Snapshots are ciphertext;
restoring needs keyd or the recovery kit. Back up keyd separately from the vault host. Any two of
{data, keyd KEK, recovery kit} recover the vault.

**Version.** `tailvault version` (or `--json`) prints the build and warns when it is unstamped (`dev`).
Deploy only stamped builds (release archives and images are stamped by GoReleaser; for your own
image pass `--build-arg VERSION=... --build-arg COMMIT=...`).
`GET /v1/system/status` also reports `audit_witness` (is keyd accepting the audit-key registration and
checkpoint pushes), `degraded` and `warnings` (a failing witness, an unreachable keyd, a failing scheduled backup, a version-skew
that cannot be checked, a possible database rollback); `keyd_healthy` is false while the witness is failing or keyd does not answer. Watch `degraded` and
`keyd_healthy`, not only `sealed`: an unsealed vault keeps serving while keyd is down (it never reseals),
but a restart in that window leaves it sealed until keyd returns or you use the recovery kit. Backups through keyd,
audit checkpoints and key rotation fail meanwhile. Stopping keyd is not an emergency stop; to cut agents off, stop
the vault and keep it stopped, because a vault that starts while keyd is up unseals by itself (details: [`docs/keyd.md`](../keyd.md#when-keyd-is-down)). An old keyd that
answers health but returns 404 for the witness endpoints shows up here. Key rotation has its own section
below. Moving the vault to a replacement keyd is covered by `restore --rewrap-keyd` further down.

**Update check (Settings → Updates).** The server looks for a newer release on a schedule and tells you in Settings: it shows
the version it runs, the latest release, when it last checked, the last error and the interval, and a small mark appears on
the Settings entry while a newer release exists (or keyd is behind). The notice links to the release notes and to
[`docs/upgrading.md`](../upgrading.md). It only checks: nothing is downloaded, installed or restarted, and you upgrade as
described there.

- **Interval.** Off, every 6 hours, daily (the default) or weekly, with a few minutes of random delay. The choice is stored
  in the database, survives restarts and applies at once. Changing it needs an operator session (no passkey) and is audited
  as `system.update_check.interval`.
- **Check now** runs one check immediately, at most once a minute. It works while the interval is Off. If GitHub answers
  that the address is rate limited, the server sends nothing more until the time GitHub named (at most a day).
- **What is sent.** One anonymous HTTPS `GET` to the GitHub releases API for this project, with the User-Agent `tailvault`.
  No version, host name, ID or cookie is sent, and the address cannot be changed. GitHub does see the vault's public IP
  address, as it would for any request. Off sends no automatic requests.
- **What is read.** Only the release tag, and only if it is exactly `vX.Y.Z` and the release is neither a draft nor a
  pre-release. The release link is built from that tag; no text from the release is stored or shown. A `dev` or otherwise
  unstamped build, or a version with a suffix, shows "cannot compare". keyd is compared the same way.
- **When it fails.** No internet, a proxy-only network, a timeout (10 seconds), a rate limit or an odd answer are shown as
  the last error in Settings and nothing else: the vault keeps serving, `degraded` is not set and the start is not held up.
  The last good answer stays visible.
- **Where to read it.** `GET /v1/system/updates` needs an operator session. It is deliberately not part of
  `GET /v1/system/status`, which anyone on the tailnet can read.

**Rollback check after unseal.** Each time the vault unseals, it compares its audit log head with the head keyd
witnessed. If the database is older than what keyd saw (for example an old copy was put back), the vault keeps
serving but reports `audit_witness.rollback`, sets `degraded` and adds the warning `possible database rollback: ...`.
Put the current database back, or, if going back in time is what you meant, run
`tailvault restore --accept-rollback` (see **Restore** below).

**Restored onto a different node.** keyd binds the wrapped master key to the node that wrapped it. If the vault
returns as a different tailnet node, it stays sealed with a `keyd refused unwrap: invalid_request` reason. Unseal it with the
recovery kit ([§11](#11-break-glass-with-the-recovery-kit)), then run
`tailvault rewrap-keyd --url https://tailvault.<tailnet>.ts.net:8443 --cookie-file ~/.tailvault-cookie`
(API: `POST /v1/system/keyd-rewrap`; there is no console button; needs a fresh step-up, audited as `system.keyd_rewrap`). The next restart then
unseals by itself. Take a fresh snapshot afterwards. See [`docs/backup.md`](../backup.md#after-a-restore-onto-a-different-node-re-wrap-the-key).

### Keep the tags setting (tsnet mode)

Keep `TAILVAULT_TS_TAGS` set for the life of the node. Only the auth key is first-join only: delete it
after the node appears, but leave the tags line in place. The one exception is Headscale, where the tag
rides on the pre-auth key and the setting stays empty ([headscale.md](../headscale.md#tags)).

On every start tsnet sends the configured tags to the control server. If you remove the setting from a node
that was started with tags, the server now exits before contacting the control server and names
`TAILVAULT_TS_TAGS` and the tags it found in the stored node state. Put the setting back and restart; the node
keeps its identity. If the state file cannot be read, the server logs a warning and starts anyway.

If a node has already been logged out (the start error says it has stored state but is logged out or its node
key expired), recover it without losing the node:

1. Put `TAILVAULT_TS_TAGS` back to the node's tags.
2. In the Tailscale admin console create a single-use, pre-authorised, non-ephemeral auth key for the same
   tag, with a short expiry.
3. Write it to the auth key file (`TAILVAULT_TS_AUTHKEY_FILE`), or set `TAILVAULT_TS_AUTHKEY`, and restart.
   Keep the state directory: the node keeps its id and name, and keyd still unseals it.
4. Once the node is up, delete the auth key line and file and restart once more.

On Headscale, leave `TAILVAULT_TS_TAGS` empty in step 1 and create the key in step 2 with
`headscale preauthkeys create --user <user-id> --tags <tag>` instead.

This applies to tsnet mode. In sidecar mode the vault ignores `TAILVAULT_TS_TAGS`; the tags are set on the
Tailscale container (`--advertise-tags`).

### Notifications and audit forwarding

You are the only human in the loop, so tell the vault how to reach you. Set one or more of the
webhook, ntfy, Telegram or SMTP variables from [`configuration.md`](../configuration.md) and restart
the server; a notification (approval id, agent, action and path names, a console link, never a
secret value) is sent for every new pending approval, new agent access request and security alert. Delivery is retried with
backoff and each outcome is written to the audit log as `notify.delivery`. A notification never
approves anything: open the link, sign in and decide in the console. Details and the webhook
signature check: [`notifications.md`](../notifications.md). To stream the audit log to a syslog
collector, see [`audit-forwarding.md`](../audit-forwarding.md).

v1 has one human operator (any number of passkeys and devices) and agent profiles. If several
people need to approve, they share that operator's trust; see
[threat model §5.9](../threat-model.md#59-multi-operator-and-multi-tenant-use).

### Key rotation and crypto-shredding

Three keys protect the data: each secret has its own data key (DEK), the master key (MK) wraps
every DEK, and keyd's key-encryption key (KEK) wraps the MK. The recovery kit wraps the MK a
second time. Rotate the level that was exposed.

**Rotate the master key** (`tailvault rotate mk`) after a kit leak, a suspected MK exposure (a core
dump, a stolen process image), or to retire a kit. Stop the server first. The command takes an
exclusive advisory lock on `<db>.lock` that every open vault database holds shared, so while a
server (or `backup`, or any other `tailvault` process) has the database open, `rotate mk`, `recovery
regenerate` and `keyd rotate --rewrap` are refused with a `conflict` problem (exit 29, not
retryable) and change nothing. The lock lives in the kernel and disappears with the process, so a
crashed server never blocks rotation. (On platforms without `flock` the guard is absent and "stop the
server" is a rule only.)

```sh
tailvault rotate mk --db vault.db --keyd http://<keyd tailnet IP>:8443 --reason "kit seen by contractor"
```

It prints the **new recovery kit once**. Store it offline. In one database transaction it: generates
a new MK; opens every secret version (including superseded ones inside the rollback window) and
re-seals it under the new MK with a fresh DEK; recomputes the keyed fingerprints; writes the new
keyd copy, the new recovery copy and the new `mk_check`; and appends a `system.mk_rotate` audit event
that carries the old and new audit public keys. The audit checkpoint key is derived from the MK, so
`audit verify` checks older checkpoints under the retired key listed in that event and newer ones
under the new key. A transition is authenticated, so a database writer cannot invent one: the event
must carry a signature by the retired audit key over its own seq, the previous event's hash and both
public keys; a checkpoint at exactly its seq must verify under the new key; each transition's retired
key must equal the previous transition's new key; and, when the vault is unsealed, the last new key
must be the current audit key. Anything else fails `audit verify` at the event's seq. The same
backup key derivation moves to the new MK, so restart the server (and the
`backup` service) afterwards, then take a fresh snapshot.

*Crash safety.* Nothing in the database changes until the single commit, and keyd's wrap of the new
MK happens before it and is useless on its own. A rotation that is killed or fails at any point
leaves the old state: the old kit and keyd copy still unseal the vault. After the commit, only the
new ones do. If it was interrupted, run it again. The test suite kills the process between every step
and reopens the database.

*keyd's audit-key pin.* keyd pins the vault's audit public key (trust on first use) and refuses any
checkpoint not signed by it, so a rotation that changes the audit key must move the pin or keyd
would refuse every later checkpoint. `rotate mk` therefore sends keyd an audit-key rotate request
with the same retired-key signature it writes into the `system.mk_rotate` event; keyd moves its pin
only when the request names the key it has pinned and the signature verifies under it. Nobody
without the retired audit key can move the pin, and a forged request is refused and changes
nothing. If keyd is down (or the process dies after the commit), the vault replays the transitions
recorded in its own audit chain the next time it registers its key, so the witness recovers without
operator action; `rotate mk` reports `witnessed: false` until then. Restoring a snapshot taken
*before* a rotation puts the retired audit key back, which keyd's pin refuses (fail closed): delete
keyd's `.pin` file on the keyd host and restart keyd to re-pin, as for any move of the vault.

*Pending agent writes.* An agent secret write that is waiting for approval keeps working across a
rotation: the approval records the version's keyed fingerprint, and the rotation moves both to the
new fingerprint in the same transaction, so approving it afterwards still activates the version.

*Refusals.* Rotation aborts, changing nothing, if keyd cannot wrap and unwrap the new MK, if any
stored version does not open under the current MK, or if `mk_check` changes while it runs. These are
typed problems, not `internal`: `conflict` (exit 29) for a keyd that does not round-trip, an
unreadable version, copies that disagree or a held database, and `invalid_request` (exit 25) when
neither keyd nor the kit recovers the key. None is retryable: fix the cause, then run it again.

**`recovery regenerate` always rotates the master key.** Issuing a new kit over the same MK would
leave a leaked kit working, because every older snapshot header carries an MK copy the old kit
opens. The command is therefore `rotate mk` under another name, and with `--keyd` it either rotates
or **fails** (non-zero, typed problem, nothing changed): it never falls back to a same-MK re-wrap
when keyd is down or does not round-trip. The one exception is the disaster path you choose
explicitly by leaving out `--keyd` (`--kit-file` only): it cannot wrap a new MK, so it re-wraps the
*same* MK to a new kit and says on stderr that the key was **not** rotated (`"mk_rotated": false` with
`--json`). Run `rotate mk` as soon as keyd is back.

**Rotate keyd's KEK** (`tailvault keyd rotate`) after a suspected KEK exposure, or after firmware
or boot-chain changes if you want a fresh TPM seal. It runs in three steps on two hosts; each step
leaves a working system.

```sh
# 1. keyd host: new KEK becomes current, the old one is kept as "retired"
tailvault keyd rotate --kek-backend age --data /var/lib/tailvault-keyd --passphrase-file /run/credentials/kek-pass
#    then restart keyd. It loads both KEKs: new wraps use the new one, old blobs still unwrap.

# 2. vault host (server stopped): re-wrap the MK under the new KEK
tailvault keyd rotate --rewrap --db vault.db --keyd http://<keyd tailnet IP>:8443

# 3. after a fresh backup, keyd host: delete the retired KEK
tailvault keyd rotate --drop-retired --kek-backend age --data /var/lib/tailvault-keyd --passphrase-file /run/credentials/kek-pass
```

keyd binds the wrapped key to the tailnet node that asks. In tsnet mode the vault is its own node, so for step 2 leave the
server running and use `tailvault rewrap-keyd` (fresh step-up) instead. The offline command is for the sidecar layout, where
it reaches keyd as the vault's node.

Only one retired KEK is kept: a second `keyd rotate` is refused (`conflict`, exit 29, before any new
KEK file is written, so nothing is left behind) until step 3 ran. After step 3,
every blob wrapped under the old KEK is dead, including the keyd copy in older snapshot headers.

**What crypto-shredding means here.** A secret you delete now waits in the trash (7 days by default,
`--trash-retention`) before it is destroyed: during that time its ciphertext is in the live database and in every
snapshot taken, so add the retention to the snapshot time below. **Destroy now** (or a server with the trash off)
gives the behaviour described next. Destroying a secret, or rotating a value, removes the old
ciphertext from the live database: it runs with `PRAGMA secure_delete=ON`, and a reaper (hourly in
`tailvault server`) deletes superseded versions once the secret's rollback window is over, i.e. 30
days after `rotated_at` (which every new version and every rollback resets, so a version you can
still roll back to is never reaped). `secure_delete` zeroes freed content in the page being written,
but SQLite keeps the previous page image in the write-ahead log until its frames are overwritten, so
deleting a secret and the reaper both finish with `PRAGMA wal_checkpoint(TRUNCATE)`, and closing the
database does the same. Residue Tailvault cannot reach: filesystem snapshots and journals, SSD
wear levelling, and swap. Snapshots are
different. Each carries a copy of everything that existed when it was
taken, and its header holds the MK wrapped for keyd and for the kit that was current then. So a value
you deleted today stays decryptable from an older snapshot by anyone who holds that snapshot and
*either* the old kit *or* access to a KEK that unwraps its keyd copy.

To make old snapshots unreadable, do all of the following:

1. `tailvault rotate mk` (new MK, new kit).
2. Destroy the old kit.
3. `tailvault keyd rotate`, `keyd rotate --rewrap`, then `keyd rotate --drop-retired` (the old KEK can
   no longer unwrap the old snapshots' keyd copy).
4. Delete the pre-rotation snapshots you can reach, or let the 30-day retention expire. Copies
   outside your control (an S3 bucket's versions, a backup-server datastore) keep the old ciphertext, which is
   now unreadable only if steps 1 to 3 completed and the old MK material is gone.

Step 1 alone protects data written after the rotation. It does not shred existing backups.

**Restore** (always into a fresh path, never over the live deployment):

```sh
# fetch the .tvbk from your target first (see docs/backup.md)
tailvault restore --from dir:/srv/restore --db /srv/restore/vault.db --keyd http://<keyd tailnet IP>:8443
tailvault restore --from dir:/srv/restore --db /srv/restore/vault.db --kit-file kit.txt   # keyd gone: recovery kit
```

Expect `unsealed via: keyd` or `recovery-kit` and `audit verified: true`. To bind the restored
vault to a replacement keyd add `--rewrap-keyd http://<new keyd tailnet IP>:8443`. Do a drill
every quarter (`scripts/restore-drill.sh`).

**Verify a backup without restoring it.** `tailvault backup verify` proves a snapshot file is
restorable using only the recovery kit, and needs neither keyd nor a free disk path:

```sh
tailvault backup verify tailvault-20260101T000000Z.tvbk     # prompts: Recovery kit (input hidden)
```

The kit is read with hidden input from the terminal (a piped stdin also works for automation); it is
never accepted as an argument or environment variable. The snapshot is decrypted and loaded into
memory only (no plaintext is written to disk), then the command runs SQLite `integrity_check`, checks
the stored master-key copies, verifies the whole audit chain (signatures and checkpoints) and decrypts
every stored secret version, discarding the values. It prints the number of paths, versions and audit
events, then `RESULT: PASS`, or `RESULT: FAIL: <reason>` with exit status 3. It does not compare the
snapshot with keyd's witnessed audit head (use `restore --keyd` for that) and does not touch the live
database. Run it on every new off-site copy and in the quarterly drill.

With `--keyd`, restore also compares the snapshot's audit head with keyd's witnessed head. A snapshot
that is older is refused and the error names the audit events and agents or approvals that would
revert; add `--current-db /path/to/live.db` for an exact diff against the database being replaced.
Re-run with `--accept-rollback` only if you really mean to go back in time (for example the newer
snapshots are corrupt). `--accept-rollback` still needs keyd reachable (the re-baseline needs it);
if keyd cannot be read, restore is refused. An accepted rollback also moves keyd's witnessed head back to the snapshot
head (a signed re-baseline that keyd logs), so the restored vault keeps checkpointing and
`tailvault audit verify` stays clean; run it on the vault node that keyd pins. If the vault logs
`checkpoint push refused ... does not contain keyd's witnessed checkpoint`, the database is not the
history keyd witnessed: restore the original, or accept a rollback on purpose.
`audit verify` also fails, with a retryable `upstream_error` naming keyd, while keyd is unreachable. A restore without `--keyd` prints a warning that freshness was not checked.

**keyd reboot.** With the TPM or systemd-credential backend nothing is needed: keyd retries
until the tailnet interface is up and the vault unseals itself within about two minutes of both
nodes being up. Order does not matter. If node A comes up first it stays sealed and keeps
retrying. If you used the age-passphrase backend without a credential, keyd waits for the
passphrase at boot (see [`deploy/KEYD-INSTALL.md`](../../deploy/KEYD-INSTALL.md)). Check with
`curl -s https://tailvault.<tailnet>.ts.net:8443/v1/system/status` (`"sealed": false`).

**keyd TPM seal.** With the TPM backend, keyd's key is sealed to the TPM and bound to PCRs 0, 2, 4 and 7 by
default (firmware, option ROMs, boot manager, Secure Boot state). If one of them changes, the TPM refuses to release the
key and keyd fails at its next start. A firmware update, a Secure Boot key change or a shim or GRUB update can do this.
An ordinary kernel update normally does not when you boot through GRUB, because the default set does not
measure the kernel. To make such a change safely, first run `tailvault keyd reseal --tpm-pcrs ...` with a set that leaves out
the PCRs about to change, make the change, then reseal to the full set. Resealing with the same set beforehand does not
help. `keyd reseal` also upgrades an older v1 blob to the current seal. If keyd is already locked out, give it a new key and run
`tailvault rewrap-keyd`; a sealed vault needs the recovery kit first ([§11](#11-break-glass-with-the-recovery-kit)). Steps:
[`deploy/KEYD-INSTALL.md`](../../deploy/KEYD-INSTALL.md#5b-re-sealing-the-tpm-kek-after-a-firmware-update).

**Upgrades (compose).** On a platform that manages the compose file for you, see
[the Dokploy example](../examples/dokploy.md#upgrades).

1. Pick the release and verify its signature. Images are published as `ghcr.io/ffl-labs/tailvault:X.Y.Z` (no leading `v`).
   Resolve the digest of that tag and verify it with `cosign` as in [VERIFYING.md](../VERIFYING.md#4-verify-the-container-image).
2. Set `TAILVAULT_IMAGE` in `.env` to `ghcr.io/ffl-labs/tailvault@sha256:<digest>`. Pin the digest, never `:latest` or a bare tag.
3. Read the release notes and [upgrading.md](../upgrading.md), then take a manual backup.
4. Upgrade the server first and keyd second, within one minor version
   ([order and why](../upgrading.md#required-order-server-first-then-keyd)). **Recreate the whole stack:** `docker compose up -d`.
   Volumes persist and the vault unseals through keyd by itself. If you only restarted the `ts` sidecar the vault stays in the
   dead network namespace: always recreate the whole stack instead.
5. Check: `/v1/system/status` shows `sealed: false` and no `warnings`, `tailvault audit verify` is ok, and one `tailvault whoami`
   works from an agent.

Roll back by setting the previous digest and redeploying.

## 11. Break-glass with the recovery kit

The recovery kit was printed once by `tailvault server --init`. It is the only way in if keyd
and its KEK are lost. Keep it offline (printed, or in a password manager), separate from
keyd's VM backups.

**Check it before you need it** (on any machine with the database file, stop the server first):

```sh
tailvault recovery verify --db vault.db --kit-file kit.txt
```

**Vault is sealed and keyd is unreachable.** This happens when the vault starts or restarts while keyd is down; a
vault that was already unsealed keeps serving through a keyd outage and shows `degraded` instead. The server answers every route with `sealed` and
accepts the kit at `POST /v1/system/unseal` from any tailnet node it can see (5 attempts per
minute). Rejected attempts are logged and counted in `breakglass_rejected` on
`GET /v1/system/status`; a successful unseal (by keyd or by the kit) is audited as `system.unseal`
with the method (`keyd` or `recovery_kit`) and the peer address. Send it from a file, never as a command-line argument:

```sh
jq -Rs '{recovery_kit: .}' kit.txt | curl -fsS -X POST https://tailvault.<tailnet>.ts.net:8443/v1/system/unseal \
  -H 'Content-Type: application/json' --data-binary @-
```

The vault is then unsealed until the next restart. Fix keyd (or provision a replacement and
`tailvault restore … --rewrap-keyd`). If the vault is running as a different tailnet node than the one keyd knew, run
`tailvault rewrap-keyd` while it is unsealed (needs a fresh step-up). Then restart the vault so that unsealing is automatic
again.

**Keyd destroyed for good.** Restore the latest snapshot with the kit and bind it to the new
keyd:

```sh
tailvault restore --from dir:/srv/restore --db /srv/restore/vault.db --kit-file kit.txt --rewrap-keyd http://<new keyd tailnet IP>:8443
```

**Replace the kit** (after anyone saw it, or after using it): `tailvault recovery regenerate --db vault.db --keyd http://<keyd tailnet IP>:8443`. This rotates the master key (see
[Key rotation and crypto-shredding](#key-rotation-and-crypto-shredding)), so the old kit stops
working against the live database and every later snapshot. Print the new one and store it
offline, restart the server, and take a fresh snapshot. Snapshots from before still open with the
old kit until they are deleted.

## 12. Let agents create and rotate secrets

Agents have no write access until a profile has a `secrets` rule (deny by default). The quickest
way to give one is **Let this agent write here** on the agent's **Access** section (`action:
"own_folder"` or `"write_folder"` in [§4](#grant-and-remove)): it grants create, rotate and use on the chosen folder (by default
`agents/<name>/**`) with the enrollment template's rules, writes
waiting for your approval unless you choose otherwise, and previews the result before one passkey
touch. For anything else, the rules below are policy YAML; apply them in the Advanced editor or with
`tailvault policy apply` ([Appendix A](#appendix-a-policy-as-yaml-advanced)).

An **access request** ([§4](#access-requests-from-agents)) grants *using* operator secrets, and, when the
agent asks with `--write-folder`, one write folder that you review and activate as in §4. A refused create or rotate elsewhere
(`path_not_allowed`, `not_granted`) is fixed by you changing the `secrets` rule; the agent can ask for a write folder or tell you.
Policy writes follow the same precondition rules as every other policy change: a missing `If-Match` is
`428 precondition_required` and a stale one is `409 conflict`.

Two common shapes, as complete policy documents. Check them with `tailvault policy diff -f policy.yaml`
first.

**A build-time namespace.** The agent may create secrets under its own prefix and use them in
its own commands. A write is live at once (`activate: auto`), so keep the namespace for
build-time values and never for anything an operator secret depends on:

```yaml
version: 1
profiles:
  claude-code-builder:
    tailnet: { tags: ["tag:agent-claude"] }
    enrollment: approve
    secrets:
      create: { paths: ["agents/claude-code-builder/**"], activate: auto }
      use:    { paths: ["agents/claude-code-builder/**"] }   # tailvault run --secret
      kinds:  [api_key, password, generic]
      rate: 30/h
      max_secrets: 100
```

**Whose secrets `use.paths` releases.** Only agent-written values, and only those written by an agent of the
same profile as the caller (the writer's profile is stored on each version). A version an operator wrote,
for example by rotating an agent-created secret, is never released this way. To share one profile's
generated secrets with another, list the writer under the reader's `use: { paths: [...], from_profiles: [builder] }`;
the policy diff marks it as a widening, and applying a policy warns when `use` globs overlap another
profile's write globs without that opt-in. Secrets written before this rule (envelope AAD v1) are not
released by `use`: have the agent rotate them.

**Operator-imported secrets in a child's environment.** `use.paths` releases only secrets the agent
wrote. To let a service load secrets you imported, list their folders explicitly:
`use: { operator_paths: ["<PROJECT>/prod/<FOLDER>/*", "<PROJECT>/prod/<OTHER_FOLDER>/*"] }`. `**` is rejected, `*` is one path
segment, every release is audited with the paths, and the diff shows it as a widening. A multi-agent
gateway example is in [docs/integrations/hermes-example.md](../integrations/hermes-example.md).

**Human approval for each use: `approve_operator_paths`.** For the secrets whose loss would hurt
most (root tokens, DNS and registrar keys), put their exact paths under
`use.approve_operator_paths` instead. The rules are the same as for `operator_paths` (literal
paths of two or more segments, a final `*` only, no `**`, nothing under `restricted/`), and for
a path in both lists the approval wins. An example shape for a gateway that starts with three
boot secrets and fetches the rest on demand:

```yaml
version: 1
profiles:
  hermes:
    tailnet: { tags: ["tag:agent-hermes"] }
    enrollment: approve
    secrets:
      use:
        operator_paths:                       # released at once, audited
          - "shared/tailscale/TS_AUTHKEY"
          - "shared/linkwarden/*"
        approve_operator_paths:               # a human approves each use
          - "shared/cloudflare/CF_API_TOKEN"
      kinds: [api_key, password, generic]
      rate: 30/h
```

An agent that runs `tailvault run --secret shared/cloudflare/CF_API_TOKEN --reason "dns" -- ./dns.sh`
gets `pending_approval` (exit 19) and its child does not start. The request appears in the
Approvals inbox (see [§5](#5-approvals-inbox)); after you approve, the same command (or the
original with `--wait`) releases the value once. Paths the gateway loads at start must stay out
of `approve_operator_paths`, or the service would wait for a human instead of starting. `policy
diff` reports `secret_use_operator_added` and `secret_use_approve_added` as widenings, and
`whoami` shows them to the agent as `use_operator` / `use_approve`. Full walkthrough and a
worked example: [docs/integrations/](../integrations/README.md).

**Rotation with approval.** The agent may add a new version of one existing operator secret, but
the version stays `pending_activation` until you approve it with a passkey step-up:

```yaml
version: 1
profiles:
  rotator:
    tailnet: { tags: ["tag:agent-rotator"] }
    enrollment: approve
    secrets:
      rotate: { paths: ["github/pat-acme"], activate: approve }
      kinds:  [api_key]
      rate: 5/h
```

How it behaves:

- Paths are matched with the service-path globs after strict validation (`[A-Za-z0-9._-]`
  segments, no `..`). Outside every glob the agent gets `path_not_allowed` with the allowed
  globs; a profile with no `secrets` rule, or a kind it may not write, gets `not_granted`.
- `create` never overwrites (`conflict`). An operator-owned secret only gets a new version if a
  `rotate` glob matches it, and `ssh_ca` / `db_admin` secrets only if `kinds` lists them.
- With `activate: approve` the **Approvals inbox** shows the path, the agent's reason and a keyed
  fingerprint (never the value). Approving activates exactly that version
  ([§5](#5-approvals-inbox)). Deny or expiry marks it `rejected`.
- The **Secrets** screen marks agent-written secrets, shows the author of each version and rolls
  back with step-up. Every write is one audit event (actor, path, version, fingerprint, reason).
- To use an agent-written secret through a service, bind it as in
  [§3](#3-add-a-service-from-a-preset-and-bind-a-secret). Agents cannot create or edit services.

The agent side is in the
[agents guide](agent-quickstart.md#writing-secrets-create-rotate-and-run---secret).

### Approval integrity notes

- Brokered requests carrying `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Method`, `X-HTTP-Verb`, `HTTP-Method-Override` or `Method-Override` (any `-`/`_` spelling) or a `_method` query parameter are refused with `invalid_request`. Set a service's `deny_query: [...]` to replace the default `[_method]` list. Query names are compared after PHP-style normalisation (leading spaces dropped, `.`/space/unmatched `[` mapped to `_`, `[..]` suffix stripped) and `;` is treated as a pair separator.
- A `_method` field inside an `application/x-www-form-urlencoded` POST body is not inspected by the broker (the main Rails/Rack MethodOverride vector). Policies that gate on method should not allow form-encoded POSTs to Rack/Rails upstreams, or should require approval for them.
- A once-approval is bound to the SHA-256 and length of the **full** request body (shown on the approval card). 15-minute approvals are not body-bound.
- A once-approval is also bound to the forwarded request headers, names and values (the card shows them with credentials masked). `User-Agent`, `Traceparent`, `Tracestate`, `X-Request-Id` and `X-Correlation-Id` are not bound, so a retry may change them. 15-minute approvals are not header-bound.
- An approval an agent requests ahead of time (`POST /v1/approvals`, MCP `request_approval`) names no body and no headers. Approved once, it covers only the plain request without a body, query string or bound headers.
- A request that sends one forwarded header under two spellings (`X-Mode` and `X_Mode`) is refused with `invalid_request`.
- `approve` rules match a case-folded, `;param`-stripped, fully percent-decoded path; `allow` rules stay strict and case-sensitive.

## Appendix A. Policy as YAML (Advanced)

[§4](#4-control-who-can-use-what) is the everyday path. This appendix is for the whole document: reading
it, editing it in one go, reviewing it in git, or applying it from a terminal. Both routes end in the same
validator, the same diff and the same audit trail, and a click flow's result is plain YAML you can read
here afterwards.

> The top-level `version` is the policy **schema** version (currently `1`, required). See [policy-schema.md](../policy-schema.md) for versioning and migration.

**Beyond the click flows,** the console and the CLI offer two more ways to edit the same document; they
apply through one validator and one audit trail.

- **Form editor.** The **Profiles** and **Services** tabs list every entry with *New
  profile* / *New service*, edit forms with pickers for the links between entries (services,
  secrets, lease names), inline validation as you type, and a delete dialog that warns which
  agents lose access. Saving is one passkey step-up; *Dry run* validates and shows the diff
  without storing. Each profile row also shows the matching Tailscale grant (`cap/agent`
  snippet, Copy) for your tailnet policy. The API behind it is `GET|POST /v1/policy/profiles`,
  `GET|PUT|DELETE /v1/policy/profiles/{name}` (same for `/v1/policy/services`) and
  `GET /v1/policy/link-targets`; reads return an `ETag`, every write needs it as `If-Match` (without it: `428 precondition_required`), and a stale `If-Match`
  is `409 conflict` (the editor reloads and asks you to retry). A structured write
  re-serialises the document, so YAML comments are not preserved; the meaning is. It also writes
  the secret path lists sorted, with exact repeats removed, so a long list stays easy to check;
  list order does not affect access, and the policy diff shows no rows for it. Service rules keep
  their order. An Advanced apply is stored exactly as typed.
- **Advanced (YAML).** The third tab exports the whole policy (or one profile/service) and
  imports a YAML document: it validates, shows the diff, and applies atomically. The first
  policy is guarded with `If-None-Match: *`, later ones with the `ETag` you loaded.
  `tailvault policy diff|apply -f policy.yaml` does the same from a terminal (see below).

Policy is one YAML document, deny by default, with schema validation. Unknown fields,
duplicate keys, anchors/aliases and merge keys are rejected, with line numbers.

```yaml
version: 1
profiles:
  claude-code-builder:
    tailnet: { tags: ["tag:agent-claude"] }
    enrollment: approve            # approve | auto
    services:
      github:
        allow:                     # no approval needed
          - { methods: [GET], paths: ["/repos/acme/**", "/user"] }
          - { methods: [POST, PATCH], paths: ["/repos/acme/*/pulls/**", "/repos/acme/*/issues/**"] }
        approve:                   # a human must approve each of these
          - { methods: [DELETE], paths: ["/**"] }
        rate: 600/h                # per profile and service; units s, m, h, d
      anthropic:
        allow: [{ methods: [POST], paths: ["/v1/messages"] }]
        rate: 3000/h
services:
  github:
    upstream: https://api.github.com
    hosts: [api.github.com]
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: github/pat-acme
  anthropic:
    upstream: https://api.anthropic.com
    inject: { header: x-api-key, format: "{{secret}}" }
    secret: llm/anthropic
```

How to read it:

- `*` matches one path segment, `**` any number. `/repos/acme/**` includes `/repos/acme/x/pulls`.
- A request that matches an `allow` rule goes through. One that matches an `approve` rule
  becomes a pending approval (the agent gets `202 pending_approval`). Anything else is denied
  with `path_not_allowed` or `method_not_allowed`.
- `rate` caps requests; over the cap the agent gets `rate_limited` with `retry_after_s`.
- Every decision is audited with the rule id, for example `claude-code-builder/github/allow/0`.
- `enrollment: auto` plus `key_ttl: 24h` is for CI fleets: keys auto-approve for matching tags
  and expire.
- `allow_reveal: true` on a profile lets its agents print raw lease values with
  `tailvault lease --reveal`. Leave it off. It only controls what the CLI prints: a profile that is
  allowed a lease can always obtain the material, because `tailvault run` needs it to start the
  child process. Treat a lease grant as a grant of the credential itself.

**See what a change does before it lands.** The semantic diff says what changes in terms of
access, widening first, for example "claude-code-builder gains DELETE on github":

```sh
tailvault policy diff -f policy.yaml --cookie-file ~/.tailvault-cookie
tailvault policy apply -f policy.yaml --dry-run --cookie-file ~/.tailvault-cookie   # validate + diff, store nothing
tailvault policy apply -f policy.yaml --cookie-file ~/.tailvault-cookie             # needs a fresh step-up
tailvault policy apply -f policy.yaml --base <sha256> --cookie-file ~/.tailvault-cookie   # only if the active policy is still <sha256>
tailvault policy apply -f policy.yaml --force --cookie-file ~/.tailvault-cookie           # overwrite whatever is active
tailvault policy export --cookie-file ~/.tailvault-cookie > policy.yaml                    # the active document, as stored
tailvault policy export --expand --cookie-file ~/.tailvault-cookie > policy.yaml           # with secret sets inlined (valid for a build without sets)
```

Two profiles that release the same operator secrets can share a **secret set** instead of each
carrying a copy (`secret_sets:` and `secrets.use.sets:`; see
[the policy schema](../policy-schema.md#named-secret-sets)). Export with `--expand` before
downgrading Tailvault below a release that knows sets.

In the UI, **Dry-run** does the same and also shows the result against recent traffic;
**Apply** asks for step-up. Until a policy is applied every request is denied. Policy can also
be read and applied directly with `GET`/`PUT /v1/policy` and diffed with `POST /v1/policy/diff`.

`policy apply` shows the diff and then applies against exactly the document it was diffed
against (the diff returns that document's `ETag`, sent as `If-Match`), so a change made in the
console between the diff and the apply is `409 conflict` instead of being silently reverted.
`--base <sha256>` binds the apply to the document your file was edited from (the sha256 in
`GET /v1/policy`'s `ETag`) and is the real guard against applying a stale file. It is always
sent as `If-Match`, so it never creates a policy: against an empty vault (a wrong `--url`, a
restored vault) it is `409 conflict`. An older server whose `POST /v1/policy/diff` returns no `ETag`
makes a plain `policy apply` (and `--force`) create-only, which is `409 conflict` when a policy
exists; use `--base <sha256>` there. `--force` sends
`If-Match: *` and overwrites whatever is active (audited as `unconditional`). Scripts that call
`PUT /v1/policy` directly must send `If-Match` (the `ETag` of `GET /v1/policy`, or `*` to overwrite
on purpose), or `If-None-Match: *` for the first policy; without one the answer is `428
precondition_required`. Structured profile/service writes need the `ETag` as `If-Match` (no `*`).

// "Add agent" wizard model: from an agent name plus what it may use, derive everything the operator needs to
// onboard a new agent host. Pure functions, no I/O, so the output is unit-tested.
//
//   (a) the tailnet policy snippet (tagOwners + grant) to paste in the Tailscale admin
//   (b) the policy profile (minimal by default) applied through the structured policy API with step-up
//   (c) how to create the one-off pre-authorised auth key for the tag (the vault never holds a tailnet API key)
//   (d) the prompt to hand the agent (it follows /llms.txt section 0)
import type { PolicyProfileBody } from './api'
import { DEFAULT_NETWORK, grantSnippet, type NetworkNames } from './policy-grant'
import { NAME_RE, TAG_RE, type Errors } from './policy-model'

export interface AgentServiceUse {
  service: string
  /** Path globs allowed for GET. Methods other than GET need the full profile form. */
  paths: string[]
}
export interface AgentInput {
  name: string
  services: AgentServiceUse[]
  /** Operator-imported secret folders the agent may inject with `tailvault run --secret` (secrets.use.operator_paths). */
  secretFolders: string[]
}

export const emptyAgentInput = (): AgentInput => ({ name: '', services: [], secretFolders: [] })

/** One tag per agent, so a key or a node can only ever act as that agent's profile. */
export const agentTag = (name: string) => `tag:agent-${name.trim()}`
/** Where the operator is told to save the auth key on the agent's host. */
export const authKeyFile = (name: string) => `~/.tailvault-authkey-${name.trim()}`

const PATH_RE = /^\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$/
const FOLDER_RE = /^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)+(\/\*)?$/

export function validateAgent(a: AgentInput, existingProfiles: string[] = [], existingServices?: string[]): Errors {
  const e: Errors = {}
  const name = a.name.trim()
  if (!NAME_RE.test(name)) e.name = 'Use lower-case letters, digits, - and _ (start with a letter or digit).'
  else if (!TAG_RE.test(agentTag(name))) e.name = 'This name does not make a valid Tailscale tag.'
  else if (existingProfiles.includes(name)) e.name = `A profile named ${name} already exists. Pick another name, or edit it under Profiles.`
  a.services.forEach((s, i) => {
    if (existingServices && !existingServices.includes(s.service)) e[`services[${i}]`] = `Service ${s.service} does not exist.`
    if (s.paths.length === 0) e[`services[${i}].paths`] = 'Enter at least one path, for example /repos/acme/**.'
    else if (s.paths.some((p) => !PATH_RE.test(p))) e[`services[${i}].paths`] = 'Paths start with / and may use * and ** (for example /repos/acme/**).'
  })
  a.secretFolders.forEach((f, i) => {
    if (!FOLDER_RE.test(f)) e[`secretFolders[${i}]`] = 'Name a folder with two or more segments, optionally ending in /* (for example shared/prod/dns/*).'
  })
  return e
}

/** (b) The minimal profile: one tag, enrollment needs a human, GET only on the listed paths, no leases, no writes, no reveal. */
export function agentProfileBody(a: AgentInput): PolicyProfileBody {
  const body: PolicyProfileBody = { name: a.name.trim(), tailnet: { tags: [agentTag(a.name)] }, enrollment: 'approve', services: {} }
  for (const s of a.services) body.services![s.service] = { allow: [{ methods: ['GET'], paths: s.paths.map((p) => p.trim()) }] }
  if (a.secretFolders.length) body.secrets = { use: { operator_paths: a.secretFolders.map((f) => f.trim()) } }
  return body
}

/** (a) tagOwners and the grant, for the tailnet policy file (HuJSON). Format mirrors deploy/tailnet-policy.hujson. */
export function tailnetSnippet(name: string, net: NetworkNames = DEFAULT_NETWORK): string {
  const n = name.trim()
  const tag = JSON.stringify(agentTag(n))
  return [
    `// Add to your tailnet policy (Tailscale admin -> Access controls). Nothing here touches any existing device.`,
    `// 1. In "tagOwners":`,
    `${tag}: ["autogroup:admin"],`,
    ``,
    `// 2. In "grants" (tag, capability and ports follow this vault's configuration):`,
    grantSnippet(n, [agentTag(n)], net).split('\n').slice(1).join('\n'),
  ].join('\n')
}

/** (c) Steps for the auth key. The vault holds no tailnet API key, so a human does this in the Tailscale admin. */
export function authKeySteps(name: string): string[] {
  const n = name.trim()
  return [
    `Save the policy above first: the tag must exist (tagOwners) before a key can carry it.`,
    `Tailscale admin -> Settings -> Keys -> Generate auth key. Description "tailvault agent ${n}". Turn Reusable off (one-off), Pre-approved on if device approval is enabled, Ephemeral on if the node should disappear when it stops. Add the tag ${agentTag(n)}. Set the shortest expiry that fits (1 day).`,
    `On the agent's host, create the file first so it is private, then paste the key into it: install -m 0600 /dev/null ${authKeyFile(n)}`,
    `Never paste the key into this page, a chat or the agent's prompt. The agent reads it from the file and the key is spent after one use.`,
  ]
}

/** The one-step flow the operator should use instead (console path and guide section). */
export const ONE_STEP_CONSOLE_PATH = 'Agents -> Enrollment requests'
export const ONE_STEP_GUIDE = 'docs/guide/operator.md#2-onboard-an-agent-host'

/** (d) What to give the agent. The primary instruction is the one-step `tailvault enroll` (llms.txt section 0); the
 * pre-made key variant is a single clearly marked legacy line for hosts that were set up the old way. */
export function agentPrompt(name: string, vaultUrl: string): string {
  const n = name.trim()
  const base = vaultUrl.replace(/\/+$/, '')
  return [
    `Read ${base}/llms.txt section 0 ("Getting set up"). Run exactly one command on this host:`,
    `    tailvault enroll ${base} --same-as ${n} --reason "<why you need access>"`,
    `Then tell me: "Please approve request <id> in the Tailvault console." and wait. I approve it; that is all I do.`,
    `Do not change this machine's own Tailscale (login, tags, tailscaled): the command creates its own private agent node.`,
    `If anything is missing, stop and ask me.`,
    `Legacy flow only, if I say so: a one-off auth key for profile ${n} is in ${authKeyFile(n)}; section 0 describes how to use it.`,
  ].join('\n')
}

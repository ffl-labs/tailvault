import type { Agent, Approval } from './api'

/** Resolve a principal id to a display name: enrolled agents by name, other agent ids as-is, anything else is an operator. */
export function authorName(id: string | undefined, agents: Pick<Agent, 'id' | 'name'>[]): string {
  if (!id) return 'unknown'
  const a = agents.find((x) => x.id === id)
  if (a) return a.name
  return /^ag(en)?t_/.test(id) ? id : 'operator'
}

/** Headline of a secret-activation approval, e.g. "create github/new v1". */
export function secretActivationTitle(a: Approval): string {
  const x = a.action
  // A `use` approval has no version: it names the paths whose values would be released.
  if (x.secret_op === 'use') return `use ${x.secret_path ?? ''}`.replace(/\s+/g, ' ').trim()
  return `${x.secret_op ?? 'write'} ${x.secret_path ?? ''} v${x.secret_version ?? '?'}`.replace(/\s+/g, ' ').trim()
}

/** True for an ad-hoc `use` approval: approving RELEASES values to the agent child process. */
export function isSecretUse(a: Approval): boolean {
  return a.kind === 'secret' && a.action.secret_op === 'use'
}

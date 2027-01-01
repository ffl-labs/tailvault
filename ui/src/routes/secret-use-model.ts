// Wording for the audit-derived use of a secret. The server decides what counts as use (see GET /v1/secrets/use);
// this only turns its answer into sentences.
import { timeAgo, type SecretUse, type SecretUseReport } from './api'

const day = (iso: string) => new Date(iso).toISOString().slice(0, 10)

/** "Last used 3d ago by agent-a (run)", "Last revealed 2h ago by an operator", or what is known when nothing was recorded. */
export function lastUsedText(u: SecretUse | undefined, report: Pick<SecretUseReport, 'audit_since' | 'covers_idle_window' | 'idle_days'> | undefined): string {
  if (!u) return 'Use is not available.'
  if (u.last_used_at) {
    if (u.last_used_via === 'reveal') return `Last revealed ${timeAgo(u.last_used_at)} by an operator`
    return `Last used ${timeAgo(u.last_used_at)} by ${u.last_used_by ?? 'unknown'} (run)`
  }
  return noUseText(report)
}

/** Never "not used in N days" when the audit log is younger than that: only what the log can know. */
export function noUseText(report: Pick<SecretUseReport, 'audit_since' | 'covers_idle_window' | 'idle_days'> | undefined): string {
  if (report && !report.covers_idle_window) {
    return report.audit_since ? `No use recorded since ${day(report.audit_since)}.` : 'No use recorded.'
  }
  return `No use recorded in the last ${report?.idle_days ?? 90} days.`
}

/** Paths of the secrets the "Not used" filter keeps; secrets a service or lease references are never in it. */
export const idlePaths = (report: SecretUseReport | undefined): Set<string> =>
  new Set((report?.secrets ?? []).filter((s) => s.idle && s.referenced_by.length === 0 && s.earlier_references.length === 0).map((s) => s.path))

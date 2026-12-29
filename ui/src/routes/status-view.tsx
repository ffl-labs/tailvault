import { Card } from '@/components/ui/card'
import type { Status } from './api'
import { Badge } from './kit'

/** Pulse header badge: sealed, audit witness failing, keyd unhealthy, or fine. */
export function StatusBadge({ s }: { s: Status }) {
  const witnessBad = !!s.audit_witness && !s.audit_witness.healthy
  const tone = s.sealed ? 'bad' : s.keyd_healthy && !s.degraded ? 'ok' : 'warn'
  const label = s.sealed
    ? `Sealed${s.seal_reason ? `: ${s.seal_reason}` : ''}`
    : witnessBad
      ? 'Audit witness failing'
      : s.keyd_healthy
        ? 'Unsealed'
        : 'keyd unhealthy'
  return (
    <Badge tone={tone} className="gap-1.5">
      <span aria-hidden className="size-1.5 rounded-full bg-current" />
      {label}
    </Badge>
  )
}

/** Lists why an unsealed vault is degraded (witness, keyd, version skew). */
export function DegradedNote({ s }: { s: Status }) {
  if (s.sealed || !s.degraded) return null
  return (
    <Card className="mb-6 border-warn/60 p-4" aria-label="Degraded">
      <h2 className="text-sm font-medium">Degraded</h2>
      <ul className="mt-1 list-disc pl-5 text-sm text-muted">
        {(s.warnings ?? []).map((w) => <li key={w}>{w}</li>)}
      </ul>
    </Card>
  )
}

/** Settings keyd badge text. keyd can answer /health yet be unhealthy because the witness fails, so never claim "unreachable". */
export function keydLabel(s: Status): string {
  return s.keyd_healthy ? 'healthy' : 'unhealthy'
}

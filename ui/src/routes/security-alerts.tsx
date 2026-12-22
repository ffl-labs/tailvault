import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ShieldAlert } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { api } from './api'
import { Badge } from './kit'
import { POLL_MS } from './hooks'

/**
 * Operator security events (passkey removed, signed out everywhere, break-glass
 * recovery) as non-actionable cards. They come from the audit log, minus what the
 * operator acknowledged; a recovery stays until acknowledged.
 */
export function SecurityAlerts() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['security-alerts'], queryFn: api.alerts, refetchInterval: POLL_MS })
  const ack = useMutation({
    mutationFn: (seq: number) => api.ackAlerts(seq),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['security-alerts'] }),
  })
  const alerts = q.data?.alerts ?? []
  if (alerts.length === 0) return null
  const through = q.data?.ack_through ?? -1
  const newest = through >= 0 ? through : Math.max(...alerts.map((a) => a.seq))
  return (
    <Card className="mb-6 border-bad/50 p-4" aria-label="Security alerts" data-testid="security-alerts">
      <div className="mb-2 flex items-center justify-between">
        <h2 className="flex items-center gap-2 text-sm font-medium text-bad">
          <ShieldAlert className="size-4" aria-hidden /> Security alerts ({alerts.length})
        </h2>
        <Button size="sm" variant="secondary" disabled={ack.isPending} onClick={() => ack.mutate(newest)}>
          Acknowledge all
        </Button>
      </div>
      <ul className="space-y-1">
        {alerts.map((a) => (
          <li key={a.seq} className="flex flex-wrap items-center gap-3 text-sm" data-testid="security-alert" data-action={a.action}>
            <Badge tone={a.persistent || a.decision === 'deny' ? 'bad' : 'warn'}>{a.action}</Badge>
            <span>{a.summary}</span>
            <time className="text-xs text-muted" dateTime={a.ts}>{new Date(a.ts).toLocaleString()}</time>
          </li>
        ))}
      </ul>
    </Card>
  )
}

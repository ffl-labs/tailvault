import { Link } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { Activity } from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'
import { Card } from '@/components/ui/card'
import { api } from './api'
import { Badge, Empty, ErrorNote, Mono, PageHeader } from './kit'
import { countdown, httpLine, POLL_MS, useAuditFeed, useNow, usePending } from './hooks'
import { isSecretUse, secretActivationTitle } from './secret-meta'
import { SecurityAlerts } from './security-alerts'

export const decisionTone = (d?: string) => (d === 'allow' ? 'ok' : d === 'deny' ? 'bad' : d ? 'warn' : 'mute') as 'ok' | 'bad' | 'warn' | 'mute'

export function PulseScreen() {
  const feed = useAuditFeed(50)
  const pending = usePending()
  const status = useQuery({ queryKey: ['status'], queryFn: api.status, refetchInterval: POLL_MS })
  const leases = useQuery({ queryKey: ['leases'], queryFn: api.leases, refetchInterval: POLL_MS })
  const now = useNow()
  const active = (leases.data ?? []).filter((l) => l.status === 'active' && new Date(l.expires_at).getTime() > now)
  const recent = [...feed.events].reverse().slice(0, 30)
  const s = status.data
  return (
    <>
      <PageHeader title="Pulse">
        {s && (
          <Badge tone={s.sealed ? 'bad' : s.keyd_healthy ? 'ok' : 'warn'} className="gap-1.5" >
            <span aria-hidden className="size-1.5 rounded-full bg-current" />
            {s.sealed ? `Sealed${s.seal_reason ? `: ${s.seal_reason}` : ''}` : s.keyd_healthy ? 'Unsealed' : 'keyd unhealthy'}
          </Badge>
        )}
      </PageHeader>
      <ErrorNote error={feed.error ?? pending.error ?? status.error} />

      {s?.keyd_mode === 'evaluation' && (
        <div role="alert" className="mb-6 rounded-md border border-red-500/60 p-3 text-sm font-medium">
          EVALUATION MODE: keyd is software-sealed on this host. Not for production. Do not store real secrets.
        </div>
      )}

      <SecurityAlerts />

      {(pending.data?.length ?? 0) > 0 && (
        <Card className="mb-6 border-accent/60 p-4" aria-label="Pending approvals">
          <div className="mb-2 flex items-center justify-between">
            <h2 className="text-sm font-medium text-accent-text">{pending.data!.length} waiting on you</h2>
            <Link to="/approvals" className="text-sm text-accent-text underline max-shell:inline-flex max-shell:min-h-11 max-shell:items-center">Open inbox</Link>
          </div>
          <ul className="space-y-1">
            {pending.data!.slice(0, 5).map((a) => (
              <li key={a.id} className="flex min-w-0 flex-col gap-0.5 text-sm sm:flex-row sm:items-center sm:gap-3">
                <Mono>{a.kind === 'enrollment' ? 'enrollment' : a.kind === 'secret' ? `${isSecretUse(a) ? 'secret use (releases value)' : 'secret activation'}: ${secretActivationTitle(a)}` : httpLine(a.action)}</Mono>
                <span className="min-w-0 text-muted sm:truncate">{a.reason}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {active.length > 0 && (
        <div className="mb-6 flex flex-wrap gap-2" aria-label="Active leases">
          {active.map((l) => (
            <Badge key={l.id} tone="warn" className="gap-2">
              <Mono>{l.name}</Mono>
              <span className="tabular-nums">{countdown(l.expires_at, now)}</span>
            </Badge>
          ))}
        </div>
      )}

      {recent.length === 0 ? (
        <Empty icon={Activity} title="Nothing has crossed the broker yet" hint="Requests from your agents stream in here, with pending approvals pinned on top." command="tailvault enroll" />
      ) : (
        <Card>
          <div className="overflow-x-auto">
          <table className="tv-stack w-full text-sm">
            <caption className="sr-only">Live request stream</caption>
            <thead className="border-b border-border text-left text-xs text-muted">
              <tr>
                <th className="px-4 py-2 font-medium">Actor</th>
                <th className="px-4 py-2 font-medium">Action</th>
                <th className="px-4 py-2 font-medium">Target</th>
                <th className="px-4 py-2 font-medium">Decision</th>
                <th className="px-4 py-2 text-right font-medium">Latency</th>
              </tr>
            </thead>
            <tbody>
              <AnimatePresence initial={false}>
                {recent.map((e) => (
                  <motion.tr key={e.seq} initial={{ opacity: 0, y: -8 }} animate={{ opacity: 1, y: 0 }} className="border-b border-border last:border-0">
                    <td className="px-4 py-2" data-label="Actor"><Mono>{e.actor_id || e.actor_type}</Mono></td>
                    <td className="px-4 py-2 text-muted" data-label="Action">{e.action}</td>
                    <td className="px-4 py-2" data-label="Target"><Mono>{e.target}</Mono></td>
                    <td className="px-4 py-2" data-label="Decision">{e.decision && <Badge tone={decisionTone(e.decision)}>{e.decision}</Badge>}</td>
                    <td className="px-4 py-2 text-right tabular-nums text-muted" data-label="Latency">{e.latency_ms != null ? `${e.latency_ms} ms` : ''}</td>
                  </motion.tr>
                ))}
              </AnimatePresence>
            </tbody>
          </table>
          </div>
        </Card>
      )}
    </>
  )
}

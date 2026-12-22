import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import * as Dialog from '@radix-ui/react-dialog'
import { Bot } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { api, timeAgo, type Agent, type AuditEvent, type Secret } from './api'
import { Badge, Empty, ErrorNote, Mono, PageHeader } from './kit'
import { POLL_MS, useAuditFeed } from './hooks'
import { EnrollmentQueue } from './enrollments'
import { usePendingAccessRequests } from './access-requests'
import { AgentAccessPanel } from './access-view'

const DAY = 86_400_000

function usage(agent: Agent, events: AuditEvent[], now: number) {
  const mine = events.filter((e) => e.actor_id === agent.id && now - new Date(e.ts).getTime() < DAY)
  const services = new Set(mine.filter((e) => e.action === 'broker.request' && e.target).map((e) => e.target!.split(' ')[0]))
  const hours = Array<number>(24).fill(0)
  for (const e of mine) hours[Math.min(23, Math.floor((now - new Date(e.ts).getTime()) / 3_600_000))]++
  return { services: [...services].sort(), hours: hours.reverse() }
}

/** Presentational: secrets an agent wrote (client-side filter on `writers`). */
export function SecretsWrittenList({ agent, secrets }: { agent: Pick<Agent, 'id' | 'profile'>; secrets: Secret[] }) {
  const mine = secrets.filter((s) => (s.writers ?? []).includes(agent.id))
  return (
    <section aria-label="Secrets written">
      <h3 className="mb-2 text-sm font-medium">Secrets written</h3>
      {mine.length === 0 ? (
        <p className="text-sm text-muted">This agent has not written any secrets. To allow it, edit profile {agent.profile} on the Policy page under Agent secret writes.</p>
      ) : (
        <ul className="space-y-1.5">
          {mine.map((s) => (
            <li key={s.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
              <Mono>{s.path}</Mono>
              <Badge tone={s.status === 'pending_activation' ? 'warn' : 'ok'}>{s.status === 'pending_activation' ? 'pending activation' : 'active'}</Badge>
              <Mono className="text-muted">
                {s.status === 'pending_activation' ? `v${s.pending_version ?? '?'}` : `v${s.current_version}`}
                {s.current_fingerprint && s.status !== 'pending_activation' ? ` ${s.current_fingerprint}` : ''}
              </Mono>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

function SecretsWritten({ agent }: { agent: Agent }) {
  const secrets = useQuery({ queryKey: ['secrets'], queryFn: api.secrets })
  return <SecretsWrittenList agent={agent} secrets={secrets.data ?? []} />
}

export function AgentsScreen() {
  const qc = useQueryClient()
  const agents = useQuery({ queryKey: ['agents'], queryFn: api.agents, refetchInterval: POLL_MS })
  const feed = useAuditFeed(500)
  const pendingRequests = usePendingAccessRequests().data
  const requested = useMemo(() => new Set((pendingRequests ?? []).map((r) => r.agent.id)), [pendingRequests])
  const [open, setOpen] = useState<string | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: ['agents'] })
  const approve = useMutation({ mutationFn: (id: string) => api.approveAgent(id), onSuccess: refresh })
  const revoke = useMutation({ mutationFn: (id: string) => api.revokeAgent(id), onSuccess: () => { void refresh(); setOpen(null) } })
  const now = Date.now()
  const all = agents.data ?? []
  const queue = all.filter((a) => a.status === 'pending')
  const rest = all.filter((a) => a.status !== 'pending')
  const detail = all.find((a) => a.id === open)
  const detailUse = useMemo(() => (detail ? usage(detail, feed.events, Date.now()) : null), [detail, feed.events])

  return (
    <>
      <PageHeader title="Agents" />
      <ErrorNote error={agents.error ?? approve.error ?? revoke.error} />
      <EnrollmentQueue />
      {all.length === 0 ? (
        <Empty icon={Bot} title="No agents enrolled" hint="Enroll an agent from its tailnet node. It will wait in the queue here until you approve it." command="tailvault enroll" />
      ) : (
        <>
          {queue.length > 0 && (
            <section aria-labelledby="queue-h" className="mb-8">
              <h2 id="queue-h" className="mb-2 text-sm font-medium text-accent-text">Enrollment queue ({queue.length})</h2>
              <ul className="space-y-2">
                {queue.map((a) => (
                  <li key={a.id}>
                    <Card className="flex flex-wrap items-center justify-between gap-3 border-accent/50 p-4">
                      <div>
                        <div className="text-sm font-medium">{a.name}</div>
                        <div className="mt-1 text-xs text-muted">
                          profile <Mono>{a.profile}</Mono> · node <Mono>{a.node_name ?? a.node_id}</Mono> · key <Mono>{a.fingerprint}</Mono>
                        </div>
                      </div>
                      <Button size="sm" onClick={() => approve.mutate(a.id)} disabled={approve.isPending} aria-label={`Approve enrollment of ${a.name}`}>
                        Approve enrollment
                      </Button>
                    </Card>
                  </li>
                ))}
              </ul>
            </section>
          )}
          {rest.length > 0 && (
            <Card>
              <div className="overflow-x-auto">
              <table className="tv-stack w-full text-sm">
                <caption className="sr-only">Enrolled agents</caption>
                <thead className="border-b border-border text-left text-xs text-muted">
                  <tr>
                    <th className="px-4 py-2 font-medium">Agent</th>
                    <th className="px-4 py-2 font-medium">Node</th>
                    <th className="px-4 py-2 font-medium">Tags</th>
                    <th className="px-4 py-2 font-medium">Last seen</th>
                    <th className="px-4 py-2 font-medium">Services (24h)</th>
                    <th className="px-4 py-2 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {rest.map((a) => (
                    <tr key={a.id} className="border-b border-border last:border-0">
                      <td className="px-4 py-2" data-label="Agent">
                        <button className="cursor-pointer font-medium underline-offset-2 hover:underline max-shell:inline-flex max-shell:min-h-11 max-shell:items-center" onClick={() => setOpen(a.id)}>{a.name}</button>
                        {requested.has(a.id) && (
                          <a href="/ui/approvals" className="ml-2 max-shell:inline-flex max-shell:min-h-11 max-shell:items-center" data-testid="agent-request-badge" aria-label={`${a.name} has a pending access request: open Approvals`}>
                            <Badge tone="warn">access request pending</Badge>
                          </a>
                        )}
                      </td>
                      <td className="px-4 py-2" data-label="Node"><Mono>{a.node_name ?? a.node_id}</Mono></td>
                      <td className="px-4 py-2 text-muted" data-label="Tags">{(a.tags ?? []).join(', ')}</td>
                      <td className="px-4 py-2 text-muted" data-label="Last seen">{timeAgo(a.last_seen_at)}</td>
                      <td className="px-4 py-2" data-label="Services (24h)"><Mono>{usage(a, feed.events, now).services.join(', ') || '—'}</Mono></td>
                      <td className="px-4 py-2" data-label="Status"><Badge tone={a.status === 'active' ? 'ok' : 'bad'}>{a.status}</Badge></td>
                    </tr>
                  ))}
                </tbody>
              </table>
              </div>
            </Card>
          )}
        </>
      )}

      <Dialog.Root open={!!detail} onOpenChange={(o) => !o && setOpen(null)}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-40 bg-black/50" />
          <Dialog.Content className="fixed top-0 right-0 z-50 flex h-dvh w-full max-w-md flex-col gap-4 overflow-y-auto border-l border-border bg-surface p-4 pt-[max(1rem,env(safe-area-inset-top))] pb-[max(1rem,env(safe-area-inset-bottom))] focus:outline-none sm:p-6">
            {detail && detailUse && (
              <>
                <Dialog.Title className="text-lg font-semibold">{detail.name}</Dialog.Title>
                <Dialog.Description className="text-sm text-muted">
                  Profile <Mono>{detail.profile}</Mono> on <Mono>{detail.node_name ?? detail.node_id}</Mono>
                </Dialog.Description>
                {requested.has(detail.id) && (
                  <p data-testid="agent-detail-request-badge">
                    <a href="/ui/approvals"><Badge tone="warn">access request pending</Badge></a>{' '}
                    <span className="text-xs text-muted">This agent asked for access. Decide it in Approvals.</span>
                  </p>
                )}
                <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
                  <dt className="text-muted">Fingerprint</dt><dd><Mono>{detail.fingerprint}</Mono></dd>
                  <dt className="text-muted">Enrolled by</dt><dd>{detail.enrolled_by ?? '—'}</dd>
                  <dt className="text-muted">Last seen</dt><dd>{timeAgo(detail.last_seen_at)}</dd>
                  <dt className="text-muted">Status</dt><dd>{detail.status}</dd>
                </dl>
                <div>
                  <h3 className="mb-2 text-sm font-medium">Activity, last 24 hours</h3>
                  <div className="flex h-12 items-end gap-0.5" role="img" aria-label={`Requests per hour: ${detailUse.hours.join(', ')}`}>
                    {detailUse.hours.map((n, i) => (
                      <div key={i} className="flex-1 rounded-sm bg-accent" style={{ height: `${Math.max(6, (n / Math.max(1, ...detailUse.hours)) * 100)}%`, opacity: n ? 1 : 0.15 }} />
                    ))}
                  </div>
                </div>
                {detail.status !== 'pending' && <AgentAccessPanel key={detail.id} agentId={detail.id} />}
                <SecretsWritten agent={detail} />
                <div className="mt-auto flex justify-between">
                  <Dialog.Close asChild><Button variant="ghost">Close</Button></Dialog.Close>
                  {detail.status === 'active' && (
                    <Button variant="secondary" className="text-bad" onClick={() => revoke.mutate(detail.id)} disabled={revoke.isPending}>Revoke agent</Button>
                  )}
                </div>
              </>
            )}
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </>
  )
}

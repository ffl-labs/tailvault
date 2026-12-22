import { useMemo, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { FileClock, ShieldCheck, ShieldAlert } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { api } from './api'
import { Badge, Empty, ErrorNote, Mono, PageHeader } from './kit'
import { useAuditFeed } from './hooks'
import { decisionTone } from './pulse'

export function AuditScreen() {
  const feed = useAuditFeed(1000)
  const [q, setQ] = useState('')
  const [decision, setDecision] = useState('')
  const verify = useMutation({ mutationFn: api.verifyAudit })
  const exp = useMutation({
    mutationFn: async () => {
      const body = await api.auditJSONL()
      const url = URL.createObjectURL(new Blob([body], { type: 'application/x-ndjson' }))
      const a = document.createElement('a')
      a.href = url
      a.download = 'tailvault-audit.jsonl'
      a.click()
      URL.revokeObjectURL(url)
    },
  })
  const rows = useMemo(() => {
    const n = q.trim().toLowerCase()
    return [...feed.events]
      .reverse()
      .filter((e) => (!decision || e.decision === decision) && (!n || [e.actor_id, e.actor_type, e.action, e.target, e.rule_id].join(' ').toLowerCase().includes(n)))
  }, [feed.events, q, decision])
  const v = verify.data
  return (
    <>
      <PageHeader title="Audit">
        {v && (
          <Badge tone={v.ok ? 'ok' : 'bad'} className="gap-1.5">
            {v.ok ? <ShieldCheck aria-hidden className="size-3.5" /> : <ShieldAlert aria-hidden className="size-3.5" />}
            <span role="status">{v.ok ? `Chain verified to #${v.head_seq}` : `Chain broken at #${v.broken_at}${v.reason ? `: ${v.reason}` : ''}`}</span>
          </Badge>
        )}
        <Button size="sm" variant="secondary" onClick={() => verify.mutate()} disabled={verify.isPending}>Verify chain</Button>
        <Button size="sm" variant="secondary" onClick={() => exp.mutate()} disabled={exp.isPending}>Export JSONL</Button>
      </PageHeader>
      <ErrorNote error={feed.error ?? verify.error ?? exp.error} />
      {feed.events.length === 0 ? (
        <Empty icon={FileClock} title="The audit log is empty" hint="Every decision is chained and signed. Entries appear here as soon as the first request lands." />
      ) : (
        <>
          <div className="mb-3 flex flex-wrap gap-2">
            <Input aria-label="Filter events" placeholder="Filter by agent, action, target, rule" value={q} onChange={(e) => setQ(e.target.value)} className="min-w-0 flex-1 sm:max-w-sm" />
            <select aria-label="Decision" value={decision} onChange={(e) => setDecision(e.target.value)} className="h-9 max-shell:h-11 rounded-md border border-border bg-surface px-3 text-sm text-fg">
              <option value="">All decisions</option>
              <option value="allow">allow</option>
              <option value="deny">deny</option>
              <option value="needs_approval">needs_approval</option>
            </select>
          </div>
          <Card>
            <div className="overflow-x-auto">
            <table className="tv-stack w-full text-sm">
              <caption className="sr-only">Audit timeline, newest first</caption>
              <thead className="border-b border-border text-left text-xs text-muted">
                <tr>
                  <th className="px-4 py-2 font-medium">#</th>
                  <th className="px-4 py-2 font-medium">Time</th>
                  <th className="px-4 py-2 font-medium">Actor</th>
                  <th className="px-4 py-2 font-medium">Action</th>
                  <th className="px-4 py-2 font-medium">Target</th>
                  <th className="px-4 py-2 font-medium">Decision</th>
                  <th className="px-4 py-2 font-medium">Rule</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((e) => (
                  <tr key={e.seq} className="border-b border-border last:border-0">
                    <td className="px-4 py-2 tabular-nums text-muted" data-label="#">{e.seq}</td>
                    <td className="px-4 py-2 text-muted" data-label="Time"><time dateTime={e.ts}>{new Date(e.ts).toLocaleTimeString()}</time></td>
                    <td className="px-4 py-2" data-label="Actor"><Mono>{e.actor_id || e.actor_type}</Mono></td>
                    <td className="px-4 py-2" data-label="Action">{e.action}</td>
                    <td className="px-4 py-2" data-label="Target"><Mono>{e.target}</Mono></td>
                    <td className="px-4 py-2" data-label="Decision">{e.decision && <Badge tone={decisionTone(e.decision)}>{e.decision}</Badge>}</td>
                    <td className="px-4 py-2" data-label="Rule"><Mono className="text-muted">{e.rule_id}</Mono></td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
            {rows.length === 0 && <p className="p-6 text-center text-sm text-muted">No events match this filter.</p>}
          </Card>
        </>
      )}
    </>
  )
}

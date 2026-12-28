import { useCallback, useEffect, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Inbox } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { api, type Approval } from './api'
import { Badge, Empty, ErrorNote, Mono, PageHeader } from './kit'
import { countdown, httpLine, useNow, usePending } from './hooks'
import { isSecretUse, secretActivationTitle } from './secret-meta'
import { SecurityAlerts } from './security-alerts'
import { AccessRequestQueue, usePendingAccessRequests } from './access-requests'

type Choice = { verdict: 'approve' | 'deny'; scope: { mode: 'once' | 'window'; duration?: string } }
export const ONCE: Choice = { verdict: 'approve', scope: { mode: 'once' } }
export const WINDOW: Choice = { verdict: 'approve', scope: { mode: 'window', duration: '15m' } }
export const DENY: Choice = { verdict: 'deny', scope: { mode: 'once' } }

export function ApprovalsScreen() {
  const qc = useQueryClient()
  const pending = usePending()
  const accessPending = usePendingAccessRequests().data ?? []
  const now = useNow()
  // Selection is tracked by approval id, never by list position: the server returns newest
  // first, so a new arrival would otherwise shift what A/D act on under the operator's hands.
  // The first card is selected once, when the inbox first has content; after that the
  // operator picks (click or J/K), and a decided or expired card leaves nothing selected.
  const [selId, setSelId] = useState<string | null>(null)
  const [autoSelected, setAutoSelected] = useState(false)
  const items = (pending.data ?? []).filter((a) => a.kind !== 'enrollment')
  useEffect(() => {
    if (!autoSelected && items.length > 0) {
      setAutoSelected(true)
      setSelId(items[0].id)
    }
  }, [autoSelected, items])
  const decide = useMutation({
    mutationFn: ({ id, c }: { id: string; c: Choice }) => api.decide(id, c.verdict, c.scope),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['approvals'] }),
  })
  const act = useCallback((a: Approval | undefined, c: Choice) => a && !decide.isPending && decide.mutate({ id: a.id, c }), [decide])
  const current = items.find((a) => a.id === selId)

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement
      if (e.metaKey || e.ctrlKey || e.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable) return
      if (e.key === 'a' || e.key === 'A') act(current, ONCE)
      else if (e.key === 'd' || e.key === 'D') act(current, DENY)
      else if (e.key === 'j' || e.key === 'k') {
        const i = current ? items.findIndex((a) => a.id === current.id) : -1
        const next = e.key === 'j' ? Math.min(i + 1, items.length - 1) : Math.max(i - 1, 0)
        setSelId(items[next]?.id ?? null)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [act, current, items])

  return (
    <>
      <PageHeader title="Approvals">
        <span className="text-xs text-muted max-shell:hidden [@media(hover:none)]:hidden">
          <kbd className="rounded border border-border px-1">A</kbd> approve once · <kbd className="rounded border border-border px-1">D</kbd> deny · J/K move
        </span>
      </PageHeader>
      <ErrorNote error={pending.error ?? decide.error} />
      <SecurityAlerts />
      <AccessRequestQueue />
      {items.length === 0 ? (
        accessPending.length === 0 && <Empty icon={Inbox} title="No approvals waiting on you" hint="When an agent asks for something a rule says needs a human, it shows up here. Press A to approve, D to deny." />
      ) : (
        <ul className="space-y-3">
          {!current && <li className="text-sm text-muted">Select a request (click it, or J/K) before using A or D.</li>}
          {items.map((a) => (
            <li key={a.id}>
              <ApprovalCard a={a} selected={a.id === current?.id} now={now} busy={decide.isPending} onSelect={() => setSelId(a.id)} onAct={(c) => act(a, c)} />
            </li>
          ))}
        </ul>
      )}
    </>
  )
}

/** One inbox card. Secret activations are always "once" and never carry a value: only a masked preview and fingerprint. */
export function ApprovalCard({ a, selected, now, busy, onSelect, onAct }: { a: Approval; selected: boolean; now: number; busy: boolean; onSelect: () => void; onAct: (c: Choice) => void }) {
  const isSecret = a.kind === 'secret'
  const isUse = isSecretUse(a)
  return (
    <Card onClick={onSelect} className={`p-4 ${selected ? 'border-accent/70' : ''}`} aria-current={selected ? 'true' : undefined} data-testid="approval-card">
      <div className="flex flex-wrap items-center justify-between gap-2">
        {isSecret ? (
          <div className="flex items-center gap-2">
            <Badge tone="warn">{isUse ? 'Secret use' : 'Secret activation'}</Badge>
            <code className="font-mono text-sm font-medium break-all">{secretActivationTitle(a)}</code>
          </div>
        ) : (
          <code className="font-mono text-sm font-medium break-all">{httpLine(a.action)}</code>
        )}
        <span className="text-xs text-muted tabular-nums">expires in {countdown(a.expires_at, now)}</span>
      </div>
      <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-muted">Agent</dt>
        <dd><Mono>{a.agent_id}</Mono></dd>
        <dt className="text-muted">Reason</dt>
        <dd>{a.reason || <span className="text-muted">none given</span>}</dd>
        {isSecret ? (
          <>
            <dt className="text-muted">Fingerprint</dt>
            <dd><Mono>{a.action.fingerprint ?? '—'}</Mono></dd>
            {isUse && a.action.body_preview && (
              <>
                <dt className="text-muted">Request</dt>
                <dd><Mono className="break-all">{a.action.body_preview}</Mono></dd>
              </>
            )}
            <dt className="text-muted">Value</dt>
            {isUse ? (
              <dd>The value is masked here. <strong>Approving releases the current value of {a.action.secret_path?.includes(',') ? 'these secrets' : 'this secret'} once into the agent's child process environment.</strong> Approve only if you expect this request.</dd>
            ) : (
              <dd>The value is masked. Approving makes this version current; the agent can never read it back.</dd>
            )}
          </>
        ) : (
          <>
            <dt className="text-muted">Matched rule</dt>
            <dd>{a.rule_id ? <Badge tone="warn"><Mono>{a.rule_id}</Mono></Badge> : <span className="text-muted">none</span>}</dd>
            {a.action.body_preview && (
              <>
                <dt className="text-muted">Body</dt>
                <dd><Mono className="break-all">{a.action.body_preview}</Mono></dd>
              </>
            )}
            {a.action.body_sha256 && (
              <>
                <dt className="text-muted">Body (full)</dt>
                <dd>
                  <Mono className="break-all">sha256 {a.action.body_sha256}</Mono> · {a.action.body_len ?? 0} bytes
                  {a.action.body_preview?.endsWith('…') && <> · <Badge tone="warn">preview truncated</Badge></>}
                  <div className="text-muted text-xs">A once-approval is bound to this exact body hash. 15-minute approvals are not body-bound.</div>
                </dd>
              </>
            )}
            {a.action.headers_sha256 && (
              <>
                <dt className="text-muted">Headers</dt>
                <dd>
                  {a.action.headers_preview ? <Mono className="whitespace-pre-wrap break-all">{a.action.headers_preview}</Mono> : <span className="text-muted">none</span>}
                  <div><Mono className="break-all">sha256 {a.action.headers_sha256}</Mono></div>
                  <div className="text-muted text-xs">A once-approval is bound to these headers. User-Agent and trace ids are not shown or bound; 15-minute approvals are not header-bound.</div>
                </dd>
              </>
            )}
          </>
        )}
      </dl>
      <div className="mt-4 flex flex-wrap gap-2 max-sm:[&>button]:flex-auto [&>button]:whitespace-nowrap">
        <Button size="sm" onClick={() => onAct(ONCE)} disabled={busy}>{isUse ? 'Approve use (once)' : isSecret ? 'Approve activation' : 'Approve once'}</Button>
        {!isSecret && <Button size="sm" variant="secondary" onClick={() => onAct(WINDOW)} disabled={busy}>Approve 15m</Button>}
        <Button size="sm" variant="secondary" onClick={() => onAct(DENY)} disabled={busy}>Deny</Button>
      </div>
    </Card>
  )
}


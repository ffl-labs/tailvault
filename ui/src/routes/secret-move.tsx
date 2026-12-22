// Move secrets (docs/design/secret-move.md): rename one secret or a pasted batch together with the policy that names
// them. Same shape as the access dialogs: preview (no passkey, nothing stored) -> read the plan -> ONE passkey for
// the whole batch -> apply. The server proves nobody's access changes; the console only refuses to offer the button
// until the plan is clean and still matches what was typed.
import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { api, ValidationFailure, type SecretMoveResult } from './api'
import { Badge, ErrorNote, Field, inputCls, Mono } from './kit'
import { movesKey, parseMoveLines } from './secret-move-model'

const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`

function Problems({ result }: { result: SecretMoveResult }) {
  if (!result.problems.length) return null
  return (
    <div role="alert" data-testid="move-problems" className="rounded-md border border-bad/40 bg-bad/10 px-3 py-2 text-sm text-bad">
      <p className="font-medium">{plural(result.problems.length, 'problem')}: nothing can be moved until these are fixed.</p>
      <ul className="mt-1 list-disc pl-5">
        {result.problems.map((p, i) => (
          <li key={i}>
            <Mono>{p.from ?? ''}{p.to ? ` → ${p.to}` : ''}</Mono> <Badge tone="bad">{p.code}</Badge> {p.detail}
          </li>
        ))}
      </ul>
    </div>
  )
}

export function MoveSecrets({ initial = '', onDone }: { initial?: string; onDone: () => void }) {
  const qc = useQueryClient()
  const [text, setText] = useState(initial)
  const [grace, setGrace] = useState('')
  const parsed = useMemo(() => parseMoveLines(text), [text])
  const graceDays = grace.trim() === '' ? undefined : Number(grace)
  const graceOk = graceDays === undefined || (Number.isInteger(graceDays) && graceDays >= 0 && graceDays <= 90)
  const key = movesKey(parsed.moves, graceDays)
  const [plan, setPlan] = useState<{ key: string; result: SecretMoveResult } | null>(null)
  const [done, setDone] = useState<SecretMoveResult | null>(null)

  const preview = useMutation({
    mutationFn: () => api.previewMoveSecrets(parsed.moves, graceDays),
    onSuccess: (result) => setPlan({ key, result }),
  })
  const apply = useMutation({
    mutationFn: () => api.applyMoveSecrets(parsed.moves, graceDays, plan!.result),
    onSuccess: async (result) => {
      setDone(result)
      setPlan(null)
      await Promise.all([qc.invalidateQueries({ queryKey: ['secrets'] }), qc.invalidateQueries({ queryKey: ['services'] }), qc.invalidateQueries({ queryKey: ['policy'] })])
    },
  })
  // Editing the input invalidates the preview: what is applied is what was shown.
  useEffect(() => {
    if (plan && plan.key !== key) setPlan(null)
  }, [plan, key])

  const current = plan && plan.key === key ? plan.result : null
  const canPreview = parsed.moves.length > 0 && parsed.errors.length === 0 && graceOk && !preview.isPending && !apply.isPending
  const canApply = !!current && current.ok && !!current.plan_digest && !apply.isPending

  if (done) {
    return (
      <Card className="mb-6 flex flex-col gap-3 p-4" aria-label="Move secrets">
        <p role="status" data-testid="move-done">
          Moved {plural(done.moves.length, 'secret')}. The policy is now version {done.policy_version}.{' '}
          {done.grace_days > 0 ? `The old paths keep working for ${plural(done.grace_days, 'day')}; every use of one is audited with who used it.` : 'The old paths stopped working at once.'}
        </p>
        <div><Button size="sm" onClick={onDone}>Done</Button></div>
      </Card>
    )
  }
  const applyErrors = apply.error instanceof ValidationFailure ? apply.error.errors : []
  return (
    <Card className="mb-6 flex flex-col gap-4 p-4" aria-label="Move secrets">
      <div>
        <h2 className="text-sm font-medium">Move secrets</h2>
        <p className="mt-1 text-xs text-muted">
          One <Mono>old new</Mono> path pair per line (a pasted mapping.tsv works as it is). The policy that names them is rewritten in the same step, nobody&apos;s access changes, and the old
          paths keep working for a grace period. No value is read or shown.
        </p>
      </div>
      <Field label="Moves">
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={Math.min(14, Math.max(4, parsed.moves.length + 2))}
          spellCheck={false}
          placeholder={'shared/prod/dns/TOKEN shared/dns/TOKEN'}
          className={inputCls + ' h-auto py-2 font-mono text-xs'}
        />
      </Field>
      <div className="flex flex-wrap items-end gap-4">
        <Field label="Old paths keep working for (days, 0–90; empty = the server default)">
          <input type="number" min={0} max={90} value={grace} placeholder="default" onChange={(e) => setGrace(e.target.value)} className={inputCls + ' w-24'} aria-invalid={!graceOk} />
        </Field>
        <p className="text-xs text-muted" data-testid="move-count">
          {plural(parsed.moves.length, 'move')}
          {parsed.skipped ? `, ${plural(parsed.skipped, 'row')} skipped (nothing to move)` : ''}
        </p>
      </div>
      {parsed.errors.length > 0 && (
        <ul role="alert" className="list-disc rounded-md border border-bad/40 bg-bad/10 py-2 pl-7 pr-3 text-sm text-bad">
          {parsed.errors.slice(0, 5).map((e) => <li key={e}>{e}</li>)}
          {parsed.errors.length > 5 && <li>…and {parsed.errors.length - 5} more</li>}
        </ul>
      )}
      <ErrorNote error={preview.error} />
      {current && (
        <section aria-label="Plan" data-testid="move-plan" className="flex flex-col gap-3">
          <Problems result={current} />
          {current.moves.length > 0 && (
            <div className="max-h-64 overflow-auto rounded-md border border-border">
              <table className="w-full text-xs">
                <caption className="sr-only">Planned moves</caption>
                <thead className="border-b border-border text-left text-muted"><tr><th className="p-1.5 font-medium">Old path</th><th className="p-1.5 font-medium">New path</th><th className="p-1.5 font-medium">Versions</th></tr></thead>
                <tbody>
                  {current.moves.map((m) => (
                    <tr key={m.secret_id} className="border-b border-border last:border-0">
                      <td className="p-1.5"><Mono>{m.from}</Mono></td>
                      <td className="p-1.5"><Mono>{m.to}</Mono></td>
                      <td className="p-1.5 text-muted">{m.versions}{m.resealed ? ` (${m.resealed} re-sealed)` : ''}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {current.ok && (
            <>
              <p className="text-sm" data-testid="move-proof">
                <Badge tone="ok">access unchanged</Badge> Checked for {plural(current.profiles_checked.length, 'profile')}: each reaches exactly the secrets it did before, with the same approval rules.
              </p>
              <p className="text-xs text-muted">
                Policy version {current.policy_version - 1} → {current.policy_version}: {plural(current.policy_edits.length, 'entry', 'entries')} rewritten.
                {current.alias_expires_at ? ` Old paths work until ${new Date(current.alias_expires_at).toLocaleString()}.` : ' No grace period: the old paths stop working at once.'}
              </p>
              {current.policy_edits.length > 0 && (
                <details className="text-xs">
                  <summary className="cursor-pointer text-muted">Policy changes</summary>
                  <ul className="mt-1 max-h-48 overflow-auto font-mono">
                    {current.policy_edits.map((e, i) => <li key={i}>{e.where}: {e.old} → {e.new.length ? e.new.join(', ') : '(dropped)'}</li>)}
                  </ul>
                </details>
              )}
              {current.warnings.length > 0 && <ul className="list-disc pl-5 text-xs text-muted">{current.warnings.map((w, i) => <li key={i}>{w.summary}</li>)}</ul>}
            </>
          )}
        </section>
      )}
      <ErrorNote error={apply.error} />
      {applyErrors.length > 0 && <ul className="list-disc pl-5 text-xs text-bad">{applyErrors.slice(0, 8).map((e, i) => <li key={i}><Mono>{e.path}</Mono> {e.message}</li>)}</ul>}
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="secondary" disabled={!canPreview} onClick={() => preview.mutate()}>Preview</Button>
        <Button type="button" disabled={!canApply} onClick={() => apply.mutate()} data-testid="move-apply">
          {current ? `Move ${plural(current.moves.length, 'secret')} with one passkey` : 'Move'}
        </Button>
        <Button type="button" variant="ghost" onClick={onDone}>Cancel</Button>
      </div>
    </Card>
  )
}

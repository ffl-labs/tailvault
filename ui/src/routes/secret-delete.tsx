// Bulk delete (POST /v1/secrets/delete): tick secrets or a whole folder (or paste paths; a trailing / names a folder),
// preview (no passkey,
// nothing deleted), read the plan, then ONE passkey for the whole batch. All or nothing: a referenced or unknown
// secret refuses the batch. No value is read or shown.
import { useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { api, timeAgo, type PolicyEntryRef, type Secret, type SecretBulkDeleteResult } from './api'
import { DeletePolicyPlan } from './secret-delete-policy'
import { DeleteModeChoice, deleteOutcome } from './secret-delete-mode'
import { SecretChecklist } from './secret-checklist'
import { deletablePaths } from './secret-move-model'
import { Badge, ErrorNote, Field, inputCls, Mono } from './kit'

const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`

/** Last use of one previewed secret, as the server reported it. */
const rowUseText = (s: SecretBulkDeleteResult['secrets'][number]): string =>
  s.last_used_at ? `${s.last_used_via === 'reveal' ? 'last revealed' : 'last used'} ${timeAgo(s.last_used_at)}${s.last_used_via === 'reveal' ? '' : ` by ${s.last_used_by ?? 'unknown'}`}` : 'no use recorded'

/** One path or folder/ per line; blank lines and `#` comments are ignored, only the first column is used. */
export function parseDeleteLines(text: string): { paths: string[]; prefixes: string[] } {
  const seen = new Set<string>()
  const paths: string[] = []
  const prefixes: string[] = []
  for (const line of text.split('\n')) {
    const t = line.trim()
    if (!t || t.startsWith('#')) continue
    const first = t.split(/\s+/)[0]
    if (seen.has(first)) continue
    seen.add(first)
    ;(first.endsWith('/') ? prefixes : paths).push(first)
  }
  return { paths, prefixes }
}

/** The listed secrets a typed list names: exact paths, plus everything below each folder/. */
export const pathsNamedBy = (parsed: { paths: string[]; prefixes: string[] }, listed: string[]): string[] =>
  listed.filter((p) => parsed.paths.includes(p) || parsed.prefixes.some((f) => p.startsWith(f))).sort()

export function DeleteSecrets({ initial = '', secrets, onDone }: { initial?: string; secrets?: Pick<Secret, 'path'>[]; onDone: () => void }) {
  const qc = useQueryClient()
  const listed = useMemo(() => deletablePaths(secrets ?? []), [secrets])
  // Clicking is the default whenever the console knows the secrets; typed paths stay one click away.
  const [mode, setMode] = useState<'pick' | 'type'>(secrets ? 'pick' : 'type')
  const [ticked, setTicked] = useState<string[]>([])
  const [text, setText] = useState(initial)
  // The list can arrive after the form opens: switch to clicking then, unless something was already typed.
  const haveList = !!secrets
  useEffect(() => {
    if (haveList && text.trim() === '') setMode('pick')
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [haveList])
  const typed = useMemo(() => parseDeleteLines(text), [text])
  const [keepCreate, setKeepCreate] = useState(false)
  const [cleared, setCleared] = useState<PolicyEntryRef[]>([])
  const sel = useMemo(() => (mode === 'pick' ? { paths: ticked, prefixes: [] as string[] } : typed), [mode, ticked, typed])
  const switchMode = () => {
    if (mode === 'pick') setText(ticked.join('\n'))
    else setTicked(pathsNamedBy(typed, listed))
    setMode(mode === 'pick' ? 'type' : 'pick')
  }
  // Destroy now skips the Trash; the server plans it differently, so it is part of what a preview belongs to.
  const [destroy, setDestroy] = useState(false)
  const key = JSON.stringify([sel, keepCreate, destroy])
  const count = sel.paths.length + sel.prefixes.length
  // The plan belongs to a selection (key) and to the ticked folder entries it was previewed with (clearKey): a tick
  // changes the policy side of the plan (version, comments note, activate settings), so it asks for a new preview.
  const [plan, setPlan] = useState<{ key: string; clearKey: string; result: SecretBulkDeleteResult } | null>(null)
  const [done, setDone] = useState<(SecretBulkDeleteResult & { outcome: 'trash' | 'destroy' }) | null>(null)
  const wantedClear = useRef('[]')
  const preview = useMutation({
    mutationFn: (clear: PolicyEntryRef[]) => {
      const choices = { ...(destroy ? { destroy } : {}), ...(keepCreate ? { keepCreate } : {}), ...(clear.length ? { clearEmpty: clear } : {}) }
      return Object.keys(choices).length ? api.previewDeleteSecrets(sel, choices) : api.previewDeleteSecrets(sel)
    },
    onSuccess: (result, clear) => {
      // An answer for ticks that have since changed is not the plan on screen.
      if (JSON.stringify(clear) === wantedClear.current) setPlan({ key, clearKey: JSON.stringify(clear), result })
    },
  })
  const runPreview = (clear: PolicyEntryRef[]) => {
    wantedClear.current = JSON.stringify(clear)
    preview.mutate(clear)
  }
  const tick = (next: PolicyEntryRef[]) => {
    setCleared(next)
    runPreview(next)
  }
  const apply = useMutation({
    mutationFn: (p: SecretBulkDeleteResult) => api.applyDeleteSecrets(p.secrets.map((s) => s.id), p, { keepCreate, clearEmpty: cleared, ...(destroy ? { destroy } : {}) }),
    onSuccess: async (result, p) => {
      setDone({ ...result, outcome: destroy ? 'destroy' : deleteOutcome(p) })
      setPlan(null)
      await Promise.all([qc.invalidateQueries({ queryKey: ['secrets'] }), qc.invalidateQueries({ queryKey: ['services'] }), qc.invalidateQueries({ queryKey: ['policy'] }), qc.invalidateQueries({ queryKey: ['access'] })])
    },
  })
  // Editing the list invalidates the preview: what is deleted is what was shown.
  useEffect(() => {
    if (plan && plan.key !== key) {
      setPlan(null)
      setCleared([])
    }
  }, [plan, key])
  const current = plan && plan.key === key ? plan.result : null
  // The plan on screen is the one for the ticks on screen; until the new preview arrives Delete stays off.
  const fresh = !!plan && plan.clearKey === JSON.stringify(cleared) && !preview.isPending
  // Warnings come from the server and never block; the operator ticks one box to go on.
  const warned = current ? current.secrets.filter((s) => (s.warnings?.length ?? 0) > 0).length : 0
  const [anyway, setAnyway] = useState(false)
  useEffect(() => setAnyway(false), [plan?.result])
  const canPreview = count > 0 && !preview.isPending && !apply.isPending
  const canApply = !!current && fresh && current.ok && current.secrets.length > 0 && !apply.isPending && (warned === 0 || anyway)

  if (done) {
    return (
      <Card className="mb-6 flex flex-col gap-3 p-4" aria-label="Delete secrets">
        <p role="status" data-testid="delete-done">
          {done.outcome === 'trash' ? `Moved ${plural(done.secrets.length, 'secret')} to the Trash; restore ${done.secrets.length === 1 ? 'it' : 'them'} from there until ${done.secrets.length === 1 ? 'it is' : 'they are'} destroyed automatically.` : `Deleted ${plural(done.secrets.length, 'secret')}.`}
          {done.policy_version ? ` The policy is now version ${done.policy_version}; ${plural(done.policy_edits?.length ?? 0, 'policy entry', 'policy entries')} went with ${done.secrets.length === 1 ? 'it' : 'them'}.` : ''}
        </p>
        <div><Button size="sm" onClick={onDone}>Done</Button></div>
      </Card>
    )
  }
  return (
    <Card className="mb-6 flex flex-col gap-4 p-4" aria-label="Delete secrets">
      <div>
        <h2 className="text-sm font-medium">Delete secrets</h2>
        <p className="mt-1 text-xs text-muted">
          {mode === 'pick' ? 'Tick the secrets (or a whole folder), then preview.' : <>One path per line; a path ending in <Mono>/</Mono> deletes every secret below that folder.</>} The batch is all or nothing: a secret that a service or lease still uses refuses it.
          A deleted secret is gone for every agent{current && !destroy && current.trash !== false ? ' until it is restored' : ''}. No value is read or shown.
        </p>
      </div>
      {mode === 'pick' ? (
        <div className="flex flex-col gap-4">
          <SecretChecklist paths={listed} sel={ticked} setSel={setTicked} label="Choose the secrets to delete" emptyText="There are no secrets that can be deleted." countTestId="delete-selected" />
        </div>
      ) : (
        <Field label="Secrets">
          <textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            rows={Math.min(14, Math.max(4, count + 2))}
            spellCheck={false}
            placeholder={'shared/old/\ntmp/TOKEN'}
            className={inputCls + ' h-auto py-2 font-mono text-xs'}
          />
        </Field>
      )}
      {secrets && (
        <div>
          <Button type="button" size="sm" variant="ghost" data-testid="delete-mode" onClick={switchMode}>{mode === 'pick' ? 'Type or paste paths instead' : 'Pick with clicks instead'}</Button>
        </div>
      )}
      <DeleteModeChoice plan={current} destroy={destroy} onDestroy={setDestroy} disabled={apply.isPending} name="delete-mode-bulk" />
      <p className="text-xs text-muted" data-testid="delete-count">{plural(sel.paths.length, 'path')}, {plural(sel.prefixes.length, 'folder')}</p>
      <ErrorNote error={preview.error} />
      {current && (
        <section aria-label="Plan" data-testid="delete-plan" className="flex flex-col gap-3">
          {current.problems.length > 0 && (
            <div role="alert" data-testid="delete-problems" className="rounded-md border border-bad/40 bg-bad/10 px-3 py-2 text-sm text-bad">
              <p className="font-medium">{plural(current.problems.length, 'problem')}: nothing can be deleted until these are fixed.</p>
              <ul className="mt-1 list-disc pl-5">
                {current.problems.map((p, i) => <li key={i}><Mono>{p.path ?? p.id ?? ''}</Mono> <Badge tone="bad">{p.code}</Badge> {p.detail}</li>)}
              </ul>
            </div>
          )}
          {current.secrets.length > 0 && (
            <ul className="max-h-64 overflow-auto rounded-md border border-border p-2 text-xs" aria-label="Secrets to delete">
              {current.secrets.map((s) => (
                <li key={s.id} data-testid="delete-row">
                  <Mono>{s.path}</Mono>
                  <span className="ml-2 text-muted">{rowUseText(s)}</span>
                  {s.profiles && s.profiles.length > 0 && <span className="ml-2">can be used by {s.profiles.map((p) => <Badge key={p}>{p}</Badge>)}</span>}
                </li>
              ))}
            </ul>
          )}
          <DeletePolicyPlan plan={current} keepCreate={keepCreate} onKeepCreate={setKeepCreate} cleared={cleared} onCleared={tick} />
          {warned > 0 && (
            <label className="flex items-start gap-2 text-sm font-medium text-bad">
              <input type="checkbox" data-testid="delete-anyway" className="mt-1" checked={anyway} onChange={(e) => setAnyway(e.target.checked)} />
              <span>Delete anyway: {plural(warned, 'secret')} can be used by a profile or {warned === 1 ? 'was' : 'were'} used in the last 30 days.</span>
            </label>
          )}
        </section>
      )}
      <ErrorNote error={apply.error} />
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="secondary" disabled={!canPreview} onClick={() => { setCleared([]); runPreview([]) }}>Preview</Button>
        <Button type="button" className="text-bad" disabled={!canApply} onClick={() => current && apply.mutate(current)} data-testid="delete-apply">
          {!current ? (destroy ? 'Destroy now' : 'Delete') : destroy ? `Destroy ${plural(current.secrets.length, 'secret')} now with one passkey` : current.trash === false ? `Delete ${plural(current.secrets.length, 'secret')} permanently with one passkey` : `Move ${plural(current.secrets.length, 'secret')} to Trash with one passkey`}
        </Button>
        <Button type="button" variant="ghost" onClick={onDone}>Cancel</Button>
      </div>
    </Card>
  )
}

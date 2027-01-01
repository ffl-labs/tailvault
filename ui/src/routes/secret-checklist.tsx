// The tick-box list shared by Move secrets and Delete secrets: a filter, a "select all" box per folder and one box
// per secret. It only edits the selection; what is offered and what the selection is used for is up to the caller.
import { useMemo, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Field, inputCls, Mono } from './kit'
import { baseName, folderOf } from './secret-move-model'

const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`

export function SecretChecklist({ paths, sel, setSel, label, emptyText, countTestId }: {
  paths: string[]
  sel: string[]
  setSel: (v: string[]) => void
  label: string
  emptyText: string
  countTestId: string
}) {
  const [filter, setFilter] = useState('')
  const groups = useMemo(() => {
    const q = filter.trim().toLowerCase()
    const m = new Map<string, string[]>()
    for (const p of paths) if (p.toLowerCase().includes(q)) m.set(folderOf(p), [...(m.get(folderOf(p)) ?? []), p])
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b))
  }, [paths, filter])
  const shown = groups.flatMap(([, ps]) => ps)
  const toggle = (ps: string[], on: boolean) => setSel(on ? [...new Set([...sel, ...ps])].sort() : sel.filter((p) => !ps.includes(p)))
  return (
    <>
      <Field label={label}>
        <input type="search" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter by path" aria-label="Filter secrets" className={inputCls} />
      </Field>
      <div className="-mt-2 flex flex-wrap items-center gap-2 text-xs text-muted">
        <span data-testid={countTestId}>{plural(sel.length, 'secret')} selected</span>
        <Button type="button" size="sm" variant="ghost" disabled={!shown.length} onClick={() => toggle(shown, true)}>Select all shown</Button>
        <Button type="button" size="sm" variant="ghost" disabled={!sel.length} onClick={() => setSel([])}>Clear</Button>
      </div>
      <div role="group" aria-label="Secrets" className="max-h-56 overflow-auto rounded-md border border-border p-2 text-sm">
        {groups.length === 0 && <p className="p-1 text-xs text-muted">{paths.length ? 'No secret matches the filter.' : emptyText}</p>}
        {groups.map(([folder, ps]) => (
          <div key={folder} className="mb-1">
            <label className="flex items-center gap-2 py-0.5 font-medium">
              <input type="checkbox" aria-label={`All in ${folder || 'top level'}`} checked={ps.every((p) => sel.includes(p))} onChange={(e) => toggle(ps, e.target.checked)} />
              <Mono>{folder ? folder + '/' : '(top level)'}</Mono>
            </label>
            {ps.map((p) => (
              <label key={p} className="flex items-center gap-2 py-0.5 pl-6">
                <input type="checkbox" aria-label={p} checked={sel.includes(p)} onChange={(e) => toggle([p], e.target.checked)} />
                <Mono>{baseName(p)}</Mono>
              </label>
            ))}
          </div>
        ))}
      </div>
    </>
  )
}

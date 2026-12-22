// Optional "Advanced" tools for the policy screen: YAML export and import. Nothing here is
// required to manage policies; the structured editor/API remain the primary path.
import { useEffect, useMemo, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { parseDocument } from 'yaml'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { api, ApiError, ValidationFailure, type PolicyPrecondition, type PolicyResult } from './api'
import { Mono } from './kit'
import { Changes } from './policy'
import { checkMerged, exportAllYaml, exportItemYaml, mergeIntoPolicy, overwrites, parseImport, type Imported, type ImportProblem, type Kind, type Obj } from './policy-yaml'

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/yaml' }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  URL.revokeObjectURL(url)
}

/** Profiles and services of the saved policy, as API-shaped objects (name included). */
export function listItems(activeText: string | null): { profiles: Obj[]; services: Obj[] } {
  const v = activeText ? (parseDocument(activeText).toJS() as { profiles?: Obj; services?: Obj } | null) : null
  const pick = (m: unknown) => (m && typeof m === 'object' ? Object.entries(m as Obj).map(([name, d]) => ({ name, ...(d as Obj) })) : [])
  return { profiles: pick(v?.profiles), services: pick(v?.services) }
}

function toProblems(e: unknown): ImportProblem[] {
  if (e instanceof ValidationFailure) return e.errors.map((x) => ({ message: `${x.path ? x.path + ': ' : ''}${x.message}` }))
  return [{ message: e instanceof ApiError ? e.message : String(e) }]
}

function Problems({ items }: { items: ImportProblem[] }) {
  return (
    <div role="alert" aria-label="Import problems" className="rounded-md border border-bad/40 bg-bad/10 p-3 text-sm">
      <p className="mb-1 font-medium text-bad">Nothing was saved: {items.length} problem{items.length === 1 ? '' : 's'} in the YAML</p>
      <ul className="space-y-1">
        {items.map((p, i) => (
          <li key={i}>{p.line !== undefined && <Mono className="text-muted">line {p.line} </Mono>}{p.message}</li>
        ))}
      </ul>
    </div>
  )
}

export function PolicyAdvanced({ activeText, activeEtag = null, onApplied, onStale }: { activeText: string | null; activeEtag?: string | null; onApplied: () => void | Promise<void>; onStale?: () => void }) {
  const [open, setOpen] = useState(false)
  const [src, setSrc] = useState('')
  const [problems, setProblems] = useState<ImportProblem[]>([])
  const [staged, setStaged] = useState<{ imp: Imported; merged: string; pre: PolicyPrecondition; ow: { profiles: string[]; services: string[] } } | null>(null)
  const [preview, setPreview] = useState<PolicyResult | null>(null)
  const [note, setNote] = useState('')
  const items = useMemo(() => listItems(activeText), [activeText])

  const reset = () => { setProblems([]); setStaged(null); setPreview(null) }
  // A preview is only valid against the policy it was merged into; drop it when that changes.
  useEffect(() => { setStaged(null); setPreview(null) }, [activeText])

  const copy = async (text: string) => {
    try { await navigator.clipboard.writeText(text); setNote('Copied YAML to the clipboard.') } catch { setNote('Clipboard unavailable; use Download instead.') }
  }
  const exportRow = (kind: Kind, it: Obj) => {
    const text = exportItemYaml(kind, it)
    const label = `${kind} ${String(it.name)}`
    return (
      <li key={`${kind}/${String(it.name)}`} className="flex items-center gap-2 text-sm">
        <span className="w-64 truncate">{label}</span>
        <Button size="sm" variant="secondary" aria-label={`Download YAML for ${label}`} onClick={() => download(`${kind}-${String(it.name)}.yaml`, text)}>Download</Button>
        <Button size="sm" variant="secondary" aria-label={`Copy YAML for ${label}`} onClick={() => copy(text)}>Copy</Button>
      </li>
    )
  }

  const diffM = useMutation({
    mutationFn: (t: string) => api.diffPolicy(t),
    onSuccess: setPreview,
    onError: (e) => { setStaged(null); setProblems(toProblems(e)) },
  })
  const applyM = useMutation({
    mutationFn: (s: { merged: string; pre: PolicyPrecondition }) => api.applyPolicy(s.merged, s.pre),
    onSuccess: () => { setNote('Imported and applied.'); setSrc(''); reset(); onApplied() },
    onError: (e) => {
      if (e instanceof ApiError && e.status === 409) {
        // someone changed the policy after the preview: nothing was saved, and the preview is stale
        setStaged(null); setPreview(null)
        setProblems([{ message: 'The policy changed since you previewed this import, so nothing was saved. Press Preview import again to review the import against the current policy.' }])
        onStale?.() // refresh the active policy
        return
      }
      setProblems(toProblems(e))
    },
  })

  const doPreview = async () => {
    reset()
    setNote('')
    try {
      const r = parseImport(src)
      if (!r.ok) return setProblems(r.problems)
      const merged = mergeIntoPolicy(activeText, r.value)
      const bad = checkMerged(merged)
      if (bad.length) return setProblems(bad)
      // Precondition from the server's ETag, never a client hash (a BOM or non-UTF-8 stored document hashes differently).
      // With no policy yet, If-None-Match: * stops a policy applied between Preview and Confirm from being overwritten.
      const exists = !!(activeText && activeText.trim())
      if (exists && !activeEtag) return setProblems([{ message: 'The server did not return a version tag for the active policy, so the import cannot be applied safely. Reload and try again.' }])
      const pre: PolicyPrecondition = exists ? { ifMatch: activeEtag! } : { ifNoneMatch: true }
      setStaged({ imp: r.value, merged, pre, ow: overwrites(activeText, r.value) })
      diffM.mutate(merged)
    } catch (e) {
      setStaged(null)
      setProblems([{ message: e instanceof Error ? e.message : String(e) }])
    }
  }
  const ow = staged?.ow ?? null
  const count = staged ? Object.keys(staged.imp.profiles).length + Object.keys(staged.imp.services).length : 0

  return (
    <div className="space-y-3">
      <Button size="sm" variant="secondary" aria-expanded={open} aria-controls="policy-advanced" onClick={() => setOpen(!open)}>Advanced {open ? '▴' : '▾'}</Button>
      {open && (
        <Card id="policy-advanced" className="space-y-5 p-4" aria-label="Advanced YAML tools">
          <p className="text-sm text-muted">Optional. YAML is an alternative encoding of the same policy; you never need it to manage policies.</p>
          <section aria-label="Export YAML" className="space-y-2">
            <h3 className="text-sm font-medium">Export YAML</h3>
            {items.profiles.length + items.services.length === 0 ? (
              <p className="text-sm text-muted">No applied policy to export yet.</p>
            ) : (
              <>
                <div className="flex gap-2">
                  <Button size="sm" variant="secondary" onClick={() => download('policy.yaml', exportAllYaml(items.profiles, items.services))}>Download all</Button>
                  <Button size="sm" variant="secondary" onClick={() => copy(exportAllYaml(items.profiles, items.services))}>Copy all</Button>
                </div>
                <ul className="space-y-1.5">
                  {items.profiles.map((p) => exportRow('profile', p))}
                  {items.services.map((s) => exportRow('service', s))}
                </ul>
              </>
            )}
            {note && <p role="status" className="text-sm text-ok">{note}</p>}
          </section>
          <section aria-label="Import YAML" className="space-y-2">
            <h3 className="text-sm font-medium">Import YAML</h3>
            <p className="text-sm text-muted">Same-named profiles and services are replaced; everything else is kept. You see the changes before anything is saved.</p>
            <textarea aria-label="YAML to import" className="h-40 w-full rounded-md border border-border bg-transparent p-2 font-mono text-xs" value={src} onChange={(e) => { setSrc(e.target.value); reset() }} placeholder="Paste exported YAML here, or choose a file" />
            <div className="flex items-center gap-2">
              <input aria-label="YAML file" type="file" accept=".yaml,.yml,text/yaml,application/yaml,text/plain" className="text-sm" onChange={async (e) => { const f = e.target.files?.[0]; if (f) { setSrc(await f.text()); reset() } }} />
              <Button size="sm" variant="secondary" disabled={diffM.isPending || applyM.isPending} onClick={doPreview}>Preview import</Button>
            </div>
            {problems.length > 0 && <Problems items={problems} />}
            {staged && preview && problems.length === 0 && (
              <div className="space-y-3" data-testid="import-preview">
                <p className="text-sm">Will import {count} item{count === 1 ? '' : 's'}{ow && ow.profiles.length + ow.services.length > 0 && <>, overwriting <strong>{[...ow.profiles.map((n) => `profile ${n}`), ...ow.services.map((n) => `service ${n}`)].join(', ')}</strong></>}.</p>
                <Changes result={preview} label="Import preview" />
                <div className="flex gap-2">
                  <Button size="sm" disabled={applyM.isPending} onClick={() => applyM.mutate(staged)}>Confirm import</Button>
                  <Button size="sm" variant="secondary" onClick={reset}>Cancel</Button>
                </div>
              </div>
            )}
          </section>
        </Card>
      )}
    </div>
  )
}

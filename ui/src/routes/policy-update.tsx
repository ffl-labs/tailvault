// "Update policy" modal: edit one existing profile or service as YAML. The name is fixed (read-only);
// the body is the same policy-document encoding used by export/import, saved with the structured
// PUT endpoint so the server validates and audits it exactly like the form does.
import { sheet } from '@/components/ui/sheet'
import { useMemo, useRef, useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { useMutation } from '@tanstack/react-query'
import { parseDocument, stringify } from 'yaml'
import { Button } from '@/components/ui/button'
import { api, FieldFailure, ValidationFailure, type PolicyMutation, type PolicyProfile, type PolicyProfileBody, type PolicyService, type PolicyServiceBody } from './api'
import { Mono } from './kit'
import { validatePolicy } from './policy-schema'
import { stripReadOnly, type Kind, type Obj } from './policy-yaml'

export interface UpdateTarget {
  kind: Kind
  item: PolicyProfile | PolicyService
}

/** The editable body of an item as YAML: everything except the read-only name/id/links/dependents. */
export function bodyYaml(item: object): string {
  const o = stripReadOnly(item as Obj)
  delete o.name
  // The server returns each lease's name (the schema forbids it in a body): it is derived from the key.
  if (o.leases && typeof o.leases === 'object') {
    o.leases = Object.fromEntries(Object.entries(o.leases as Obj).map(([k, l]) => {
      if (l && typeof l === 'object' && !Array.isArray(l)) {
        const { name: _n, ...rest } = l as Obj
        return [k, rest]
      }
      return [k, l]
    }))
  }
  return stringify(o, { lineWidth: 0 })
}

export type Parsed = { ok: true; body: Obj } | { ok: false; problems: string[] }

/** Parse the edited text into a request body for `name`, checking syntax and the policy schema client-side. */
export function parseUpdate(kind: Kind, name: string, text: string): Parsed {
  const doc = parseDocument(text, { prettyErrors: false, uniqueKeys: true })
  if (doc.errors.length) return { ok: false, problems: doc.errors.map((e) => `YAML syntax: ${e.message.split('\n')[0]}`) }
  let v: unknown
  try {
    v = doc.toJS()
  } catch (e) {
    return { ok: false, problems: [`YAML aliases: ${e instanceof Error ? e.message : String(e)}`] }
  }
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return { ok: false, problems: ['The policy must be a YAML mapping of settings.'] }
  const body = v as Obj
  if ('name' in body) return { ok: false, problems: ['The name cannot be changed here; remove the "name" key.'] }
  const wrapped = stringify({ version: 1, profiles: kind === 'profile' ? { [name]: body } : {}, services: kind === 'service' ? { [name]: body } : {} }, { lineWidth: 0 })
  // Cross-references to other entries are checked by the server against the real policy; the fragment has none.
  const issues = validatePolicy(wrapped).filter((i) => !/references unknown service/.test(i.message))
  if (issues.length) return { ok: false, problems: issues.map((i) => i.message) }
  return { ok: true, body: { name, ...body } }
}

export function UpdatePolicyDialog({ target, etag, onClose, onSaved, onStale }: { target: UpdateTarget; etag?: string; onClose: () => void; onSaved: (r: PolicyMutation) => void; onStale?: () => void }) {
  const { kind, item } = target
  const initial = useMemo(() => bodyYaml(item), [item])
  const [text, setText] = useState(initial)
  const [problems, setProblems] = useState<string[]>([])
  const bodyRef = useRef<HTMLTextAreaElement>(null)

  const save = useMutation({
    mutationFn: (body: Obj) => (kind === 'profile' ? api.savePolicyProfile(body as unknown as PolicyProfileBody, { create: false, etag }) : api.savePolicyService(body as unknown as PolicyServiceBody, { create: false, etag })),
    onSuccess: onSaved,
    onError: (e) => {
      if (e instanceof ValidationFailure) return setProblems(e.errors.map((x) => `${x.path ? x.path + ': ' : ''}${x.message}`))
      if (e instanceof FieldFailure && Object.keys(e.fields).length) return setProblems(Object.entries(e.fields).map(([k, m]) => (k === '_' ? m : `${k}: ${m}`)))
      const msg = e instanceof Error ? e.message : String(e)
      if (/changed since/i.test(msg)) {
        setProblems(['The policy changed since you opened this dialog. The latest version has been loaded: cancel, reopen it and reapply your edit.'])
        onStale?.()
        return
      }
      setProblems([msg])
    },
  })

  const submit = () => {
    const r = parseUpdate(kind, item.name, text)
    if (!r.ok) return setProblems(r.problems)
    setProblems([])
    save.mutate(r.body)
  }

  return (
    <Dialog.Root open onOpenChange={(o) => !o && !save.isPending && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-black/50" />
        <Dialog.Content onOpenAutoFocus={(e) => { e.preventDefault(); bodyRef.current?.focus() }} className={sheet('sm:w-[min(720px,94vw)]')} aria-describedby="update-desc">
          <Dialog.Title className="text-base font-semibold">Update policy</Dialog.Title>
          <Dialog.Description id="update-desc" className="mt-1 text-sm text-muted">
            Edit the {kind} definition as YAML. It is checked, then applied to the active policy immediately and recorded in the audit log. Nothing is saved if it is invalid.
          </Dialog.Description>
          <label className="mt-3 block text-sm font-medium" htmlFor="update-name">{kind === 'profile' ? 'Profile' : 'Service'} name</label>
          <input id="update-name" readOnly value={item.name} className="mt-1 h-9 max-shell:h-11 w-full rounded-md border border-border bg-surface-2 px-3 font-mono text-sm text-muted" />
          <label className="mt-3 block text-sm font-medium" htmlFor="update-body">Policy rules (YAML)</label>
          <textarea id="update-body" ref={bodyRef} spellCheck={false} value={text} onChange={(e) => { setText(e.target.value); setProblems([]) }} className="mt-1 h-64 w-full resize-y sm:h-80 max-shell:text-base rounded-md border border-border bg-transparent p-2 font-mono text-xs" />
          {problems.length > 0 && (
            <div role="alert" aria-label="Update problems" className="mt-3 rounded-md border border-bad/40 bg-bad/10 p-3 text-sm">
              <p className="mb-1 font-medium text-bad">Nothing was saved: {problems.length} problem{problems.length === 1 ? '' : 's'}</p>
              <ul className="list-inside list-disc space-y-0.5">{problems.map((p, i) => <li key={i}><Mono>{p}</Mono></li>)}</ul>
            </div>
          )}
          <div className="sticky bottom-0 -mb-px mt-4 flex justify-end gap-2 bg-surface pt-2 max-sm:[&>button]:flex-1">
            <Button variant="ghost" onClick={onClose} disabled={save.isPending}>Cancel</Button>
            <Button onClick={submit} disabled={save.isPending}>{save.isPending ? 'Saving…' : 'Save'}</Button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}

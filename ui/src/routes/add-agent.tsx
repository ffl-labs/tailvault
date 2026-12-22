// "Add agent": a one-screen operator flow to onboard a new agent host (see add-agent-model.ts for what it derives).
import { sheet } from '@/components/ui/sheet'
import { useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { api, FieldFailure, type PolicyMutation } from './api'
import { ErrorNote, Field, inputCls } from './kit'
import { agentProfileBody, agentPrompt, agentTag, authKeySteps, emptyAgentInput, ONE_STEP_CONSOLE_PATH, ONE_STEP_GUIDE, tailnetSnippet, validateAgent, type AgentInput } from './add-agent-model'
import type { NetworkNames } from './policy-grant'

const lines = (s: string) => s.split('\n').map((x) => x.trim()).filter(Boolean)

function CopyBlock({ label, text }: { label: string; text: string }) {
  const [state, setState] = useState<'' | 'ok' | 'fail'>('')
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setState('ok')
    } catch {
      setState('fail')
    }
  }
  return (
    <div className="space-y-1">
      <pre aria-label={label} className="overflow-x-auto whitespace-pre-wrap rounded-md border border-border bg-bg p-2 font-mono text-xs">{text}</pre>
      <div className="flex items-center gap-2">
        <Button type="button" size="sm" variant="secondary" onClick={() => void copy()}>Copy {label.toLowerCase()}</Button>
        <span role="status" aria-live="polite" className="text-xs text-muted">{state === 'ok' ? 'Copied.' : state === 'fail' ? 'Copy failed; select the text instead.' : ''}</span>
      </div>
    </div>
  )
}

export function LegacyNotice() {
  return (
    <div role="note" data-testid="legacy-flow-notice" className="mt-3 rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-xs">
      <strong>Legacy flow.</strong> This wizard sets up the older four-step enrolment (tag policy, hand-made auth key). For a new host use the one-step flow: the agent runs <code className="font-mono">tailvault enroll &lt;vault-url&gt;</code> and you approve it under <strong>{ONE_STEP_CONSOLE_PATH}</strong> (operator guide: <code className="font-mono">{ONE_STEP_GUIDE}</code>).
    </div>
  )
}

export function AddAgentResult({ input, vaultUrl, network }: { input: AgentInput; vaultUrl: string; network?: NetworkNames }) {
  const name = input.name.trim()
  return (
    <div className="space-y-4" data-testid="add-agent-result">
      <section className="space-y-1">
        <h3 className="text-sm font-semibold">Legacy 1. Tailscale policy</h3>
        <p className="text-xs text-muted">Paste into your tailnet policy. This only adds the tag {agentTag(name)} and its grant; no existing device changes.</p>
        <CopyBlock label="Tailnet policy snippet" text={tailnetSnippet(name, network)} />
      </section>
      <section className="space-y-1">
        <h3 className="text-sm font-semibold">Legacy 2. One-off auth key</h3>
        <p className="text-xs text-muted">The vault never holds your Tailscale API key, so you create this one yourself.</p>
        <ol className="list-inside list-decimal space-y-1 text-xs">
          {authKeySteps(name).map((s) => <li key={s}>{s}</li>)}
        </ol>
      </section>
      <section className="space-y-1">
        <h3 className="text-sm font-semibold">Give the agent this prompt</h3>
        <CopyBlock label="Agent prompt" text={agentPrompt(name, vaultUrl)} />
        <p className="text-xs text-muted">Then approve its request under {ONE_STEP_CONSOLE_PATH} when it asks. Steps marked Legacy are only for hosts enrolled with a pre-made key.</p>
      </section>
    </div>
  )
}

export function AddAgentDialog({ onClose, onCreated, network }: { onClose: () => void; onCreated?: (r: PolicyMutation) => void; network?: NetworkNames }) {
  const qc = useQueryClient()
  const [input, setInput] = useState<AgentInput>(emptyAgentInput())
  const [folders, setFolders] = useState('')
  const [paths, setPaths] = useState<Record<string, string>>({})
  const [shown, setShown] = useState(false)
  const profiles = useQuery({ queryKey: ['policy-profiles'], queryFn: api.policyProfiles })
  const services = useQuery({ queryKey: ['policy-services'], queryFn: api.policyServices })
  const names = (services.data?.services ?? []).map((s) => s.name)
  const draft: AgentInput = {
    name: input.name,
    services: input.services.map((s) => ({ service: s.service, paths: lines(paths[s.service] ?? '') })),
    secretFolders: lines(folders),
  }
  const errors = validateAgent(draft, (profiles.data?.profiles ?? []).map((p) => p.name), services.data ? names : undefined)
  const [touched, setTouched] = useState(false)
  const create = useMutation({
    mutationFn: () => api.savePolicyProfile(agentProfileBody(draft), { create: true, etag: profiles.data?.sha256 || undefined }),
    onSuccess: async (r) => {
      setShown(true)
      await Promise.all(['policy-profiles', 'policy-services', 'policy-targets', 'policy', 'services'].map((k) => qc.invalidateQueries({ queryKey: [k] })))
      onCreated?.(r)
    },
  })
  const serverFields = create.error instanceof FieldFailure ? create.error.fields : {}
  const toggle = (svc: string, on: boolean) => setInput((p) => ({ ...p, services: on ? [...p.services, { service: svc, paths: [] }] : p.services.filter((s) => s.service !== svc) }))
  const valid = Object.keys(errors).length === 0

  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-black/50" />
        <Dialog.Content className={sheet('sm:w-[min(680px,94vw)]')} aria-describedby="add-agent-desc">
          <Dialog.Title className="text-base font-semibold">Add agent</Dialog.Title>
          <Dialog.Description id="add-agent-desc" className="mt-1 text-sm text-muted">
            Creates a minimal profile, then shows the Tailscale policy, the one-off auth key steps and the prompt for the agent. Existing devices are never retagged: the agent gets its own tagged node.
          </Dialog.Description>
          <LegacyNotice />
          {!shown ? (
            <form
              className="mt-4 space-y-4"
              onSubmit={(e) => {
                e.preventDefault()
                setTouched(true)
                if (valid) create.mutate()
              }}
            >
              <Field label="Agent name (becomes the profile name and the tag)">
                <input aria-label="Agent name" className={inputCls} value={input.name} onChange={(e) => setInput({ ...input, name: e.target.value })} placeholder="claude-code-builder" autoFocus />
                {(touched || input.name) && (errors.name || serverFields.name) && <span role="alert" className="text-xs text-bad">{errors.name ?? serverFields.name}</span>}
              </Field>
              <fieldset className="space-y-2">
                <legend className="text-sm text-muted">Services it may call (GET only; widen later in the profile form)</legend>
                {names.length === 0 && <p className="text-xs text-muted">No services defined yet. The agent starts with no access; add services under Policy.</p>}
                {names.map((svc) => {
                  const on = input.services.some((s) => s.service === svc)
                  const idx = input.services.findIndex((s) => s.service === svc)
                  return (
                    <div key={svc} className="space-y-1">
                      <label className="flex items-center gap-2 text-sm">
                        <input type="checkbox" checked={on} onChange={(e) => toggle(svc, e.target.checked)} aria-label={`Allow service ${svc}`} />
                        <span className="font-mono text-xs">{svc}</span>
                      </label>
                      {on && (
                        <>
                          <textarea
                            aria-label={`Paths for ${svc}`}
                            className="w-full rounded-md border border-border bg-surface-2 px-3 py-2 font-mono text-xs"
                            rows={2}
                            placeholder={'/repos/acme/**\n(one path pattern per line)'}
                            value={paths[svc] ?? ''}
                            onChange={(e) => setPaths({ ...paths, [svc]: e.target.value })}
                          />
                          {(errors[`services[${idx}].paths`] || serverFields[`services.${svc}`]) && touched && <span role="alert" className="text-xs text-bad">{errors[`services[${idx}].paths`] ?? serverFields[`services.${svc}`]}</span>}
                        </>
                      )}
                    </div>
                  )
                })}
              </fieldset>
              <Field label="Secret folders it may inject with `tailvault run --secret` (optional, one per line)">
                <textarea aria-label="Secret folders" className="w-full rounded-md border border-border bg-surface-2 px-3 py-2 font-mono text-xs" rows={2} placeholder="shared/prod/dns/*" value={folders} onChange={(e) => setFolders(e.target.value)} />
                {lines(folders).some((_, i) => errors[`secretFolders[${i}]`]) && <span role="alert" className="text-xs text-bad">{errors[`secretFolders[${lines(folders).findIndex((_, i) => errors[`secretFolders[${i}]`])}]`]}</span>}
              </Field>
              <ErrorNote error={create.error instanceof FieldFailure && Object.keys(serverFields).length ? null : create.error} />
              {Object.keys(serverFields).length > 0 && (
                <ul role="alert" aria-label="Server problems" className="list-inside list-disc text-xs text-bad">
                  {Object.entries(serverFields).map(([k, m]) => <li key={k}>{k === '_' ? m : `${k}: ${m}`}</li>)}
                </ul>
              )}
              <div className="flex justify-end gap-2">
                <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
                <Button type="submit" disabled={create.isPending || (touched && !valid)}>{create.isPending ? 'Creating…' : 'Create profile and show setup'}</Button>
              </div>
            </form>
          ) : (
            <div className="mt-4 space-y-4">
              <p role="status" className="rounded-md border border-ok/40 bg-ok/10 px-3 py-2 text-sm text-ok">Profile {input.name.trim()} created (enrolment needs your approval).</p>
              <AddAgentResult input={draft} vaultUrl={window.location.origin} network={network} />
              <div className="flex justify-end"><Button type="button" onClick={onClose}>Done</Button></div>
            </div>
          )}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}

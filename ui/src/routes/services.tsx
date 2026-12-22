import { useState } from 'react'
import { useMutation, useQueryClient, useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { Plug } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { api, type ServiceCap } from './api'
import { Badge, Empty, ErrorNote, Mono, PageHeader } from './kit'
import { NewSecret } from './secrets'

/** storedOnly: the service exists only as a stored row (not in the policy), so no profile can be granted it. */
export function ServiceCard({ s, storedOnly = false }: { s: ServiceCap; storedOnly?: boolean }) {
  const qc = useQueryClient()
  const [showTest, setShowTest] = useState(false)
  const [creating, setCreating] = useState(false)
  const missing = s.status === 'secret_missing'
  const del = useMutation({ mutationFn: () => api.deleteService(s.name), onSuccess: () => qc.invalidateQueries({ queryKey: ['services'] }) })
  // Only an enrolled agent can call the broker (operators get not_granted), so the console
  // cannot probe an upstream itself. It shows the exact agent-side call instead of faking a result.
  const curl = `curl -sS -i -H "Authorization: Tailvault <agent token>" -H "Tailvault-Signature: <signature>" -H "X-Tailvault-Reason: test call" ${location.origin}/b/${s.name}/`
  return (
    <Card className="flex flex-col gap-3 p-4" data-testid="service-card">
      <div className="flex items-center gap-3">
        <span aria-hidden className="grid size-9 place-items-center rounded-md bg-surface-2 text-sm font-semibold uppercase text-accent-text">{s.name[0]}</span>
        <div className="min-w-0">
          <h3 className="font-medium">{s.name}</h3>
          <Mono className="block truncate text-muted">{s.base_url}</Mono>
        </div>
        {storedOnly && <Badge tone="warn" className="ml-auto">Stored only</Badge>}
        {missing && <Badge tone="bad" className={storedOnly ? '' : 'ml-auto'}>Secret missing</Badge>}
      </div>
      {storedOnly && (
        <p role="note" aria-label={`${s.name} is not grantable`} className="rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-sm">
          Stored service — not in the policy, so it cannot be granted to a profile and every agent call to it is denied. Recreate it under <Link to="/policy" className="font-medium text-accent-text underline">Policy → Services</Link> (Services tab), then delete this one.
        </p>
      )}
      {missing && (
        <p role="alert" className="rounded-md border border-bad/40 bg-bad/10 px-3 py-2 text-sm text-bad">
          No secret exists at <Mono>{s.secret ?? 'the bound path'}</Mono>. Calls to {s.name} fail until it is created.
        </p>
      )}
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-muted">Secret</dt>
        <dd><Mono>{s.secret ? `•••••• ${s.secret}` : '•••••• bound'}</Mono></dd>
        <dt className="text-muted">Allowed</dt>
        <dd><Mono>{s.allowed.join(', ') || 'nothing for you'}</Mono></dd>
        <dt className="text-muted">Needs approval</dt>
        <dd><Mono>{s.needs_approval.join(', ') || '—'}</Mono></dd>
        {s.rate && (<><dt className="text-muted">Rate</dt><dd><Mono>{s.rate}</Mono></dd></>)}
        {s.agents && (<><dt className="text-muted">Agents</dt><dd><Mono>{s.agents.join(', ') || '—'}</Mono></dd></>)}
      </dl>
      <div className="flex items-center gap-2">
        {missing && s.secret && (
          <Button size="sm" onClick={() => setCreating((v) => !v)} aria-expanded={creating}>Create secret</Button>
        )}
        <Button size="sm" variant="secondary" onClick={() => setShowTest((v) => !v)} aria-expanded={showTest}>Test call</Button>
        {storedOnly ? (
          <Button size="sm" variant="ghost" className="text-bad" onClick={() => del.mutate()} disabled={del.isPending} aria-label={`Delete ${s.name}`}>Delete</Button>
        ) : (
          <Link to="/policy" className="text-sm text-accent-text underline max-shell:inline-flex max-shell:min-h-11 max-shell:items-center" aria-label={`Manage ${s.name} in Policy`}>Manage in Policy → Services</Link>
        )}
      </div>
      {creating && missing && s.secret && (
        <div role="region" aria-label={`Create secret for ${s.name}`}>
          <NewSecret initialPath={s.secret} onDone={() => setCreating(false)} />
        </div>
      )}
      {showTest && (
        <div role="region" aria-label={`Test call for ${s.name}`} className="rounded-md border border-border bg-surface-2 p-3 text-sm">
          <p className="mb-2 text-muted">
            The broker only serves enrolled agents, so the console can't make this call for you. Run it from an agent
            (the broker records the result in the audit log, where the Audit screen will show it):
          </p>
          <Mono className="block break-all">{curl}</Mono>
        </div>
      )}
      <ErrorNote error={del.error} />
    </Card>
  )
}

/** Why this page cannot create services: only policy services can be granted to a profile. */
export function PolicyServicesNotice() {
  return (
    <p role="note" aria-label="Where to create services" className="mb-4 rounded-md border border-border bg-surface-2 px-3 py-2 text-sm">
      Services are created in <Link to="/policy" className="font-medium text-accent-text underline">Policy → Services</Link> (New service, with presets). Only services defined in the policy can be granted to a profile; a service that is not granted is denied for every agent. This page lists what the broker serves and lets you test a service; a service marked “Stored only” predates this and can only be deleted.
    </p>
  )
}

export function ServicesScreen() {
  const services = useQuery({ queryKey: ['services'], queryFn: api.services })
  const policy = useQuery({ queryKey: ['policy-services'], queryFn: api.policyServices })
  const list = services.data ?? []
  // Stored-only = listed by the broker but absent from the policy. Wait for the policy list so no card flashes the warning.
  const inPolicy = new Set((policy.data?.services ?? []).map((x) => x.name))
  const storedOnly = (n: string) => policy.isSuccess && !inPolicy.has(n)
  return (
    <>
      <PageHeader title="Services" />
      <PolicyServicesNotice />
      <ErrorNote error={services.error} />
      {list.length === 0 ? (
        <Empty icon={Plug} title="No services yet" hint="Create one under Policy → Services from a preset, then bind a secret to it and grant it to a profile." />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">{list.map((s) => <ServiceCard key={s.name} s={s} storedOnly={storedOnly(s.name)} />)}</div>
      )}
    </>
  )
}

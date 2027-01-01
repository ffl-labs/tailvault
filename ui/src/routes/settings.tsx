import { useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Copy } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { api } from './api'
import { Badge, ErrorNote, Mono, PageHeader } from './kit'
import { keydLabel } from './status-view'
import { PasskeysPanel } from './passkeys'
import { JoinCredentialPanel } from './join-credential'
import { UpdatesPanel } from './updates'

function Section({ title, children, id, wide }: { title: string; children: ReactNode; id: string; wide?: boolean }) {
  return (
    <Card className={wide ? "min-w-0 p-4 sm:p-5 md:col-span-2" : "min-w-0 p-4 sm:p-5"} role="region" aria-labelledby={id}>
      <h2 id={id} className="mb-3 text-sm font-medium">{title}</h2>
      {children}
    </Card>
  )
}

function Cmd({ children }: { children: string }) {
  const [done, setDone] = useState(false)
  return (
    <div className="flex items-center gap-2">
      <code className="flex-1 overflow-x-auto rounded-md border border-border bg-surface-2 px-3 py-1.5 font-mono text-xs">{children}</code>
      <Button size="icon" variant="ghost" aria-label={`Copy ${children}`} onClick={() => { void navigator.clipboard?.writeText(children); setDone(true); setTimeout(() => setDone(false), 1500) }}>
        {done ? <span className="text-xs">✓</span> : <Copy aria-hidden className="size-4" />}
      </Button>
    </div>
  )
}

export function SettingsScreen() {
  const who = useQuery({ queryKey: ['whoami-settings'], queryFn: api.whoami })
  const status = useQuery({ queryKey: ['status'], queryFn: api.status, refetchInterval: 5000 })
  const s = status.data
  return (
    <>
      <PageHeader title="Settings" />
      <ErrorNote error={who.error ?? status.error} />
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Section id="passkeys-h" title="Passkeys" wide>
          <PasskeysPanel />
        </Section>

        <Section id="updates-h" title="Updates" wide>
          <UpdatesPanel />
        </Section>

        <Section id="operators-h" title="Operators">
          <p className="text-sm">Signed in as <Mono>{who.data?.operator ?? '…'}</Mono></p>
          <p className="mt-2 text-sm text-muted">Operators are identified by their Tailscale login and passkeys. Add another with a new passkey from their own device.</p>
        </Section>

        <Section id="keyd-h" title="keyd status">
          {s ? (
            <ul className="space-y-2 text-sm">
              <li className="flex items-center gap-2">Seal <Badge tone={s.sealed ? 'bad' : 'ok'}>{s.sealed ? 'sealed' : 'unsealed'}</Badge>{s.seal_reason && <span className="text-muted">{s.seal_reason}</span>}</li>
              <li className="flex items-center gap-2">keyd <Badge tone={s.keyd_healthy ? 'ok' : 'bad'}>{keydLabel(s)}</Badge>{s.keyd_version !== undefined && <Mono>{s.keyd_version || 'no version'}</Mono>}</li>
              {s.keyd_seal && (
                <li className="flex items-center gap-2">KEK seal <Badge tone={s.keyd_seal === 'tpm2' ? 'ok' : 'warn'}>{s.keyd_seal === 'tpm2' ? 'TPM' : 'software'}</Badge></li>
              )}
              {s.keyd_mode === 'evaluation' && (
                <li className="flex items-center gap-2" role="alert"><Badge tone="bad">EVALUATION MODE</Badge><span className="text-muted">Not for production. Do not store real secrets.</span></li>
              )}
              {s.audit_witness && (
                <li className="flex items-center gap-2">Audit witness <Badge tone={s.audit_witness.healthy ? 'ok' : 'bad'}>{s.audit_witness.healthy ? 'healthy' : 'failing'}</Badge>{s.audit_witness.last_error && <span className="text-muted">{s.audit_witness.last_error}</span>}</li>
              )}
              <li className="flex items-center gap-2">Version <Mono>{s.version}</Mono>{s.commit && <Mono>{s.commit}</Mono>}{(!s.version || s.version === 'dev') && <Badge tone="warn">unstamped build</Badge>}</li>
              {(s.warnings ?? []).map((w) => <li key={w} className="text-muted">⚠ {w}</li>)}
            </ul>
          ) : <p className="text-sm text-muted">Checking…</p>}
        </Section>

        <Section id="node-h" title="Tailscale node">
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-muted">Node</dt><dd><Mono>{who.data?.node ?? '…'}</Mono></dd>
            <dt className="text-muted">Tags</dt><dd><Mono>{who.data?.tags?.join(', ') || '—'}</Mono></dd>
          </dl>
        </Section>

        <Section id="enrollment-h" title="Agent enrollment" wide>
          <p className="text-sm text-muted">
            An agent host runs <Mono>tailvault enroll</Mono> and files one request. It appears under Agents, Enrollment requests, with the access it asked for. Nothing happens until an operator approves it with a passkey.
          </p>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-muted">
            <li>Enrolled nodes carry the tag <Mono>tag:tailvault-agent</Mono> (TAILVAULT_ENROLL_TAG).</li>
            <li>A request expires after 15 minutes (TAILVAULT_ENROLL_TTL), then the agent files a new one.</li>
            <li>The tag and the lifetime come from the server environment and are not editable here.</li>
          </ul>
          <JoinCredentialPanel />
        </Section>

        <Section id="recovery-h" title="Recovery kit">
          <p className="mb-3 text-sm text-muted">The kit never passes through the browser. Verify it or regenerate it from the CLI (regenerating rotates the master key: run it where the vault database is, with the server stopped); print the result and store it offline.</p>
          <div className="space-y-2">
            <Cmd>tailvault recovery verify --db vault.db --kit-file kit.txt</Cmd>
            <Cmd>tailvault recovery regenerate --db vault.db --keyd https://keyd:8443</Cmd>
          </div>
        </Section>

        <Section id="backups-h" title="Backups">
          <p className="mb-3 text-sm text-muted">Snapshots are encrypted before they leave the host. Schedule this, and rehearse a restore.</p>
          <div className="space-y-2">
            <Cmd>tailvault backup --db vault.db --target s3://bucket/tailvault --keyd https://keyd:8443</Cmd>
            <Cmd>tailvault restore --from dir:/backups --db vault.db --keyd https://keyd:8443</Cmd>
          </div>
        </Section>
      </div>
    </>
  )
}

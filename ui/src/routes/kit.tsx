import type { ReactNode } from 'react'
import type { LucideIcon } from 'lucide-react'
import { EmptyState } from '@/components/empty-state'
import { cn } from '@/lib/utils'
import { describeError } from './api'

export function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="mb-4 flex flex-wrap items-center justify-between gap-x-3 gap-y-2 sm:mb-6">
      <h1 className="text-[clamp(1.125rem,0.9rem+1vw,1.25rem)] font-semibold tracking-tight">{title}</h1>
      <div className="flex flex-wrap items-center gap-2">{children}</div>
    </div>
  )
}

export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null
  return (
    <p role="alert" className="mb-3 rounded-md border border-bad/40 bg-bad/10 px-3 py-2 text-sm text-bad">
      {describeError(error)}
    </p>
  )
}

const tones = {
  ok: 'border-ok/40 text-ok',
  bad: 'border-bad/40 text-bad',
  warn: 'border-accent/50 text-accent-text',
  mute: 'border-border text-muted',
}
export function Badge({ tone = 'mute', children, className, ...rest }: { tone?: keyof typeof tones; children: ReactNode; className?: string; 'data-testid'?: string }) {
  return <span {...rest} className={cn('inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium', tones[tone], className)}>{children}</span>
}

export const Mono = ({ children, className }: { children: ReactNode; className?: string }) => <span className={cn('font-mono text-xs', className)}>{children}</span>

export function Empty({ icon, title, hint, command }: { icon: LucideIcon; title: string; hint: string; command?: string }) {
  return <EmptyState icon={icon} title={title} hint={hint} command={command} />
}

export const inputCls = 'h-9 max-shell:h-11 w-full rounded-md border border-border bg-surface-2 px-3 text-sm text-fg placeholder:text-muted'

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="flex flex-col gap-1 text-sm">
      <span className="text-muted">{label}</span>
      {children}
    </label>
  )
}

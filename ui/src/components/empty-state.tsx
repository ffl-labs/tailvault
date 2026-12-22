import type { LucideIcon } from 'lucide-react'
import { Card } from './ui/card'

/** Every screen ships with an empty state that teaches the next step. */
export function EmptyState({ icon: Icon, title, hint, command }: { icon: LucideIcon; title: string; hint: string; command?: string }) {
  return (
    <Card className="flex flex-col items-center gap-3 px-6 py-16 text-center">
      <Icon aria-hidden className="size-8 text-accent-text" />
      <h2 className="text-base font-medium">{title}</h2>
      <p className="max-w-md text-sm text-muted">{hint}</p>
      {command && <code className="rounded-md border border-border bg-surface-2 px-3 py-1.5 font-mono text-xs">{command}</code>}
    </Card>
  )
}

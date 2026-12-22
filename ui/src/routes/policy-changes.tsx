import { Card } from '@/components/ui/card'
import type { PolicyResult } from './api'
import { Badge, Mono } from './kit'

export function Changes({ result, label }: { result: PolicyResult; label: string }) {
  const warnings = result.warnings ?? []
  return (
    <Card className="p-4" aria-label={label}>
      <div className="mb-2 flex items-center gap-2 text-sm">
        <h3 className="font-medium">{label}</h3>
        <Mono className="text-muted">sha256 {result.sha256.slice(0, 12)}</Mono>
        {result.dry_run && <Badge>dry run</Badge>}
      </div>
      {warnings.length > 0 && (
        <div role="status" aria-label="Policy warnings" className="mb-3 rounded-md border border-accent/50 bg-accent/10 p-3 text-sm">
          <p className="mb-1 font-medium text-accent-text">
            {warnings.length} warning{warnings.length === 1 ? '' : 's'}: the policy can still be applied, but these secrets do not exist yet
          </p>
          <ul className="space-y-1">
            {warnings.map((w, i) => (
              <li key={i} className="flex items-start gap-2">
                <Badge tone="warn">missing secret</Badge>
                <span>{w.summary}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {result.changes.length === 0 ? (
        <p className="text-sm text-muted">No semantic changes against the active policy.</p>
      ) : (
        <ul className="space-y-1.5">
          {result.changes.map((c, i) => (
            <li key={i} className="flex items-start gap-2 text-sm">
              <Badge tone={c.direction === 'widened' ? 'warn' : c.direction === 'narrowed' ? 'ok' : 'mute'}>{c.direction}</Badge>
              <span>{c.summary}</span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  )
}

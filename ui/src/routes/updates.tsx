import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { api, ApiError, type UpdateInterval, type UpdateStatus } from './api'
import { Badge, ErrorNote, Mono, inputCls } from './kit'

const LABELS: Record<UpdateInterval, string> = { off: 'Off', '6h': 'Every 6 hours', daily: 'Daily', weekly: 'Weekly' }
const ORDER: UpdateInterval[] = ['off', '6h', 'daily', 'weekly']

// Links come from the server, built from a validated tag; the page still refuses anything else.
const OK_LINK = /^https:\/\/github\.com\/ffl-labs\/tailvault\/(releases\/tag|blob)\/v\d+\.\d+\.\d+(\/docs\/upgrading\.md)?$/
const safe = (u?: string) => (u && OK_LINK.test(u) ? u : undefined)

const when = (t?: string) => (t ? new Date(t).toLocaleString() : '—')

function verdict(status: UpdateStatus['status'], latest?: string): { tone: 'ok' | 'warn' | 'mute'; text: string } {
  switch (status) {
    case 'up_to_date':
      return { tone: 'ok', text: 'up to date' }
    case 'update_available':
      return { tone: 'warn', text: `${latest ?? 'newer release'} available` }
    case 'cannot_compare':
      return { tone: 'mute', text: 'cannot compare' }
    default:
      return { tone: 'mute', text: 'not checked yet' }
  }
}

/**
 * Settings → Updates. The server (not this page) asks GitHub for the newest release on the chosen schedule and
 * remembers the answer. Check only: nothing is downloaded or installed, and a failed check is shown here and
 * nowhere else.
 */
export function UpdatesPanel() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['update-check'], queryFn: api.updateCheck, retry: false })
  const done = (s: UpdateStatus) => qc.setQueryData(['update-check'], s)
  const setIv = useMutation({ mutationFn: (i: UpdateInterval) => api.setUpdateInterval(i), onSuccess: done })
  const check = useMutation({ mutationFn: api.checkUpdatesNow, onSuccess: done })
  const s = q.data

  const limited = check.error instanceof ApiError && check.error.code === 'rate_limited'
  const relUrl = safe(s?.release_url)
  const upUrl = safe(s?.upgrading_url)
  const v = s ? verdict(s.status, s.latest_version) : undefined
  const keydBehind = s?.keyd_status === 'update_available'

  return (
    <div data-testid="updates">
      <p className="text-sm text-muted">
        The server looks for a newer release on GitHub and tells you here. It only checks: nothing is downloaded, installed or restarted.
      </p>
      <ErrorNote error={q.error ?? setIv.error} />
      {!limited && <ErrorNote error={check.error} />}
      {limited && <p role="status" className="mb-3 text-sm text-muted">A check was run a moment ago. Try again in a minute.</p>}

      {s && (s.status === 'update_available' || keydBehind) && (
        <div role="status" data-testid="update-notice" className="mt-3 rounded-md border border-accent/50 bg-accent/10 px-3 py-2 text-sm">
          {s.status === 'update_available' && (
            <p>Version <Mono>{s.latest_version}</Mono> is available. This vault runs <Mono>{s.running_version}</Mono>.</p>
          )}
          {keydBehind && (
            <p>keyd is behind: it runs <Mono>{s.keyd_version}</Mono>, the latest release is <Mono>{s.latest_version}</Mono>.</p>
          )}
          <p className="mt-1 flex flex-wrap gap-x-4 gap-y-1">
            {relUrl && <a className="text-accent-text underline" href={relUrl} target="_blank" rel="noopener noreferrer">Release notes</a>}
            {upUrl && <a className="text-accent-text underline" href={upUrl} target="_blank" rel="noopener noreferrer">How to upgrade</a>}
          </p>
        </div>
      )}

      {s ? (
        <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
          <dt className="text-muted">Running</dt>
          <dd className="flex min-w-0 flex-wrap items-center gap-2"><Mono>{s.running_version || 'unknown'}</Mono>{v && <Badge tone={v.tone} data-testid="update-verdict">{v.text}</Badge>}</dd>
          {s.status === 'cannot_compare' && (
            <>
              <dt className="text-muted" />
              <dd className="text-muted">This build has no release version, so it cannot be compared.</dd>
            </>
          )}
          {s.keyd_version && (
            <>
              <dt className="text-muted">keyd</dt>
              <dd className="flex min-w-0 flex-wrap items-center gap-2"><Mono>{s.keyd_version}</Mono>{s.keyd_status === 'update_available' && <Badge tone="warn">behind</Badge>}</dd>
            </>
          )}
          <dt className="text-muted">Latest</dt>
          <dd><Mono>{s.latest_version ?? '—'}</Mono></dd>
          <dt className="text-muted">Last checked</dt>
          <dd data-testid="update-checked">{when(s.checked_at)}</dd>
          <dt className="text-muted">Next check</dt>
          <dd>{s.interval === 'off' ? 'automatic checks are off' : when(s.next_check_at)}</dd>
          {s.error && (
            <>
              <dt className="text-muted">Last error</dt>
              <dd data-testid="update-error" className="min-w-0 break-words text-bad">{s.error}{s.error_at && <span className="text-muted"> ({when(s.error_at)})</span>}</dd>
            </>
          )}
        </dl>
      ) : !q.error && <p className="mt-3 text-sm text-muted">Loading…</p>}

      {s && (
        <div className="mt-4 flex flex-wrap items-end gap-3">
          <label className="text-sm">
            <span className="mb-1 block text-xs text-muted">Check automatically</span>
            <select
              className={`${inputCls} w-auto`}
              value={s.interval}
              disabled={setIv.isPending}
              onChange={(e) => setIv.mutate(e.target.value as UpdateInterval)}
            >
              {ORDER.filter((i) => s.intervals.includes(i)).map((i) => <option key={i} value={i}>{LABELS[i]}</option>)}
            </select>
          </label>
          <Button type="button" variant="secondary" disabled={check.isPending} onClick={() => check.mutate()}>
            {check.isPending ? 'Checking…' : 'Check now'}
          </Button>
        </div>
      )}

      <p className="mt-3 text-xs text-muted">
        A check is one anonymous request from this server to GitHub. It carries no version, host name or ID, but GitHub sees this server&apos;s public IP address.
        Off sends no automatic requests; Check now still sends one when you press it. If GitHub cannot be reached, nothing else is affected.
      </p>
    </div>
  )
}

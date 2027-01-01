// The policy side of a delete preview: the entries that go with the secrets, the wildcard entries left covering
// nothing (kept unless ticked), the entries that stay because they still hold back a wildcard grant. Everything here
// comes from the server's plan; the console only shows it and passes the operator's two choices back.
import { Badge, Mono } from './kit'
import type { PolicyEntry, PolicyEntryRef, SecretBulkDeleteResult } from './api'

const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`

export const entryKey = (e: PolicyEntryRef) => [e.list, e.entry, e.profile ?? '', e.set ?? ''].join('\u0000')
const refOf = (e: PolicyEntry): PolicyEntryRef => ({ list: e.list, entry: e.entry, ...(e.profile ? { profile: e.profile } : {}), ...(e.set ? { set: e.set } : {}) })

/** "profile p" or "set s (used by a, b)": whose list the entry is in. */
export const entryWho = (e: PolicyEntry): string => (e.set ? `set ${e.set}${e.profiles?.length ? ` (used by ${e.profiles.join(', ')})` : ''}` : `profile ${e.profile ?? ''}`)

function EntryRow({ e }: { e: PolicyEntry }) {
  return (
    <>
      <span className="text-muted">{entryWho(e)}</span> <Badge>{e.list}</Badge> <Mono>{e.entry}</Mono> <span className="text-muted">({e.tier})</span>
    </>
  )
}

export function DeletePolicyPlan({
  plan,
  keepCreate,
  onKeepCreate,
  cleared,
  onCleared,
}: {
  plan: SecretBulkDeleteResult
  keepCreate: boolean
  onKeepCreate: (v: boolean) => void
  cleared: PolicyEntryRef[]
  onCleared: (v: PolicyEntryRef[]) => void
}) {
  const edits = plan.policy_edits ?? []
  const empty = plan.empty_entries ?? []
  const kept = plan.kept_entries ?? []
  const hasCreate = edits.some((e) => e.list === 'create.paths')
  const showSwitch = keepCreate || hasCreate
  if (!edits.length && !empty.length && !kept.length && !showSwitch) return null
  const ticked = new Set(cleared.map(entryKey))
  const toggle = (e: PolicyEntry, on: boolean) => onCleared(on ? [...cleared, refOf(e)] : cleared.filter((c) => entryKey(c) !== entryKey(e)))
  return (
    <section aria-label="Policy" data-testid="delete-policy" className="flex flex-col gap-3 rounded-md border border-border p-3 text-sm">
      {edits.length > 0 ? (
        <div>
          <p className="font-medium" data-testid="delete-policy-edits">
            {plural(edits.length, 'policy entry', 'policy entries')} go with {plan.secrets.length === 1 ? 'it' : 'them'} (policy version {(plan.policy_version ?? 1) - 1} → {plan.policy_version}), so a secret created or moved to the same path later is not granted again.
            {plan.trash !== false && ' If you restore the secret from the Trash, these entries are not put back; grant access again from the access page if needed.'}
          </p>
          <ul className="mt-1 max-h-48 list-disc overflow-auto pl-5 text-xs">
            {edits.map((e) => <li key={entryKey(e)} data-testid="delete-policy-entry"><EntryRow e={e} /></li>)}
          </ul>
        </div>
      ) : (
        (plan.policy_version ?? 0) > 0 && (
          <p className="font-medium" data-testid="delete-policy-version">
            The policy is saved as version {plan.policy_version} (from {(plan.policy_version ?? 1) - 1}) with the ticked folder entries removed.
          </p>
        )
      )}
      {(plan.activate_cleared?.length ?? 0) > 0 && (
        <p className="text-xs" data-testid="delete-activate-cleared">
          No path is left for {plan.activate_cleared!.join(', ')}, so its activate setting is cleared too.
        </p>
      )}
      {showSwitch && (
        <label className="flex items-start gap-2 text-xs">
          <input type="checkbox" data-testid="delete-keep-create" className="mt-0.5" checked={keepCreate} onChange={(e) => onKeepCreate(e.target.checked)} />
          <span>Keep the create entries. Create entries decide where agents may write new secrets. Changing this asks for a new preview.</span>
        </label>
      )}
      {empty.length > 0 && (
        <div>
          <p className="font-medium">{plural(empty.length, 'folder entry', 'folder entries')} now cover no secret. They stay unless you tick them.</p>
          <ul className="mt-1 flex flex-col gap-1 text-xs">
            {empty.map((e) => (
              <li key={entryKey(e)}>
                <label className="flex items-start gap-2">
                  <input type="checkbox" data-testid="delete-empty-entry" className="mt-0.5" checked={ticked.has(entryKey(e))} onChange={(ev) => toggle(e, ev.target.checked)} aria-label={`Also remove ${e.entry} from ${entryWho(e)}`} />
                  <span><EntryRow e={e} /></span>
                </label>
              </li>
            ))}
          </ul>
        </div>
      )}
      {kept.length > 0 && (
        <div>
          <p className="font-medium">{plural(kept.length, 'entry', 'entries')} stay: they still hold back a wildcard grant that would otherwise allow the path without approval.</p>
          <ul className="mt-1 list-disc pl-5 text-xs" data-testid="delete-kept">
            {kept.map((e) => <li key={entryKey(e)}><EntryRow e={e} /></li>)}
          </ul>
        </div>
      )}
      {(plan.notes?.length ?? 0) > 0 && (
        <ul className="list-disc pl-5 text-xs text-muted" data-testid="delete-policy-notes">
          {plan.notes!.map((n, i) => <li key={i}>{n}</li>)}
        </ul>
      )}
    </section>
  )
}

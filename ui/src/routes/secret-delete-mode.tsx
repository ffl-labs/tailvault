// The choice on the delete dialogs: move to the Trash (restorable until it is destroyed automatically) or destroy now.
// Everything comes from the preview (trash, retention_hours); when the server keeps no Trash the only thing offered is
// a permanent delete. Switching the choice changes the preview request, so the caller previews again.
import type { SecretBulkDeleteResult } from './api'

/** "7 days", or "36 hours" when the retention is under 48 hours. */
export function retentionText(hours: number): string {
  if (hours < 48) return `${hours} ${hours === 1 ? 'hour' : 'hours'}`
  const d = Math.round(hours / 24)
  return `${d} days`
}

/** The server keeps no Trash (retention 0): a delete that was not asked to destroy is permanent. */
export const permanentOnly = (plan: Pick<SecretBulkDeleteResult, 'trash'> | null | undefined, destroy: boolean): boolean => !destroy && plan?.trash === false

/** What the real run does, for button and result text. */
export const deleteOutcome = (plan: Pick<SecretBulkDeleteResult, 'trash'> | null | undefined): 'trash' | 'destroy' => (plan?.trash === false ? 'destroy' : 'trash')

/** Whether the Trash keeps the secrets, so a restored-later note about policy entries applies. */
export const movesToTrash = (plan: Pick<SecretBulkDeleteResult, 'trash'> | null | undefined): boolean => plan?.trash !== false

export const TRASH_LEAK_NOTE = 'Use this if the value leaked: the Trash keeps the value in the database and in new backups until it is destroyed.'

export function DeleteModeChoice({ plan, destroy, onDestroy, disabled, name }: {
  plan: Pick<SecretBulkDeleteResult, 'trash' | 'retention_hours'> | null | undefined
  destroy: boolean
  onDestroy: (v: boolean) => void
  disabled?: boolean
  name: string
}) {
  if (permanentOnly(plan, destroy)) {
    return (
      <p className="text-xs" data-testid="delete-permanent">
        <span className="font-medium">Delete permanently.</span> Deleting cannot be undone. This server keeps no Trash, so the value is removed for good.
      </p>
    )
  }
  const hours = plan?.retention_hours
  return (
    <fieldset className="flex flex-col gap-2 text-xs" data-testid="delete-mode-choice" disabled={disabled}>
      <legend className="sr-only">What happens to the secret</legend>
      <label className="flex items-start gap-2">
        <input type="radio" name={name} className="mt-0.5" checked={!destroy} onChange={() => onDestroy(false)} />
        <span>
          <span className="font-medium">Move to Trash</span>
          <span className="block text-muted" data-testid="delete-trash-note">
            {hours ? `Moves to Trash and is destroyed after ${retentionText(hours)}; restore it any time until then.` : 'Moves to Trash; restore it any time until it is destroyed automatically.'}
          </span>
        </span>
      </label>
      <label className="flex items-start gap-2">
        <input type="radio" name={name} className="mt-0.5" checked={destroy} onChange={() => onDestroy(true)} />
        <span>
          <span className="font-medium text-bad">Destroy now</span>
          <span className="block text-muted" data-testid="delete-destroy-note">{TRASH_LEAK_NOTE} Destroying removes the value for good.</span>
        </span>
      </label>
    </fieldset>
  )
}

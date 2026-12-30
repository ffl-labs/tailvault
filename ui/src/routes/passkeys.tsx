import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { registerPasskey } from '@/lib/api'
import { api, type PasskeyInfo } from './api'
import { Badge, ErrorNote, Mono } from './kit'

const when = (iso?: string) => (iso ? new Date(iso).toLocaleString() : 'never')

/** Settings → Passkeys (SEC-7): list, add, rename, remove, sign out everywhere. */
export function PasskeysPanel() {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const list = useQuery({ queryKey: ['passkeys'], queryFn: api.passkeys })
  const refresh = () => qc.invalidateQueries({ queryKey: ['passkeys'] })

  const [name, setName] = useState('')
  const add = useMutation({ mutationFn: () => registerPasskey(name.trim()), onSuccess: () => { setName(''); void refresh() } })

  const [editing, setEditing] = useState<{ id: string; name: string } | null>(null)
  const rename = useMutation({
    mutationFn: (v: { id: string; name: string }) => api.renamePasskey(v.id, v.name.trim()),
    onSuccess: () => { setEditing(null); void refresh() },
  })

  const [confirming, setConfirming] = useState<PasskeyInfo | null>(null)
  const remove = useMutation({
    mutationFn: (id: string) => api.removePasskey(id),
    onSuccess: async (r) => {
      setConfirming(null)
      if (r.current_session_revoked) {
        // The session itself was created with the removed key: it is gone.
        qc.removeQueries({ queryKey: ['whoami'] })
        await navigate({ to: '/login' })
        return
      }
      void refresh()
    },
  })

  const signOut = useMutation({ mutationFn: api.signOutEverywhere })

  const pks = list.data?.passkeys ?? []
  return (
    <div>
      <p className="mb-3 text-sm text-muted">
        Operators sign in and approve sensitive actions with passkeys. One is enough to sign in, but we strongly recommend two on separate devices, so losing one does not lock you out. A phone, another computer or a hardware key (FIDO2, PIN set) all work.
      </p>
      <ErrorNote error={list.error} />
      {list.data?.warning && <p role="status" data-testid="passkey-warning" className="mb-3 rounded-md border border-accent/50 px-3 py-2 text-sm text-accent-text">{list.data.warning}</p>}

      <div className="overflow-x-auto">
        <table className="tv-stack w-full text-left text-sm" aria-label="Passkeys">
          <thead className="text-xs text-muted">
            <tr><th className="pb-1 pr-3 font-medium">Name</th><th className="pb-1 pr-3 font-medium">Model</th><th className="pb-1 pr-3 font-medium">Created</th><th className="pb-1 pr-3 font-medium">Last used</th><th className="pb-1 font-medium"><span className="sr-only">Actions</span></th></tr>
          </thead>
          <tbody>
            {pks.map((p) => (
              <tr key={p.id} data-testid="passkey-row" className="border-t border-border align-top">
                <td className="py-2 pr-3" data-label="Passkey">
                  {editing?.id === p.id ? (
                    <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); if (editing.name.trim()) rename.mutate(editing) }}>
                      <Input aria-label={`New name for ${p.name}`} value={editing.name} onChange={(e) => setEditing({ id: p.id, name: e.target.value })} required maxLength={64} />
                      <Button type="submit" size="sm" disabled={rename.isPending}>Save</Button>
                      <Button type="button" size="sm" variant="ghost" onClick={() => setEditing(null)}>Cancel</Button>
                    </form>
                  ) : (
                    <span className="flex flex-wrap items-center gap-2">
                      <span>{p.name}</span>
                      {p.current && <Badge tone="ok" data-testid="this-device">this device</Badge>}
                    </span>
                  )}
                  <div className="mt-0.5"><Mono className="text-muted">{p.fingerprint}</Mono></div>
                </td>
                <td className="py-2 pr-3" data-label="Model">{p.model ?? <span className="text-muted">{p.aaguid ?? 'Unknown'}</span>}</td>
                <td className="py-2 pr-3 whitespace-nowrap" data-label="Created">{when(p.created_at)}</td>
                <td className="py-2 pr-3 whitespace-nowrap" data-label="Last used">{when(p.last_used_at)}</td>
                <td className="py-2 whitespace-nowrap text-right">
                  <Button size="sm" variant="ghost" aria-label={`Rename ${p.name}`} onClick={() => setEditing({ id: p.id, name: p.name })}>Rename</Button>
                  <Button size="sm" variant="ghost" aria-label={`Remove ${p.name}`} disabled={pks.length <= 1} onClick={() => { remove.reset(); setConfirming(p) }}>Remove</Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="mt-2"><ErrorNote error={rename.error} /></div>

      {confirming && (
        <div role="alertdialog" aria-labelledby="rm-h" className="mt-3 rounded-md border border-bad/40 bg-bad/10 p-3 text-sm">
          <p id="rm-h" className="font-medium">Remove “{confirming.name}”?</p>
          <p className="mt-1 text-muted">
            Every session signed in with this passkey ends immediately. Your browser will ask you to confirm with a <strong>different</strong> passkey.
            {pks.length - 1 < 2 && ' Only one passkey will remain; register another soon.'}
          </p>
          <div className="mt-2 flex gap-2">
            <Button size="sm" variant="secondary" className="border-bad/60 text-bad" disabled={remove.isPending} onClick={() => remove.mutate(confirming.id)}>
              {remove.isPending ? 'Waiting for passkey…' : 'Remove passkey'}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setConfirming(null)}>Cancel</Button>
          </div>
          <div className="mt-2"><ErrorNote error={remove.error} /></div>
        </div>
      )}

      <form onSubmit={(e) => { e.preventDefault(); if (name.trim()) add.mutate() }} className="mt-4 flex gap-2">
        <Input aria-label="Passkey name" placeholder="e.g. YubiKey 5C" value={name} onChange={(e) => setName(e.target.value)} required maxLength={64} />
        <Button type="submit" size="sm" disabled={add.isPending}>Add passkey</Button>
      </form>
      <div className="mt-2"><ErrorNote error={add.error} /></div>
      {add.data && <p role="status" className="text-sm text-ok">Passkey added ({add.data.registered} registered).</p>}

      <div className="mt-5 border-t border-border pt-4">
        <p className="mb-2 text-sm text-muted">Lost a device? Sign out every other session. This one stays signed in.</p>
        <Button size="sm" variant="secondary" disabled={signOut.isPending} onClick={() => signOut.mutate()}>Sign out everywhere</Button>
        <div className="mt-2"><ErrorNote error={signOut.error} /></div>
        {signOut.data && <p role="status" className="text-sm text-ok">Signed out {signOut.data.revoked} other session{signOut.data.revoked === 1 ? '' : 's'}.</p>}
      </div>
    </div>
  )
}

import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { api } from './api'
import { Badge, ErrorNote, Mono } from './kit'

/**
 * Settings → Agent enrollment → Tailscale join credential (ADR §6.4, path B).
 * One OAuth client with only the auth_keys scope, assigned only the enrollment tag. The vault checks
 * its scopes with Tailscale before storing it, keeps it sealed, and never sends it back: this panel
 * shows whether one is configured, never the value, and clears what was typed as soon as it is sent.
 */
export function JoinCredentialPanel() {
  const qc = useQueryClient()
  const status = useQuery({ queryKey: ['join-credential'], queryFn: api.joinCredential })
  const [clientId, setClientId] = useState('')
  const [secret, setSecret] = useState('')
  const [confirmRemove, setConfirmRemove] = useState(false)
  const done = () => qc.invalidateQueries({ queryKey: ['join-credential'] })

  const save = useMutation({
    mutationFn: () => api.setJoinCredential(clientId.trim(), secret.trim()),
    onSettled: () => setSecret(''), // never keep the secret in the page, whatever the outcome
    onSuccess: () => { setClientId(''); void done() },
  })
  const remove = useMutation({
    mutationFn: api.removeJoinCredential,
    onSuccess: () => { setConfirmRemove(false); void done() },
  })

  const configured = status.data?.configured
  return (
    <div className="mt-4 border-t border-border pt-4" data-testid="join-credential">
      <h3 className="mb-2 flex items-center gap-2 text-sm font-medium">
        Tailscale join credential
        {status.data && (
          <Badge tone={configured ? 'ok' : 'mute'} data-testid="join-status">
            {configured ? 'configured' : 'not configured'}
          </Badge>
        )}
      </h3>
      <p className="text-sm text-muted">
        Needed only for hosts you cannot tag, such as a server you own that also runs other services. Without it, <Mono>tailvault enroll</Mono> on such a host
        answers <Mono>join_unavailable</Mono>. In the Tailscale admin console, create an OAuth client with the <Mono>auth_keys</Mono> scope only, assigned only{' '}
        <Mono>tag:tailvault-agent</Mono>, and paste it here once. Each approved host then gets one single-use key that expires in 15 minutes.
      </p>
      <ErrorNote error={status.error} />
      {configured && status.data?.configured_at && (
        <p className="mt-2 text-sm text-muted">Set {new Date(status.data.configured_at).toLocaleString()}. The value is sealed and cannot be shown.</p>
      )}

      <form
        className="mt-3 grid gap-2 sm:grid-cols-2"
        onSubmit={(e) => { e.preventDefault(); if (clientId.trim() && secret.trim()) save.mutate() }}
        autoComplete="off"
      >
        <label className="text-sm">
          <span className="mb-1 block text-xs text-muted">OAuth client ID</span>
          <Input value={clientId} onChange={(e) => setClientId(e.target.value)} autoComplete="off" spellCheck={false} />
        </label>
        <label className="text-sm">
          <span className="mb-1 block text-xs text-muted">OAuth client secret</span>
          <Input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="new-password" spellCheck={false} />
        </label>
        <div className="flex flex-wrap items-center gap-2 sm:col-span-2">
          <Button type="submit" disabled={!clientId.trim() || !secret.trim() || save.isPending}>
            {save.isPending ? 'Checking with Tailscale…' : configured ? 'Rotate credential' : 'Save credential'}
          </Button>
          {configured && !confirmRemove && (
            <Button type="button" variant="ghost" onClick={() => setConfirmRemove(true)}>Remove credential</Button>
          )}
          {configured && confirmRemove && (
            <>
              <span className="text-sm">Hosts that cannot be tagged can no longer enroll.</span>
              <Button type="button" variant="secondary" disabled={remove.isPending} onClick={() => remove.mutate()}>Confirm remove</Button>
              <Button type="button" variant="ghost" onClick={() => setConfirmRemove(false)}>Cancel</Button>
            </>
          )}
        </div>
      </form>
      <ErrorNote error={save.error ?? remove.error} />
      <p className="mt-2 text-xs text-muted">Saving or removing needs your passkey. Revoking the client in Tailscale also stops it at the source.</p>
    </div>
  )
}

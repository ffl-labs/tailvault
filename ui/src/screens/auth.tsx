import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Fingerprint, ShieldHalf } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { describeError, loginWithPasskey, registerPasskey } from '@/lib/api'
import { recoverOperator } from '@/routes/api'
import { useTheme } from '@/lib/theme'

function Shell({ title, subtitle, children }: { title: string; subtitle: string; children: React.ReactNode }) {
  const { theme, toggle } = useTheme()
  return (
    <main className="flex min-h-dvh items-center justify-center p-4 pt-[max(1rem,env(safe-area-inset-top))] pb-[max(1rem,env(safe-area-inset-bottom))] sm:p-6">
      <Card className="w-full max-w-sm p-5 sm:p-8">
        <div className="mb-6 flex items-center gap-2 text-base font-semibold">
          <ShieldHalf aria-hidden className="size-5 text-accent-text" />
          Tailvault
        </div>
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        <p className="mt-1 mb-6 text-sm text-muted">{subtitle}</p>
        {children}
        <div className="mt-6 text-right">
          <button type="button" onClick={toggle} className="inline-flex min-h-11 cursor-pointer items-center text-xs text-muted underline underline-offset-2 hover:text-fg shell:min-h-0">
            {theme === 'dark' ? 'Use light theme' : 'Use dark theme'}
          </button>
        </div>
      </Card>
    </main>
  )
}

function ErrorLine({ error }: { error: unknown }) {
  return (
    <div role="alert" className="mt-4 min-h-5 text-sm text-bad">
      {error ? describeError(error) : null}
    </div>
  )
}

export function LoginScreen() {
  const navigate = useNavigate()
  const qc = useQueryClient()
  const m = useMutation({
    mutationFn: loginWithPasskey,
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['whoami'] })
      await navigate({ to: '/' })
    },
  })
  return (
    <Shell title="Sign in" subtitle="Use your passkey. There are no passwords.">
      <Button className="w-full" onClick={() => m.mutate()} disabled={m.isPending}>
        <Fingerprint aria-hidden className="size-4" />
        {m.isPending ? 'Waiting for passkey…' : 'Sign in with passkey'}
      </Button>
      <ErrorLine error={m.error} />
      <p className="mt-2 text-sm text-muted">
        First time here?{' '}
        <Link to="/register" className="inline-flex min-h-11 items-center text-accent-text underline underline-offset-2 shell:min-h-0">
          Register passkeys
        </Link>
      </p>
      <p className="mt-2 text-sm text-muted">
        <Link to="/recover" className="inline-flex min-h-11 items-center text-accent-text underline underline-offset-2 shell:min-h-0">
          Lost all passkeys?
        </Link>
      </p>
    </Shell>
  )
}

/** Break-glass: the recovery kit (pasted, never stored) revokes every passkey of this operator and opens a 15-minute registration window. */
export function RecoverScreen() {
  const qc = useQueryClient()
  const [kit, setKit] = useState('')
  const m = useMutation({
    mutationFn: () => recoverOperator(kit),
    onSuccess: () => qc.removeQueries({ queryKey: ['whoami'] }), // every session of this operator was just revoked
    onSettled: () => setKit(''), // the kit never lingers in the page
  })
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (kit.trim()) m.mutate()
  }
  return (
    <Shell title="Recover access" subtitle="Lost every passkey? Paste your recovery kit. This revokes all your passkeys and sessions, then lets you register two new ones within 15 minutes from this device.">
      {m.data ? (
        <div role="status" className="flex flex-col gap-3 text-sm">
          <p>
            Recovery done: {m.data.passkeys_revoked} passkey{m.data.passkeys_revoked === 1 ? '' : 's'} and {m.data.sessions_revoked} session{m.data.sessions_revoked === 1 ? '' : 's'} revoked. Register {m.data.required} new passkeys before{' '}
            <span className="font-mono">{new Date(m.data.registration_expires_at).toLocaleTimeString()}</span>.
          </p>
          <Link to="/register" className="inline-flex h-9 max-shell:h-11 items-center justify-center rounded-md bg-accent px-4 text-sm font-medium text-accent-fg">
            Register new passkeys
          </Link>
        </div>
      ) : (
        <form onSubmit={submit} className="flex flex-col gap-3">
          <label htmlFor="kit" className="text-sm font-medium">
            Recovery kit
          </label>
          <textarea
            id="kit"
            value={kit}
            onChange={(e) => setKit(e.target.value)}
            rows={6}
            spellCheck={false}
            autoComplete="off"
            placeholder="AGE-SECRET-KEY-1…"
            className="w-full rounded-md border border-border bg-surface-2 px-3 py-2 font-mono text-xs text-fg placeholder:text-muted"
            required
          />
          <Button type="submit" disabled={m.isPending || !kit.trim()}>
            {m.isPending ? 'Checking kit…' : 'Recover access'}
          </Button>
        </form>
      )}
      <ErrorLine error={m.error} />
      <p className="mt-2 text-sm text-muted">
        <Link to="/login" className="inline-flex min-h-11 items-center text-accent-text underline underline-offset-2 shell:min-h-0">
          Back to sign in
        </Link>
      </p>
    </Shell>
  )
}

export function RegisterScreen() {
  const navigate = useNavigate()
  const [name, setName] = useState('')
  const [progress, setProgress] = useState<{ registered: number; required: number }>({ registered: 0, required: 2 })
  const m = useMutation({
    mutationFn: () => registerPasskey(name.trim()),
    onSuccess: (r) => {
      setProgress(r)
      setName('')
    },
  })
  const done = progress.registered >= progress.required
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (name.trim()) m.mutate()
  }
  return (
    <Shell title="Register passkeys" subtitle="Tailvault needs two passkeys, for example this device and a hardware key, so losing one never locks you out.">
      <p aria-live="polite" className="mb-4 text-sm">
        <span className="font-mono">
          {progress.registered} of {progress.required}
        </span>{' '}
        passkeys registered
      </p>
      {done ? (
        <Button className="w-full" onClick={() => navigate({ to: '/login' })}>
          Continue to sign in
        </Button>
      ) : (
        <form onSubmit={submit} className="flex flex-col gap-3">
          <label htmlFor="pk-name" className="text-sm font-medium">
            Passkey name
          </label>
          <Input id="pk-name" value={name} onChange={(e) => setName(e.target.value)} placeholder={progress.registered === 0 ? 'This laptop' : 'Hardware key'} autoComplete="off" required />
          <Button type="submit" disabled={m.isPending || !name.trim()}>
            <Fingerprint aria-hidden className="size-4" />
            {m.isPending ? 'Waiting for passkey…' : `Register passkey ${progress.registered + 1}`}
          </Button>
        </form>
      )}
      <ErrorLine error={m.error} />
      <p className="mt-2 text-sm text-muted">
        Already registered?{' '}
        <Link to="/login" className="inline-flex min-h-11 items-center text-accent-text underline underline-offset-2 shell:min-h-0">
          Sign in
        </Link>
      </p>
    </Shell>
  )
}

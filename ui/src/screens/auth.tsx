import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from '@tanstack/react-router'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Fingerprint, ShieldHalf } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { ApiError, describeError, loginWithPasskey, registerPasskey } from '@/lib/api'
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
          Register a passkey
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
    <Shell title="Recover access" subtitle="Lost every passkey? Paste your recovery kit. This revokes all your passkeys and sessions, then lets you register a new one within 15 minutes from this device.">
      {m.data ? (
        <div role="status" className="flex flex-col gap-3 text-sm">
          <p>
            Recovery done: {m.data.passkeys_revoked} passkey{m.data.passkeys_revoked === 1 ? '' : 's'} and {m.data.sessions_revoked} session{m.data.sessions_revoked === 1 ? '' : 's'} revoked. Register a new passkey before{' '}
            <span className="font-mono">{new Date(m.data.registration_expires_at).toLocaleTimeString()}</span>. We strongly recommend adding a second one right after.
          </p>
          <Link to="/register" className="inline-flex h-9 max-shell:h-11 items-center justify-center rounded-md bg-accent px-4 text-sm font-medium text-accent-fg">
            Register new passkey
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

/**
 * First-run setup. One passkey completes it; the screen then strongly recommends a second. The first passkey closes
 * registration to anyone without a session, so the second is added after signing in, under Settings → Passkeys.
 */
export function RegisterScreen() {
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [name, setName] = useState('')
  const [setupCode, setSetupCode] = useState('')
  const register = useMutation({ mutationFn: () => registerPasskey(name.trim(), setupCode) })
  const signIn = useMutation({
    mutationFn: loginWithPasskey,
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['whoami'] })
      await navigate({ to: '/settings' })
    },
  })
  const progress = register.data
  const alreadySetUp = register.error instanceof ApiError && register.error.status === 401
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (name.trim()) register.mutate()
  }
  const toLogin = () => navigate({ to: '/login' })
  return (
    <Shell title="Register a passkey" subtitle="You need one passkey to sign in. We strongly recommend two, on separate devices.">
      {!progress ? (
        <form onSubmit={submit} className="flex flex-col gap-3">
          <label htmlFor="pk-name" className="text-sm font-medium">
            Passkey name
          </label>
          <Input id="pk-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="This laptop" autoComplete="off" required maxLength={64} />
          <label htmlFor="pk-setup-code" className="text-sm font-medium">
            Setup code
          </label>
          <Input
            id="pk-setup-code"
            type="password"
            value={setupCode}
            onChange={(e) => setSetupCode(e.target.value)}
            placeholder="XXXX-XXXX-XXXX-…"
            autoComplete="off"
            spellCheck={false}
            maxLength={64}
            aria-describedby="pk-setup-code-help"
          />
          <p id="pk-setup-code-help" className="text-sm text-muted">
            The one-time code printed next to the recovery kit by <code>tailvault server --init</code>. The first passkey needs it; leave it empty
            after recovering with the kit.
          </p>
          <Button type="submit" disabled={register.isPending || !name.trim()}>
            <Fingerprint aria-hidden className="size-4" />
            {register.isPending ? 'Waiting for passkey…' : 'Register passkey'}
          </Button>
        </form>
      ) : (
        <p role="status" className="mb-4 text-sm text-ok">
          Passkey registered. You can sign in now.
        </p>
      )}
      {progress && progress.registered < progress.recommended && (
        <>
          <div data-testid="second-passkey-advice" className="mb-4 rounded-md border border-accent/50 px-3 py-2 text-sm">
            <p className="font-medium text-accent-text">Strongly recommended: add a second passkey</p>
            <p className="mt-1 text-muted">
              If you lose your only passkey, the recovery kit is the only way back in. A phone, another computer or a password manager works. You do not need a hardware key.
            </p>
          </div>
          <Button className="w-full" onClick={() => signIn.mutate()} disabled={signIn.isPending}>
            <Fingerprint aria-hidden className="size-4" />
            {signIn.isPending ? 'Waiting for passkey…' : 'Sign in and add a second'}
          </Button>
          <Button variant="ghost" className="mt-2 w-full" onClick={toLogin}>
            Continue with one passkey
          </Button>
        </>
      )}
      {progress && progress.registered >= progress.recommended && (
        <Button className="w-full" onClick={toLogin}>
          Continue to sign in
        </Button>
      )}
      {alreadySetUp ? (
        <div role="alert" className="mt-4 text-sm text-bad">
          This login already has a passkey. Sign in, then add more under Settings → Passkeys.
        </div>
      ) : (
        <ErrorLine error={signIn.error ?? register.error} />
      )}
      {!progress && (
        <p className="mt-2 text-sm text-muted">
          Already registered?{' '}
          <Link to="/login" className="inline-flex min-h-11 items-center text-accent-text underline underline-offset-2 shell:min-h-0">
            Sign in
          </Link>
        </p>
      )}
    </Shell>
  )
}

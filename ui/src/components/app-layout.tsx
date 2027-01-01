import { useEffect, useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { Link, Outlet, useNavigate, useRouterState } from '@tanstack/react-router'
import { useQueryClient } from '@tanstack/react-query'
import { LogOut, Menu, Moon, ShieldHalf, Sun, X } from 'lucide-react'
import { MotionConfig, motion } from 'motion/react'
import { NAV } from '@/nav'
import { logout } from '@/lib/api'
import { useUpdateAvailable } from '@/routes/hooks'
import { useTheme } from '@/lib/theme'
import { shellQuery } from '@/lib/breakpoints'
import { Button } from './ui/button'
import { CommandPalette } from './command-palette'

/** A small dot on the Settings entry while a newer release is available (details are in Settings → Updates). */
function UpdateMark() {
  return <span data-testid="update-mark" role="img" aria-label="update available" title="Update available" className="relative ml-auto size-2 shrink-0 rounded-full bg-accent" />
}

/**
 * Below md the sidebar is replaced by a menu button that opens a left drawer. Radix Dialog supplies the
 * focus trap, Escape, aria-modal and the body scroll lock; the drawer also closes on route change and
 * when the viewport grows to the desktop layout.
 */
function MobileNav({ operator, updates }: { operator?: string; updates: boolean }) {
  const [open, setOpen] = useState(false)
  const pathname = useRouterState({ select: (s) => s.location.pathname })
  useEffect(() => setOpen(false), [pathname])
  useEffect(() => {
    const mq = window.matchMedia(shellQuery())
    const h = () => mq.matches && setOpen(false)
    mq.addEventListener('change', h)
    return () => mq.removeEventListener('change', h)
  }, [])
  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Trigger asChild>
        <Button variant="ghost" size="icon" aria-label="Open menu" className="-ml-2 shell:hidden">
          <Menu aria-hidden className="size-5" />
        </Button>
      </Dialog.Trigger>
      <span className="flex items-center gap-2 text-base font-semibold shell:hidden">
        <ShieldHalf aria-hidden className="size-5 text-accent-text" />
        <span className="max-xs:sr-only">Tailvault</span>
      </span>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-black/50 shell:hidden" />
        <Dialog.Content
          aria-describedby={undefined}
          className="fixed inset-y-0 start-0 z-50 flex w-[min(20rem,85%)] flex-col overflow-y-auto overscroll-contain border-e border-border bg-surface p-3 pt-[max(0.75rem,env(safe-area-inset-top))] pb-[max(0.75rem,env(safe-area-inset-bottom))] ps-[max(0.75rem,env(safe-area-inset-left))] shadow-2xl focus:outline-none shell:hidden"
        >
          <div className="flex items-center justify-between gap-2 pb-2">
            <Dialog.Title className="flex items-center gap-2 px-2 text-base font-semibold">
              <ShieldHalf aria-hidden className="size-5 text-accent-text" />
              Tailvault
            </Dialog.Title>
            <Dialog.Close asChild>
              <Button variant="ghost" size="icon" aria-label="Close menu">
                <X aria-hidden className="size-5" />
              </Button>
            </Dialog.Close>
          </div>
          <nav aria-label="Mobile" className="flex flex-col gap-0.5">
            {NAV.map((n) => (
              <Link
                key={n.to}
                to={n.to}
                activeOptions={{ exact: n.to === '/' }}
                className="flex min-h-11 items-center gap-3 rounded-md px-3 text-base text-muted hover:text-fg data-[status=active]:bg-surface-2 data-[status=active]:text-fg"
              >
                {({ isActive }) => (
                  <>
                    <n.icon aria-hidden className={`size-5 ${isActive ? 'text-accent-text' : ''}`} />
                    {n.label}
                    {n.to === '/settings' && updates && <UpdateMark />}
                  </>
                )}
              </Link>
            ))}
          </nav>
          {operator && <p className="mt-auto truncate px-3 pt-4 font-mono text-xs text-muted">{operator}</p>}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}

export function AppLayout({ operator }: { operator?: string }) {
  const navigate = useNavigate()
  const qc = useQueryClient()
  const { theme, toggle } = useTheme()
  const updates = useUpdateAvailable()

  const signOut = async () => {
    try {
      await logout()
    } finally {
      qc.clear()
      await navigate({ to: '/login' })
    }
  }

  return (
    <MotionConfig reducedMotion="user">
      <a href="#main" className="sr-only-title focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-accent focus:px-3 focus:py-2 focus:text-accent-fg">
        Skip to content
      </a>
      <div className="flex min-h-dvh">
        <aside className="sticky top-0 hidden h-dvh w-56 shrink-0 flex-col border-r border-border bg-surface p-3 shell:flex">
          <div className="flex items-center gap-2 px-2 py-3 text-base font-semibold">
            <ShieldHalf aria-hidden className="size-5 text-accent-text" />
            Tailvault
          </div>
          <nav aria-label="Main" className="mt-2 flex flex-col gap-0.5">
            {NAV.map((n) => (
              <Link
                key={n.to}
                to={n.to}
                activeOptions={{ exact: n.to === '/' }}
                className="group relative flex items-center gap-3 rounded-md px-3 py-2 text-sm text-muted hover:text-fg data-[status=active]:text-fg"
              >
                {({ isActive }) => (
                  <>
                    {isActive && <motion.span layoutId="nav-active" className="absolute inset-0 rounded-md bg-surface-2" />}
                    <n.icon aria-hidden className={`relative size-4 ${isActive ? 'text-accent-text' : ''}`} />
                    <span className="relative">{n.label}</span>
                    {n.to === '/settings' && updates && <UpdateMark />}
                  </>
                )}
              </Link>
            ))}
          </nav>
        </aside>
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="flex min-h-14 flex-wrap items-center gap-x-3 gap-y-1 border-b border-border max-shell:pb-1 px-4 pt-[env(safe-area-inset-top)] pr-[max(1rem,env(safe-area-inset-right))] pl-[max(1rem,env(safe-area-inset-left))]">
            <MobileNav operator={operator} updates={updates} />
            <div className="ml-auto flex min-w-0 flex-wrap items-center justify-end gap-1 sm:gap-2">
              <CommandPalette onSignOut={signOut} />
              <Button variant="ghost" size="icon" onClick={toggle} aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}>
                {theme === 'dark' ? <Sun aria-hidden className="size-4" /> : <Moon aria-hidden className="size-4" />}
              </Button>
              {operator && <span className="hidden font-mono text-xs text-muted lg:inline">{operator}</span>}
              <Button variant="ghost" size="icon" onClick={signOut} aria-label="Sign out">
                <LogOut aria-hidden className="size-4" />
              </Button>
            </div>
          </header>
          <main id="main" tabIndex={-1} className="tv-container w-full max-w-6xl min-w-0 flex-1 py-4 sm:py-6 focus:outline-none">
            <Outlet />
          </main>
        </div>
      </div>
    </MotionConfig>
  )
}

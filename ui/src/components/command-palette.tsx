import { useEffect, useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { Command } from 'cmdk'
import { useNavigate } from '@tanstack/react-router'
import { LogOut, Moon, Search, Sun } from 'lucide-react'
import { NAV } from '@/nav'
import { useTheme } from '@/lib/theme'

const item = 'flex max-shell:min-h-[44px] cursor-pointer items-center gap-3 rounded-md px-3 py-2 text-sm text-fg aria-selected:bg-surface-2'

export function CommandPalette({ onSignOut }: { onSignOut: () => void }) {
  const [open, setOpen] = useState(false)
  const navigate = useNavigate()
  const { theme, toggle } = useTheme()

  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() === 'k' && (e.metaKey || e.ctrlKey)) {
        e.preventDefault()
        setOpen((o) => !o)
      }
    }
    window.addEventListener('keydown', h)
    return () => window.removeEventListener('keydown', h)
  }, [])

  const run = (fn: () => void) => () => {
    setOpen(false)
    fn()
  }

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-keyshortcuts="Control+K Meta+K"
        aria-label="Search or jump to"
        className="flex h-9 cursor-pointer items-center justify-center gap-2 rounded-md border border-border bg-surface px-3 text-sm text-muted hover:text-fg max-shell:size-[44px] max-shell:px-0"
      >
        <Search aria-hidden className="size-4" />
        <span className="max-shell:sr-only">Search or jump to…</span>
        <kbd aria-hidden className="hidden rounded border border-border px-1.5 font-mono text-xs shell:inline">⌘K</kbd>
      </button>
      <Dialog.Root open={open} onOpenChange={setOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-40 bg-black/50" />
          <Dialog.Content
            aria-describedby={undefined}
            className="fixed inset-x-2 top-[max(0.5rem,env(safe-area-inset-top))] z-50 overflow-hidden rounded-xl sm:inset-x-auto sm:top-[18dvh] sm:left-1/2 sm:w-[min(560px,92vw)] sm:-translate-x-1/2 sm:rounded-xl border border-border bg-surface shadow-2xl"
          >
            <Dialog.Title className="sr-only-title">Command palette</Dialog.Title>
            <Command label="Type a command" loop>
              <Command.Input
                autoFocus
                placeholder="Type a command or screen name…"
                className="h-12 w-full border-b border-border bg-transparent px-4 text-sm text-fg placeholder:text-muted focus:outline-none"
              />
              <Command.List className="max-h-[min(20rem,calc(100dvh-8rem))] overflow-auto overscroll-contain p-2">
                <Command.Empty className="px-3 py-6 text-center text-sm text-muted">No matches.</Command.Empty>
                <Command.Group heading="Go to" className="text-xs text-muted [&_[cmdk-group-heading]]:px-3 [&_[cmdk-group-heading]]:py-1.5">
                  {NAV.map((n) => (
                    <Command.Item key={n.to} value={`go ${n.label}`} onSelect={run(() => navigate({ to: n.to }))} className={item}>
                      <n.icon aria-hidden className="size-4 text-muted" />
                      {n.label}
                    </Command.Item>
                  ))}
                </Command.Group>
                <Command.Group heading="Actions" className="text-xs text-muted [&_[cmdk-group-heading]]:px-3 [&_[cmdk-group-heading]]:py-1.5">
                  <Command.Item value="toggle theme dark light" onSelect={run(toggle)} className={item}>
                    {theme === 'dark' ? <Sun aria-hidden className="size-4 text-muted" /> : <Moon aria-hidden className="size-4 text-muted" />}
                    Switch to {theme === 'dark' ? 'light' : 'dark'} theme
                  </Command.Item>
                  <Command.Item value="sign out log out" onSelect={run(onSignOut)} className={item}>
                    <LogOut aria-hidden className="size-4 text-muted" />
                    Sign out
                  </Command.Item>
                </Command.Group>
              </Command.List>
            </Command>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </>
  )
}

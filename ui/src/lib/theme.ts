import { useCallback, useSyncExternalStore } from 'react'

export type Theme = 'dark' | 'light'
const KEY = 'tv-theme'

export function readTheme(): Theme {
  try {
    return localStorage.getItem(KEY) === 'light' ? 'light' : 'dark'
  } catch {
    return 'dark'
  }
}

export function applyTheme(t: Theme) {
  document.documentElement.classList.toggle('dark', t === 'dark')
  try {
    localStorage.setItem(KEY, t)
  } catch {
    /* storage unavailable: theme applies for this page only */
  }
  window.dispatchEvent(new Event('tv-theme'))
}

function subscribe(cb: () => void) {
  window.addEventListener('tv-theme', cb)
  return () => window.removeEventListener('tv-theme', cb)
}

export function useTheme() {
  const theme = useSyncExternalStore(subscribe, () => (document.documentElement.classList.contains('dark') ? 'dark' : 'light') as Theme)
  const toggle = useCallback(() => applyTheme(theme === 'dark' ? 'light' : 'dark'), [theme])
  return { theme, toggle }
}

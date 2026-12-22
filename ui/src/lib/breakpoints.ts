/**
 * The app-shell media query (sidebar instead of the menu drawer), derived from the same tokens the CSS
 * `shell:` variant uses (`--breakpoint-md` and `--shell-min-height` in index.css, emitted on :root by
 * `@theme static`). The fallbacks only apply where the stylesheet is absent (unit tests).
 */
export function shellQuery(): string {
  const root = getComputedStyle(document.documentElement)
  const md = root.getPropertyValue('--breakpoint-md').trim() || '48rem'
  const minH = root.getPropertyValue('--shell-min-height').trim() || '30rem'
  return `(min-width: ${md}) and (min-height: ${minH})`
}

// The "Move secrets" form takes one `OLD NEW` pair per line (a pasted mapping.tsv works as it is: tab or
// spaces, extra columns, comments and a header line ignored). Parsing is local and forgiving; the server
// is the one that validates paths, collisions and access.
export interface MovePair {
  from: string
  to: string
}
export interface ParsedMoves {
  moves: MovePair[]
  /** One message per line that is neither blank, a comment, a header nor a pair of paths. */
  errors: string[]
  /** Rows skipped because the new path is empty or equal to the old one (a "keep" row). */
  skipped: number
}

export function parseMoveLines(text: string): ParsedMoves {
  const out: ParsedMoves = { moves: [], errors: [], skipped: 0 }
  const seenFrom = new Set<string>()
  text.split('\n').forEach((raw, i) => {
    const line = raw.replace(/\r$/, '')
    const t = line.trim()
    if (!t || t.startsWith('#')) return
    const cols = (line.includes('\t') ? line.split('\t') : t.split(/\s+/)).map((c) => c.trim())
    const [from, to = ''] = cols
    if (cols.length < 2 || !to) {
      // "tooling/prod/apis/X<TAB><TAB>UNMAPPED<TAB>no rule" has no new path: nothing to move.
      if (from.includes('/') && cols.length > 1) out.skipped++
      else if (!(i === 0 && !from.includes('/'))) out.errors.push(`Line ${i + 1}: expected "OLD NEW", got "${t.slice(0, 60)}"`)
      return
    }
    if (!from.includes('/') || !to.includes('/')) {
      if (i === 0) return // a header line ("old new status note")
      out.errors.push(`Line ${i + 1}: expected two paths like "shared/prod/dns/A shared/dns/A"`)
      return
    }
    if (from === to) {
      out.skipped++
      return
    }
    if (seenFrom.has(from)) {
      out.errors.push(`Line ${i + 1}: ${from} appears twice`)
      return
    }
    seenFrom.add(from)
    out.moves.push({ from, to })
  })
  return out
}

/** A preview is only good for the exact input it was made from. */
export const movesKey = (moves: MovePair[], graceDays: number | undefined): string => JSON.stringify([moves, graceDays ?? null])

/** Secrets the console offers to move: not agent-written, not under restricted/ (the server decides the rest). */
export const movablePaths = (secrets: { path: string; origin?: string }[]): string[] =>
  secrets.filter((s) => s.origin !== 'agent' && !s.path.startsWith('restricted/')).map((s) => s.path).sort()

export const folderOf = (path: string): string => path.slice(0, Math.max(0, path.lastIndexOf('/')))
export const baseName = (path: string): string => path.slice(path.lastIndexOf('/') + 1)

/** Every folder that holds a secret, with its parents, sorted: the destinations offered as a pick list. */
export function folderChoices(paths: string[]): string[] {
  const out = new Set<string>()
  for (const p of paths) {
    const parts = folderOf(p).split('/').filter(Boolean)
    for (let i = 1; i <= parts.length; i++) out.add(parts.slice(0, i).join('/'))
  }
  return [...out].sort()
}

/** The clicked choices as OLD NEW pairs. One selected secret may also be renamed; several keep their names. */
export function buildMoves(selected: string[], destFolder: string, newName: string): MovePair[] {
  const dest = destFolder.trim().replace(/^\/+|\/+$/g, '')
  if (!dest) return []
  const rename = selected.length === 1 ? newName.trim() : ''
  const moves: MovePair[] = []
  for (const from of selected) {
    const to = `${dest}/${rename || baseName(from)}`
    if (to !== from) moves.push({ from, to })
  }
  return moves
}

/** Secrets the console offers to delete: anything but restricted/ (agent-written secrets included; the server decides the rest). */
export const deletablePaths = (secrets: { path: string }[]): string[] =>
  secrets.filter((s) => !s.path.startsWith('restricted/')).map((s) => s.path).sort()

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

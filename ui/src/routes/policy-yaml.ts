// YAML import/export for policies: the optional, advanced path. Everything here is pure
// (no network, no DOM) so the round trip is unit-testable. The structured JSON API stays the
// primary interface; YAML is just another encoding of the same profile/service objects.
import { LineCounter, Document, isMap, parseDocument, stringify } from 'yaml'
import { validatePolicy } from './policy-schema'

export type Obj = Record<string, unknown>
export type Kind = 'profile' | 'service'

/** Fields the structured API returns that are not part of the policy document. */
const READ_ONLY = ['id', 'name', 'links', 'dependents']
const TOP_KEYS = ['version', 'profiles', 'services']
export const STARTER = 'version: 1\nprofiles: {}\nservices: {}\n'

export interface ImportProblem {
  line?: number
  col?: number
  message: string
}
export interface Imported {
  profiles: Record<string, Obj>
  services: Record<string, Obj>
}
export type ParseResult = { ok: true; value: Imported } | { ok: false; problems: ImportProblem[] }

/** The policy-document form of an API object: read-only fields stripped, `name` becomes the map key. */
export function stripReadOnly(o: Obj): Obj {
  const out: Obj = {}
  for (const [k, v] of Object.entries(o)) if (!READ_ONLY.includes(k) && v !== undefined) out[k] = v
  return out
}

/** One profile or service as a self-contained, valid policy fragment document. */
export function exportItemYaml(kind: Kind, item: Obj): string {
  const name = String(item.name ?? '')
  const body = { version: 1, profiles: {} as Obj, services: {} as Obj }
  ;(kind === 'profile' ? body.profiles : body.services)[name] = stripReadOnly(item)
  return stringify(body, { lineWidth: 0 })
}

/** Several items of one or both kinds as one document. */
export function exportAllYaml(profiles: Obj[], services: Obj[]): string {
  const body = {
    version: 1,
    profiles: Object.fromEntries(profiles.map((p) => [String(p.name), stripReadOnly(p)])),
    services: Object.fromEntries(services.map((s) => [String(s.name), stripReadOnly(s)])),
  }
  return stringify(body, { lineWidth: 0 })
}

function isObj(v: unknown): v is Obj {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

/** Parse pasted/uploaded text into the structured model. Never throws; every problem is reported. */
export function parseImport(text: string): ParseResult {
  if (text.trim() === '') return { ok: false, problems: [{ message: 'Nothing to import: the text is empty.' }] }
  const lc = new LineCounter()
  const doc = parseDocument(text, { lineCounter: lc, prettyErrors: false, uniqueKeys: true })
  if (doc.errors.length) {
    return {
      ok: false,
      problems: doc.errors.map((e) => {
        const p = lc.linePos(e.pos[0])
        return { line: p.line, col: p.col, message: `YAML syntax: ${e.message.split('\n')[0]}` }
      }),
    }
  }
  let v: unknown
  try {
    v = doc.toJS()
  } catch (e) {
    // alias bombs ("Excessive alias count") and unresolved aliases throw from toJS
    return { ok: false, problems: [{ message: `YAML aliases: ${e instanceof Error ? e.message : String(e)}` }] }
  }
  if (!isObj(v)) return { ok: false, problems: [{ line: 1, col: 1, message: 'A policy export must be a mapping with profiles and/or services.' }] }
  const problems: ImportProblem[] = []
  for (const k of Object.keys(v)) if (!TOP_KEYS.includes(k)) problems.push({ message: `Unknown top-level key "${k}" (expected version, profiles, services).` })
  // The server requires exactly the current schema version (internal/policy/compile.go).
  if ('version' in v && v.version !== 1) problems.push({ message: `Unsupported version ${JSON.stringify(v.version)}; version must be 1 (the policy schema version).` })
  const out: Imported = { profiles: {}, services: {} }
  for (const sec of ['profiles', 'services'] as const) {
    const m = v[sec]
    if (m === undefined || m === null) continue
    if (!isObj(m)) {
      problems.push({ message: `"${sec}" must be a mapping of name to definition.` })
      continue
    }
    for (const [name, def] of Object.entries(m)) {
      if (!isObj(def)) problems.push({ message: `${sec}.${name} must be a mapping.` })
      else out[sec][name] = def
    }
  }
  if (!problems.length && !Object.keys(out.profiles).length && !Object.keys(out.services).length)
    problems.push({ message: 'The document contains no profiles or services.' })
  return problems.length ? { ok: false, problems } : { ok: true, value: out }
}

/**
 * Merge imported items into the active policy text, replacing same-named entries and leaving
 * everything else (and its comments) alone. The result is ONE document, so applying it is a
 * single atomic PUT /v1/policy: either every imported item lands or none does.
 */
export function mergeIntoPolicy(activeText: string | null, imp: Imported): string {
  const base = activeText && activeText.trim() ? activeText : STARTER
  const apply = (doc: Document): string => {
    if (!isMap(doc.contents)) doc.contents = doc.createNode({ version: 1 }) as unknown as Document.Parsed['contents']
    if (!doc.has('version')) doc.set('version', 1)
    for (const sec of ['profiles', 'services'] as const) {
      if (!Object.keys(imp[sec]).length) continue
      if (!isMap(doc.get(sec, true))) doc.set(sec, doc.createNode({}))
      for (const [name, def] of Object.entries(imp[sec])) doc.setIn([sec, name], doc.createNode(def, { aliasDuplicateObjects: false }))
    }
    return doc.toString({ lineWidth: 0 })
  }
  try {
    return apply(parseDocument(base))
  } catch {
    // Replacing an anchored entry that is aliased elsewhere (`github: &gh {...}`, `gh2: *gh`) leaves a
    // dangling alias. Expand every alias instead (same meaning; comments in the active text are lost).
    try {
      return apply(new Document(parseDocument(base).toJS(), { aliasDuplicateObjects: false }))
    } catch (e) {
      throw new Error(`The active policy uses YAML aliases that cannot be merged automatically (${e instanceof Error ? e.message : String(e)}); edit it in the YAML editor.`)
    }
  }
}

/** sha256 (hex) of the text, as the server computes it for the stored document (its ETag). */
export async function sha256Hex(text: string): Promise<string> {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, '0')).join('')
}

/** Client-side schema check of the merged result, reported without line numbers (they would point into the merged text). */
export function checkMerged(merged: string): ImportProblem[] {
  return validatePolicy(merged).map((i) => ({ message: i.message }))
}

/** Names that already exist in the active policy and would be overwritten. */
export function overwrites(activeText: string | null, imp: Imported): { profiles: string[]; services: string[] } {
  const cur = activeText ? (parseDocument(activeText).toJS() as { profiles?: Obj; services?: Obj } | null) : null
  const has = (sec: 'profiles' | 'services', n: string) => isObj(cur?.[sec]) && n in (cur![sec] as Obj)
  return {
    profiles: Object.keys(imp.profiles).filter((n) => has('profiles', n)),
    services: Object.keys(imp.services).filter((n) => has('services', n)),
  }
}

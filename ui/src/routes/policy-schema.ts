// Client-side validation of the policy document for instant editor feedback.
// The structural rules come from api/policy.schema.json itself (the same file the
// server enforces); @cfworker/json-schema is an interpreter, so it needs no
// `unsafe-eval` under the UI's CSP. Cross-field rules JSON Schema cannot express
// are re-checked here for the cheap ones; the server stays authoritative.
import { Validator } from '@cfworker/json-schema'
import { LineCounter, parseDocument, isMap, isScalar, type Document, type Node } from 'yaml'
import schema from '../../../api/policy.schema.json'

export interface Issue {
  line: number
  col: number
  message: string
}

const validator = new Validator(schema as unknown as ConstructorParameters<typeof Validator>[0], '2020-12', false)

function pointerPath(loc: string): string[] {
  const p = loc.replace(/^#\/?/, '')
  return p === '' ? [] : p.split('/').map((s) => decodeURIComponent(s).replace(/~1/g, '/').replace(/~0/g, '~'))
}

/** Offset of the node at path; falls back to the nearest existing ancestor. */
function offsetAt(doc: Document, path: string[]): number {
  for (let n = path.length; n >= 0; n--) {
    const sub = path.slice(0, n)
    const node = sub.length ? (doc.getIn(sub, true) as Node | undefined) : doc.contents
    if (node?.range) {
      // For a key we want the key itself; the value is fine for everything else.
      if (n === path.length && n > 0) {
        const parent = n === 1 ? doc.contents : (doc.getIn(sub.slice(0, -1), true) as Node | undefined)
        if (isMap(parent)) {
          const pair = parent.items.find((i) => isScalar(i.key) && String(i.key.value) === sub[n - 1])
          if (pair && isScalar(pair.key) && pair.key.range) return pair.key.range[0]
        }
      }
      return node.range[0]
    }
  }
  return 0
}

export function validatePolicy(text: string): Issue[] {
  const lc = new LineCounter()
  const doc = parseDocument(text, { lineCounter: lc, prettyErrors: false })
  const issues: Issue[] = []
  const add = (offset: number, message: string) => {
    const p = lc.linePos(offset)
    if (!issues.some((i) => i.line === p.line && i.message === message)) issues.push({ line: p.line, col: p.col, message })
  }
  for (const e of doc.errors) add(e.pos[0], e.message.split('\n')[0])
  if (doc.errors.length) return issues

  const value: unknown = doc.toJS()
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    add(0, 'Policy must be a mapping with version, profiles and services')
    return issues
  }
  const res = validator.validate(value)
  if (!res.valid) {
    // Report leaf errors (a failing anyOf/allOf/$ref parent just restates them).
    const seen = new Set<string>()
    for (const e of res.errors) {
      if (/^(\$ref|anyOf|allOf|oneOf|if)$/.test(e.keyword) || e.error === 'Property "$ref" does not match schema.') continue
      const path = pointerPath(e.instanceLocation)
      const where = path.join('.') || 'document'
      const msg = `${where}: ${e.error}`
      if (seen.has(msg)) continue
      seen.add(msg)
      add(offsetAt(doc, path), msg)
    }
    if (!issues.length) add(0, 'Policy does not match the schema')
  }

  // Cross-field rule: profiles may only reference declared services.
  const v = value as { services?: Record<string, unknown> | null; profiles?: Record<string, { services?: Record<string, unknown> | null }> }
  if (v.services && typeof v.services === 'object' && v.profiles && typeof v.profiles === 'object') {
    for (const [pname, prof] of Object.entries(v.profiles)) {
      for (const sname of Object.keys(prof?.services ?? {})) {
        if (!(sname in v.services)) add(offsetAt(doc, ['profiles', pname, 'services', sname]), `profile ${pname} references unknown service ${sname}`)
      }
    }
  }
  return issues
}

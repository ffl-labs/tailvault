// Monaco is loaded lazily (own chunk). Core editor only + the YAML tokenizer; the
// editor worker is a same-origin file so the strict CSP (script-src 'self') holds.
import { useEffect, useRef } from 'react'
import * as monaco from 'monaco-editor/editor/editor.api'
import 'monaco-editor/languages/definitions/yaml/register'
import 'monaco-editor/editor/contrib/bracketMatching/browser/bracketMatching'
import 'monaco-editor/editor/contrib/comment/browser/comment'
import EditorWorker from 'monaco-editor/editor/editor.worker?worker'
import type { Issue } from './policy-schema'

;(self as unknown as { MonacoEnvironment: unknown }).MonacoEnvironment = { getWorker: () => new EditorWorker() }

export default function YamlEditor({ value, onChange, issues, dark }: { value: string; onChange: (v: string) => void; issues: Issue[]; dark: boolean }) {
  const host = useRef<HTMLDivElement>(null)
  const ed = useRef<monaco.editor.IStandaloneCodeEditor | null>(null)
  const cb = useRef(onChange)
  cb.current = onChange

  useEffect(() => {
    const e = monaco.editor.create(host.current!, {
      value,
      language: 'yaml',
      automaticLayout: true,
      minimap: { enabled: false },
      fontFamily: "'JetBrains Mono Variable', ui-monospace, monospace",
      fontSize: 13,
      scrollBeyondLastLine: false,
      ariaLabel: 'Policy YAML',
      // Pasting/typing YAML must not be rewritten behind the operator's back.
      autoClosingBrackets: 'never',
      autoClosingQuotes: 'never',
      autoSurround: 'never',
      autoIndent: 'none',
      theme: dark ? 'vs-dark' : 'vs',
    })
    ed.current = e
    const sub = e.onDidChangeModelContent(() => cb.current(e.getValue()))
    return () => {
      sub.dispose()
      e.getModel()?.dispose()
      e.dispose()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    if (ed.current && ed.current.getValue() !== value) ed.current.setValue(value)
  }, [value])
  useEffect(() => {
    monaco.editor.setTheme(dark ? 'vs-dark' : 'vs')
  }, [dark])
  useEffect(() => {
    const m = ed.current?.getModel()
    if (!m) return
    monaco.editor.setModelMarkers(
      m,
      'tailvault',
      issues.map((i) => ({ severity: monaco.MarkerSeverity.Error, message: i.message, startLineNumber: i.line, startColumn: i.col, endLineNumber: i.line, endColumn: i.col + 1 })),
    )
  }, [issues])

  return <div ref={host} className="h-[28rem] overflow-hidden rounded-md border border-border" data-testid="policy-editor" />
}

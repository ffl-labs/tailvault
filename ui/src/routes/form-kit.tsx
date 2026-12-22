// Form building blocks for the policy editor. Every input is addressed by a dotted `path`; the form state
// (form-kit's FormErrors context) shows client errors once an input is touched and server errors immediately,
// and clears a server error as soon as its input is edited.
import { createContext, useContext, useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react'
import { ChevronDown, Plus, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { cn } from '@/lib/utils'
import { inputCls } from './kit'
import { type DurDraft, type DurUnit, type Errors, type RateDraft, type RateUnit } from './policy-model'

// ---- error state ----

interface Ctx {
  err: (path: string) => string | undefined
  touch: (path: string) => void
}
const FormCtx = createContext<Ctx>({ err: () => undefined, touch: () => undefined })
export const useFormCtx = () => useContext(FormCtx)

const covers = (parent: string, p: string) => p === parent || p.startsWith(parent + '.') || p.startsWith(parent + '[')

/** Merge client + server errors for a form. `server` is replaced wholesale by the caller after a failed save. */
export function useFormErrors(client: Errors, server: Errors, clearServer: (path: string) => void) {
  const [touched, setTouched] = useState<string[]>([])
  const [all, setAll] = useState(false)
  const ctx = useMemo<Ctx>(
    () => ({
      err: (p) => server[p] ?? (all || touched.some((t) => covers(t, p)) ? client[p] : undefined),
      touch: (p) => {
        setTouched((t) => (t.includes(p) ? t : [...t, p]))
        clearServer(p)
      },
    }),
    [client, server, touched, all, clearServer],
  )
  return { ctx, touchAll: () => setAll(true) }
}
export const FormErrorsProvider = FormCtx.Provider

// ---- layout ----

export function Section({ title, hint, action, children, testId }: { title: string; hint?: string; action?: ReactNode; children: ReactNode; testId?: string }) {
  return (
    <Card className="space-y-4 p-4" data-testid={testId}>
      <div className="flex items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold">{title}</h3>
          {hint && <p className="mt-0.5 text-xs text-muted">{hint}</p>}
        </div>
        {action}
      </div>
      {children}
    </Card>
  )
}

export function Group({ title, onRemove, removeLabel, error, children }: { title: string; onRemove?: () => void; removeLabel?: string; error?: string; children: ReactNode }) {
  return (
    <div className="space-y-3 rounded-md border border-border bg-surface-2/40 p-3">
      <div className="flex items-center justify-between gap-2">
        <h4 className="text-sm font-medium">{title}</h4>
        {onRemove && (
          <Button type="button" size="sm" variant="ghost" className="text-bad" onClick={onRemove} aria-label={removeLabel ?? `Remove ${title}`}>
            <X aria-hidden className="size-4" />
            Remove
          </Button>
        )}
      </div>
      {error && <p role="alert" className="text-xs text-bad">{error}</p>}
      {children}
    </div>
  )
}

interface ShellProps {
  label: string
  path: string
  help?: string
  required?: boolean
  note?: string
  children: (a: { id: string; 'aria-describedby': string; 'aria-invalid': boolean }) => ReactNode
}
export function FieldShell({ label, path, help, required, note, children }: ShellProps) {
  const id = useId()
  const { err } = useFormCtx()
  const error = err(path)
  const desc = [help ? `${id}-help` : '', error ? `${id}-err` : ''].filter(Boolean).join(' ')
  return (
    <div className="flex flex-col gap-1 text-sm" data-field={path}>
      {note ? (
        <div className="flex flex-wrap items-baseline gap-x-2">
          <label htmlFor={id} className={cn('font-medium', required && REQ)}>
            {label}
          </label>
          <code className="text-[11px] text-muted" data-testid={`key-${path}`}>{note}</code>
        </div>
      ) : (
        <label htmlFor={id} className={cn('font-medium', required && REQ)}>
          {label}
        </label>
      )}
      {children({ id, 'aria-describedby': desc, 'aria-invalid': !!error })}
      {help && <p id={`${id}-help`} className="text-xs text-muted">{help}</p>}
      {error && <p id={`${id}-err`} role="alert" data-testid={`error-${path}`} className="text-xs text-bad">{error}</p>}
    </div>
  )
}

const REQ = "after:ml-1 after:text-muted after:content-['*']"
const errCls = (bad: boolean) => (bad ? 'border-bad' : '')
const selectCls = 'h-9 max-shell:h-11 rounded-md border border-border bg-surface-2 px-3 text-sm text-fg'

// ---- scalar inputs ----

export function TextField({ label, path, help, value, onChange, placeholder, mono, readOnly, required, type = 'text', inputMode }: {
  label: string
  path: string
  help?: string
  value: string
  onChange: (v: string) => void
  placeholder?: string
  mono?: boolean
  readOnly?: boolean
  required?: boolean
  type?: 'text' | 'number'
  inputMode?: 'numeric' | 'text' | 'url'
}) {
  const { touch } = useFormCtx()
  return (
    <FieldShell label={label} path={path} help={help} required={required}>
      {(a) => (
        <input
          {...a}
          type={type}
          inputMode={inputMode}
          min={type === 'number' ? 0 : undefined}
          value={value}
          readOnly={readOnly}
          placeholder={placeholder}
          spellCheck={false}
          autoComplete="off"
          onChange={(e) => {
            touch(path)
            onChange(e.target.value)
          }}
          onBlur={() => touch(path)}
          className={cn(inputCls, mono && 'font-mono text-xs', readOnly && 'opacity-70', errCls(a['aria-invalid']))}
        />
      )}
    </FieldShell>
  )
}

export function SelectField({ label, path, help, value, options, onChange, required }: {
  label: string
  path: string
  help?: string
  value: string
  options: { value: string; label: string }[]
  onChange: (v: string) => void
  required?: boolean
}) {
  const { touch } = useFormCtx()
  return (
    <FieldShell label={label} path={path} help={help} required={required}>
      {(a) => (
        <select
          {...a}
          value={value}
          onChange={(e) => {
            touch(path)
            onChange(e.target.value)
          }}
          className={cn(selectCls, 'w-full', errCls(a['aria-invalid']))}
        >
          {options.map((o) => (
            <option key={o.value} value={o.value}>{o.label}</option>
          ))}
        </select>
      )}
    </FieldShell>
  )
}

export function ToggleField({ label, path, help, checked, onChange, disabled }: { label: string; path: string; help?: string; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  const id = useId()
  const { touch, err } = useFormCtx()
  const error = err(path)
  return (
    <div className="flex flex-col gap-1 text-sm" data-field={path}>
      <div className="flex items-center gap-3">
        <input
          id={id}
          type="checkbox"
          role="switch"
          checked={checked}
          disabled={disabled}
          aria-describedby={help ? `${id}-help` : undefined}
          onChange={(e) => {
            touch(path)
            onChange(e.target.checked)
          }}
          className="size-4 cursor-pointer accent-[var(--color-accent)]"
        />
        <label htmlFor={id} className="font-medium">{label}</label>
      </div>
      {help && <p id={`${id}-help`} className="text-xs text-muted">{help}</p>}
      {error && <p role="alert" data-testid={`error-${path}`} className="text-xs text-bad">{error}</p>}
    </div>
  )
}

export function DurationField({ label, path, help, value, onChange, required }: { label: string; path: string; help?: string; value: DurDraft; onChange: (v: DurDraft) => void; required?: boolean }) {
  const { touch } = useFormCtx()
  return (
    <FieldShell label={label} path={path} help={help} required={required}>
      {(a) => (
        <div className="flex gap-2">
          <input
            {...a}
            type="number"
            min={0}
            step="any"
            value={value.n}
            onChange={(e) => {
              touch(path)
              onChange({ ...value, n: e.target.value })
            }}
            onBlur={() => touch(path)}
            className={cn(inputCls, 'w-28', errCls(a['aria-invalid']))}
          />
          <select
            aria-label={`${label} unit`}
            value={value.unit}
            onChange={(e) => {
              touch(path)
              onChange({ ...value, unit: e.target.value as DurUnit })
            }}
            className={selectCls}
          >
            <option value="s">seconds</option>
            <option value="m">minutes</option>
            <option value="h">hours</option>
          </select>
        </div>
      )}
    </FieldShell>
  )
}

export function RateField({ label, path, help, value, onChange }: { label: string; path: string; help?: string; value: RateDraft; onChange: (v: RateDraft) => void }) {
  const { touch } = useFormCtx()
  return (
    <FieldShell label={label} path={path} help={help}>
      {(a) => (
        <div className="flex items-center gap-2">
          <input
            {...a}
            type="number"
            min={1}
            step={1}
            placeholder="no limit"
            value={value.n}
            onChange={(e) => {
              touch(path)
              onChange({ ...value, n: e.target.value })
            }}
            onBlur={() => touch(path)}
            className={cn(inputCls, 'w-28', errCls(a['aria-invalid']))}
          />
          <span className="text-muted">per</span>
          <select aria-label={`${label} period`} value={value.per} onChange={(e) => onChange({ ...value, per: e.target.value as RateUnit })} className={selectCls}>
            <option value="s">second</option>
            <option value="m">minute</option>
            <option value="h">hour</option>
            <option value="d">day</option>
          </select>
        </div>
      )}
    </FieldShell>
  )
}

/** Multi-select over a fixed enum, as toggle chips. */
export function CheckGroup({ label, path, help, options, value, onChange, required }: { label: string; path: string; help?: string; options: string[]; value: string[]; onChange: (v: string[]) => void; required?: boolean }) {
  const id = useId()
  const { touch, err } = useFormCtx()
  const error = err(path)
  return (
    <div className="flex flex-col gap-1 text-sm" data-field={path}>
      <span id={id} className={cn('font-medium', required && REQ)}>
        {label}
      </span>
      <div role="group" aria-labelledby={id} className="flex flex-wrap gap-1.5">
        {options.map((o) => {
          const on = value.includes(o)
          return (
            <label key={o} className={cn('inline-flex cursor-pointer items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-accent', on ? 'border-accent bg-accent/15 text-accent-text' : 'border-border text-muted hover:text-fg')}>
              <input
                type="checkbox"
                className="sr-only"
                checked={on}
                onChange={() => {
                  touch(path)
                  onChange(on ? value.filter((v) => v !== o) : options.filter((x) => x === o || value.includes(x)))
                }}
              />
              {o}
            </label>
          )
        })}
      </div>
      {help && <p className="text-xs text-muted">{help}</p>}
      {error && <p role="alert" data-testid={`error-${path}`} className="text-xs text-bad">{error}</p>}
    </div>
  )
}

// ---- pickers (links) ----

export interface Option {
  value: string
  label: string
  detail?: string
}

function useOutside(ref: React.RefObject<HTMLElement | null>, onOut: () => void) {
  useEffect(() => {
    const h = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) onOut()
    }
    document.addEventListener('mousedown', h)
    return () => document.removeEventListener('mousedown', h)
  })
}

function Listbox({ label, options, onPick, custom, emptyHint }: { label: string; options: Option[]; onPick: (v: string) => void; custom?: (q: string) => Option | null; emptyHint?: string }) {
  const [q, setQ] = useState('')
  const needle = q.trim().toLowerCase()
  const shown = options.filter((o) => !needle || `${o.label} ${o.value} ${o.detail ?? ''}`.toLowerCase().includes(needle))
  const extra = custom && needle && !options.some((o) => o.value === q.trim()) ? custom(q.trim()) : null
  const all = extra ? [...shown, extra] : shown
  const listRef = useRef<HTMLUListElement>(null)
  // Arrow keys move between the search box and the options (listbox keyboard pattern).
  const move = (e: React.KeyboardEvent, from: number) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
    e.preventDefault()
    const opts = Array.from(listRef.current?.querySelectorAll<HTMLElement>('[role="option"]') ?? [])
    const to = e.key === 'ArrowDown' ? Math.min(from + 1, opts.length - 1) : from - 1
    if (to < 0) listRef.current?.parentElement?.querySelector<HTMLInputElement>('input')?.focus()
    else opts[to]?.focus()
  }
  return (
    <div className="absolute z-30 mt-1 w-full min-w-64 rounded-md border border-border bg-surface p-2 shadow-xl">
      <input
        autoFocus
        aria-label={`Search ${label}`}
        value={q}
        onChange={(e) => setQ(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            e.preventDefault()
            e.stopPropagation()
            if (all[0]) onPick(all[0].value)
          }
          move(e, -1)
        }}
        placeholder="Search…"
        className={cn(inputCls, 'mb-2')}
      />
      <ul ref={listRef} role="listbox" aria-label={label} className="max-h-56 overflow-auto">
        {all.map((o, i) => (
          <li
            key={o.value}
            role="option"
            aria-selected={false}
            tabIndex={0}
            onClick={() => onPick(o.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault()
                onPick(o.value)
              }
              move(e, i)
            }}
            className="cursor-pointer rounded px-2 py-1.5 text-sm hover:bg-surface-2 focus:bg-surface-2 focus:outline-none"
          >
            <span className="font-medium">{o.label}</span>
            {o.detail && <span className="ml-2 font-mono text-xs text-muted">{o.detail}</span>}
          </li>
        ))}
        {all.length === 0 && <li className="px-2 py-1.5 text-sm text-muted">{emptyHint ?? 'Nothing matches.'}</li>}
      </ul>
    </div>
  )
}

/** Searchable single-choice picker over server-provided options; the value is never typed by hand. */
export function Picker({ label, path, help, value, options, onChange, placeholder, emptyHint, required }: {
  label: string
  path: string
  help?: string
  value: string
  options: Option[]
  onChange: (v: string) => void
  placeholder?: string
  emptyHint?: string
  required?: boolean
}) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const btn = useRef<HTMLButtonElement>(null)
  const { touch } = useFormCtx()
  useOutside(ref, () => setOpen(false))
  const sel = options.find((o) => o.value === value)
  // Closing the list returns focus to the trigger, so keyboard users continue from where they were.
  const close = () => {
    setOpen(false)
    btn.current?.focus()
  }
  return (
    <FieldShell label={label} path={path} help={help} required={required}>
      {(a) => (
        <div ref={ref} className="relative" onKeyDown={(e) => e.key === 'Escape' && open && close()}>
          <button
            {...a}
            ref={btn}
            type="button"
            aria-haspopup="listbox"
            aria-expanded={open}
            onClick={() => {
              touch(path)
              setOpen((o) => !o)
            }}
            className={cn(inputCls, 'flex items-center justify-between gap-2 text-left', errCls(a['aria-invalid']))}
          >
            <span className={cn('truncate', !value && 'text-muted', sel?.detail === undefined && value && 'font-mono text-xs')}>
              {value ? (sel ? sel.label : `${value} (not found)`) : (placeholder ?? 'Choose…')}
            </span>
            <ChevronDown aria-hidden className="size-4 shrink-0 text-muted" />
          </button>
          {open && (
            <Listbox
              label={label}
              options={options}
              emptyHint={emptyHint}
              onPick={(v) => {
                onChange(v)
                close()
              }}
            />
          )}
        </div>
      )}
    </FieldShell>
  )
}

/** Multi-value picker with chips: pick from suggestions, optionally add a custom value. */
export function ChipPicker({ label, path, help, value, options, onChange, custom, addLabel, required, emptyHint }: {
  label: string
  path: string
  help?: string
  value: string[]
  options: Option[]
  onChange: (v: string[]) => void
  custom?: (q: string) => Option | null
  addLabel: string
  required?: boolean
  emptyHint?: string
}) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const btn = useRef<HTMLButtonElement>(null)
  const { touch, err } = useFormCtx()
  useOutside(ref, () => setOpen(false))
  const id = useId()
  const itemErrs = value.map((_, i) => err(`${path}[${i}]`))
  const close = () => {
    setOpen(false)
    btn.current?.focus()
  }
  return (
    <FieldShell label={label} path={path} help={help} required={required}>
      {(a) => (
        <div ref={ref} className="relative" onKeyDown={(e) => e.key === 'Escape' && open && close()}>
          <ul id={a.id} aria-label={label} className="mb-2 flex flex-wrap gap-1.5">
            {value.map((v, i) => (
              <li key={v} className={cn('inline-flex items-center gap-1 rounded-full border bg-surface-2 py-0.5 pr-1 pl-2.5 font-mono text-xs', itemErrs[i] ? 'border-bad' : 'border-border')}>
                {v}
                {itemErrs[i] && <span role="alert" className="font-sans text-bad"> · {itemErrs[i]}</span>}
                <button
                  type="button"
                  aria-label={`Remove ${v}`}
                  className="cursor-pointer rounded-full p-0.5 text-muted hover:text-fg"
                  onClick={() => {
                    touch(path)
                    onChange(value.filter((x) => x !== v))
                  }}
                >
                  <X aria-hidden className="size-3" />
                </button>
              </li>
            ))}
            {value.length === 0 && <li className="text-xs text-muted">None yet</li>}
          </ul>
          <Button
            ref={btn}
            type="button"
            size="sm"
            variant="secondary"
            aria-haspopup="listbox"
            aria-expanded={open}
            aria-describedby={a['aria-describedby'] || undefined}
            aria-controls={id}
            onClick={() => {
              touch(path)
              setOpen((o) => !o)
            }}
          >
            <Plus aria-hidden className="size-4" />
            {addLabel}
          </Button>
          {open && (
            <Listbox
              label={`${label} options`}
              options={options.filter((o) => !value.includes(o.value))}
              custom={custom}
              emptyHint={emptyHint}
              onPick={(v) => {
                touch(path)
                if (!value.includes(v)) onChange([...value, v])
                close()
              }}
            />
          )}
        </div>
      )}
    </FieldShell>
  )
}

/** Repeatable list of short strings (paths, hosts, principals), with optional suggestions. */
export function StringList({ label, path, help, value, onChange, placeholder, suggestions, addLabel = 'Add', mono = true, required, note, chip }: {
  label: string
  path: string
  help?: string
  value: string[]
  onChange: (v: string[]) => void
  placeholder?: string
  suggestions?: string[]
  addLabel?: string
  mono?: boolean
  required?: boolean
  /** Small secondary text next to the label (the raw policy key). */
  note?: string
  /** Rendered after each non-empty entry (for example its effective tier). */
  chip?: (v: string, i: number) => ReactNode
}) {
  const listId = useId()
  const { touch, err } = useFormCtx()
  return (
    <FieldShell label={label} path={path} help={help} required={required} note={note}>
      {(a) => (
        <div className="space-y-2" role="group" aria-label={label} id={a.id}>
          {suggestions && (
            <datalist id={listId}>
              {suggestions.map((s) => <option key={s} value={s} />)}
            </datalist>
          )}
          {value.map((v, i) => {
            const e = err(`${path}[${i}]`)
            return (
              <div key={i} className="space-y-1">
                <div className={chip ? 'grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2 sm:grid-cols-[minmax(0,1fr)_auto_auto]' : 'flex gap-2'}>
                  <input
                    aria-label={`${label} ${i + 1}`}
                    aria-invalid={!!e}
                    list={suggestions ? listId : undefined}
                    value={v}
                    placeholder={placeholder}
                    spellCheck={false}
                    autoComplete="off"
                    onChange={(ev) => {
                      touch(`${path}[${i}]`)
                      onChange(value.map((x, j) => (j === i ? ev.target.value : x)))
                    }}
                    onBlur={() => touch(`${path}[${i}]`)}
                    className={cn(inputCls, 'min-w-0 flex-1', mono && 'font-mono text-xs', errCls(!!e))}
                  />
                  {chip && v.trim() !== '' && <span className="flex items-center max-sm:col-start-1 max-sm:row-start-2 sm:shrink-0">{chip(v.trim(), i)}</span>}
                  <Button
                    type="button"
                    size="icon"
                    variant="ghost"
                    className="max-sm:col-start-2 max-sm:row-start-1"
                    aria-label={`Remove ${label} ${i + 1}`}
                    onClick={() => {
                      touch(path)
                      onChange(value.filter((_, j) => j !== i))
                    }}
                  >
                    <X aria-hidden className="size-4" />
                  </Button>
                </div>
                {e && <p role="alert" data-testid={`error-${path}[${i}]`} className="text-xs text-bad">{e}</p>}
              </div>
            )
          })}
          <Button
            type="button"
            size="sm"
            variant="secondary"
            onClick={() => {
              touch(path)
              onChange([...value, ''])
            }}
          >
            <Plus aria-hidden className="size-4" />
            {addLabel}
          </Button>
        </div>
      )}
    </FieldShell>
  )
}

import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, type AuditEvent } from './api'

export const POLL_MS = 3000
export const usePending = () => useQuery({ queryKey: ['approvals', 'pending'], queryFn: () => api.approvals('pending'), refetchInterval: POLL_MS })

/** Tail the audit log incrementally (ascending by seq); keeps at most `keep` newest events. */
export function useAuditFeed(keep = 500) {
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [error, setError] = useState<unknown>(null)
  const [loaded, setLoaded] = useState(false)
  const cursor = useRef(0)
  useEffect(() => {
    let dead = false
    const tick = async () => {
      try {
        for (;;) {
          const batch = await api.audit(cursor.current, 500)
          if (dead) return
          if (batch.length) {
            cursor.current = batch[batch.length - 1].seq + 1
            setEvents((prev) => [...prev, ...batch].slice(-keep))
          }
          if (batch.length < 500) break
        }
        setError(null)
        setLoaded(true)
      } catch (e) {
        if (!dead) setError(e)
      }
    }
    void tick()
    const t = setInterval(tick, POLL_MS)
    return () => {
      dead = true
      clearInterval(t)
    }
  }, [keep])
  return { events, error, loaded }
}

export function useNow(ms = 1000) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms)
    return () => clearInterval(t)
  }, [ms])
  return now
}

export function countdown(iso: string, now: number): string {
  const s = Math.max(0, Math.round((new Date(iso).getTime() - now) / 1000))
  const m = Math.floor(s / 60)
  return m >= 60 ? `${Math.floor(m / 60)}h ${m % 60}m` : `${m}:${String(s % 60).padStart(2, '0')}`
}

export const httpLine = (a: { method?: string; service?: string; path?: string; query?: string; kind?: string; lease?: string }) =>
  a.kind === 'lease' ? `LEASE ${a.lease ?? ''}` : `${a.method ?? 'GET'} ${a.service ?? ''}${a.path ?? ''}${a.query ? `?${a.query}` : ''}`

/** True while the server's release check has found a newer vault or keyd. Quiet when the check is unavailable. */
export function useUpdateAvailable(): boolean {
  const q = useQuery({ queryKey: ['update-check'], queryFn: api.updateCheck, refetchInterval: 5 * 60_000, retry: false })
  return q.data?.status === 'update_available' || q.data?.keyd_status === 'update_available'
}

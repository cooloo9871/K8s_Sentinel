import type { AuditChange, AuditEntry, AuditUsage } from '../api/client'
import { formatTWTime, parseTWTime } from './time'

// A failed action is worth spotting: an attempt that was rejected still says
// what someone tried to do. Shown as words rather than the HTTP code.
export function statusText(status: number): string {
  // Asked for and under way: how it ended is an entry of its own.
  if (status === 202) return 'Started'
  // Not ended as a change should: the entry says what is missing or left.
  if (status === 207) return 'Incomplete'
  // Changed past Sentinel: made, with no temporary policy.
  if (status === 203) return 'Not bridged'
  if (status >= 200 && status < 300) return 'Success'
  switch (status) {
    case 424: return 'Not changed'
    case 400: return 'Rejected'
    case 401: return 'Unauthorized'
    case 403: return 'Denied'
    case 404: return 'Not found'
    case 409: return 'Conflict'
    case 429: return 'Rate limited'
    case 507: return 'Not recorded'
  }
  if (status >= 500) return 'Error'
  return 'Failed'
}

/** Whether an entry ended as a change should. */
export function wentWell(status: number): boolean {
  return status >= 200 && status < 300 && status !== 207 && status !== 203
}

/** Which one was acted on. An entry from before v0.96 may have only `target`. */
export function entryName(e: AuditEntry): string {
  if (e.kind === undefined) return e.target ?? ''
  return e.name ?? ''
}

/** Where a sign-in came from was kept in `target` before entries had `ip`. */
export function entryIP(e: AuditEntry): string {
  if (e.ip) return e.ip
  return e.path === '/api/auth/login' ? e.target ?? '' : ''
}

// The fields of a change that hold a time Sentinel wrote, by the entry's kind.
// Nothing else is read as a time, however much it looks like one: a name or a
// label that someone typed is shown as it was stored.
const timeFields: Record<string, string[]> = {
  Pod: ['quarantinedAt'],
}
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/

/**
 * One side of a change as the detail shows it: a time in the console's format,
 * anything else, and a time that is not one, as it was stored.
 */
export function changeValue(kind: string | undefined, c: AuditChange, side: 'before' | 'after'): string | undefined {
  const value = c[side]
  if (!value || !kind || !timeFields[kind]?.includes(c.path) || !RFC3339.test(value)) return value
  return formatTWTime(value)
}

export interface AuditFilter {
  search: string
  users: string[]
  kinds: string[]
  verbs: string[]
  results: string[]
  namespaces: string[]
  /** As typed: "2026/12/01 09:30" or "2026/12/01", Taipei time. */
  from: string
  to: string
}

export const noFilter: AuditFilter = {
  search: '', users: [], kinds: [], verbs: [], results: [], namespaces: [], from: '', to: '',
}

/**
 * What the server is asked for: the list and the export take the same, so the
 * file holds what the page shows.
 */
export function auditParams(f: AuditFilter): URLSearchParams {
  const p = new URLSearchParams()
  if (f.search.trim()) p.set('q', f.search.trim())
  f.users.forEach(v => p.append('user', v))
  f.kinds.forEach(v => p.append('kind', v))
  f.verbs.forEach(v => p.append('verb', v))
  f.namespaces.forEach(v => p.append('namespace', v))
  // Both ticked is the same as neither.
  if (f.results.length === 1) p.set('result', f.results[0] === 'success' ? 'ok' : 'failed')
  // The page shows every time in Taipei time, so that is what a time typed into
  // the range means, wherever the browser is.
  const from = parseTWTime(f.from)
  const to = parseTWTime(f.to)
  if (!isNaN(from)) p.set('from', new Date(from).toISOString())
  // To the end of the minute that was typed, or of the day when no time was.
  if (!isNaN(to)) p.set('to', new Date(to + (f.to.includes(':') ? 60_000 : 86_400_000)).toISOString())
  return p
}

export function formatBytes(n: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++ }
  return `${n >= 100 || i === 0 ? Math.round(n) : n.toFixed(1)} ${units[i]}`
}

/** Under a tenth of the volume left: time to add space, before actions are refused. */
export function lowSpace(u: AuditUsage): boolean {
  return u.total > 0 && u.free < u.total / 10
}

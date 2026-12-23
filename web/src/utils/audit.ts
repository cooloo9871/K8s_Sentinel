import type { AuditEntry, AuditUsage } from '../api/client'

// A failed action is worth spotting: an attempt that was rejected still says
// what someone tried to do. Shown as words rather than the HTTP code.
export function statusText(status: number): string {
  if (status >= 200 && status < 300) return 'Success'
  switch (status) {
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

export interface AuditFilter {
  search: string
  users: string[]
  kinds: string[]
  verbs: string[]
  results: string[]
  namespaces: string[]
  /** As the date and time fields give them: "2026-12-01T09:30", Taipei time. */
  from: string
  to: string
}

export const noFilter: AuditFilter = {
  search: '', users: [], kinds: [], verbs: [], results: [], namespaces: [], from: '', to: '',
}

// The page shows every time in Taipei time, so that is what a time typed into
// the range means, wherever the browser is.
function taipei(local: string): number {
  return local ? new Date(`${local}:00+08:00`).getTime() : NaN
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
  const from = taipei(f.from)
  const to = taipei(f.to)
  if (!isNaN(from)) p.set('from', new Date(from).toISOString())
  // To the end of the minute that was typed.
  if (!isNaN(to)) p.set('to', new Date(to + 60_000).toISOString())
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

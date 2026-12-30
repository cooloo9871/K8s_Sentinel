import { describe, expect, it } from 'vitest'
import type { AuditEntry } from '../api/client'
import { auditParams, changeValue, entryIP, entryName, formatBytes, lowSpace, noFilter, statusText, wentWell } from './audit'

// As v0.95 recorded them.
const old: AuditEntry = {
  id: '2026-11-02T08:05:00Z-2', time: '2026-11-02T08:05:00Z', user: 'admin', action: 'Delete network policy',
  target: 'deny-egress', method: 'DELETE', path: '/api/cnp/deny-egress', status: 204,
}
const oldSignIn: AuditEntry = {
  id: '2026-11-02T08:00:00Z-1', time: '2026-11-02T08:00:00Z', user: 'admin', action: 'Sign in',
  target: '10.0.0.7', method: 'POST', path: '/api/auth/login', status: 401,
}

describe('entries from before the detail was recorded', () => {
  it('are named by their target, and a sign-in says where it came from', () => {
    expect(entryName(old)).toBe('deny-egress')
    expect(entryIP(oldSignIn)).toBe('10.0.0.7')
    expect(entryIP(old)).toBe('')
  })
})

describe('auditParams', () => {
  const f = (over: Partial<typeof noFilter>) => auditParams({ ...noFilter, ...over }).toString()
  it('asks for everything when nothing is chosen', () => {
    expect(f({})).toBe('')
    expect(f({ search: '  ' })).toBe('')
  })
  it('sends each thing chosen', () => {
    expect(f({ search: ' web ', users: ['root', 'erin'], kinds: ['Network policy'], verbs: ['Delete'], namespaces: ['shop'] }))
      .toBe('q=web&user=root&user=erin&kind=Network+policy&verb=Delete&namespace=shop')
  })
  it('sends a result only when one of the two is ticked', () => {
    expect(f({ results: ['success'] })).toBe('result=ok')
    expect(f({ results: ['failed'] })).toBe('result=failed')
    expect(f({ results: ['success', 'failed'] })).toBe('')
  })
  it('reads the time range as Taipei time, to the end of the last minute', () => {
    const p = auditParams({ ...noFilter, from: '2026/12/01 09:30', to: '2026/12/01 09:30' })
    expect(p.get('from')).toBe('2026-12-01T01:30:00.000Z')
    expect(p.get('to')).toBe('2026-12-01T01:31:00.000Z')
  })
  it('reads a day without a time as the whole day, and leaves out what is not a time yet', () => {
    const p = auditParams({ ...noFilter, from: '2026/12/01', to: '2026/12/01' })
    expect(p.get('from')).toBe('2026-11-30T16:00:00.000Z')
    expect(p.get('to')).toBe('2026-12-01T16:00:00.000Z')
    expect(auditParams({ ...noFilter, from: '2026/12', to: '2026/12/0' }).toString()).toBe('')
  })
})

describe('what is shown of the log', () => {
  it('names a result', () => {
    expect(statusText(204)).toBe('Success')
    // Asked for and not yet so: how it ended is the next entry.
    expect(statusText(202)).toBe('Started')
    expect(statusText(424)).toBe('Not changed')
    // Changed, and not as a change should end: the entry says how.
    expect(statusText(207)).toBe('Incomplete')
    expect(statusText(403)).toBe('Denied')
    expect(statusText(507)).toBe('Not recorded')
    // Changed past Sentinel: made, and with no temporary policy.
    expect(statusText(203)).toBe('Not bridged')
  })
  it('marks what did not end as a change should', () => {
    expect([200, 201, 202, 204].map(wentWell)).toEqual([true, true, true, true])
    expect([203, 207, 400, 424, 500].map(wentWell)).toEqual([false, false, false, false, false])
  })
  it('gives sizes a unit', () => {
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(1536)).toBe('1.5 KB')
    expect(formatBytes(10 * 1024 ** 3)).toBe('10.0 GB')
    expect(formatBytes(250 * 1024 ** 2)).toBe('250 MB')
  })
  it('calls space low under a tenth of the volume', () => {
    expect(lowSpace({ bytes: 0, free: 9, total: 100 })).toBe(true)
    expect(lowSpace({ bytes: 0, free: 10, total: 100 })).toBe(false)
    expect(lowSpace({ bytes: 0, free: 0, total: 0 })).toBe(false)
  })
})

describe('a time in what an entry changed', () => {
  const at = { path: 'quarantinedAt', before: '2026-12-24T02:24:44Z', after: '2026-12-24T18:00:01+08:00' }
  it('is shown as the row shows its own, in Taipei time, before and after', () => {
    expect(changeValue('Pod', at, 'before')).toBe('2026/12/24 10:24:44')
    expect(changeValue('Pod', at, 'after')).toBe('2026/12/24 18:00:01')
  })
  it('is left as stored when it is not a time', () => {
    for (const stored of ['yesterday', '2026-12-24', '1', '2026-13-45T99:00:00Z', '']) {
      expect(changeValue('Pod', { path: 'quarantinedAt', after: stored }, 'after')).toBe(stored)
    }
    expect(changeValue('Pod', { path: 'quarantinedAt', after: 'x' }, 'before')).toBeUndefined()
  })
  it('is only read in a field that holds one', () => {
    const typed = '2026-12-24T02:24:44Z'
    expect(changeValue('Pod', { path: 'quarantinedBy', after: typed }, 'after')).toBe(typed)
    expect(changeValue('Network policy', { path: 'quarantinedAt', after: typed }, 'after')).toBe(typed)
    expect(changeValue('Network policy', { path: 'metadata.annotations.sentinel.io/quarantined-at', after: typed }, 'after')).toBe(typed)
    expect(changeValue('User', { path: 'username', after: typed }, 'after')).toBe(typed)
    expect(changeValue(undefined, { path: 'quarantinedAt', after: typed }, 'after')).toBe(typed)
  })
})

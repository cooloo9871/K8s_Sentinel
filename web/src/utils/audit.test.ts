import { describe, expect, it } from 'vitest'
import type { AuditEntry } from '../api/client'
import { auditParams, entryIP, entryName, formatBytes, lowSpace, noFilter, statusText } from './audit'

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
    expect(statusText(403)).toBe('Denied')
    expect(statusText(507)).toBe('Not recorded')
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

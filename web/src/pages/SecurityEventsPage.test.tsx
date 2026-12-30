import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import type { DisplayEvent } from '../layout/SecurityEventsProvider'
import type { Unrecorded } from '../utils/unrecorded'

const server = vi.hoisted(() => ({ events: [] as unknown[], periods: [] as unknown[], reads: 0 }))

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  unrecordedApi: { list: async () => { server.reads++; return structuredClone(server.periods) } },
  quarantineApi: { list: async () => [] },
  lostEventsApi: { get: async () => ({}) },
}))
vi.mock('../layout/SecurityEventsProvider', () => ({
  useSecurityEvents: () => ({ events: server.events, connected: true, reconnect: () => {} }),
}))
vi.mock('../layout/AuthContext', () => ({ useAuth: () => ({ can: () => true, limited: false }) }))

import { SecurityEventsPage } from './SecurityEventsPage'

const event = (id: string, time: string, over: Partial<DisplayEvent> = {}): DisplayEvent => ({
  id, time, count: 1, severity: 'critical', namespace: 'shop', pod: `api-${id}`, binary: '/usr/bin/curl',
  function: 'security_bprm_check', policyName: 'api-allow', ...over,
})
const period = (node: string, from: string, to?: string): Unrecorded => ({ node, from, to })

const open = async () => {
  render(<SecurityEventsPage />)
  await act(async () => { await vi.advanceTimersByTimeAsync(0) })
}
const rows = () => [...document.querySelectorAll('tbody tr')].map(tr => tr.textContent ?? '')

beforeEach(() => {
  vi.useFakeTimers()
  server.events = [
    event('c', '2026-12-29T06:02:20Z'),
    event('b', '2026-12-29T06:02:00Z', { severity: 'warning' }),
    event('a', '2026-12-29T00:35:00Z'),
  ]
  server.periods = []
  server.reads = 0
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

describe('the security events list', () => {
  it('shows where a node was not recorded, in time order', async () => {
    server.periods = [
      period('w2', '2026-12-29T06:02:11Z', '2026-12-29T06:02:15Z'),
      period('w1', '2026-12-29T00:36:02Z', '2026-12-29T00:36:07Z'),
    ]
    await open()
    const got = rows()
    expect(got).toHaveLength(5)
    expect(got[0]).toContain('api-c')
    expect(got[1]).toBe('w2 · not recorded · 2026/12/29 14:02:11 – 14:02:15 · 4 s')
    expect(got[2]).toContain('api-b')
    expect(got[3]).toBe('w1 · not recorded · 2026/12/29 08:36:02 – 08:36:07 · 5 s')
    expect(got[4]).toContain('api-a')
  })

  it('counts the events and not those rows', async () => {
    server.periods = [period('w2', '2026-12-29T06:02:11Z', '2026-12-29T06:02:15Z')]
    await open()
    expect(screen.getByText('3 events')).toBeTruthy()
    expect(screen.getByText('1 warning')).toBeTruthy()
    expect(screen.getByText('2 critical')).toBeTruthy()
  })

  it('keeps them when the events are filtered: the hole is in every view of the list', async () => {
    server.periods = [period('w2', '2026-12-29T06:02:11Z', '2026-12-29T06:02:15Z')]
    await open()
    fireEvent.change(screen.getByPlaceholderText('Search pod name...'), { target: { value: 'api-a' } })
    expect(rows().map(r => r.includes('not recorded'))).toEqual([true, false])
    expect(screen.getByText('1 events (filtered)')).toBeTruthy()
  })

  it('shows one that has not ended, with no events at all', async () => {
    server.events = []
    server.periods = [period('w2', '2026-12-29T06:02:11Z')]
    await open()
    expect(rows()).toEqual(['w2 · not recorded · 2026/12/29 14:02:11 –'])
    expect(screen.getByText('0 events')).toBeTruthy()
  })

  it('names the nodes of a row of many when it is clicked', async () => {
    server.events = []
    server.periods = ['m1', 'w1', 'w2', 'w3'].map(n => period(n, '2026-12-29T06:02:11Z', '2026-12-29T06:02:21Z'))
    await open()
    expect(rows()).toEqual(['4 nodes · not recorded · 2026/12/29 14:02:11 – 14:02:21 · 10 s'])
    fireEvent.click(screen.getByRole('button', { name: /4 nodes/ }))
    expect(rows()).toEqual(['m1, w1, w2, w3 · not recorded · 2026/12/29 14:02:11 – 14:02:21 · 10 s'])
  })

  it('shows the periods of a node with no shown event between them as one row, which opens to each', async () => {
    server.periods = [
      period('w1', '2026-12-29T06:02:11Z', '2026-12-29T06:02:15Z'),
      period('w1', '2026-12-29T03:00:00Z', '2026-12-29T03:00:10Z'),
      period('w1', '2026-12-29T00:36:02Z', '2026-12-29T00:36:07Z'),
    ]
    await open()
    expect(rows().filter(r => r.includes('not recorded'))).toHaveLength(2)
    // A search that finds nothing: the time not recorded stays, in one row.
    fireEvent.change(screen.getByPlaceholderText('Search pod name...'), { target: { value: 'nothing' } })
    const one = 'w1 · not recorded · 2026/12/29 08:36:02 – 14:02:15 · 19 s of 5 h 26 min'
    expect(rows()).toEqual([one])
    fireEvent.click(screen.getByRole('button', { name: one }))
    expect(rows()).toEqual([
      one,
      'w1 · not recorded · 2026/12/29 14:02:11 – 14:02:15 · 4 s',
      'w1 · not recorded · 2026/12/29 11:00:00 – 11:00:10 · 10 s',
      'w1 · not recorded · 2026/12/29 08:36:02 – 08:36:07 · 5 s',
    ])
    fireEvent.click(screen.getByRole('button', { name: one }))
    expect(rows()).toEqual([one])
  })

  it('keeps a row open when a further period joins it', async () => {
    // A node in a restart loop, with no newer event: the row grows as it is read.
    server.events = []
    server.periods = [
      period('w1', '2026-12-29T06:02:11Z', '2026-12-29T06:02:15Z'),
      period('w1', '2026-12-29T03:00:00Z', '2026-12-29T03:00:10Z'),
    ]
    await open()
    fireEvent.click(screen.getByRole('button', { name: /14 s of/ }))
    expect(rows()).toHaveLength(3)
    server.periods = [period('w1', '2026-12-29T06:03:00Z', '2026-12-29T06:03:06Z'), ...server.periods as Unrecorded[]]
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000) })
    expect(rows()).toEqual([
      'w1 · not recorded · 2026/12/29 11:00:00 – 14:03:06 · 20 s of 3 h 3 min',
      'w1 · not recorded · 2026/12/29 14:03:00 – 14:03:06 · 6 s',
      'w1 · not recorded · 2026/12/29 14:02:11 – 14:02:15 · 4 s',
      'w1 · not recorded · 2026/12/29 11:00:00 – 11:00:10 · 10 s',
    ])
  })

  it('keeps it open when its two oldest periods become one at the limit', async () => {
    server.events = []
    server.periods = [
      period('w1', '2026-12-29T06:02:11Z', '2026-12-29T06:02:15Z'),
      period('w1', '2026-12-29T03:00:00Z', '2026-12-29T03:00:10Z'),
      period('w1', '2026-12-29T01:00:00Z', '2026-12-29T01:00:10Z'),
    ]
    await open()
    fireEvent.click(screen.getByRole('button', { name: /24 s of/ }))
    expect(rows()).toHaveLength(4)
    server.periods = [
      period('w1', '2026-12-29T06:02:11Z', '2026-12-29T06:02:15Z'),
      { node: 'w1', from: '2026-12-29T01:00:00Z', to: '2026-12-29T03:00:10Z', seconds: 20 },
    ]
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000) })
    expect(rows()).toEqual([
      'w1 · not recorded · 2026/12/29 09:00:00 – 14:02:15 · 24 s of 5 h 2 min',
      'w1 · not recorded · 2026/12/29 14:02:11 – 14:02:15 · 4 s',
      'w1 · not recorded · 2026/12/29 09:00:00 – 11:00:10 · 20 s of 2 h 0 min',
    ])
  })

  it('reads them again by itself', async () => {
    await open()
    expect(rows()).toHaveLength(3)
    server.periods = [period('w2', '2026-12-29T06:02:11Z')]
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000) })
    expect(rows()[0]).toBe('w2 · not recorded · 2026/12/29 14:02:11 –')
  })
})

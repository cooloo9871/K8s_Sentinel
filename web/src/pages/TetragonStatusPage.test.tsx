import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, render, screen } from '@testing-library/react'

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  vulnApi: { overview: async () => ({ status: 'not-installed', workloads: [] }) },
}))

import { TetragonStatusPage } from './TetragonStatusPage'

const agent = (nodeName: string, over: object = {}) => ({
  podName: `tetragon-${nodeName}`, nodeName, phase: 'Running', ready: true, restartCount: 0,
  startedAt: '2026-12-29T00:36:05Z', ingestObserved: true, ingestConnected: true, ingestFailures: 0,
  ingestLastEventAt: '2026-12-29T06:02:14Z', ...over,
})

let agents: object[] = []
const card = (node: string) => screen.getByText(node).closest('[data-slot="card"]') as HTMLElement
const row = (node: string, label: string) =>
  [...card(node).querySelectorAll('.flex.justify-between')].find(r => r.firstChild?.textContent === label)?.lastChild?.textContent

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => ({
    ok: true,
    text: async () => '',
    json: async () => (url.includes('/api/tetragon/agents') ? { agents } : { sources: [] }),
  })))
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('an agent on Event Sources', () => {
  it('reads Reconnecting while there is no stream to it, with since when', async () => {
    agents = [
      agent('m1'),
      agent('w1', { unrecorded: { node: 'w1', from: '2026-12-29T00:36:02Z', to: '2026-12-29T00:36:07Z' } }),
      agent('w2', { ingestConnected: false, restartCount: 1, unrecorded: { node: 'w2', from: '2026-12-29T06:02:11Z' } }),
    ]
    await act(async () => { render(<TetragonStatusPage />) })

    expect(card('w2').querySelector('[data-slot="badge"]')?.textContent).toBe('Reconnecting')
    expect(row('w2', 'Ingestion')).toBe('Reconnecting')
    expect(row('w2', 'Not recorded')).toBe('2026/12/29 14:02:11 –')
    expect(screen.queryByText('Stream Down')).toBeNull()

    expect(card('w1').querySelector('[data-slot="badge"]')?.textContent).toBe('Healthy')
    expect(row('w1', 'Not recorded')).toBe('2026/12/29 08:36:02 – 08:36:07')
    expect(row('m1', 'Not recorded')).toBeUndefined()

    // Counted as it was: an agent that is not being read is not healthy.
    expect(screen.getByText('Unhealthy').previousSibling?.textContent).toBe('1')
  })
})

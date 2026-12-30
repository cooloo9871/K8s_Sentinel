import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import type { DisplayEvent } from '../layout/SecurityEventsProvider'
import type { RolloutBlocked, RolloutDetail } from '../api/types'

const server = vi.hoisted(() => ({ events: [] as unknown[], standing: [] as unknown[], reads: 0 }))
const auth = vi.hoisted(() => ({ manage: true, namespaces: [] as string[] }))

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  unrecordedApi: { list: async () => [] },
  quarantineApi: { list: async () => [] },
  lostEventsApi: { get: async () => ({}) },
  protectionApi: { list: async () => [] },
  rolloutApi: { list: async () => { server.reads++; return structuredClone(server.standing) } },
}))
vi.mock('../layout/SecurityEventsProvider', () => ({
  useSecurityEvents: () => ({ events: server.events, connected: true, reconnect: () => {} }),
}))
vi.mock('../layout/AuthContext', () => ({
  useAuth: () => ({
    can: (area: string, level: string) => area !== 'tracing' || level === 'view' || auth.manage,
    limited: auth.namespaces.length > 0,
    user: { namespaces: auth.namespaces },
  }),
}))
vi.mock('../layout/AppToaster', () => ({ useToast: () => ({ success: vi.fn(), error: vi.fn() }) }))

import { SecurityEventsPage } from './SecurityEventsPage'

const detailOf = (over: Partial<RolloutDetail> = {}): RolloutDetail => ({
  kind: 'Deployment', name: 'web', policyNamespace: 'shop', mode: 'Protect', version: '6d5f7c8b9',
  oldImage: 'registry.example/shop/web:2.4.0', newImage: 'registry.example/shop/web:2.5.0',
  stopped: [{ name: '/bin/date', count: 1 }], restarting: 1, serving: 3, since: '2026-12-29T06:02:41Z', ...over,
})
const blocked = (over: Partial<DisplayEvent> = {}): DisplayEvent => ({
  id: 'rollout-web', time: '2026-12-29T06:02:41Z', count: 1, severity: 'critical', namespace: 'shop', pod: 'Deployment/web',
  function: 'rollout-blocked', policyName: 'web-allow', rollout: detailOf(), ...over,
})
const standing = (over: Partial<RolloutBlocked> = {}): RolloutBlocked => ({
  policy: 'web-allow', namespace: 'shop',
  ...detailOf({ stopped: [{ name: '/bin/date', count: 14 }, { name: '/bin/ash', count: 6 }], restarting: 2 }), ...over,
})

function Where() {
  const l = useLocation()
  return <p data-testid="where">{l.pathname + l.search}</p>
}
const open = async () => {
  render(
    <MemoryRouter initialEntries={['/events/security']}>
      <Routes>
        <Route path="/events/security" element={<SecurityEventsPage />} />
        <Route path="*" element={<Where />} />
      </Routes>
    </MemoryRouter>,
  )
  await act(async () => { await vi.advanceTimersByTimeAsync(0) })
}
const pass = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
const cells = (n = 0) => [...document.querySelectorAll('tbody tr')[n].children].map(td => td.textContent ?? '')
const detail = async () => {
  fireEvent.click(document.querySelectorAll('tbody tr')[0])
  await pass(0)
  return [...document.querySelectorAll('tbody tr')[1].querySelectorAll('.text-xs > div')].map(d => d.textContent)
}
const buttons = () => [...document.querySelectorAll('tbody tr')[1].querySelectorAll('button')].map(b => b.textContent)

beforeEach(() => {
  vi.useFakeTimers()
  vi.setSystemTime(new Date('2026-12-29T06:03:21Z'))
  server.events = [blocked()]
  server.standing = [standing()]
  server.reads = 0
  auth.manage = true
  auth.namespaces = []
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

describe('a Rollout blocked event', () => {
  it('is a row with the workload and how many new pods do not stay up now', async () => {
    await open()
    const row = cells()
    expect(row[1]).toBe('Critical')
    expect(row[2]).toBe('Rollout blockedweb')
    expect(row[3]).toBe('shop')
    expect(row[4]).toBe('2 pods')
    expect(row[5]).toBe('web-allow')
  })

  it('opens to the workload, the images, the policy, what was stopped and the pods, as they are now', async () => {
    await open()
    expect(await detail()).toEqual([
      'Workload:Deployment web',
      'Image:registry.example/shop/web:2.4.0 → 2.5.0',
      'Policy:web-allow (Protect)',
      'Killed in new pods:/bin/date ×14, /bin/ash ×6',
      'New pods:2 restarting',
      'Old pods:3 running',
      'Since:2026/12/29 14:02:41',
    ])
  })

  it('says what the event said once the rollout is blocked no more', async () => {
    server.standing = []
    await open()
    expect(cells()[4]).toBe('1 pod')
    const lines = await detail()
    expect(lines).toContain('Killed in new pods:/bin/date ×1')
    expect(lines).toContain('New pods:1 restarting')
  })

  it('goes by the version: another version of the workload that is blocked now is not this event', async () => {
    server.standing = [standing({ version: '7c9d' })]
    await open()
    expect(cells()[4]).toBe('1 pod')
  })

  it('shows both images whole when they are not of one repository, and the new one alone when the old is not known', async () => {
    server.standing = []
    server.events = [blocked({ rollout: detailOf({ oldImage: 'registry.example/shop/web-old:1' }) })]
    await open()
    expect(await detail()).toContain('Image:registry.example/shop/web-old:1 → registry.example/shop/web:2.5.0')
    cleanup()
    server.events = [blocked({ rollout: detailOf({ oldImage: undefined }) })]
    await open()
    expect(await detail()).toContain('Image:registry.example/shop/web:2.5.0')
  })

  it('offers to edit the policy, and nothing that changes it by itself', async () => {
    await open()
    await detail()
    expect(buttons()).toEqual(['Edit policy'])
    fireEvent.click(screen.getByRole('button', { name: 'Edit policy' }))
    expect(screen.getByTestId('where').textContent).toBe('/policies/tracing/web-allow/edit?namespace=shop')
  })

  it('does not offer a policy of the whole cluster to an account limited to namespaces', async () => {
    auth.namespaces = ['shop']
    server.events = [blocked({ policyName: 'no-shells', rollout: detailOf({ policyNamespace: undefined }) })]
    server.standing = []
    await open()
    await detail()
    expect(buttons()).toEqual([])
  })

  it('reads what stands only while the list has such an event', async () => {
    server.events = []
    await open()
    await pass(30_000)
    expect(server.reads).toBe(0)
  })

  it('is a plain row when what it said of the rollout is gone', async () => {
    server.events = [blocked({ rollout: undefined })]
    server.standing = []
    await open()
    expect(cells()[2]).toBe('Rollout blockedweb')
    expect(cells()[4]).toBe('—')
    expect(await detail()).toEqual(['Workload:Deployment web', 'Policy:web-allow', 'Time:2026/12/29 14:02:41'])
  })
})

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import type { DisplayEvent } from '../layout/SecurityEventsProvider'
import type { ProtectionLost } from '../api/types'

const server = vi.hoisted(() => ({
  events: [] as unknown[], standing: [] as unknown[], reads: 0, dismissed: [] as unknown[], refuse: '',
}))
const auth = vi.hoisted(() => ({ manage: true, namespaces: [] as string[] }))
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  unrecordedApi: { list: async () => [] },
  quarantineApi: { list: async () => [] },
  lostEventsApi: { get: async () => ({}) },
  protectionApi: {
    list: async () => { server.reads++; return structuredClone(server.standing) },
    dismiss: async (l: unknown) => {
      if (server.refuse) throw new Error(server.refuse)
      server.dismissed.push(l)
      const d = l as ProtectionLost
      server.standing = (server.standing as ProtectionLost[]).filter(x => !(x.policy === d.policy && x.namespace === d.namespace && x.kind === d.kind && x.name === d.name))
    },
  },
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
vi.mock('../layout/AppToaster', () => ({ useToast: () => toast }))

import { SecurityEventsPage } from './SecurityEventsPage'

const since = '2026-12-29T06:02:41Z'
const lost = (over: Partial<DisplayEvent> = {}): DisplayEvent => ({
  id: 'lost-web', time: '2026-12-29T06:03:11Z', count: 1, severity: 'critical', namespace: 'shop', pod: 'Deployment/web',
  function: 'protection-lost', policyName: 'web-allow',
  lost: {
    kind: 'Deployment', name: 'web', policyNamespace: 'shop', mode: 'Protect', notSelected: 1, of: 3,
    selector: 'tier=web', podLabels: 'app=web, tier=frontend', since,
  },
  ...over,
})
const standing = (over: Partial<ProtectionLost> = {}): ProtectionLost => ({
  policy: 'web-allow', policyNamespace: 'shop', kind: 'Deployment', name: 'web', namespace: 'shop', notSelected: 3, of: 3, since, ...over,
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

beforeEach(() => {
  vi.useFakeTimers()
  vi.setSystemTime(new Date('2026-12-29T06:04:00Z'))
  server.events = [lost()]
  server.standing = [standing()]
  server.reads = 0
  server.dismissed = []
  server.refuse = ''
  auth.manage = true
  auth.namespaces = []
  toast.success.mockClear()
  toast.error.mockClear()
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

describe('a Protection lost event', () => {
  it('is a row with the workload and how many of its pods are not selected now', async () => {
    await open()
    const row = cells()
    expect(row[1]).toBe('Critical')
    expect(row[2]).toBe('Protection lostweb')
    expect(row[3]).toBe('shop')
    // Counted on since the event: all three by now.
    expect(row[4]).toBe('3 pods')
    expect(row[5]).toBe('web-allow')
  })

  it('says how many of how many when the policy still selects some', async () => {
    server.standing = [standing({ notSelected: 1 })]
    await open()
    expect(cells()[4]).toBe('1 of 3 pods')
  })

  it('shows the workload, the policy with its mode, the selector and what the pods carry', async () => {
    expect.assertions(2)
    await open()
    expect(await detail()).toEqual([
      'Workload:Deployment web',
      'Policy:web-allow (Protect)',
      'Not selected:3 of 3 pods',
      'Selector:tier=web',
      'Pod labels:app=web, tier=frontend',
      'Since:2026/12/29 14:02:41',
    ])
    // Not a pod: nothing to quarantine.
    expect(screen.queryByText(/Quarantine/)).toBeNull()
  })

  it('lists the containers of the pods when the policy names containers', async () => {
    server.events = [lost({ lost: { ...lost().lost!, selector: 'tier=web; containers: app', containers: ['web', 'proxy'] } })]
    await open()
    expect(await detail()).toContain('Pod containers:web, proxy')
  })

  it('says the policy was deleted, and offers nothing to edit', async () => {
    server.events = [lost({ lost: { ...lost().lost!, policyGone: true, selector: undefined } })]
    server.standing = []
    await open()
    expect(await detail()).toContain('Policy:web-allow (deleted)')
    expect(screen.queryByText('Edit policy')).toBeNull()
    expect(screen.queryByText('Dismiss')).toBeNull()
  })

  it('opens the policy from Edit policy', async () => {
    await open()
    await detail()
    fireEvent.click(screen.getByText('Edit policy'))
    expect(screen.getByTestId('where').textContent).toBe('/policies/tracing/web-allow/edit?namespace=shop')
  })

  it('is dismissed with Dismiss, which is then gone', async () => {
    await open()
    await detail()
    fireEvent.click(screen.getByText('Dismiss'))
    await pass(0)
    expect(server.dismissed).toMatchObject([{ policy: 'web-allow', policyNamespace: 'shop', kind: 'Deployment', name: 'web', namespace: 'shop' }])
    expect(screen.queryByText('Dismiss')).toBeNull()
    expect(toast.success).toHaveBeenCalledWith('Warning dismissed')
    // The row stays, with what the event said.
    expect(cells()[4]).toBe('1 of 3 pods')
  })

  it('says why when Dismiss is refused', async () => {
    server.refuse = 'this warning has ended'
    await open()
    await detail()
    fireEvent.click(screen.getByText('Dismiss'))
    await pass(0)
    expect(toast.error).toHaveBeenCalledWith('this warning has ended')
  })

  it('offers Dismiss only for what still stands: not once it has ended, and not for an earlier loss of the same workload', async () => {
    server.events = [lost({ id: 'now' }), lost({ id: 'before', time: '2026-12-28T00:00:00Z', lost: { ...lost().lost!, since: '2026-12-27T23:59:30Z' } })]
    await open()
    fireEvent.click(document.querySelectorAll('tbody tr')[1])
    await pass(0)
    expect(screen.queryByText('Dismiss')).toBeNull()
    expect(cells(1)[4]).toBe('1 of 3 pods')
    fireEvent.click(document.querySelectorAll('tbody tr')[0])
    await pass(0)
    expect(screen.getAllByText('Dismiss')).toHaveLength(1)

    server.standing = []
    await pass(10_000)
    expect(screen.queryByText('Dismiss')).toBeNull()
  })

  it('does not offer Dismiss to an account that may not manage Tracing Policies, or without the workload\'s namespace', async () => {
    auth.manage = false
    await open()
    await detail()
    expect(screen.queryByText('Dismiss')).toBeNull()
    expect(screen.getByText('Edit policy')).toBeTruthy()
    cleanup()

    auth.manage = true
    auth.namespaces = ['data']
    await open()
    await detail()
    expect(screen.queryByText('Dismiss')).toBeNull()
  })

  it('does not offer a policy of the whole cluster to an account limited to namespaces, which may dismiss', async () => {
    auth.namespaces = ['shop']
    server.events = [lost({ policyName: 'every-web', lost: { ...lost().lost!, policyNamespace: undefined } })]
    server.standing = [standing({ policy: 'every-web', policyNamespace: undefined })]
    await open()
    await detail()
    expect(screen.queryByText('Edit policy')).toBeNull()
    expect(screen.getByText('Dismiss')).toBeTruthy()
  })

  it('is a plain row when the event was stored without its detail', async () => {
    server.events = [lost({ lost: undefined })]
    server.standing = []
    await open()
    expect(cells()[2]).toBe('Protection lostweb')
    expect(cells()[4]).toBe('—')
    expect(await detail()).toEqual(['Workload:Deployment web', 'Policy:web-allow', 'Time:2026/12/29 14:03:11'])
  })

  it('is found with the Rule filter', async () => {
    server.events = [lost(), { ...lost({ id: 'other', pod: 'api-1', function: 'security_bprm_check', binary: '/usr/bin/curl', lost: undefined }) }]
    await open()
    expect(document.querySelectorAll('tbody tr')).toHaveLength(2)
    fireEvent.click(screen.getByText('Filter'))
    await pass(0)
    fireEvent.click(screen.getByLabelText('Protection lost'))
    await pass(0)
    expect(document.querySelectorAll('tbody tr')).toHaveLength(1)
    expect(cells()[2]).toBe('Protection lostweb')
  })

  it('does not ask what stands while the list has no such event', async () => {
    server.events = [lost({ function: 'security_bprm_check', pod: 'api-1', lost: undefined })]
    await open()
    await pass(60_000)
    expect(server.reads).toBe(0)
  })

  // A policy that lost several workloads of a namespace at once says so in one event.
  describe('of several workloads', () => {
    const several = () => lost({
      id: 'lost-many', namespace: 'shop', pod: '3 workloads', policyName: 'every-web',
      lost: {
        policyNamespace: '', mode: 'Protect', notSelected: 5, of: 6, selector: 'tier=web', since, count: 3,
        workloads: [
          { kind: 'StatefulSet', name: 'db', namespace: 'shop', notSelected: 2, of: 2, since },
          { kind: 'Deployment', name: 'api', namespace: 'shop', notSelected: 1, of: 2, since },
          { kind: 'Deployment', name: 'web', namespace: 'shop', notSelected: 2, of: 2, since },
        ],
      },
    })
    const all = () => [
      standing({ policy: 'every-web', policyNamespace: '', kind: 'StatefulSet', name: 'db', notSelected: 2, of: 2 }),
      standing({ policy: 'every-web', policyNamespace: '', name: 'api', notSelected: 2, of: 2 }),
      standing({ policy: 'every-web', policyNamespace: '', name: 'web', notSelected: 2, of: 2 }),
    ]

    it('is one row that counts them, and names each with its pods as they are now', async () => {
      server.events = [several()]
      server.standing = all()
      await open()
      const row = cells()
      // The count stands where there is room for it, whole.
      expect(row[2]).toBe('Protection lost')
      expect(row[3]).toBe('shop')
      expect(row[4]).toBe('3 workloads, 6 pods')
      expect(row[5]).toBe('every-web')
      expect(await detail()).toEqual([
        'Workloads:StatefulSet shop/db, 2 pods\nDeployment shop/api, 2 pods\nDeployment shop/web, 2 pods',
        'Policy:every-web (Protect)',
        'Selector:tier=web',
        'Since:2026/12/29 14:02:41',
      ])
    })

    it('says how many more there are than it names, and marks none as standing once they ended', async () => {
      const e = several()
      e.lost!.count = 150
      server.events = [e]
      server.standing = []
      await open()
      expect(cells()[4]).toBe('150 workloads, 5 of 6 pods')
      expect((await detail())[0]).toBe('Workloads:StatefulSet shop/db, 2 pods\nDeployment shop/api, 1 of 2 pods\nDeployment shop/web, 2 pods\nand 147 more')
      expect(screen.queryByRole('button', { name: 'Dismiss' })).toBeNull()
    })

    it('dismisses with Dismiss those of them that stand and are the account\'s', async () => {
      server.events = [several()]
      server.standing = all()
      auth.namespaces = ['shop']
      await open()
      await detail()
      fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }))
      await pass(0)
      expect((server.dismissed as ProtectionLost[]).map(d => `${d.policy} ${d.kind} ${d.namespace}/${d.name}`)).toEqual([
        'every-web StatefulSet shop/db', 'every-web Deployment shop/api', 'every-web Deployment shop/web',
      ])
      expect(toast.success).toHaveBeenCalledWith('Warning dismissed')
    })
  })
})

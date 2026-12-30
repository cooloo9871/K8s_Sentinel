import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import type { PolicyRecord } from '../api/types'

// The server: the list, and the numbers an open list asks for by itself.
const server = vi.hoisted(() => ({ list: [] as unknown[], counts: [] as unknown, listReads: 0 }))
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  policyApi: {
    list: async () => { server.listReads++; return structuredClone(server.list) },
    pods: async () => {
      if (server.counts instanceof Error) throw server.counts
      return { age: 0, counts: structuredClone(server.counts) }
    },
  },
}))
vi.mock('../layout/AuthContext', () => ({ useAuth: () => ({ can: () => true, limited: false }) }))
vi.mock('../layout/AppToaster', () => ({ useToast: () => toast }))

import { PolicyListPage } from './PolicyListPage'

const policy = (over: Partial<PolicyRecord> = {}): PolicyRecord => ({
  name: 'web-allow', namespace: 'shop', scope: 'namespaced', mode: 'Protect',
  createdBy: 'admin', createdAt: '2026-12-29T00:00:00Z', rawYaml: '', ...over,
})
const web = { kind: 'Deployment', name: 'web', namespace: 'shop', notSelected: 3, of: 3 }

const open = async () => {
  render(<MemoryRouter><PolicyListPage /></MemoryRouter>)
  await act(async () => { await vi.advanceTimersByTimeAsync(0) })
}
const pass = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
const row = (name: string) => screen.getByText(name).closest('tr')!
const mark = (name: string) => [...row(name).children[0].querySelectorAll('[data-slot="badge"]')].find(b => b.textContent?.startsWith('No longer selects'))
const number = (name: string) => row(name).children[4] as HTMLElement

beforeEach(() => {
  vi.useFakeTimers()
  server.list = []
  server.counts = []
  server.listReads = 0
  toast.error.mockClear()
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

describe('a policy that no longer selects a workload it selected', () => {
  it('says so under its name, in red for a policy that protects, and its number is red', async () => {
    server.list = [policy({ pods: 0, lost: [web] }), policy({ name: 'api-allow', pods: 4 })]
    await open()
    expect(mark('web-allow')!.textContent).toBe('No longer selects web')
    expect(mark('web-allow')!.className).toContain('text-destructive')
    expect(number('web-allow').className).toContain('text-destructive')
    expect(number('web-allow').className).not.toContain('text-muted-foreground')
    expect(mark('api-allow')).toBeUndefined()
    expect(number('api-allow').className).not.toContain('text-destructive')
  })

  it('says so in orange for a policy that only monitors', async () => {
    server.list = [policy({ name: 'db-files', namespace: 'data', mode: 'Monitoring', pods: 2, lost: [{ ...web, name: 'db-replica', namespace: 'data', notSelected: 1 }] })]
    await open()
    expect(mark('db-files')!.textContent).toBe('No longer selects db-replica')
    expect(mark('db-files')!.className).toContain('text-amber-700')
    expect(mark('db-files')!.className).not.toContain('text-destructive')
    expect(number('db-files').className).toContain('text-destructive')
  })

  it('names the namespace for a policy of the whole cluster, and counts workloads when there are several', async () => {
    server.list = [
      policy({ name: 'every-web', namespace: undefined, scope: 'cluster', pods: 9, lost: [web] }),
      policy({ name: 'many', pods: 1, lost: [web, { ...web, name: 'api' }, { ...web, name: 'cart' }] }),
    ]
    await open()
    expect(mark('every-web')!.textContent).toBe('No longer selects shop/web')
    expect(mark('many')!.textContent).toBe('No longer selects 3 workloads')
    expect(mark('many')!.getAttribute('title')).toBe('web, api, cart')
  })

  it('is marked, and no longer marked, by the numbers the open list reads, without reading the list', async () => {
    server.list = [policy({ pods: 3 })]
    server.counts = [policy({ pods: 3 })]
    await open()
    expect(mark('web-allow')).toBeUndefined()

    server.counts = [policy({ pods: 2, lost: [{ ...web, notSelected: 1 }] })]
    await pass(15_000)
    expect(mark('web-allow')!.textContent).toBe('No longer selects web')
    expect(number('web-allow').textContent).toBe('2')

    server.counts = [policy({ pods: 3 })]
    await pass(15_000)
    expect(mark('web-allow')).toBeUndefined()
    expect(number('web-allow').className).not.toContain('text-destructive')
    expect(server.listReads).toBe(1)
  })
})

describe('an open list while the server cannot read the pods', () => {
  const refused = (status: number, message: string) => Object.assign(new Error(message), { response: { status } })

  it('empties the numbers, as a list opened now has none', async () => {
    server.list = [policy({ pods: 3 }), policy({ name: 'api-allow', pods: 4, lost: [web] })]
    server.counts = refused(503, 'failed to count pods')
    await open()
    expect(number('web-allow').textContent).toBe('3')
    await pass(15_000)
    expect(number('web-allow').textContent).toBe('')
    expect(number('api-allow').textContent).toBe('')
    // What was lost is not known to be over.
    expect(mark('api-allow')!.textContent).toBe('No longer selects web')
    expect(toast.error).not.toHaveBeenCalled()

    // Read again: the numbers are back.
    server.counts = [policy({ pods: 5 })]
    await pass(15_000)
    expect(number('web-allow').textContent).toBe('5')
  })

  it('keeps the numbers when the read fails in any other way', async () => {
    server.list = [policy({ pods: 3 })]
    for (const failure of [refused(503, 'Service Unavailable'), refused(500, 'failed to count pods'), new Error('Network Error')]) {
      server.counts = failure
      await open()
      await pass(15_000)
      expect(number('web-allow').textContent).toBe('3')
      cleanup()
    }
  })
})

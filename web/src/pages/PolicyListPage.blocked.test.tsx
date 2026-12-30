import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import type { PolicyRecord } from '../api/types'

const server = vi.hoisted(() => ({ list: [] as unknown[], counts: [] as unknown[] }))

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  policyApi: {
    list: async () => structuredClone(server.list),
    pods: async () => ({ age: 0, counts: structuredClone(server.counts) }),
  },
}))
vi.mock('../layout/AuthContext', () => ({ useAuth: () => ({ can: () => true, limited: false }) }))
vi.mock('../layout/AppToaster', () => ({ useToast: () => ({ success: vi.fn(), error: vi.fn() }) }))

import { PolicyListPage } from './PolicyListPage'

const policy = (over: Partial<PolicyRecord> = {}): PolicyRecord => ({
  name: 'web-allow', namespace: 'shop', scope: 'namespaced', mode: 'Protect',
  createdBy: 'admin', createdAt: '2026-12-29T00:00:00Z', rawYaml: '', ...over,
})
const web = { kind: 'Deployment', name: 'web', namespace: 'shop' }

const open = async () => {
  render(<MemoryRouter><PolicyListPage /></MemoryRouter>)
  await act(async () => { await vi.advanceTimersByTimeAsync(0) })
}
const pass = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
const row = (name: string) => screen.getByText(name).closest('tr')!
const mark = (name: string) => [...row(name).children[0].querySelectorAll('[data-slot="badge"]')].find(b => b.textContent?.startsWith('Blocks rollout'))

beforeEach(() => {
  vi.useFakeTimers()
  server.list = []
  server.counts = []
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

describe('a policy that keeps a new version of a workload from starting', () => {
  it('says so under its name, in red', async () => {
    server.list = [policy({ pods: 5, blocks: [web] }), policy({ name: 'api-allow', pods: 4 })]
    await open()
    expect(mark('web-allow')!.textContent).toBe('Blocks rollout of web')
    expect(mark('web-allow')!.className).toContain('text-destructive')
    expect(mark('api-allow')).toBeUndefined()
  })

  it('says the same of an image lock, and no longer tells anyone to set it to Monitoring', async () => {
    server.list = [policy({ name: 'image-lock-checkout', imageLock: 'Deployment/checkout', pods: 4, blocks: [{ ...web, name: 'checkout' }] })]
    await open()
    expect(mark('image-lock-checkout')!.textContent).toBe('Blocks rollout of checkout')
    expect(document.body.textContent).not.toContain('New image blocked')
    expect(document.body.textContent).not.toContain('set to Monitoring')
  })

  it('names the namespace for a policy of the whole cluster, and counts workloads when there are several', async () => {
    server.list = [
      policy({ name: 'no-shells', namespace: undefined, scope: 'cluster', pods: 9, blocks: [web] }),
      policy({ name: 'many', pods: 1, blocks: [web, { ...web, name: 'api' }] }),
    ]
    await open()
    expect(mark('no-shells')!.textContent).toBe('Blocks rollout of shop/web')
    expect(mark('many')!.textContent).toBe('Blocks rollout of 2 workloads')
    expect(mark('many')!.getAttribute('title')).toBe('web, api')
  })

  it('says nothing of a policy that only monitors', async () => {
    server.list = [policy({ mode: 'Monitoring', pods: 5, blocks: [web] })]
    await open()
    expect(mark('web-allow')).toBeUndefined()
  })

  it('is marked, and no longer marked, by what the open list reads by itself', async () => {
    server.list = [policy({ pods: 5 })]
    server.counts = [policy({ pods: 5 })]
    await open()
    expect(mark('web-allow')).toBeUndefined()

    server.counts = [policy({ pods: 5, blocks: [web] })]
    await pass(15_000)
    expect(mark('web-allow')!.textContent).toBe('Blocks rollout of web')

    server.counts = [policy({ pods: 5 })]
    await pass(15_000)
    expect(mark('web-allow')).toBeUndefined()
  })
})

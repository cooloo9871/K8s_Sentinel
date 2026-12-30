import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'

const server = vi.hoisted(() => ({ blocked: [] as unknown, imageLock: '' }))
const auth = vi.hoisted(() => ({ manage: true }))

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  namespaceApi: { list: async () => ['shop'] },
  policyApi: {
    get: async () => ({
      name: 'web-allow', namespace: 'shop', scope: 'namespaced', mode: 'Protect', imageLock: server.imageLock || undefined,
      createdBy: 'k8s-apply', createdAt: '', rawYaml: 'kind: TracingPolicyNamespaced\n',
    }),
  },
  rolloutApi: {
    list: async () => {
      if (server.blocked instanceof Error) throw server.blocked
      return structuredClone(server.blocked)
    },
  },
}))
vi.mock('../layout/AuthContext', () => ({ useAuth: () => ({ user: { username: 'alice' }, can: () => auth.manage }) }))
vi.mock('../layout/AppToaster', () => ({ useToast: () => ({ success: vi.fn(), error: vi.fn() }) }))
vi.mock('../components/YamlEditor', () => ({
  YamlEditor: ({ initialValue }: { initialValue: string }) => <textarea aria-label="manifest" defaultValue={initialValue} />,
}))

import { PolicyEditPage } from './PolicyEditPage'

const open = async (path = '/policies/tracing/web-allow/edit?namespace=shop') => {
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/policies/tracing/:name/edit" element={<PolicyEditPage />} />
        <Route path="/policies/tracing/new" element={<PolicyEditPage />} />
        <Route path="/policies/tracing" element={<p>the list</p>} />
      </Routes>
    </MemoryRouter>,
  )
  await act(async () => {})
}
const web = {
  policy: 'web-allow', policyNamespace: 'shop', namespace: 'shop', kind: 'Deployment', name: 'web', mode: 'Protect', version: 'v2',
  stopped: [{ name: '/bin/date', count: 14 }, { name: '/bin/ash', count: 6 }], restarting: 2, serving: 3, since: '2026-12-29T06:02:41Z',
}
const stopped = () => screen.queryByTestId('rollouts-blocked')?.textContent

beforeEach(() => {
  server.blocked = []
  server.imageLock = ''
  auth.manage = true
})
afterEach(cleanup)

describe('a policy that blocks a rollout, opened', () => {
  it('shows what it stopped above the policy', async () => {
    server.blocked = [web]
    await open()
    expect(stopped()).toBe('Blocks rollout of webKilled in new pods:/bin/date ×14, /bin/ash ×6')
    const line = screen.getByTestId('rollouts-blocked')
    expect(line.compareDocumentPosition(screen.getByLabelText('manifest')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it('shows only what this policy stopped: not another policy of the name, nor another policy', async () => {
    server.blocked = [{ ...web, policyNamespace: 'data' }, { ...web, policy: 'api-allow' }, { ...web, policyNamespace: undefined }]
    await open()
    expect(stopped()).toBeUndefined()
  })

  it('shows it on a policy that is only read, as an image lock is', async () => {
    server.blocked = [{ ...web, name: 'checkout' }]
    server.imageLock = 'Deployment/checkout'
    await open()
    expect(screen.getByText('View Policy')).toBeTruthy()
    expect(stopped()).toBe('Blocks rollout of checkoutKilled in new pods:/bin/date ×14, /bin/ash ×6')
  })

  it('offers nothing that adds a stopped program to the policy', async () => {
    server.blocked = [web]
    await open()
    expect(screen.getByTestId('rollouts-blocked').querySelectorAll('button, a').length).toBe(0)
  })

  it('shows the policy as ever when nothing is blocked, or that cannot be read', async () => {
    await open()
    expect(stopped()).toBeUndefined()
    cleanup()
    server.blocked = new Error('no')
    await open()
    expect(stopped()).toBeUndefined()
    expect(screen.getByLabelText('manifest')).toBeTruthy()
  })

  it('asks nothing for a policy that is new', async () => {
    server.blocked = new Error('must not be asked')
    await open('/policies/tracing/new')
    expect(stopped()).toBeUndefined()
  })
})

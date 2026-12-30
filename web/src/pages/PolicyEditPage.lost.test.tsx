import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'

const server = vi.hoisted(() => ({
  stops: [] as unknown, asked: [] as unknown[], saved: [] as unknown[], created: [] as unknown[],
}))
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))

const manifest = `apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: web-allow
  namespace: shop
spec:
  podSelector:
    matchLabels:
      tier: web
`

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  namespaceApi: { list: async () => ['shop'] },
  policyApi: {
    get: async () => ({
      name: 'web-allow', namespace: 'shop', scope: 'namespaced', mode: 'Protect',
      createdBy: 'k8s-apply', createdAt: '', rawYaml: manifest,
    }),
    update: async (name: string, payload: unknown, namespace?: string) => { server.saved.push({ name, namespace, payload }) },
    create: async (payload: unknown) => { server.created.push(payload) },
  },
  protectionApi: {
    check: async (name: string, namespace: string | undefined, payload: unknown) => {
      server.asked.push({ name, namespace, payload })
      if (server.stops instanceof Error) throw server.stops
      return structuredClone(server.stops)
    },
  },
}))
vi.mock('../layout/AuthContext', () => ({ useAuth: () => ({ user: { username: 'alice' }, can: () => true }) }))
vi.mock('../layout/AppToaster', () => ({ useToast: () => toast }))
vi.mock('../components/YamlEditor', () => ({
  YamlEditor: ({ initialValue, onValueChange }: { initialValue: string; onValueChange?: (v: string, valid: boolean) => void }) => (
    <textarea aria-label="manifest" defaultValue={initialValue} onChange={e => onValueChange?.(e.target.value, true)} />
  ),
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
const other = manifest.replace('tier: web', 'tier: frontend')
const apply = async () => {
  fireEvent.change(screen.getByLabelText('manifest'), { target: { value: other } })
  await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Apply' })) })
}
const web = { kind: 'Deployment', name: 'web', namespace: 'shop', notSelected: 3, of: 3 }

beforeEach(() => {
  server.stops = []
  server.asked = []
  server.saved = []
  server.created = []
  toast.error.mockClear()
  toast.success.mockClear()
})
afterEach(cleanup)

describe('a save that would make the policy stop selecting a workload', () => {
  it('asks first, naming the policy, the workload and its pods', async () => {
    server.stops = [web]
    await open()
    await apply()
    expect(server.asked).toEqual([{ name: 'web-allow', namespace: 'shop', payload: { source: 'yaml', rawYaml: other } }])
    expect(screen.getByRole('alertdialog').textContent).toBe('Stop selecting web?shop/web-allow will no longer select Deployment web (3 pods).CancelApply')
    expect(server.saved).toEqual([])
    expect(screen.queryByText('the list')).toBeNull()
  })

  it('saves on Apply', async () => {
    server.stops = [web]
    await open()
    await apply()
    await act(async () => { fireEvent.click(screen.getAllByRole('button', { name: 'Apply' }).pop()!) })
    expect(server.saved).toEqual([{ name: 'web-allow', namespace: 'shop', payload: { source: 'yaml', rawYaml: other } }])
    expect(screen.getByText('the list')).toBeTruthy()
  })

  it('saves nothing on Cancel, and keeps what was typed', async () => {
    server.stops = [web]
    await open()
    await apply()
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Cancel', hidden: false })) })
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(server.saved).toEqual([])
    expect(screen.getByLabelText('manifest')).toHaveValue(other)
  })

  it('says how many of how many pods, and names every workload when there are several', async () => {
    server.stops = [{ ...web, notSelected: 1 }, { ...web, kind: 'CronJob', name: 'report', notSelected: 1, of: 1 }]
    await open()
    await apply()
    expect(screen.getByRole('alertdialog').textContent).toBe(
      'Stop selecting 2 workloads?shop/web-allow will no longer select Deployment web (1 of 3 pods), CronJob report (1 pod).CancelApply')
  })
})

describe('a save that changes nothing about what the policy selects', () => {
  it('is made without a question', async () => {
    await open()
    await apply()
    expect(server.asked).toHaveLength(1)
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(server.saved).toHaveLength(1)
    expect(screen.getByText('the list')).toBeTruthy()
  })

  it('is made when the server cannot tell', async () => {
    server.stops = new Error('down')
    await open()
    await apply()
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(server.saved).toHaveLength(1)
    expect(toast.error).not.toHaveBeenCalled()
  })
})

describe('a new policy', () => {
  it('selects nothing yet: nothing is asked', async () => {
    await open('/policies/tracing/new?mode=yaml')
    fireEvent.change(screen.getByLabelText('manifest'), { target: { value: manifest } })
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Apply' })) })
    expect(server.asked).toEqual([])
    expect(server.created).toHaveLength(1)
  })
})

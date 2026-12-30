import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'

const server = vi.hoisted(() => ({ refuse: '', sent: [] as unknown[], owner: undefined as undefined | { tool: string; kind: string; name: string } }))
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))

const manifest = `apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: watch-shells
  namespace: shop
spec: {}
`

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  namespaceApi: { list: async () => ['shop'] },
  policyApi: {
    get: async () => ({
      name: 'watch-shells', namespace: 'shop', scope: 'namespaced', mode: 'Monitoring',
      createdBy: 'k8s-apply', createdAt: '', rawYaml: manifest, resourceVersion: '7', owner: server.owner,
    }),
    update: async (_name: string, payload: unknown) => {
      server.sent.push(payload)
      if (server.refuse) throw new Error(server.refuse)
      return { status: 200 }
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

const open = async () => {
  render(
    <MemoryRouter initialEntries={['/policies/tracing/watch-shells/edit?namespace=shop']}>
      <Routes>
        <Route path="/policies/tracing/:name/edit" element={<PolicyEditPage />} />
        <Route path="/policies/tracing" element={<p>the list</p>} />
      </Routes>
    </MemoryRouter>,
  )
  await act(async () => {})
}

beforeEach(() => {
  server.refuse = ''
  server.sent = []
  server.owner = undefined
  toast.error.mockClear()
  toast.success.mockClear()
})
afterEach(cleanup)

describe('an editor that was opened before someone else changed the policy', () => {
  it('says which version it read, and keeps the text when the server refuses it', async () => {
    server.refuse = 'The policy was changed since it was opened. Open it again.'
    await open()
    const mine = manifest.replace('spec: {}', 'spec: {mine: true}')
    fireEvent.change(screen.getByLabelText('manifest'), { target: { value: mine } })
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Apply' })) })
    expect(server.sent).toEqual([{ source: 'yaml', rawYaml: mine, resourceVersion: '7' }])
    expect(toast.error).toHaveBeenCalledWith('The policy was changed since it was opened. Open it again.')
    expect(toast.success).not.toHaveBeenCalled()
    expect(screen.queryByText('the list')).toBeNull()
    expect(screen.getByLabelText('manifest')).toHaveValue(mine)
  })

  it('goes back to the list when it is taken', async () => {
    await open()
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Apply' })) })
    expect(screen.getByText('the list')).toBeInTheDocument()
  })
})

describe('a policy that something else applies from a repository', () => {
  const question = 'Argo CD application shop-policies owns this policy and will put its own version back.'

  it('is saved after one question, which names the owner', async () => {
    server.owner = { tool: 'Argo CD', kind: 'application', name: 'shop-policies' }
    await open()
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Apply' })) })
    expect(screen.getByText(question)).toBeInTheDocument()
    expect(server.sent).toEqual([])
    await act(async () => { fireEvent.click(screen.getAllByRole('button', { name: 'Apply' }).slice(-1)[0]) })
    expect(server.sent).toHaveLength(1)
    expect(screen.getByText('the list')).toBeInTheDocument()
  })

  it('is not saved when the question is cancelled, and the text stays', async () => {
    server.owner = { tool: 'Flux', kind: 'Kustomization', name: 'flux-system/policies' }
    await open()
    const mine = manifest.replace('spec: {}', 'spec: {mine: true}')
    fireEvent.change(screen.getByLabelText('manifest'), { target: { value: mine } })
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Apply' })) })
    expect(screen.getByText('Flux Kustomization flux-system/policies owns this policy and will put its own version back.')).toBeInTheDocument()
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Cancel' , hidden: false })) })
    expect(server.sent).toEqual([])
    expect(screen.getByLabelText('manifest')).toHaveValue(mine)
  })

  it('is not asked about a policy nothing owns', async () => {
    await open()
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Apply' })) })
    expect(screen.queryByText(question)).toBeNull()
    expect(server.sent).toHaveLength(1)
  })
})

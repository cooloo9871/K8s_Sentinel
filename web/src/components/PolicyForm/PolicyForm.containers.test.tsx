import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, render, screen } from '@testing-library/react'
import type { PolicyFormInput } from '../../api/types'

const answer = vi.hoisted(() => ({ containers: [] as string[] }))

vi.mock('../../api/client', async (actual) => ({
  ...await actual<typeof import('../../api/client')>(),
  selectorApi: { preview: async () => ({ total: 2, pods: [{ namespace: 'shop', name: 'web-1' }], containers: answer.containers }) },
  policyApi: { preview: async () => '' },
}))
vi.mock('../../layout/AuthContext', () => ({ useAuth: () => ({ limited: false, can: () => true }) }))

import { PolicyForm } from './PolicyForm'

const form = (containers?: string[]): PolicyFormInput => ({
  name: 'web-allow', namespace: 'shop', podSelector: { tier: 'web' }, containers, processMode: 'whitelist', process: [], file: [],
})
const open = async (value: PolicyFormInput) => {
  render(<PolicyForm namespaces={['shop']} action="Post" value={value} onChange={() => {}} />)
  await act(async () => { await vi.advanceTimersByTimeAsync(500) })
}

beforeEach(() => {
  vi.useFakeTimers()
  answer.containers = ['app', 'istio-proxy', 'log-shipper']
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

// A policy that names containers leaves the others of its pods out, usually
// on purpose: nothing warns of it, and the form lists them.
describe('the containers of the selected pods a policy does not name', () => {
  it('are listed', async () => {
    await open(form(['app']))
    expect(screen.getByText('Not covered: istio-proxy, log-shipper')).toBeTruthy()
  })

  it('are none when every container is named, or none is', async () => {
    await open(form(['app', 'istio-proxy', 'log-shipper']))
    expect(screen.queryByText(/Not covered/)).toBeNull()
    cleanup()
    await open(form())
    expect(screen.queryByText(/Not covered/)).toBeNull()
    expect(screen.getByText('All containers')).toBeTruthy()
  })
})

import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import type { AuditEntry } from '../api/client'

const row: AuditEntry = {
  id: '2026-12-24T02:30:00Z-7', time: '2026-12-24T02:30:00Z', user: 'admin', action: 'Release pod',
  kind: 'Pod', verb: 'Release', namespace: 'shop', name: 'web-0', method: 'DELETE',
  path: '/api/quarantine/shop/web-0', status: 200,
}
const answers = vi.hoisted(() => ({ entry: null as unknown }))
const full: AuditEntry = {
  ...row,
  changes: [
    { path: 'quarantinedAt', before: '2026-12-24T02:24:44Z' },
    { path: 'quarantinedBy', before: '2026-12-24T02:24:44Z' },
  ],
}

vi.mock('../api/client', async importOriginal => ({
  ...await importOriginal<typeof import('../api/client')>(),
  auditApi: {
    list: async () => ({ entries: [(answers.entry as AuditEntry) ?? row], accounts: [], kinds: [], verbs: [], usage: { bytes: 0, free: 1, total: 1 } }),
    get: async () => (answers.entry as AuditEntry) ?? full,
  },
  namespaceApi: { list: async () => [] },
}))

import { AuditLogPage } from './AuditLogPage'

describe('what an entry changed', () => {
  it('shows a time as the row does, and what someone typed as it is stored', async () => {
    render(<AuditLogPage />)
    fireEvent.click(await screen.findByRole('button', { name: 'Details' }))
    const at = (await screen.findByText('quarantinedAt')).closest('tr') as HTMLElement
    expect(screen.getByText('2026/12/24 10:30:00')).toBeInTheDocument()
    expect(at).toHaveTextContent('2026/12/24 10:24:44')
    expect(at).not.toHaveTextContent('2026-12-24T02:24:44Z')
    expect(screen.getByText('quarantinedBy').closest('tr')).toHaveTextContent('2026-12-24T02:24:44Z')
  })
})

// A mode switch is made behind a temporary policy. Its entry says how long
// that was there, and on which nodes the change is.
describe('a change made behind a temporary policy', () => {
  it('says how long it was bridged and names the nodes', async () => {
    answers.entry = {
      ...row, action: 'Set tracing policy mode', kind: 'Tracing policy', verb: 'Change', name: 'web-allow', method: '', path: '',
      changes: [{ path: 'mode', before: 'Monitoring', after: 'Protect' }],
      bridge: { seconds: 6.2, nodes: ['m1', 'w1'], notReady: ['w2'], notConfirmed: ['w3'] },
    }
    render(<AuditLogPage />)
    fireEvent.click(await screen.findByRole('button', { name: 'Details' }))
    const line = (label: string) => screen.getByText(label).parentElement
    expect(await screen.findByText('Bridged:')).toBeInTheDocument()
    expect(line('Bridged:')).toHaveTextContent('Bridged:6.2 s')
    expect(line('Nodes:')).toHaveTextContent('Nodes:m1, w1')
    expect(line('Not ready:')).toHaveTextContent('Not ready:w2')
    expect(line('Not confirmed:')).toHaveTextContent('Not confirmed:w3')
    expect(screen.queryByText('Request:')).toBeNull()
    answers.entry = null
  })
})

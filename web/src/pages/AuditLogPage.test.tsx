import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import type { AuditEntry } from '../api/client'

const row: AuditEntry = {
  id: '2026-12-24T02:30:00Z-7', time: '2026-12-24T02:30:00Z', user: 'admin', action: 'Release pod',
  kind: 'Pod', verb: 'Release', namespace: 'shop', name: 'web-0', method: 'DELETE',
  path: '/api/quarantine/shop/web-0', status: 200,
}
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
    list: async () => ({ entries: [row], accounts: [], kinds: [], verbs: [], usage: { bytes: 0, free: 1, total: 1 } }),
    get: async () => full,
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

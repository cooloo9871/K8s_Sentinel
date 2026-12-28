import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  roleApi: { list: async () => [] },
}))
vi.mock('../layout/AuthContext', () => ({ useAuth: () => ({ can: () => true }) }))
vi.mock('../layout/AppToaster', () => ({ useToast: () => ({ success: vi.fn(), error: vi.fn() }) }))

import { AREAS } from '../api/client'
import { RolesPage } from './RolesPage'

describe('the permissions of a role', () => {
  // jsdom does not lay a page out, so this holds the rule and not the pixels:
  // a row that may wrap by itself is how the longest one, System, came to
  // show its choices under its name while the others kept them on the right.
  it('lays every area out by one rule, and no row wraps by itself', () => {
    render(<MemoryRouter initialEntries={['/settings/roles/new']}><RolesPage /></MemoryRouter>)
    const rows = screen.getAllByRole('radiogroup').map(g => g.parentElement as HTMLElement)
    expect(rows).toHaveLength(AREAS.length)
    expect(new Set(rows.map(r => r.className)).size).toBe(1)
    expect(rows[0].className).not.toMatch(/\bflex-wrap\b/)
  })
})

import { beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import type { DirectoryKind, DirectorySettings } from '../api/client'

const settings = (url: string, enabled: boolean): DirectorySettings => ({
  enabled, url, tlsServerName: '', caCert: '', bindDN: '', baseDN: '', mappings: [],
})
const on = { ad: false, ldap: false }
const apis = {
  ad: { get: vi.fn(async () => settings('ldaps://dc.example.test', on.ad)), save: vi.fn(async (_: DirectorySettings) => {}), test: vi.fn(), certificate: vi.fn() },
  ldap: { get: vi.fn(async () => settings('ldaps://ldap.example.test', on.ldap)), save: vi.fn(async (_: DirectorySettings) => {}), test: vi.fn(), certificate: vi.fn() },
}

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  directoryApi: (kind: DirectoryKind) => apis[kind],
  roleApi: { list: async () => [] },
  namespaceApi: { list: async () => [] },
}))
vi.mock('../layout/AuthContext', () => ({ useAuth: () => ({ can: () => true }) }))
vi.mock('../layout/AppToaster', () => ({ useToast: () => ({ success: vi.fn(), error: vi.fn() }) }))

import { DirectoriesPage } from './DirectoriesPage'

let at = ''
function Where() {
  at = useLocation().pathname
  return null
}
const open = (path: string) => render(
  <MemoryRouter initialEntries={[path]}>
    <Where />
    <Routes><Route path="/settings/directories/:kind?" element={<DirectoriesPage />} /></Routes>
  </MemoryRouter>,
)
const chosen = () => screen.getAllByRole('tab').find(t => t.getAttribute('aria-selected') === 'true')?.textContent
const url = () => screen.getByRole('textbox', { name: 'Server URL' }) as HTMLInputElement

beforeEach(() => { cleanup(); vi.clearAllMocks(); on.ad = false; on.ldap = false })

describe('one page for both directories', () => {
  it('offers the two, and no more', async () => {
    open('/settings/directories/ad')
    await waitFor(() => expect(url().value).toBe('ldaps://dc.example.test'))
    expect(screen.getAllByRole('tab').map(t => t.textContent)).toEqual(['Active Directory', 'LDAP'])
    expect(screen.getByRole('heading', { name: 'Active Directory / LDAP' })).toBeTruthy()
  })

  it('shows each in a panel its tab names', async () => {
    open('/settings/directories/ldap')
    await waitFor(() => expect(url().value).toBe('ldaps://ldap.example.test'))
    expect(screen.getByRole('tablist').getAttribute('aria-label')).toBe('Directory')
    const panel = screen.getByRole('tabpanel')
    const tab = screen.getByRole('tab', { name: 'LDAP' })
    expect(tab.getAttribute('aria-controls')).toBe(panel.id)
    expect(panel.getAttribute('aria-labelledby')).toBe(tab.id)
    // The other one's panel is there, and not shown.
    const other = document.getElementById(screen.getByRole('tab', { name: 'Active Directory' }).getAttribute('aria-controls')!)
    expect(other?.getAttribute('role')).toBe('tabpanel')
    expect(other?.hidden).toBe(true)
  })

  it.each([
    [false, false, 'ad'], [true, false, 'ad'], [false, true, 'ldap'], [true, true, 'ad'],
  ])('with no choice in the address opens the one that is switched on (AD %s, LDAP %s: %s)', async (ad, ldap, want) => {
    on.ad = ad; on.ldap = ldap
    open('/settings/directories')
    await waitFor(() => expect(at).toBe(`/settings/directories/${want}`))
    expect(chosen()).toBe(want === 'ad' ? 'Active Directory' : 'LDAP')
  })

  it('opens what the address says, whichever is switched on', async () => {
    on.ad = true
    open('/settings/directories/ldap')
    await waitFor(() => expect(url().value).toBe('ldaps://ldap.example.test'))
    expect(chosen()).toBe('LDAP')
    expect(at).toBe('/settings/directories/ldap')
  })

  // After Back the tab with the focus is not the one the address names; the
  // window getting its focus back must not choose it again.
  it('is not switched by a tab getting the focus', async () => {
    open('/settings/directories/ad')
    await waitFor(() => expect(url().value).toBe('ldaps://dc.example.test'))
    fireEvent.focus(screen.getByRole('tab', { name: 'LDAP' }))
    expect(at).toBe('/settings/directories/ad')
    expect(chosen()).toBe('Active Directory')
  })

  it('keeps what was typed for one while the other is shown, and saves only the one shown', async () => {
    open('/settings/directories/ad')
    await waitFor(() => expect(url().value).toBe('ldaps://dc.example.test'))
    fireEvent.change(url(), { target: { value: 'ldaps://dc2.example.test' } })

    fireEvent.mouseDown(screen.getByRole('tab', { name: 'LDAP' }), { button: 0 })
    await waitFor(() => expect(url().value).toBe('ldaps://ldap.example.test'))
    expect(at).toBe('/settings/directories/ldap')
    fireEvent.change(url(), { target: { value: 'ldaps://ldap2.example.test' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(apis.ldap.save).toHaveBeenCalled())
    expect(apis.ldap.save.mock.calls[0][0].url).toBe('ldaps://ldap2.example.test')
    expect(apis.ad.save).not.toHaveBeenCalled()

    fireEvent.mouseDown(screen.getByRole('tab', { name: 'Active Directory' }), { button: 0 })
    await waitFor(() => expect(url().value).toBe('ldaps://dc2.example.test'))
    // Choosing is not switching on, nor saving.
    expect(apis.ad.save).not.toHaveBeenCalled()
    const enable = screen.getByRole('checkbox', { name: 'Enable Active Directory' })
    expect(enable.getAttribute('aria-checked')).toBe('false')
    // Both switches read alike; what they are called says which directory.
    expect(enable.closest('label')?.textContent).toBe('Enable')
    expect(screen.getByRole('checkbox', { name: 'Enable LDAP', hidden: true }).closest('label')?.textContent).toBe('Enable')
  })
})

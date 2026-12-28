import { beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import type { DirectorySettings, ServerCertificate } from '../api/client'

const saved: DirectorySettings = {
  enabled: true, url: 'ldaps://10.0.0.5', tlsServerName: '', caCert: '', bindDN: 'svc@example.test',
  bindPasswordSet: true, baseDN: 'DC=example,DC=test',
  mappings: [
    { group: 'Admins', role: 'admin', namespaces: [], wholeCluster: true },
    { group: 'Team', role: 'viewer', namespaces: ['long-gone', 'team-a'], wholeCluster: false },
  ],
}
const presented: ServerCertificate = {
  subject: 'CN=dc1', names: ['dc1.example.test', 'dc1'], issuer: 'CN=Example Root',
  notBefore: '2026-01-01T00:00:00Z', notAfter: '2027-03-04T05:06:07Z', fingerprint: 'AB:CD:EF',
  host: '10.0.0.5', trusts: 'ca', trustedSubject: 'CN=Example Root', trustedFingerprint: '12:34:56', caCert: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n', tlsServerName: 'dc1.example.test',
}
const api = {
  get: vi.fn(async () => structuredClone(saved)),
  save: vi.fn(async (_: DirectorySettings) => {}),
  test: vi.fn(),
  certificate: vi.fn(async (_: string): Promise<ServerCertificate> => presented),
}

const namespaces = vi.fn(async () => ['team-b', 'team-a'])

vi.mock('../api/client', async (actual) => ({
  ...await actual<typeof import('../api/client')>(),
  directoryApi: () => api,
  roleApi: { list: async () => [{ name: 'admin' }, { name: 'viewer' }] },
  namespaceApi: { list: () => namespaces() },
}))
vi.mock('../layout/AuthContext', () => ({ useAuth: () => ({ can: () => true }) }))
vi.mock('../layout/AppToaster', () => ({ useToast: () => ({ success: vi.fn(), error: vi.fn() }) }))

import { DirectoryPage } from './DirectoryPage'

const open = async (kind: 'ad' | 'ldap' = 'ad') => {
  render(<DirectoryPage kind={kind} />)
  await screen.findByRole('textbox', { name: 'Group 2' })
}
const access = (i: number) => within(screen.getByRole('group', { name: `Access of group ${i}` }))
const saveButton = () => screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement
const sent = () => api.save.mock.calls[api.save.mock.calls.length - 1][0]

beforeEach(() => { cleanup(); vi.clearAllMocks() })
const row = (shown: ReturnType<typeof within>, label: string) => shown.getByText(label, { selector: 'dt' }).nextElementSibling as HTMLElement

describe('the namespaces of a group', () => {
  it('are ticked, with the control the Users page has', async () => {
    await open()
    // The whole cluster shows no list; the other one shows the cluster's
    // namespaces and what it was given, ticked.
    expect(access(1).queryAllByRole('checkbox')).toHaveLength(0)
    const boxes = access(2).getAllByRole('checkbox')
    expect(boxes.map(b => b.closest('label')?.textContent)).toEqual(['long-gone', 'team-a', 'team-b'])
    expect(boxes.map(b => b.getAttribute('aria-checked'))).toEqual(['true', 'true', 'false'])
    expect(screen.queryByPlaceholderText('Whole cluster')).toBeNull()
  })

  it('keeps a namespace the cluster no longer has until it is unticked, and then still lists it', async () => {
    await open()
    fireEvent.click(saveButton())
    await waitFor(() => expect(api.save).toHaveBeenCalled())
    expect(sent().mappings[1]).toMatchObject({ namespaces: ['long-gone', 'team-a'], wholeCluster: false })

    fireEvent.click(access(2).getByRole('checkbox', { name: 'long-gone' }))
    expect(access(2).getByRole('checkbox', { name: 'long-gone' }).getAttribute('aria-checked')).toBe('false')
    fireEvent.click(saveButton())
    await waitFor(() => expect(api.save).toHaveBeenCalledTimes(2))
    expect(sent().mappings[1]).toMatchObject({ namespaces: ['team-a'], wholeCluster: false })
  })

  it('cannot be saved as selected namespaces with none ticked', async () => {
    await open()
    expect(saveButton().disabled).toBe(false)
    fireEvent.click(access(2).getByRole('checkbox', { name: 'long-gone' }))
    fireEvent.click(access(2).getByRole('checkbox', { name: 'team-a' }))
    expect(saveButton().disabled).toBe(true)
    fireEvent.click(access(2).getByRole('checkbox', { name: 'team-b' }))
    expect(saveButton().disabled).toBe(false)

    // A group that had the whole cluster and is switched to namespaces has
    // none of them until one is ticked.
    fireEvent.click(access(1).getByRole('button', { name: 'Selected namespaces' }))
    expect(saveButton().disabled).toBe(true)
    fireEvent.click(access(1).getByRole('button', { name: 'Whole cluster' }))
    expect(saveButton().disabled).toBe(false)
  })

  it('says the whole cluster when that is what is chosen, and sends no namespace with it', async () => {
    await open()
    fireEvent.click(access(2).getByRole('button', { name: 'Whole cluster' }))
    fireEvent.click(screen.getByRole('button', { name: '+ Add Group' }))
    fireEvent.click(saveButton())
    await waitFor(() => expect(api.save).toHaveBeenCalled())
    expect(sent().mappings).toEqual([
      { group: 'Admins', role: 'admin', namespaces: [], wholeCluster: true },
      { group: 'Team', role: 'viewer', namespaces: [], wholeCluster: true },
      { group: '', role: 'viewer', namespaces: [], wholeCluster: true },
    ])
  })
})

describe('the certificate of the server', () => {
  it('is fetched, shown, and fills the form on Trust without saving', async () => {
    await open()
    fireEvent.click(screen.getByRole('button', { name: 'Get from server' }))
    const shown = within(await screen.findByRole('group', { name: 'Certificate of the server' }))
    expect(api.certificate).toHaveBeenCalledWith('ldaps://10.0.0.5')
    for (const text of ['dc1.example.test, dc1', 'CN=Example Root', '2027/03/04 13:06:07', 'AB:CD:EF']) {
      expect(shown.getAllByText(text, { exact: false }).length).toBeGreaterThan(0)
    }
    const password = screen.getByLabelText('Bind password') as HTMLInputElement
    expect(password.placeholder).toMatch(/Saved/)

    fireEvent.click(shown.getByRole('button', { name: 'Trust' }))
    expect((screen.getByLabelText('CA certificate (PEM)') as HTMLTextAreaElement).value).toBe(presented.caCert)
    expect((screen.getByLabelText('Certificate name (optional)') as HTMLInputElement).value).toBe('dc1.example.test')
    expect(screen.queryByRole('group', { name: 'Certificate of the server' })).toBeNull()
    expect(api.save).not.toHaveBeenCalled()
    // The saved password is the saved server's: it is typed again.
    expect(password.placeholder).toBe('')
  })

  it('is not offered to trust when no connection to it would be accepted', async () => {
    api.certificate.mockResolvedValueOnce({ ...presented, problem: 'the certificate expired on 2026-01-02 03:04 UTC', trusts: undefined, caCert: '', tlsServerName: '' })
    await open('ldap')
    fireEvent.click(screen.getByRole('button', { name: 'Get from server' }))
    const shown = within(await screen.findByRole('group', { name: 'Certificate of the server' }))
    expect(shown.getByRole('alert').textContent).toMatch(/expired/)
    expect(shown.queryByRole('button', { name: 'Trust' })).toBeNull()
  })

  it('says why it could not be fetched', async () => {
    api.certificate.mockRejectedValueOnce(new Error('10.0.0.5:636 took the connection and presented no certificate'))
    await open()
    fireEvent.click(screen.getByRole('button', { name: 'Get from server' }))
    expect((await screen.findByText(/presented no certificate/)).getAttribute('role')).toBe('alert')
    expect(screen.queryByRole('button', { name: 'Trust' })).toBeNull()
  })

  it('is the certificate of the URL it was fetched from and of no other', async () => {
    await open()
    fireEvent.click(screen.getByRole('button', { name: 'Get from server' }))
    await screen.findByRole('group', { name: 'Certificate of the server' })
    fireEvent.change(screen.getByLabelText('Server URL'), { target: { value: 'ldaps://10.0.0.6' } })
    expect(screen.queryByRole('group', { name: 'Certificate of the server' })).toBeNull()
  })

  it('shows the name a connection will be checked against, and that it is not the server URL\'s', async () => {
    await open()
    fireEvent.click(screen.getByRole('button', { name: 'Get from server' }))
    const shown = within(await screen.findByRole('group', { name: 'Certificate of the server' }))
    const name = row(shown, 'Certificate name')
    expect(name.textContent).toContain('dc1.example.test')
    expect(within(name).getByText('Server URL has 10.0.0.5')).toBeTruthy()
  })

  it('shows the server URL\'s own name when the certificate has it, unmarked', async () => {
    api.certificate.mockResolvedValueOnce({ ...presented, names: ['10.0.0.5'], tlsServerName: '' })
    await open()
    fireEvent.click(screen.getByRole('button', { name: 'Get from server' }))
    const shown = within(await screen.findByRole('group', { name: 'Certificate of the server' }))
    expect(row(shown, 'Certificate name').textContent).toBe('10.0.0.5')
  })

  it('shows the name also when a CA that is trusted already issued the certificate', async () => {
    api.certificate.mockResolvedValueOnce({ ...presented, trusts: 'system', trustedSubject: undefined, trustedFingerprint: undefined, caCert: '', tlsServerName: 'other.example.net' })
    await open()
    fireEvent.click(screen.getByRole('button', { name: 'Get from server' }))
    const shown = within(await screen.findByRole('group', { name: 'Certificate of the server' }))
    expect(within(row(shown, 'Certificate name')).getByText('Server URL has 10.0.0.5')).toBeTruthy()
    expect(row(shown, 'Trusts').textContent).not.toMatch(/already/)
    expect(shown.queryByText('CA SHA-256')).toBeNull()
  })

  it('shows the fingerprint of the CA that is trusted beside the server\'s', async () => {
    await open()
    fireEvent.click(screen.getByRole('button', { name: 'Get from server' }))
    const shown = within(await screen.findByRole('group', { name: 'Certificate of the server' }))
    expect(row(shown, 'SHA-256').textContent).toBe('AB:CD:EF')
    expect(row(shown, 'Trusts').textContent).toBe('CN=Example Root (CA)')
    expect(row(shown, 'CA SHA-256').textContent).toBe('12:34:56')
  })

  it('shows one fingerprint when the server\'s own certificate is what is trusted', async () => {
    api.certificate.mockResolvedValueOnce({ ...presented, trusts: 'server', trustedSubject: 'CN=dc1', trustedFingerprint: 'AB:CD:EF' })
    await open()
    fireEvent.click(screen.getByRole('button', { name: 'Get from server' }))
    const shown = within(await screen.findByRole('group', { name: 'Certificate of the server' }))
    expect(row(shown, 'Trusts').textContent).toBe('This certificate')
    expect(shown.queryByText('CA SHA-256')).toBeNull()
  })
})

describe('the namespaces of the cluster', () => {
  it('say so when they cannot be read, and are read again on Retry', async () => {
    namespaces.mockRejectedValueOnce(new Error('down'))
    await open()
    expect(await screen.findByText('Failed to load namespaces.')).toBeTruthy()
    // What the groups were given is still there.
    expect(access(2).getAllByRole('checkbox').map(b => b.closest('label')?.textContent)).toEqual(['long-gone', 'team-a'])
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(access(2).getAllByRole('checkbox')).toHaveLength(3))
    expect(screen.queryByText('Failed to load namespaces.')).toBeNull()
  })

  it('says which of the whole cluster and selected namespaces is chosen', async () => {
    await open()
    expect(access(1).getByRole('button', { name: 'Whole cluster' }).getAttribute('aria-pressed')).toBe('true')
    expect(access(1).getByRole('button', { name: 'Selected namespaces' }).getAttribute('aria-pressed')).toBe('false')
    expect(access(2).getByRole('button', { name: 'Selected namespaces' }).getAttribute('aria-pressed')).toBe('true')
  })
})

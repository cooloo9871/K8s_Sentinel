import { describe, expect, it } from 'vitest'
import { breadcrumbs } from './AppHeader'

const trail = (path: string) => breadcrumbs(path).map(c => c.label).join(' / ')

describe('breadcrumbs', () => {
  it('leave out the generated id of an alert rule or a syslog config being edited', () => {
    expect(trail('/security/alerts/alert-1797923196320/edit')).toBe('Home / Settings / Alerts / Edit')
    expect(trail('/security/rsyslog/rsyslog-1797923196457/edit')).toBe('Home / Settings / Syslog / Edit')
  })

  it('keep a name that only looks like such an id anywhere else', () => {
    expect(trail('/settings/roles/alert-1/edit')).toBe('Home / Settings / Roles / alert-1 / Edit')
    expect(trail('/settings/roles/rsyslog-2/edit')).toBe('Home / Settings / Roles / rsyslog-2 / Edit')
  })

  it('name Internal Networks and Audit Log', () => {
    expect(trail('/settings/networks')).toBe('Home / Settings / Internal Networks')
    expect(trail('/settings/audit')).toBe('Home / Settings / Audit Log')
    expect(trail('/settings/directories')).toBe('Home / Settings / Active Directory / LDAP')
    expect(trail('/settings/directories/ldap')).toBe('Home / Settings / Active Directory / LDAP / LDAP')
  })
})

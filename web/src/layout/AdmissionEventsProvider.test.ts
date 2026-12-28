import { describe, expect, it } from 'vitest'
import type { AdmissionEvent } from '../api/client'
import { capBySeverity } from './AdmissionEventsProvider'

// Newest first, as the list is held.
const events = (...severities: string[]) => severities.map((severity, i) => ({ id: String(i), severity }) as AdmissionEvent)
const ids = (list: AdmissionEvent[]) => list.map(e => e.id).join(' ')

describe('the Admission Events list under its two numbers', () => {
  it('keeps the newest of each severity, and neither pushes the other out', () => {
    const list = events('warning', 'warning', 'critical', 'warning', 'critical', 'critical', 'warning')
    expect(ids(capBySeverity(list, { maxWarnings: 2, maxCriticals: 2 }))).toBe('0 1 2 4')
    expect(ids(capBySeverity(list, { maxWarnings: 1, maxCriticals: 5 }))).toBe('0 2 4 5')
  })

  it('counts an event of no known severity as critical', () => {
    expect(ids(capBySeverity(events('', 'critical', 'warning'), { maxWarnings: 1, maxCriticals: 1 }))).toBe('0 2')
  })
})

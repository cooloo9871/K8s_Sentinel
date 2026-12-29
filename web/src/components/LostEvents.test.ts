import { describe, expect, it } from 'vitest'
import { lostLine } from './LostEvents'

describe('lostLine', () => {
  it('says nothing while nothing was lost', () => {
    expect(lostLine({ critical: 0, warning: 0 })).toBe('')
  })

  it('names each severity that lost events, and since when', () => {
    expect(lostLine({ critical: 1922, warning: 12, since: '2026-12-29T02:02:39Z' }))
      .toBe('Lost since 2026/12/29 10:02:39: 1,922 critical, 12 warning')
    expect(lostLine({ critical: 0, warning: 40, since: '2026-12-29T02:02:39Z' }))
      .toBe('Lost since 2026/12/29 10:02:39: 40 warning')
  })

  it('says requests where requests are what is counted', () => {
    expect(lostLine({ requests: 3, since: '2026-12-29T02:02:39Z' }))
      .toBe('Not read in full since 2026/12/29 10:02:39: 3 audit requests')
    expect(lostLine({ requests: 1, since: '2026-12-29T02:02:39Z' }))
      .toBe('Not read in full since 2026/12/29 10:02:39: 1 audit request')
    expect(lostLine({ requests: 0 })).toBe('')
  })
})

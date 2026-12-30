import { describe, expect, it, vi } from 'vitest'
import { periodText, unrecordedLabel, withUnrecorded, type Unrecorded } from './unrecorded'

const ev = (id: string, time: string) => ({ id, time })
const at = (hms: string) => `2026-12-29T${hms}Z` // 08:00 UTC is 16:00 in Taipei

describe('withUnrecorded', () => {
  const events = [ev('c', at('06:02:20')), ev('b', at('06:02:00')), ev('a', at('00:35:00'))]

  it('puts a period above the first event older than its start', () => {
    const periods: Unrecorded[] = [
      { node: 'w2', from: at('06:02:11'), to: at('06:02:15') },
      { node: 'w1', from: at('00:36:02'), to: at('00:36:07') },
    ]
    const rows = withUnrecorded(events, periods)
    expect(rows.map(r => 'event' in r ? r.event.id : r.gap.nodes.join('+'))).toEqual(['c', 'w2', 'b', 'w1', 'a'])
  })

  it('leaves the events as they are, and counts none', () => {
    const rows = withUnrecorded(events, [{ node: 'w1', from: at('00:36:02'), to: at('00:36:07') }])
    expect(rows.filter(r => 'event' in r).map(r => 'event' in r && r.event)).toEqual(events)
  })

  it('shows a period that has not ended at the top, and one older than every event at the bottom', () => {
    const rows = withUnrecorded(events, [
      { node: 'w2', from: at('06:02:11') },
      { node: 'w1', from: at('00:10:00'), to: at('00:10:30') },
    ])
    expect('gap' in rows[0] && rows[0].gap.to).toBeUndefined()
    expect('gap' in rows[4] && rows[4].gap.nodes).toEqual(['w1'])
  })

  it('does not show one of under a second', () => {
    const rows = withUnrecorded(events, [{ node: 'w1', from: '2026-12-29T06:02:11.100Z', to: '2026-12-29T06:02:11.900Z' }])
    expect(rows).toHaveLength(3)
  })

  it('shows the nodes that were not recorded at the same time as one row', () => {
    // Sentinel restarted: every node, the same times within a moment.
    const periods: Unrecorded[] = ['w3', 'm1', 'w1', 'w2'].map((node, i) => (
      { node, from: `2026-12-29T06:02:10.${i}00Z`, to: `2026-12-29T06:02:30.${i}50Z` }))
    const rows = withUnrecorded(events, periods)
    expect(rows).toHaveLength(4)
    const gap = 'gap' in rows[1] ? rows[1].gap : null
    expect(gap?.nodes).toEqual(['m1', 'w1', 'w2', 'w3'])
    expect(gap?.from).toBe('2026-12-29T06:02:10.000Z')
    expect(gap?.to).toBe('2026-12-29T06:02:30.350Z')
  })

  it('gives each node its own row when the times only overlap', () => {
    // One agent after another: none of them was away for the whole of it.
    const rows = withUnrecorded(events, [
      { node: 'w1', from: at('06:02:30'), to: at('06:02:40') },
      { node: 'w2', from: at('06:02:35'), to: at('06:02:45') },
      { node: 'w3', from: at('06:02:30'), to: at('06:02:50') },
    ])
    expect(rows.slice(0, 3).map(r => 'gap' in r && r.gap.nodes)).toEqual([['w2'], ['w1'], ['w3']])
  })

  it('does not put a node that is recorded again in the row of one that is not', () => {
    const rows = withUnrecorded(events, [
      { node: 'w1', from: at('06:02:30') },
      { node: 'w2', from: at('06:02:30'), to: at('06:02:40') },
      { node: 'w3', from: at('06:02:30.5') },
    ])
    expect(rows.slice(0, 2).map(r => 'gap' in r && [r.gap.nodes, r.gap.to])).toEqual([[['w1', 'w3'], undefined], [['w2'], at('06:02:40')]])
  })

  it('makes one row of the periods of a node with no event between them, that says how much and holds each', () => {
    const rows = withUnrecorded(events, [
      { node: 'w1', from: at('06:02:30'), to: at('06:02:40') },
      { node: 'w1', from: at('06:02:22'), to: at('06:02:26') },
      { node: 'w2', from: at('06:02:10'), to: at('06:02:25') },
      { node: 'w1', from: at('06:02:05'), to: at('06:02:08') },
    ])
    expect(rows.map(r => 'event' in r ? r.event.id : r.gap.nodes.join('+'))).toEqual(['w1', 'c', 'w2', 'w1', 'b', 'a'])
    const gap = 'gap' in rows[0] ? rows[0].gap : null
    expect([gap?.from, gap?.to, gap?.seconds]).toEqual([at('06:02:22'), at('06:02:40'), 14])
    expect(gap?.parts?.map(p => [p.nodes, p.from, p.to])).toEqual([
      [['w1'], at('06:02:30'), at('06:02:40')],
      [['w1'], at('06:02:22'), at('06:02:26')],
    ])
    expect('gap' in rows[3] && rows[3].gap.parts).toBeUndefined()
  })

  it('makes one row of them all when no event is shown, one for each set of nodes', () => {
    // Sentinel restarted three times, and w1's agent twice by itself.
    const periods: Unrecorded[] = [
      // Each node 20 s, a moment apart: 60 s of each was not recorded, not more.
      ...['01', '03', '05'].flatMap(h => ['w1', 'w2'].map((node, i) => ({ node, from: at(`${h}:00:00.${i}`), to: at(`${h}:00:20.${i}`) }))),
      { node: 'w1', from: at('02:00:00'), to: at('02:00:05') },
      { node: 'w1', from: at('04:00:00'), to: at('04:00:05') },
    ]
    const rows = withUnrecorded([], periods).map(r => 'gap' in r ? r.gap : null)
    expect(rows.map(g => [g?.nodes, g?.from, g?.to, g?.seconds, g?.parts?.length])).toEqual([
      [['w1', 'w2'], at('01:00:00.0'), at('05:00:20.1'), 60, 3],
      [['w1'], at('02:00:00'), at('04:00:05'), 10, 2],
    ])
  })

  it('leaves one that still lasts a row of its own', () => {
    const rows = withUnrecorded([], [
      { node: 'w1', from: at('06:02:30') },
      { node: 'w1', from: at('06:02:22'), to: at('06:02:26') },
    ])
    expect(rows.map(r => 'gap' in r && [r.gap.to, r.gap.parts])).toEqual([[undefined, undefined], [at('06:02:26'), undefined]])
  })

  it('shows the nodes whose oldest periods became one over the same time as one row', () => {
    const periods: Unrecorded[] = ['w3', 'w1', 'w2'].map((node, i) => (
      { node, from: `2026-12-29T01:00:00.${i}00Z`, to: `2026-12-29T05:00:00.${i}50Z`, seconds: 600 + i / 10 }))
    periods.push({ node: 'w4', from: at('01:00:00'), to: at('05:00:00'), seconds: 900 })
    periods.push({ node: 'w5', from: at('01:00:00'), to: at('05:00:00') })
    const rows = withUnrecorded(events, periods)
    expect(rows.map(r => 'gap' in r && [r.gap.nodes, r.gap.seconds])).toEqual(
      [false, false, [['w1', 'w2', 'w3'], 600.2], [['w4'], 900], [['w5'], undefined], false])
  })

  it('never says more was not recorded than the time it spans', () => {
    // Periods of one node that overlap, as after its clock was set back.
    const joined = withUnrecorded(events, [{ node: 'w1', from: at('01:00:00'), to: at('01:04:20'), seconds: 510 }])
    expect('gap' in joined[2] && joined[2].gap.seconds).toBe(260)
    const two = withUnrecorded([], [
      { node: 'w1', from: at('01:00:00'), to: at('01:04:00') },
      { node: 'w1', from: at('01:00:10'), to: at('01:04:20') },
    ])
    expect('gap' in two[0] && two[0].gap.seconds).toBe(260)
  })

  it('parses each date once, however many events there are', () => {
    const t0 = Date.parse(at('00:00:00'))
    const many = Array.from({ length: 7000 }, (_, i) => ev(String(i), new Date(t0 - i * 90_000).toISOString()))
    const periods: Unrecorded[] = Array.from({ length: 2000 }, (_, i) => (
      { node: 'w1', from: new Date(t0 - i * 310_000).toISOString(), to: new Date(t0 - i * 310_000 + 10_000).toISOString() }))
    const parse = vi.spyOn(Date, 'parse')
    withUnrecorded(many, periods)
    const calls = parse.mock.calls.length
    parse.mockRestore()
    expect(calls).toBeLessThanOrEqual(many.length + 2 * periods.length)
  })

  it('is only the events with no periods', () => {
    expect(withUnrecorded(events, [])).toEqual(events.map(event => ({ event })))
  })
})

describe('unrecordedLabel', () => {
  it('reads as the mockup does', () => {
    expect(unrecordedLabel({ nodes: ['w2'], from: at('06:02:11'), to: at('06:02:15') }))
      .toBe('w2 · not recorded · 2026/12/29 14:02:11 – 14:02:15 · 4 s')
  })
  it('gives the length between the two times as written', () => {
    expect(unrecordedLabel({ nodes: ['w1'], from: '2026-12-29T03:28:58.600Z', to: '2026-12-29T03:29:01.000Z' }))
      .toBe('w1 · not recorded · 2026/12/29 11:28:58 – 11:29:01 · 3 s')
  })
  it('has no end and no length while it lasts', () => {
    expect(unrecordedLabel({ nodes: ['w2'], from: at('06:02:11') })).toBe('w2 · not recorded · 2026/12/29 14:02:11 –')
  })
  it('says how much of the time was not recorded when it stands for several periods', () => {
    expect(unrecordedLabel({ nodes: ['w1'], from: at('00:00:00'), to: at('17:30:00'), seconds: 3000 }))
      .toBe('w1 · not recorded · 2026/12/29 08:00:00 – 2026/12/30 01:30:00 · 50 min 0 s of 17 h 30 min')
  })
  it('gives only the length when all of it was not recorded', () => {
    expect(unrecordedLabel({ nodes: ['w1'], from: at('01:00:00'), to: at('01:04:20'), seconds: 260 }))
      .toBe('w1 · not recorded · 2026/12/29 09:00:00 – 09:04:20 · 4 min 20 s')
  })
  it('names up to three nodes and counts more', () => {
    expect(unrecordedLabel({ nodes: ['m1', 'w1', 'w2'], from: at('06:02:11'), to: at('06:03:16') }))
      .toBe('m1, w1, w2 · not recorded · 2026/12/29 14:02:11 – 14:03:16 · 1 min 5 s')
    expect(unrecordedLabel({ nodes: ['m1', 'w1', 'w2', 'w3'], from: at('06:02:11'), to: at('08:07:11') }))
      .toBe('4 nodes · not recorded · 2026/12/29 14:02:11 – 16:07:11 · 2 h 5 min')
  })
})

describe('periodText', () => {
  it('gives the day once when it ends the day it began', () => {
    expect(periodText(at('00:36:02'), at('00:36:07'))).toBe('2026/12/29 08:36:02 – 08:36:07')
  })
  it('gives both days otherwise', () => {
    expect(periodText(at('15:59:58'), at('16:00:03'))).toBe('2026/12/29 23:59:58 – 2026/12/30 00:00:03')
  })
  it('ends in a dash while it lasts', () => {
    expect(periodText(at('06:02:11'))).toBe('2026/12/29 14:02:11 –')
  })
})

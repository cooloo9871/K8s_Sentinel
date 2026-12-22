import { describe, expect, it } from 'vitest'
import { changed, saveChanged, summary, type Part } from './retentionSave'

const NAMES = ['Security Events', 'Admission Events', 'Network Topology']

// Three parts, all edited, over a server that holds a value for each and
// counts what it is sent. refusing: it answers no and keeps what it has.
// deaf: it applies what it is sent but the answer never arrives.
// unreachable: nothing reaches it, neither a save nor the reload after.
function parts({ refusing = [] as string[], deaf = [] as string[], unreachable = [] as string[], edited = NAMES } = {}) {
  const sent: string[] = [], reloaded: string[] = []
  const server: Record<string, unknown> = Object.fromEntries(NAMES.map(n => [n, { days: 1 }]))
  const list: Part[] = NAMES.map(name => ({
    name,
    saved: { days: 1 },
    value: edited.includes(name) ? { days: 2 } : { days: 1 },
    set: async (v: unknown) => {
      if (unreachable.includes(name)) throw new Error('Network Error')
      sent.push(name)
      if (refusing.includes(name)) throw new Error(`${name} refused`)
      server[name] = v
      if (deaf.includes(name)) throw new Error('Network Error')
      return v
    },
    get: async () => {
      if (unreachable.includes(name)) throw new Error('Network Error')
      reloaded.push(name)
      return server[name]
    },
  }))
  return { list, sent, reloaded, server }
}

describe('changed', () => {
  it('is false until both sides are loaded', () => {
    expect(changed({ value: null, saved: null })).toBe(false)
    expect(changed({ value: { days: 2 }, saved: null })).toBe(false)
  })
  it('compares what the form holds with what the server holds', () => {
    expect(changed({ value: { days: 1 }, saved: { days: 1 } })).toBe(false)
    expect(changed({ value: { days: 2 }, saved: { days: 1 } })).toBe(true)
  })
  it('does not mind the order the server lists the fields in', () => {
    expect(changed({ value: { ttlDays: 7, maxEvents: 10 }, saved: { maxEvents: 10, ttlDays: 7 } })).toBe(false)
  })
  it('is true while it is not known what the server holds, whatever the form holds', () => {
    expect(changed({ value: { days: 1 }, saved: { days: 1 }, unconfirmed: true })).toBe(true)
  })
})

describe('saveChanged', () => {
  it('sends every edited part, in order, and reports each as saved', async () => {
    const { list, sent, reloaded } = parts()
    const out = await saveChanged(list)
    expect(sent).toEqual(NAMES)
    expect(reloaded).toEqual([])
    expect(out).toEqual(NAMES.map(name => ({ name, state: 'saved', saved: { days: 2 } })))
    expect(summary(out)).toEqual({ ok: true, text: 'Retention updated.' })
  })

  it('sends nothing for a part that was not edited', async () => {
    const { list, sent } = parts({ edited: ['Admission Events'] })
    const out = await saveChanged(list)
    expect(sent).toEqual(['Admission Events'])
    expect(out.map(o => o.name)).toEqual(['Admission Events'])
  })

  it('sends nothing at all when nothing was edited', async () => {
    const { list, sent } = parts({ edited: [] })
    expect(await saveChanged(list)).toEqual([])
    expect(sent).toEqual([])
  })

  it('does not send a part that never loaded', async () => {
    const { list, sent } = parts()
    list[0].saved = null
    list[0].value = null
    await saveChanged(list)
    expect(sent).toEqual(['Admission Events', 'Network Topology'])
  })

  it('sends a part again while it is not known what the server holds, even if the form holds the old value', async () => {
    const { list, sent } = parts({ edited: [] })
    list[1].unconfirmed = true
    const out = await saveChanged(list)
    expect(sent).toEqual(['Admission Events'])
    expect(out).toEqual([{ name: 'Admission Events', state: 'saved', saved: { days: 1 } }])
  })

  // Each request failing in turn, in each of the three ways a request fails.
  for (const bad of NAMES) {
    const kept = NAMES.filter(n => n !== bad)

    it(`${bad} refused: the others are still sent and saved, and it is reloaded and reported with the reason and what the server holds`, async () => {
      const { list, sent, reloaded } = parts({ refusing: [bad] })
      const out = await saveChanged(list)
      expect(sent).toEqual(NAMES)
      expect(reloaded).toEqual([bad])
      for (const o of out) {
        if (o.name === bad) expect(o).toEqual({ name: bad, state: 'not saved', error: `${bad} refused`, saved: { days: 1 } })
        else expect(o).toEqual({ name: o.name, state: 'saved', saved: { days: 2 } })
      }
      expect(summary(out)).toEqual({ ok: false, text: `Saved: ${kept.join(', ')}. Not saved: ${bad}.` })
    })

    it(`${bad} applied but the answer lost: it is reloaded, found to hold what was sent, and reported as saved`, async () => {
      const { list, reloaded } = parts({ deaf: [bad] })
      const out = await saveChanged(list)
      expect(reloaded).toEqual([bad])
      expect(out).toEqual(NAMES.map(name => ({ name, state: 'saved', saved: { days: 2 } })))
      expect(summary(out)).toEqual({ ok: true, text: 'Retention updated.' })
    })

    it(`${bad} unreachable for the save and the reload: nothing is claimed about it`, async () => {
      const { list } = parts({ unreachable: [bad] })
      const out = await saveChanged(list)
      expect(out.find(o => o.name === bad)).toEqual({ name: bad, state: 'unknown', error: 'Network Error' })
      expect(summary(out)).toEqual({ ok: false, text: `Saved: ${kept.join(', ')}. Not confirmed: ${bad}.` })
    })
  }

  it('reports what the server holds now when someone else changed it meanwhile', async () => {
    const { list, server } = parts({ refusing: ['Network Topology'], edited: ['Network Topology'] })
    server['Network Topology'] = { days: 6 }
    expect(await saveChanged(list)).toEqual([{ name: 'Network Topology', state: 'not saved', error: 'Network Topology refused', saved: { days: 6 } }])
  })

  it('reports all three when all three are refused', async () => {
    const { list } = parts({ refusing: NAMES })
    const out = await saveChanged(list)
    expect(out.every(o => o.state === 'not saved')).toBe(true)
    expect(summary(out)).toEqual({ ok: false, text: `Not saved: ${NAMES.join(', ')}.` })
  })

  it('lists saved, not saved and not confirmed apart', async () => {
    const { list } = parts({ refusing: ['Admission Events'], unreachable: ['Network Topology'] })
    expect(summary(await saveChanged(list))).toEqual({ ok: false, text: 'Saved: Security Events. Not saved: Admission Events. Not confirmed: Network Topology.' })
  })

  it('names the part when a failure carries no message', async () => {
    const { list } = parts({ edited: ['Network Topology'] })
    list[2].set = async () => { throw new Error('') }
    const out = await saveChanged(list)
    expect(out[0]).toEqual({ name: 'Network Topology', state: 'not saved', error: 'Failed to update Network Topology retention.', saved: { days: 1 } })
  })
})

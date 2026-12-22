import { describe, expect, it } from 'vitest'
import { changed, saveChanged, summary, type Part } from './retentionSave'

const NAMES = ['Security Events', 'Admission Events', 'Network Topology']

// Three parts, all edited, whose requests are counted. failing: the names whose request is refused.
function parts(failing: string[] = [], edited: string[] = NAMES) {
  const sent: string[] = []
  const list: Part[] = NAMES.map(name => ({
    name,
    saved: { days: 1 },
    value: edited.includes(name) ? { days: 2 } : { days: 1 },
    set: async (v: unknown) => {
      sent.push(name)
      if (failing.includes(name)) throw new Error(`${name} refused`)
      return v
    },
  }))
  return { list, sent }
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
})

describe('saveChanged', () => {
  it('sends every edited part, in order, and reports each as kept', async () => {
    const { list, sent } = parts()
    const out = await saveChanged(list)
    expect(sent).toEqual(NAMES)
    expect(out).toEqual(NAMES.map(name => ({ name, ok: true, saved: { days: 2 } })))
    expect(summary(out)).toEqual({ ok: true, text: 'Retention updated.' })
  })

  it('sends nothing for a part that was not edited', async () => {
    const { list, sent } = parts([], ['Admission Events'])
    const out = await saveChanged(list)
    expect(sent).toEqual(['Admission Events'])
    expect(out.map(o => o.name)).toEqual(['Admission Events'])
  })

  it('sends nothing at all when nothing was edited', async () => {
    const { list, sent } = parts([], [])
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

  // Each request failing in turn: the other two are still sent and kept, and
  // the one that failed is named with what the server said.
  for (const bad of NAMES) {
    it(`goes on past a refusal of ${bad} and says which were kept`, async () => {
      const { list, sent } = parts([bad])
      const out = await saveChanged(list)
      expect(sent).toEqual(NAMES)
      for (const o of out) {
        if (o.name === bad) expect(o).toEqual({ name: bad, ok: false, error: `${bad} refused` })
        else expect(o).toEqual({ name: o.name, ok: true, saved: { days: 2 } })
      }
      const kept = NAMES.filter(n => n !== bad)
      expect(summary(out)).toEqual({ ok: false, text: `Saved: ${kept.join(', ')}. Not saved: ${bad}.` })
    })

    it(`after a refusal of ${bad}, saving again sends only ${bad}`, async () => {
      const first = parts([bad])
      const out = await saveChanged(first.list)
      // What the page does with the outcomes: a kept part now holds what the server returned.
      const second = parts()
      second.list.forEach((p, i) => { const o = out[i]; if (o.ok) { p.saved = o.saved; p.value = o.saved } })
      const again = await saveChanged(second.list)
      expect(second.sent).toEqual([bad])
      expect(summary(again)).toEqual({ ok: true, text: 'Retention updated.' })
    })
  }

  it('reports all three when all three are refused', async () => {
    const { list } = parts(NAMES)
    const out = await saveChanged(list)
    expect(out.every(o => !o.ok)).toBe(true)
    expect(summary(out)).toEqual({ ok: false, text: `Not saved: ${NAMES.join(', ')}.` })
  })

  it('names the part when a failure carries no message', async () => {
    const { list } = parts()
    list[2].set = async () => { throw new Error('') }
    const out = await saveChanged(list)
    expect(out[2]).toEqual({ name: 'Network Topology', ok: false, error: 'Failed to update Network Topology retention.' })
  })
})

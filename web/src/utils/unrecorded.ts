import { formatTWTime } from './time'

// A time in which no stream was open to a node's agent, as
// /api/security-events/unrecorded gives it. Without `to` it still lasts.
export interface Unrecorded {
  node: string
  from: string
  to?: string
  // Set when it stands for the node's oldest periods, which are no longer
  // kept one by one: how many seconds between from and to were not recorded.
  seconds?: number
}

// A row of the events list that stands for such a time: of one node, or of
// several that were not recorded at the same time.
export interface UnrecordedRow {
  nodes: string[]
  from: string
  to?: string
  seconds?: number
}

export type EventOrGap<E> = { event: E } | { gap: UnrecordedRow }

const ms = (iso: string | undefined) => (iso ? Date.parse(iso) : Infinity)

/**
 * The events with the unrecorded periods among them, each above the first
 * event older than its start, and those that still last at the top. A period
 * of under a second is not a row. Periods that begin and end within a second
 * of each other, with no event between them, are one row: when Sentinel itself
 * restarts, every node has one. One that stands for several is a row of its
 * own.
 */
export function withUnrecorded<E extends { time: string }>(events: E[], periods: Unrecorded[]): EventOrGap<E>[] {
  const shown = periods
    .filter(p => ms(p.to) - ms(p.from) >= 1000)
    .sort((a, b) => Number(!!a.to) - Number(!!b.to) || ms(b.from) - ms(a.from))
  const together = (a: string | undefined, b: string | undefined) => (a && b ? Math.abs(ms(a) - ms(b)) <= 1000 : a === b)
  // before[i] are the rows above event i; before[events.length], below them all.
  const before: UnrecordedRow[][] = events.map(() => [])
  before.push([])
  const times = events.map(e => Date.parse(e.time))
  for (const p of shown) {
    // One that still lasts is above everything: no event of its node is newer.
    let i = p.to ? times.findIndex(t => t < ms(p.from)) : 0
    if (i < 0) i = events.length
    const row = p.seconds ? undefined : before[i].find(r =>
      !r.seconds && !r.nodes.includes(p.node) && together(r.from, p.from) && together(r.to, p.to))
    if (!row) {
      before[i].push({ nodes: [p.node], from: p.from, to: p.to, ...(p.seconds ? { seconds: p.seconds } : {}) })
      continue
    }
    row.nodes = [...row.nodes, p.node].sort()
    if (ms(p.from) < ms(row.from)) row.from = p.from
    if (p.to && ms(p.to) > ms(row.to)) row.to = p.to
  }
  return before.flatMap((gaps, i) => [
    ...gaps.map(gap => ({ gap })),
    ...(i < events.length ? [{ event: events[i] }] : []),
  ])
}

/** "2026/12/29 08:36:02 – 08:36:07", and "2026/12/29 14:02:11 –" while it lasts. */
export function periodText(from: string, to?: string): string {
  const a = formatTWTime(from)
  if (!to) return `${a} –`
  const b = formatTWTime(to)
  return `${a} – ${b.slice(0, 10) === a.slice(0, 10) ? b.slice(11) : b}`
}

// "4 s", "1 min 5 s", "2 h 5 min", "3 d 4 h".
function length(s: number): string {
  if (s < 60) return `${s} s`
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`
  return `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h`
}

// Between the two times as they are written, which are whole seconds.
const span = (from: string, to: string) => length(Math.floor(ms(to) / 1000) - Math.floor(ms(from) / 1000))

/**
 * "w2 · not recorded · 2026/12/29 14:02:11 – 14:02:15 · 4 s". More than three
 * nodes are counted, and named when `named` asks. One that stands for several
 * periods ends "· 50 min 0 s of 17 h 30 min".
 */
export function unrecordedLabel(row: UnrecordedRow, named = false): string {
  const who = row.nodes.length > 3 && !named ? `${row.nodes.length} nodes` : row.nodes.join(', ')
  const text = `${who} · not recorded · ${periodText(row.from, row.to)}`
  if (!row.to) return text
  return `${text} · ${row.seconds ? `${length(Math.round(row.seconds))} of ` : ''}${span(row.from, row.to)}`
}

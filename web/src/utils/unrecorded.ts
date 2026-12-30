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
  // Set when it stands for several rows of these nodes with no event between
  // them: those rows, the latest first.
  parts?: UnrecordedRow[]
}

export type EventOrGap<E> = { event: E } | { gap: UnrecordedRow }

const ms = (iso: string | undefined) => (iso ? Date.parse(iso) : Infinity)

// A row with its two times as numbers, Infinity for an end that is not yet,
// and the seconds of it that were not recorded: of the node that has the most.
interface Placed { gap: UnrecordedRow; from: number; to: number; not: number }

const near = (a = Infinity, b = Infinity, by: number) => a === b || Math.abs(a - b) <= by

// The rows between two events. Those of the same nodes that have ended are
// one, which says how much of its time was not recorded.
function between(rows: Placed[]): UnrecordedRow[] {
  const out: UnrecordedRow[] = []
  const sets = new Map<string, Placed[]>()
  for (const r of rows) {
    const key = r.gap.nodes.join()
    if (!r.gap.to) out.push(r.gap)
    else if (!sets.get(key)?.push(r)) sets.set(key, [r])
  }
  for (const set of sets.values()) {
    if (set.length === 1) {
      out.push(set[0].gap)
      continue
    }
    const first = set.reduce((a, b) => (b.from < a.from ? b : a))
    const last = set.reduce((a, b) => (b.to > a.to ? b : a))
    const seconds = set.reduce((sum, r) => sum + r.not, 0)
    out.push({
      nodes: first.gap.nodes, from: first.gap.from, to: last.gap.to,
      seconds: Math.min(seconds, (last.to - first.from) / 1000),
      parts: set.map(r => r.gap),
    })
  }
  return out
}

/**
 * The events with the unrecorded periods among them, each above the first
 * event older than its start, and those that still last at the top. A period
 * of under a second is not a row. Periods that begin and end within a second
 * of each other, with no event between them, are one row: when Sentinel itself
 * restarts, every node has one. So are the rows of the same nodes with no
 * event between them, whatever the times. No row says that more was not
 * recorded than the time it spans.
 */
export function withUnrecorded<E extends { time: string }>(events: E[], periods: Unrecorded[]): EventOrGap<E>[] {
  // Every date is parsed here, once: the page builds this on each render.
  const shown = periods
    .map(p => ({ ...p, a: Date.parse(p.from), b: ms(p.to) }))
    .filter(p => p.b - p.a >= 1000)
    .sort((x, y) => Number(!!x.to) - Number(!!y.to) || y.a - x.a)
  // before[i] are the rows above event i; before[events.length], below them all.
  const before: Placed[][] = events.map(() => [])
  before.push([])
  const times = events.map(e => Date.parse(e.time))
  for (const p of shown) {
    // One that still lasts is above everything: no event of its node is newer.
    let i = p.to ? times.findIndex(t => t < p.a) : 0
    if (i < 0) i = events.length
    const not = Math.min(p.seconds || Infinity, (p.b - p.a) / 1000)
    const seconds = p.seconds ? not : undefined
    const row = before[i].find(r => !r.gap.nodes.includes(p.node) &&
      near(r.from, p.a, 1000) && near(r.to, p.b, 1000) && near(r.gap.seconds, seconds, 1))
    if (!row) {
      before[i].push({ gap: { nodes: [p.node], from: p.from, to: p.to, ...(seconds ? { seconds } : {}) }, from: p.a, to: p.b, not })
      continue
    }
    const gap = row.gap
    gap.nodes = [...gap.nodes, p.node].sort()
    if (p.a < row.from) [row.from, gap.from] = [p.a, p.from]
    if (p.b > row.to) [row.to, gap.to] = [p.b, p.to]
    if (not > row.not) row.not = not
    if (seconds) gap.seconds = row.not
  }
  return before.flatMap((rows, i) => [
    ...between(rows).map(gap => ({ gap })),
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

/**
 * "w2 · not recorded · 2026/12/29 14:02:11 – 14:02:15 · 4 s". More than three
 * nodes are counted, and named when `named` asks. One that stands for several
 * periods ends "· 50 min 0 s of 17 h 30 min".
 */
export function unrecordedLabel(row: UnrecordedRow, named = false): string {
  const who = row.nodes.length > 3 && !named ? `${row.nodes.length} nodes` : row.nodes.join(', ')
  const text = `${who} · not recorded · ${periodText(row.from, row.to)}`
  if (!row.to) return text
  // Between the two times as they are written, which are whole seconds.
  const span = Math.floor(ms(row.to) / 1000) - Math.floor(ms(row.from) / 1000)
  const not = Math.round(row.seconds ?? span)
  return `${text} · ${not < span ? `${length(not)} of ` : ''}${length(span)}`
}

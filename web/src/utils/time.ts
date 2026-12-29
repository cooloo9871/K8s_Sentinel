// Every date, time and number the console shows is written here, so that none
// of it follows the browser's language. No other file may call a
// locale-dependent API: utils/englishOnly.test.ts fails when one does.

const TZ = 'Asia/Taipei'

// Only the digits are taken from this, never its words or its order.
const parts = new Intl.DateTimeFormat('en-US', {
  timeZone: TZ,
  hourCycle: 'h23',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
})

function fields(d: Date): Record<string, string> {
  return Object.fromEntries(parts.formatToParts(d).map(p => [p.type, p.value]))
}

/**
 * Formats an ISO timestamp string in Taiwan time (UTC+8) as
 * "2026/12/28 14:07:08". Returns '—' for empty input.
 */
export function formatTWTime(iso: string | undefined | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (isNaN(d.getTime())) return iso
  const f = fields(d)
  return `${f.year}/${f.month}/${f.day} ${f.hour}:${f.minute}:${f.second}`
}

/** The day alone, "2026/12/28". */
export function formatTWDate(iso: string | undefined | null): string {
  const s = formatTWTime(iso)
  return /^\d{4}\//.test(s) ? s.slice(0, 10) : s
}

/** Without the year or the seconds, "12/28 14:07". */
export function formatTWShort(iso: string | undefined | null): string {
  const s = formatTWTime(iso)
  return /^\d{4}\//.test(s) ? s.slice(5, 16) : s
}

/**
 * The instant a typed "2026/12/28 14:07" means in Taiwan time, or NaN while it
 * is not a date. Without a time it is the start of that day. Dashes are taken
 * for slashes.
 */
export function parseTWTime(text: string): number {
  const m = /^(\d{4})[/-](\d{1,2})[/-](\d{1,2})(?:[ T]+(\d{1,2}):(\d{2}))?$/.exec(text.trim())
  if (!m) return NaN
  const two = (s: string | undefined) => (s ?? '0').padStart(2, '0')
  const day = `${m[1]}/${two(m[2])}/${two(m[3])}`
  const t = new Date(`${day.replace(/\//g, '-')}T${two(m[4])}:${two(m[5])}:00+08:00`).getTime()
  // 02/31 is not read as a day in March.
  return !isNaN(t) && formatTWDate(new Date(t).toISOString()) === day ? t : NaN
}

/** A count with thousands separators: "1,234,567". */
export function formatCount(n: number): string {
  return n.toLocaleString('en-US')
}

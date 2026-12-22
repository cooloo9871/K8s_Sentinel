// The Event Retention page has one Save over three settings, each kept by its
// own request. What is here decides which requests go out and says, for each,
// what the server holds afterwards, so the page never has to guess.

export interface Part {
  name: string
  // What the form holds, and what the server last said it holds. Null until loaded.
  value: unknown
  saved: unknown
  // A save went unanswered and so did the reload after it: what the server
  // holds is not known, so `saved` cannot be trusted until a request is answered.
  unconfirmed?: boolean
  set: (value: unknown) => Promise<unknown>
  get: () => Promise<unknown>
}

// saved: the server holds what was sent. not saved: it answered, and holds
// `saved`, which is something else. unknown: it has not been heard from.
export type Outcome =
  | { name: string; state: 'saved'; saved: unknown }
  | { name: string; state: 'not saved'; error: string; saved: unknown }
  | { name: string; state: 'unknown'; error: string }

// Whether two settings hold the same, in whatever order their fields come.
export function same(a: unknown, b: unknown): boolean {
  const text = (v: unknown) => JSON.stringify(v && typeof v === 'object' ? Object.entries(v).sort(([x], [y]) => x.localeCompare(y)) : v)
  return text(a) === text(b)
}

export function changed(p: Pick<Part, 'value' | 'saved' | 'unconfirmed'>): boolean {
  return p.value !== null && p.saved !== null && (p.unconfirmed === true || !same(p.value, p.saved))
}

// Sends each part that differs from what the server holds, one after another,
// and goes on past a failure: the three are independent, and each request
// replaces its whole setting, so sending one again does no harm. A part that
// is already saved is not sent, which is what makes pressing Save again after
// a partial failure a retry of only what failed.
//
// A failed request says little about the server: it may have refused, or
// applied the change and lost the answer on the way back. So the setting is
// read again, and what is reported is what that found.
export async function saveChanged(parts: Part[]): Promise<Outcome[]> {
  const out: Outcome[] = []
  for (const p of parts) {
    if (!changed(p)) continue
    try {
      out.push({ name: p.name, state: 'saved', saved: await p.set(p.value) })
    } catch (e) {
      const error = e instanceof Error && e.message ? e.message : `Failed to update ${p.name} retention.`
      try {
        const saved = await p.get()
        out.push(same(saved, p.value) ? { name: p.name, state: 'saved', saved } : { name: p.name, state: 'not saved', error, saved })
      } catch {
        out.push({ name: p.name, state: 'unknown', error })
      }
    }
  }
  return out
}

// One line for the whole Save: what was saved, what was not, and what nobody answered for.
export function summary(outcomes: Outcome[]): { ok: boolean; text: string } {
  const names = (state: Outcome['state']) => outcomes.filter(o => o.state === state).map(o => o.name).join(', ')
  if (outcomes.every(o => o.state === 'saved')) return { ok: true, text: 'Retention updated.' }
  const text = [['Saved', names('saved')], ['Not saved', names('not saved')], ['Not confirmed', names('unknown')]]
    .filter(([, list]) => list).map(([label, list]) => `${label}: ${list}.`).join(' ')
  return { ok: false, text }
}

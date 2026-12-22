// The Event Retention page has one Save over three settings, each kept by its
// own request. What is here decides which requests go out and says, for each,
// whether it was kept, so the page never has to guess.

export interface Part<T = unknown> {
  name: string
  // What the form holds, and what the server last said it holds. Null until loaded.
  value: T | null
  saved: T | null
  set: (value: T) => Promise<T>
}

export type Outcome<T = unknown> =
  | { name: string; ok: true; saved: T }
  | { name: string; ok: false; error: string }

export function changed(p: Pick<Part, 'value' | 'saved'>): boolean {
  return p.value !== null && p.saved !== null && JSON.stringify(p.value) !== JSON.stringify(p.saved)
}

// Sends each part that differs from what the server holds, one after another,
// and goes on past a refusal: the three are independent, and each request
// replaces its whole setting, so sending one again does no harm. A part that
// is already saved is not sent, which is what makes pressing Save again after
// a partial failure a retry of only what failed.
export async function saveChanged(parts: Part[]): Promise<Outcome[]> {
  const out: Outcome[] = []
  for (const p of parts) {
    if (!changed(p)) continue
    try {
      out.push({ name: p.name, ok: true, saved: await p.set(p.value) })
    } catch (e) {
      out.push({ name: p.name, ok: false, error: e instanceof Error && e.message ? e.message : `Failed to update ${p.name} retention.` })
    }
  }
  return out
}

// One line for the whole Save: what was kept and what was not.
export function summary(outcomes: Outcome[]): { ok: boolean; text: string } {
  const kept = outcomes.filter(o => o.ok).map(o => o.name)
  const lost = outcomes.filter(o => !o.ok).map(o => o.name)
  if (lost.length === 0) return { ok: true, text: 'Retention updated.' }
  return { ok: false, text: (kept.length ? `Saved: ${kept.join(', ')}. ` : '') + `Not saved: ${lost.join(', ')}.` }
}

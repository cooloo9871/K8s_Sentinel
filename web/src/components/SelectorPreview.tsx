import { useEffect, useRef, useState } from 'react'
import { selectorApi, type SelectorPreviewResult } from '../api/client'
import { useAuth } from '../layout/AuthContext'

// The most damaging policy mistake is a selector that matches something other
// than what the author meant: nothing (a typo selects no pods and the policy
// silently governs nothing) or everything. This line answers "which pods would
// this govern, right now" while the selector is being typed, which is the
// cheapest place to catch either.
export function SelectorPreview({ namespace, matchLabels, tracing, onContainers }: {
  // "" means every namespace.
  namespace: string
  matchLabels: Record<string, string>
  // For a Tracing Policy, with the containers it names: the pods are then the
  // ones the server works out as Tetragon selects them, which is also what the
  // policy list counts.
  tracing?: { containers: string[] }
  // Told the containers of the pods selected, and none when they are not known.
  onContainers?: (names: string[]) => void
}) {
  // The result is keyed by the request that produced it, so an answer for an
  // earlier selector is never rendered under the current one. Warnings here
  // point in opposite directions (red for nothing, amber for everything), and
  // a stale total showed the wrong one for the debounce-plus-roundtrip window.
  const [result, setResult] = useState<{ key: string; data: SelectorPreviewResult } | null>(null)
  const [failedKey, setFailedKey] = useState<string | null>(null)
  // The debounce is for typing, not for arriving: applied to the first render
  // it would leave the line blank for half a second every time the form opens.
  const rendered = useRef(false)

  const containers = (tracing?.containers ?? []).map(c => c.trim()).filter(Boolean)
  const key = namespace + '\u0000' + JSON.stringify(matchLabels) + '\u0000' + JSON.stringify(containers)
  const hasLabels = Object.keys(matchLabels).length > 0
  // Everything in the cluster needs no query to describe, and asking would
  // list every pod there is on each keystroke.
  const wholeCluster = !hasLabels && namespace === '' && containers.length === 0
  // An account limited to namespaces cannot ask about every namespace, and
  // cannot make a policy for them either: it has a namespace to choose first.
  const { limited } = useAuth()
  const needsNamespace = limited && namespace === ''

  useEffect(() => {
    if (wholeCluster || needsNamespace) { onContainers?.([]); return }
    let stale = false
    const delay = rendered.current ? 400 : 0
    rendered.current = true
    const t = setTimeout(() => {
      selectorApi.preview(namespace, matchLabels, tracing && { containers })
        .then(r => { if (!stale) { setResult({ key, data: r }); onContainers?.(r.containers ?? []) } })
        .catch(() => { if (!stale) { setFailedKey(key); onContainers?.([]) } })
    }, delay)
    return () => { stale = true; clearTimeout(t) }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key])

  const where = namespace ? `in ${namespace}` : 'in the cluster'

  if (needsNamespace) {
    return null
  }
  if (wholeCluster) {
    return (
      <p className="text-[11px] text-amber-600">
        No labels: selects every pod in the cluster.
      </p>
    )
  }
  // A selector the apiserver refuses must not make the preview silently
  // vanish: the one time the line disappears is exactly when the input needs
  // a look.
  if (failedKey === key) {
    return (
      <p className="text-[11px] text-muted-foreground">
        Preview unavailable for this selector.
      </p>
    )
  }
  if (result?.key !== key) return null
  const { total, pods } = result.data

  // Naming a container narrows the selection as a label does.
  const named = containers.length > 0
  const every = !hasLabels && !named
  if (total === 0) {
    if (every) {
      return (
        <p className="text-[11px] text-amber-600">
          No labels: selects every pod {where}, currently none.
        </p>
      )
    }
    // With pods that carry the labels, it is the containers named that
    // select nothing: none of them runs there.
    const byContainer = named && (!hasLabels || (result.data.containers ?? []).length > 0)
    return (
      <p className="text-[11px] text-destructive">
        Selects no pods {where} right now. {byContainer
          ? 'None of the containers named is running.'
          : 'A typo in a label selects nothing, silently.'}
      </p>
    )
  }
  const names = pods.map(p => (namespace ? p.name : `${p.namespace}/${p.name}`))
  const shown = names.slice(0, 5).join(', ')
  const more = total - Math.min(5, names.length)
  return (
    <p className={`text-[11px] ${every ? 'text-amber-600' : 'text-muted-foreground'}`}>
      {every
        ? `No labels: selects every pod ${where}, currently ${total}. `
        : `Selects ${total} pod${total === 1 ? '' : 's'} ${where}: `}
      {shown}{more > 0 ? ` and ${more} more` : ''}
    </p>
  )
}

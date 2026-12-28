import type { ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'

// What an account, or a group's members, may reach: the whole cluster, or
// some namespaces that are ticked. `children` goes under the list.
export function AccessPicker({ limited, onLimited, chosen, onChosen, namespaces, label, children }: {
  limited: boolean
  onLimited: (v: boolean) => void
  chosen: string[]
  onChosen: (v: string[]) => void
  namespaces: string[]
  label?: string
  children?: ReactNode
}) {
  // A namespace that was given and has since been deleted is still listed,
  // so it can be seen and unticked.
  const all = [...new Set([...namespaces, ...chosen])].sort()
  return (
    <div className="flex flex-col gap-2" role={label ? 'group' : undefined} aria-label={label}>
      <div className="flex gap-2">
        <Button size="sm" variant={!limited ? 'default' : 'outline'} aria-pressed={!limited} onClick={() => onLimited(false)}>Whole cluster</Button>
        <Button size="sm" variant={limited ? 'default' : 'outline'} aria-pressed={limited} onClick={() => onLimited(true)}>Selected namespaces</Button>
      </div>
      {limited && (
        <>
          <div className="max-h-48 overflow-y-auto rounded-md border p-2">
            {all.length === 0 && <p className="text-xs text-muted-foreground">No namespaces available</p>}
            {all.map(ns => (
              <label key={ns} className="flex cursor-pointer items-center gap-2 py-1 text-sm">
                <Checkbox
                  checked={chosen.includes(ns)}
                  onCheckedChange={on => onChosen(on ? [...chosen, ns] : chosen.filter(x => x !== ns))}
                />
                <span className="font-mono text-xs">{ns}</span>
              </label>
            ))}
          </div>
          {children}
        </>
      )}
    </div>
  )
}

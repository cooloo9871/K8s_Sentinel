import type { ComponentProps, ReactNode } from 'react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { CommaListInput } from './CommaListInput'
import { DeliveryBadge, type DeliveryStatus } from './DeliveryBadge'
import { cn } from '@/lib/utils'

// What the settings pages share, so they cannot drift apart again:
// a list is a full-width table; anything that is filled in is a card of one
// width; a label sits above its field; the action that saves is the last
// thing on the page, at the bottom right of what it saves.
export const FORM_WIDTH = 'max-w-3xl'

export function Field({ label, htmlFor, required, className, children }: {
  label: string
  htmlFor?: string
  required?: boolean
  className?: string
  children: ReactNode
}) {
  return (
    <div className={cn('flex flex-col gap-1', className)}>
      <Label htmlFor={htmlFor} className="text-xs">
        {label}{required && <span className="text-destructive">*</span>}
      </Label>
      {children}
    </div>
  )
}

export function FormActions({ children }: { children: ReactNode }) {
  return <div className="flex justify-end gap-2">{children}</div>
}

// A cell of a list whose text can be any length: a name, an address, a list of
// namespaces. It wraps, and a word longer than its column breaks, so the
// columns after it, the row's actions last, stay on the page. It keeps a width
// that can still be read; a window too narrow for that scrolls the table.
export const CELL_WRAP = 'min-w-24 whitespace-normal wrap-anywhere'

// The actions of a row: side by side where there is room, else on two lines.
export function RowActions({ children }: { children: ReactNode }) {
  return <div className="flex min-w-32 flex-wrap justify-end gap-1 2xl:flex-nowrap">{children}</div>
}

// An action on a row of a list.
export function RowAction({ destructive, className, ...props }: ComponentProps<typeof Button> & { destructive?: boolean }) {
  return (
    <Button variant="ghost" size="sm"
      className={cn('h-7 px-2 text-xs', destructive && 'text-destructive hover:text-destructive', className)}
      {...props} />
  )
}

function Ticks<T extends string>({ options, value, onChange }: {
  options: { value: T; label: string }[]
  value: string[]
  onChange: (v: string[]) => void
}) {
  return (
    <div className="flex h-8 items-center gap-4">
      {options.map(o => (
        <label key={o.value} className="flex cursor-pointer select-none items-center gap-2 text-sm">
          <Checkbox checked={value.includes(o.value)}
            onCheckedChange={on => onChange(on ? [...value, o.value] : value.filter(x => x !== o.value))} />
          {o.label}
        </label>
      ))}
    </div>
  )
}

// Which events go to a destination. Alerts and Syslog ask the same four
// things, in the same order.
export interface EventFilter { eventTypes: string[]; severities: string[]; namespaces: string[]; policies: string[] }

// audit: the destination can also take the Audit Log; three types need the row.
export function EventFilterFields({ value, onChange, audit }: { value: EventFilter; onChange: (patch: Partial<EventFilter>) => void; audit?: boolean }) {
  // The Audit Log is sent whole: the rest is for the events.
  const events = value.eventTypes.length === 0 || value.eventTypes.some(t => t !== 'audit')
  return (
    <>
      <Field label="Event type" className={audit ? 'col-span-4' : 'col-span-2'}>
        <Ticks value={value.eventTypes} onChange={eventTypes => onChange({ eventTypes })}
          options={[{ value: 'security', label: 'Security Events' }, { value: 'admission', label: 'Admission Events' },
            ...(audit ? [{ value: 'audit', label: 'Audit Log' }] : [])]} />
      </Field>
      {events && <>
      <Field label="Severity" className={audit ? 'col-span-2 col-start-1' : 'col-span-2'}>
        <Ticks value={value.severities} onChange={severities => onChange({ severities })}
          options={[{ value: 'warning', label: 'Warning' }, { value: 'critical', label: 'Critical' }]} />
      </Field>
      <Field label="Namespaces (comma-separated)" className={audit ? 'col-span-2 col-start-1' : 'col-span-2'}>
        <CommaListInput names className="h-8 font-mono text-xs" placeholder="All namespaces"
          value={value.namespaces} onChange={namespaces => onChange({ namespaces })} />
      </Field>
      <Field label="Policies (comma-separated)" className="col-span-2">
        <CommaListInput names className="h-8 font-mono text-xs" placeholder="All policies"
          value={value.policies} onChange={policies => onChange({ policies })} />
      </Field>
      </>}
    </>
  )
}

export function SeverityBadges({ severities }: { severities: string[] }) {
  return (
    <div className="flex flex-wrap gap-1">
      {severities.map(s => (
        <Badge key={s} variant={s === 'critical' ? 'destructive' : 'outline'} className="text-[10px] capitalize">{s}</Badge>
      ))}
    </div>
  )
}

export function StatusBadges({ enabled, delivery }: { enabled: boolean; delivery?: DeliveryStatus }) {
  return (
    <div className="flex flex-wrap gap-1">
      <Badge variant={enabled ? 'default' : 'secondary'} className="text-[10px]">{enabled ? 'Enabled' : 'Disabled'}</Badge>
      <DeliveryBadge delivery={delivery} />
    </div>
  )
}

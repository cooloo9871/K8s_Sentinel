import { useState } from 'react'
import { Input } from '@/components/ui/input'

// A text field for a comma-separated list. The text is kept as typed and only
// read as a list on the way out: deriving the text from the list on every
// keystroke swallowed a trailing comma the moment it was typed, so a second
// value could not be entered by hand.
//
// With `names` the items are Kubernetes names, which hold no space and no
// semicolon. Those then separate as a comma does, names pasted one per line
// are a list, and on leaving the field it shows the list as it will be saved.
export function CommaListInput({ value, onChange, className, placeholder, names }: {
  value: string[]
  onChange: (list: string[]) => void
  className?: string
  placeholder?: string
  names?: boolean
}) {
  const [text, setText] = useState(value.join(', '))
  const read = (t: string) => t.split(names ? /[\s,;]+/ : ',').map(s => s.trim()).filter(Boolean)
  const update = (t: string) => { setText(t); onChange(read(t)) }
  return (
    <Input className={className} value={text} placeholder={placeholder}
      onChange={e => update(e.target.value)}
      onBlur={names ? () => setText(read(text).join(', ')) : undefined}
      onPaste={names ? e => {
        // A one-line field drops line breaks, which would join the names.
        const pasted = e.clipboardData.getData('text')
        if (!/[\r\n]/.test(pasted)) return
        e.preventDefault()
        const el = e.currentTarget
        update(el.value.slice(0, el.selectionStart ?? el.value.length) + pasted.replace(/[\r\n]+/g, ', ') + el.value.slice(el.selectionEnd ?? el.value.length))
      } : undefined} />
  )
}

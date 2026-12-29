import { useEffect, useState } from 'react'
import { lostEventsApi, type LostEvents as Lost } from '../api/client'
import { formatCount, formatTWTime } from '../utils/time'

export function lostLine(lost: Lost): string {
  // Audit requests of which not all could be read: what was in the rest, and
  // how many events, is not known.
  if (lost.requests) {
    return `Not read in full since ${formatTWTime(lost.since)}: ${formatCount(lost.requests)} audit ${lost.requests === 1 ? 'request' : 'requests'}`
  }
  const parts: string[] = []
  if (lost.critical) parts.push(`${formatCount(lost.critical)} critical`)
  if (lost.warning) parts.push(`${formatCount(lost.warning)} warning`)
  if (parts.length === 0) return ''
  return `Lost since ${formatTWTime(lost.since)}: ${parts.join(', ')}`
}

// Shown only when events of this list were received and could not be recorded.
export function LostEvents({ list }: { list: 'security' | 'admission' }) {
  const [lost, setLost] = useState<Lost | null>(null)

  useEffect(() => {
    let gone = false
    const read = () => lostEventsApi.get(list).then(l => { if (!gone) setLost(l) }).catch(() => {})
    read()
    const timer = setInterval(read, 15000)
    return () => { gone = true; clearInterval(timer) }
  }, [list])

  const line = lost ? lostLine(lost) : ''
  if (!lost || !line) return null
  return (
    <span role="status" className={`ml-auto ${lost.critical || lost.requests ? 'text-destructive' : 'text-amber-700'}`}>
      {line}
    </span>
  )
}

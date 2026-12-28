import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'
import { admissionRetentionApi, SESSION_CHECK } from '../api/client'
import type { AdmissionEvent } from '../api/client'
import { withBase } from '../utils/base'

interface AdmissionEventsContextValue {
  events: AdmissionEvent[]
  connected: boolean
  reconnect: () => void
  applyRetention: (maxWarnings: number, maxCriticals: number) => void
}

const AdmissionEventsContext = createContext<AdmissionEventsContextValue>({
  events: [],
  connected: false,
  reconnect: () => {},
  applyRetention: () => {},
})

export function useAdmissionEvents() {
  return useContext(AdmissionEventsContext)
}

interface Caps { maxWarnings: number; maxCriticals: number }

// The newest of each severity, up to its number, as the server keeps them:
// a warning is a warning and everything else counts as critical.
export function capBySeverity(events: AdmissionEvent[], { maxWarnings, maxCriticals }: Caps) {
  let warn = 0, crit = 0
  return events.filter(e => e.severity === 'warning' ? warn++ < maxWarnings : crit++ < maxCriticals)
}

export function AdmissionEventsProvider({ children }: { children: React.ReactNode }) {
  const [events, setEvents] = useState<AdmissionEvent[]>([])
  const [connected, setConnected] = useState(false)
  const esRef = useRef<EventSource | null>(null)
  const capRef = useRef<Caps>({ maxWarnings: 500, maxCriticals: 500 })

  const startSSE = useCallback(() => {
    esRef.current?.close()
    setEvents([])
    setConnected(false)

    const es = new EventSource(withBase('/api/admission-events/stream'))
    esRef.current = es
    es.onopen = () => setConnected(true)
    es.onmessage = (raw) => {
      try {
        const evt: AdmissionEvent = JSON.parse(raw.data)
        setEvents(prev => {
          // A repeat of a known event carries its new count and time, and
          // keeps its place.
          if (prev.some(x => x.id === evt.id)) return prev.map(x => x.id === evt.id ? evt : x)
          return capBySeverity([evt, ...prev], capRef.current)
        })
      } catch { /* ignore */ }
    }
    es.onerror = () => {
      setConnected(false)
      if (es.readyState === EventSource.CLOSED) window.dispatchEvent(new Event(SESSION_CHECK))
    }
  }, [])

  const reconnect = useCallback(() => {
    admissionRetentionApi.get()
      .then(r => { capRef.current = { maxWarnings: r.maxWarnings, maxCriticals: r.maxCriticals } })
      .catch(() => {})
      .finally(() => startSSE())
  }, [startSSE])

  const applyRetention = useCallback((maxWarnings: number, maxCriticals: number) => {
    capRef.current = { maxWarnings, maxCriticals }
    setEvents(prev => capBySeverity(prev, capRef.current))
  }, [])

  useEffect(() => {
    admissionRetentionApi.get()
      .then(r => { capRef.current = { maxWarnings: r.maxWarnings, maxCriticals: r.maxCriticals } })
      .catch(() => {})
      .finally(() => startSSE())
    return () => esRef.current?.close()
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <AdmissionEventsContext.Provider value={{ events, connected, reconnect, applyRetention }}>
      {children}
    </AdmissionEventsContext.Provider>
  )
}

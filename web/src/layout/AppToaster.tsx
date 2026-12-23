import { useEffect, useMemo } from 'react'
import { toast } from 'sonner'
import { Toaster } from '@/components/ui/sonner'
import { AUDIT_FULL } from '../api/client'

// Memoised because callers put it in dependency arrays. Returning a fresh object
// each render made every such array change on every render — a useCallback built
// on it was never stable, so an effect depending on that callback re-ran forever,
// refetching on every render it caused.
export function useToast() {
  return useMemo(() => ({
    success: (msg: string) => toast.success(msg),
    error: (msg: string) => toast.error(msg),
  }), [])
}

export function AppToaster({ children }: { children: React.ReactNode }) {
  // A change refused because the audit log cannot be written says so, on
  // whichever page it was made.
  useEffect(() => {
    const say = (e: Event) => { toast.error((e as CustomEvent<string>).detail, { id: AUDIT_FULL }) }
    window.addEventListener(AUDIT_FULL, say)
    return () => window.removeEventListener(AUDIT_FULL, say)
  }, [])
  return (
    <>
      {children}
      <Toaster position="top-right" />
    </>
  )
}

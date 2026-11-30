import { useEffect, useState } from 'react'
import { Card, CardHeader, CardContent } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { authApi, type AuthUser } from '../api/client'
import logoUrl from '../assets/sentinel-lockup-light.svg'

const SOURCE_KEY = 'sentinel-sign-in-source'

interface Props {
  onLogin: (user: AuthUser) => void
}

export function LoginPage({ onLogin }: Props) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  // The choice is there only when a directory is set up. Until the answer is
  // in, and when there is none, the page is the one it always was.
  const [ldap, setLdap] = useState(false)
  const [source, setSource] = useState<'local' | 'ldap'>('local')

  useEffect(() => {
    authApi.methods().then((m) => {
      if (!m.ldap) return
      setLdap(true)
      // Most who come are of the directory. Whoever chose otherwise last time
      // is given that again.
      let last: string | null = null
      try { last = localStorage.getItem(SOURCE_KEY) } catch { /* storage refused */ }
      setSource(last === 'local' ? 'local' : 'ldap')
    }).catch(() => {})
  }, [])

  const choose = (s: 'local' | 'ldap') => {
    setSource(s)
    setError('')
    try { localStorage.setItem(SOURCE_KEY, s) } catch { /* storage refused */ }
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      const user = await authApi.login(username, password, ldap ? source : 'local')
      onLogin(user)
    } catch (e) {
      // Being rate limited is not a wrong password, and saying it is sends
      // people off to reset one that was right. Nor is a directory that could
      // not be asked, or an account it vouches for that is given no access.
      const res = (e as { response?: { status?: number; data?: unknown } })?.response
      const said = typeof res?.data === 'string' ? res.data.trim() : ''
      if (res?.status === 429) setError('Too many attempts. Try again in a minute.')
      else if (res?.status === 403 && said) setError(said.charAt(0).toUpperCase() + said.slice(1) + '.')
      else if (res?.status === 502) setError('The directory could not be reached. Try again, or sign in with a local account.')
      else setError('Invalid username or password')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-background">
      <Card className="w-full max-w-md">
        <CardHeader className="flex items-center px-8 pt-8 pb-4">
          <img src={logoUrl} alt="K8s Sentinel" className="w-full" />
        </CardHeader>
        <CardContent className="px-8 pb-8">
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            {ldap && (
              <div className="grid grid-cols-2 gap-2" role="group" aria-label="Sign in with">
                <Button type="button" variant={source === 'ldap' ? 'default' : 'outline'} aria-pressed={source === 'ldap'}
                  disabled={loading} onClick={() => choose('ldap')}>SSO</Button>
                <Button type="button" variant={source === 'local' ? 'default' : 'outline'} aria-pressed={source === 'local'}
                  disabled={loading} onClick={() => choose('local')}>Local</Button>
              </div>
            )}
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="username">Username</Label>
              <Input
                id="username"
                autoComplete="username"
                autoFocus
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                disabled={loading}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="password">Password</Label>
              <Input
                id="password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={loading}
              />
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
            <Button type="submit" disabled={loading || !username || !password}>
              {loading ? 'Signing in...' : 'Sign in'}
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  )
}

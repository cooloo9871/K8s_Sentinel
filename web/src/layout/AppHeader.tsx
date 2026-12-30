import { Fragment, useState } from 'react'
import { useLocation, Link } from 'react-router-dom'
import {
  Breadcrumb,
  BreadcrumbList,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from '@/components/ui/breadcrumb'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { userApi } from '../api/client'
import { useToast } from './AppToaster'
import { SidebarTrigger } from '@/components/ui/sidebar'
import { useAuth } from './AuthContext'

const ROUTE_LABELS: Record<string, string> = {
  dashboard: 'Dashboard',
  policies: 'Policies',
  tracing: 'Tracing Policy',
  new: 'New',
  'from-traffic': 'From Traffic',
  edit: 'Edit',
  images: 'Images',
  templates: 'Templates',
  discovery: 'Behavior Discovery',
  admission: 'Admission Policy',
  security: 'Events',
  events: 'Security Events',
  alerts: 'Alerts',
  cluster: 'Cluster',
  namespaces: 'Namespaces',
  tetragon: 'Event Sources',
  retention: 'Event Retention',
  network: 'Network',
  topology: 'Network Topology',
  settings: 'Settings',
  users: 'Users',
  roles: 'Roles',
  directories: 'Active Directory / LDAP',
  ad: 'Active Directory',
  ldap: 'LDAP',
  audit: 'Audit Log',
  networks: 'Internal Networks',
  quarantine: 'Quarantine',
  bindings: 'Bindings',
}

// Override the full breadcrumb trail for paths whose URL segments don't match
// the desired label hierarchy (e.g. /security/discovery lives under Policies).
const PATH_OVERRIDES: Record<string, { label: string; to?: string }[]> = {
  '/security/discovery': [
    { label: 'Policies' },
    { label: 'Behavior Discovery' },
  ],
  '/security/events': [
    { label: 'Events' },
    { label: 'Security Events' },
  ],
  '/security/alerts': [
    { label: 'Settings' },
    { label: 'Alerts' },
  ],
  '/security/rsyslog': [
    { label: 'Settings' },
    { label: 'Syslog' },
  ],
  '/security/admission': [
    { label: 'Events' },
    { label: 'Admission Events' },
  ],
  '/network/topology': [
    { label: 'Network Topology' },
  ],
  '/vulnerabilities': [
    { label: 'Vulnerabilities' },
    { label: 'Workloads' },
  ],
  '/policies/network': [
    { label: 'Policies' },
    { label: 'Network Policy' },
  ],
}

export function breadcrumbs(pathname: string): { label: string; to?: string }[] {
  if (PATH_OVERRIDES[pathname]) {
    return [{ label: 'Home', to: '/dashboard' }, ...PATH_OVERRIDES[pathname]]
  }
  // The rest of a registry's path is its generated id, which names nothing.
  if (pathname === '/registries' || pathname.startsWith('/registries/')) {
    return [{ label: 'Home', to: '/dashboard' }, { label: 'Vulnerabilities' }, { label: 'Registries' }]
  }

  // A page under one of the overridden paths (its "new" or "edit" form) keeps
  // that trail, and the rest of the path follows it.
  const parent = Object.keys(PATH_OVERRIDES).find(p => pathname.startsWith(p + '/'))
  const segments = (parent ? pathname.slice(parent.length) : pathname).split('/').filter(Boolean)
  const crumbs: { label: string; to?: string }[] = [
    { label: 'Home', to: '/dashboard' }, ...(parent ? PATH_OVERRIDES[parent] : []),
  ]
  segments.forEach((seg) => {
    // A rule's or a config's generated id names nothing; the page title has its name.
    if ((parent === '/security/alerts' || parent === '/security/rsyslog') && /^(alert|rsyslog)-\d+$/.test(seg)) return
    crumbs.push({ label: ROUTE_LABELS[seg] ?? seg })
  })
  return crumbs
}

function useBreadcrumbs() {
  return breadcrumbs(useLocation().pathname)
}

interface Props {
  onLogout: () => Promise<void>
}

export function AppHeader({ onLogout }: Props) {
  const { user } = useAuth()
  const breadcrumbs = useBreadcrumbs()
  const toast = useToast()
  // Every account changes its own password here: the Users page is only for
  // accounts that manage the others.
  const [pwOpen, setPwOpen] = useState(false)
  const [currentPw, setCurrentPw] = useState('')
  const [newPw, setNewPw] = useState('')
  const closePw = () => { setPwOpen(false); setCurrentPw(''); setNewPw('') }
  const changePassword = async (e: React.MouseEvent) => {
    // Stay open on a refusal, so the reason is read beside what was typed.
    e.preventDefault()
    if (!user) return
    try {
      await userApi.changePassword(user.username, newPw, currentPw)
      toast.success('Password updated.')
      closePw()
    } catch (err) {
      toast.error(err instanceof Error && err.message ? err.message : 'Failed to update password')
    }
  }

  return (
    <header className="sticky top-0 z-50 flex h-14 w-full shrink-0 items-center gap-2 border-b bg-background px-4">
      <SidebarTrigger className="-ml-1" />

      <Breadcrumb>
        <BreadcrumbList>
          {breadcrumbs.map((c, i) => (
            <Fragment key={i}>
              {i > 0 && <BreadcrumbSeparator />}
              <BreadcrumbItem>
                {c.to ? (
                  <BreadcrumbLink asChild>
                    <Link to={c.to}>{c.label}</Link>
                  </BreadcrumbLink>
                ) : (
                  <BreadcrumbPage>{c.label}</BreadcrumbPage>
                )}
              </BreadcrumbItem>
            </Fragment>
          ))}
        </BreadcrumbList>
      </Breadcrumb>

      <div className="ml-auto flex items-center gap-2">
        <span className="text-xs text-muted-foreground">{user?.username}</span>
        {/* A directory account's password is changed there. */}
        {!user?.source && (
          <Button variant="ghost" size="sm" className="text-xs h-7" onClick={() => setPwOpen(true)}>
            Change password
          </Button>
        )}
        <Button variant="ghost" size="sm" className="text-xs h-7" onClick={onLogout}>
          Sign out
        </Button>
      </div>

      <AlertDialog open={pwOpen} onOpenChange={open => { if (!open) closePw() }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Change Password</AlertDialogTitle>
          </AlertDialogHeader>
          <div className="flex flex-col gap-1.5 py-2">
            <Label>Current Password</Label>
            <Input type="password" autoComplete="current-password" value={currentPw} onChange={e => setCurrentPw(e.target.value)} />
          </div>
          <div className="flex flex-col gap-1.5 py-2">
            <Label>New Password</Label>
            <Input type="password" autoComplete="new-password" value={newPw} onChange={e => setNewPw(e.target.value)} />
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={changePassword} disabled={!currentPw || !newPw}>Update</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </header>
  )
}

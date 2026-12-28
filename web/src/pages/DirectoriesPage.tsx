import { useEffect } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { DIRECTORIES, directoryApi, type DirectoryKind } from '../api/client'
import { FORM_WIDTH } from '../components/SettingsLayout'
import { DirectoryPage } from './DirectoryPage'

const KINDS = Object.keys(DIRECTORIES) as DirectoryKind[]
const AT = '/settings/directories'

// The settings of both directories, one shown at a time. Which, is in the
// address and changes nothing else: each is switched on, tested and saved by
// itself. Both forms stay as they are while the other is shown.
export function DirectoriesPage() {
  const { kind } = useParams()
  const navigate = useNavigate()
  const chosen = KINDS.find(k => k === kind)

  // An address that does not say which opens the one that is switched on,
  // Active Directory when both are or neither is.
  useEffect(() => {
    if (chosen) return
    let left = false
    const enabled = (k: DirectoryKind) => directoryApi(k).get().then(s => s.enabled).catch(() => false)
    Promise.all([enabled('ad'), enabled('ldap')]).then(([ad, ldap]) => {
      if (!left) navigate(`${AT}/${!ad && ldap ? 'ldap' : 'ad'}`, { replace: true })
    })
    return () => { left = true }
  }, [chosen, navigate])

  return (
    <>
      <div className="mb-4">
        <h4 className="text-xl font-semibold">Active Directory / LDAP</h4>
      </div>
      {/* Chosen by a click or a key, not by focus: after Back the tab that has
          the focus is not the one the address says, and would be chosen again
          when the window gets the focus back. */}
      <Tabs value={chosen ?? ''} activationMode="manual" onValueChange={k => navigate(`${AT}/${k}`)}>
        <TabsList variant="line" aria-label="Directory" className={`mb-2 w-full justify-start rounded-none border-b bg-transparent p-0 ${FORM_WIDTH}`}>
          {KINDS.map(k => <TabsTrigger key={k} value={k}>{DIRECTORIES[k].name}</TabsTrigger>)}
        </TabsList>
        {chosen && KINDS.map(k => (
          <TabsContent key={k} value={k} forceMount hidden={k !== chosen}><DirectoryPage kind={k} /></TabsContent>
        ))}
      </Tabs>
    </>
  )
}

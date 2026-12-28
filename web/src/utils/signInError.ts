// Why a sign-in failed. Only a 401 is about the name and the password; calling
// anything else that sends people off to reset a password that was right.
export function signInError(e: unknown): string {
  const status = (e as { response?: { status?: number } })?.response?.status
  // What the server said, which the API client puts in the message.
  const directory = /Active Directory|LDAP/.exec(String((e as { message?: string })?.message ?? ''))?.[0]
  if (status === 401) return 'Invalid username or password'
  const said = String((e as { message?: string })?.message ?? '')
  // Not checked because Sentinel is busy, which is not too many attempts.
  if (status === 429 && said.includes('under way')) return 'A sign-in from this address is under way. Try again in a moment.'
  if (status === 503 && said.includes('busy')) return 'K8s Sentinel is busy with sign-ins. Try again in a moment.'
  if (status === 503 && said.includes('settings were changed')) return 'The sign-in settings were changed just now. Sign in again.'
  if (status === 429) return 'Too many attempts. Try again in a minute.'
  if (status === 503 && directory && said.includes('set up wrongly')) return `${directory} sign-in is set up wrongly: its group base DN was not found. Ask an administrator.`
  if (status === 403 && directory) return `This ${directory} account has not been given access to K8s Sentinel. Ask an administrator for it.`
  if (status === 503 && directory) return `${directory} could not be reached, so this account could not be checked. Local accounts still work.`
  if (!status) return 'Could not reach K8s Sentinel. Check the connection and try again.'
  return `Sign-in failed: the server answered HTTP ${status}. The username and password were not checked.`
}

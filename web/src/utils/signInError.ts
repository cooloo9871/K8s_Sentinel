// Why a sign-in failed. Only a 401 is about the name and the password; calling
// anything else that sends people off to reset a password that was right.
export function signInError(e: unknown): string {
  const status = (e as { response?: { status?: number } })?.response?.status
  // What the server said, which the API client puts in the message.
  const aboutDirectory = String((e as { message?: string })?.message ?? '').includes('Active Directory')
  if (status === 401) return 'Invalid username or password'
  const said = String((e as { message?: string })?.message ?? '')
  // Not checked because Sentinel is busy, which is not too many attempts.
  if (status === 429 && said.includes('under way')) return 'A sign-in from this address is under way. Try again in a moment.'
  if (status === 503 && said.includes('busy')) return 'K8s Sentinel is busy with sign-ins. Try again in a moment.'
  if (status === 429) return 'Too many attempts. Try again in a minute.'
  if (status === 403 && aboutDirectory) return 'This Active Directory account has not been given access to K8s Sentinel. Ask an administrator for it.'
  if (status === 503 && aboutDirectory) return 'Active Directory could not be reached, so this account could not be checked. Local accounts still work.'
  if (!status) return 'Could not reach K8s Sentinel. Check the connection and try again.'
  return `Sign-in failed: the server answered HTTP ${status}. The username and password were not checked.`
}

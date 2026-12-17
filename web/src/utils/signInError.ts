// Why a sign-in failed. Only a 401 is about the name and the password; calling
// anything else that sends people off to reset a password that was right.
export function signInError(e: unknown): string {
  const status = (e as { response?: { status?: number } })?.response?.status
  if (status === 401) return 'Invalid username or password'
  if (status === 429) return 'Too many attempts. Try again in a minute.'
  if (!status) return 'Could not reach K8s Sentinel. Check the connection and try again.'
  return `Sign-in failed: the server answered HTTP ${status}. The username and password were not checked.`
}

// Where the console is served from. It is the root of its own address, or a
// path below someone else's when it is opened through a proxy: Rancher and the
// Kubernetes API server serve a Service at
// /k8s/clusters/<id>/api/v1/namespaces/<ns>/services/http:sentinel:80/proxy/.
// Such a proxy rewrites the addresses in index.html but not those in the
// script, so the script goes by where it was itself loaded from.

export function basePathOf(scriptURL: string): string {
  const path = new URL(scriptURL).pathname
  const i = path.lastIndexOf('/assets/')
  return i > 0 ? path.slice(0, i) : ''
}

export const basePath = basePathOf(import.meta.url)

// A path of this console ("/api/policies", "/dashboard") as the browser has to
// ask for it.
export function withBase(path: string): string {
  return basePath + path
}

// Rancher refuses a browser's request that changes something unless it repeats
// the token Rancher put in a cookie.
export function proxyHeaders(base: string, cookies: string): Record<string, string> {
  if (!base) return {}
  const token = cookies.split('; ').find(c => c.startsWith('CSRF='))?.slice('CSRF='.length)
  return token ? { 'X-API-CSRF': decodeURIComponent(token) } : {}
}

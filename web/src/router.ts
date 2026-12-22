import { useCallback, useEffect, useState } from 'react'

export type AppRoute =
  | '/'
  | '/login'
  | '/bootstrap'
  | '/pending'
  | '/mfa-setup'
  | '/mfa-verify'
  | '/admin'
  | '/setup'
  | '/security'
  | '/help'

const VALID_ROUTES = new Set<string>([
  '/',
  '/login',
  '/bootstrap',
  '/pending',
  '/mfa-setup',
  '/mfa-verify',
  '/admin',
  '/setup',
  '/security',
  '/help',
])

function readPath(): AppRoute {
  const path = window.location.pathname.replace(/\/+$/, '') || '/'
  if (VALID_ROUTES.has(path)) return path as AppRoute
  return '/'
}

export function useRouter() {
  const [route, setRoute] = useState<AppRoute>(() => readPath())

  useEffect(() => {
    const onPop = () => setRoute(readPath())
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])

  const navigate = useCallback((to: AppRoute, options?: { replace?: boolean }) => {
    const current = window.location.pathname.replace(/\/+$/, '') || '/'
    if (current !== to) {
      if (options?.replace) {
        window.history.replaceState(null, '', to)
      } else {
        window.history.pushState(null, '', to)
      }
    }
    setRoute(to)
  }, [])

  return { route, navigate }
}

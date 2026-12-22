import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { AlertTriangle, RefreshCw } from 'lucide-react'
import { api, ApiError } from './api'
import { AppShell } from './components/AppShell'
import { AuthLayout } from './components/AuthLayout'
import { ToastProvider, useToast } from './components/Toast'
import { AppVersionProvider, Spinner } from './components/UI'
import { AdminPage } from './pages/AdminPage'
import { BootstrapPage } from './pages/BootstrapPage'
import { DevicesPage } from './pages/DevicesPage'
import { HelpGuidePage } from './pages/HelpGuidePage'
import { LoginPage } from './pages/LoginPage'
import { MfaSetupPage } from './pages/MfaSetupPage'
import { MfaVerifyPage } from './pages/MfaVerifyPage'
import { PendingPage } from './pages/PendingPage'
import { SecurityPage } from './pages/SecurityPage'
import { SetupWizardPage } from './pages/SetupWizardPage'
import { useRouter } from './router'
import { ThemeProvider } from './theme'
import type { AuthStatus } from './types'

function SecureDNSApp() {
  const { route, navigate } = useRouter()
  const toast = useToast()
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [adminInitialTab, setAdminInitialTab] = useState<'overview' | 'settings' | undefined>(undefined)
  const [adminSettingsSection, setAdminSettingsSection] = useState<string | undefined>(undefined)

  const refreshAuth = useCallback(async (): Promise<AuthStatus | null> => {
    try {
      const status = await api.getAuthStatus()
      setAuthStatus(status)
      setLoadError('')
      return status
    } catch (err) {
      setLoadError(err instanceof ApiError ? err.message : 'Unable to reach SecureDNS API.')
      return null
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    refreshAuth()
  }, [refreshAuth])

  // Route guard enforcement
  useEffect(() => {
    if (loading || !authStatus) return

    if (authStatus.needsBootstrap) {
      if (route !== '/bootstrap') navigate('/bootstrap', { replace: true })
      return
    }

    if (!authStatus.authenticated && !authStatus.mfaPending) {
      if (authStatus.user && authStatus.user.status !== 'approved' && authStatus.user.status !== 'active') {
        if (route !== '/pending') navigate('/pending', { replace: true })
        return
      }
      if (route !== '/login') navigate('/login', { replace: true })
      return
    }

    // Pending/denied/suspended user check
    if (authStatus.user && authStatus.user.status !== 'approved' && authStatus.user.status !== 'active') {
      if (route !== '/pending') navigate('/pending', { replace: true })
      return
    }

    // MFA pending step-up vs enrollment
    if (authStatus.mfaPending) {
      const target = authStatus.mfaEnrolled ? '/mfa-verify' : '/mfa-setup'
      if (route !== target) navigate(target, { replace: true })
      return
    }

    // Fully authenticated active user
    if (
      route === '/login' ||
      route === '/bootstrap' ||
      route === '/mfa-verify' ||
      route === '/pending'
    ) {
      if (authStatus.user?.role === 'admin' && authStatus.needsSetupWizard) {
        navigate('/setup', { replace: true })
      } else {
        navigate('/', { replace: true })
      }
      return
    }

    if (route === '/' && authStatus.user?.role === 'admin' && authStatus.needsSetupWizard) {
      navigate('/setup', { replace: true })
      return
    }

    // Admin route guard
    if ((route === '/admin' || route === '/setup') && authStatus.user?.role !== 'admin') {
      navigate('/', { replace: true })
    }
  }, [loading, authStatus, route, navigate])

  const handleLogout = useCallback(async () => {
    try {
      await api.logout()
    } catch {
      // still clear client state
    } finally {
      toast.clear()
      setAuthStatus((prev) =>
        prev
          ? {
              ...prev,
              authenticated: false,
              mfaPending: false,
              mfaEnrolled: false,
              user: null,
              csrfToken: '',
              dnsBaseDomain: '',
            }
          : prev,
      )
      navigate('/login', { replace: true })
      await refreshAuth()
      toast.info('Signed out.')
    }
  }, [refreshAuth, navigate, toast])

  const wrap = (node: ReactNode) => (
    <AppVersionProvider value={authStatus?.version ?? ''}>{node}</AppVersionProvider>
  )

  if (loading) {
    return wrap(
      <div className="flex min-h-screen items-center justify-center bg-slate-50 dark:bg-[#060d18]">
        <Spinner label="Starting SecureDNS..." />
      </div>,
    )
  }

  if (loadError || !authStatus) {
    return wrap(
      <AuthLayout
        title="Connection Issue"
        subtitle="Could not load authentication status from the SecureDNS backend."
      >
        <div className="space-y-4 text-center">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-rose-500/10 text-rose-500">
            <AlertTriangle className="h-6 w-6" />
          </div>
          <p className="font-mono text-xs text-rose-600 dark:text-rose-300">
            {loadError || 'No response from server'}
          </p>
          <button
            type="button"
            onClick={() => {
              setLoading(true)
              refreshAuth()
            }}
            className="inline-flex min-h-[42px] w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500"
          >
            <RefreshCw className="h-4 w-4" />
            Retry Connection
          </button>
        </div>
      </AuthLayout>,
    )
  }

  if (authStatus.needsBootstrap) {
    return wrap(<BootstrapPage onComplete={async () => { await refreshAuth() }} />)
  }

  if (authStatus.user && authStatus.user.status !== 'approved' && authStatus.user.status !== 'active') {
    return wrap(
      <PendingPage
        user={authStatus.user}
        onRefresh={async () => { await refreshAuth() }}
        onLogout={handleLogout}
      />,
    )
  }

  if (!authStatus.authenticated && !authStatus.mfaPending) {
    return wrap(<LoginPage authStatus={authStatus} onSignedIn={async () => { await refreshAuth() }} />)
  }

  if (authStatus.mfaPending) {
    if (!authStatus.mfaEnrolled) {
      return wrap(
        <MfaSetupPage
          authStatus={authStatus}
          onComplete={async () => {
            const next = await refreshAuth()
            if (next?.user?.role === 'admin' && next.needsSetupWizard) {
              navigate('/setup', { replace: true })
            } else {
              navigate('/', { replace: true })
            }
          }}
          onLogout={handleLogout}
        />,
      )
    }
    return wrap(
      <MfaVerifyPage
        authStatus={authStatus}
        onVerified={async () => { await refreshAuth() }}
        onLogout={handleLogout}
      />,
    )
  }

  if (!authStatus.user) {
    return wrap(<LoginPage authStatus={authStatus} onSignedIn={async () => { await refreshAuth() }} />)
  }

  if (route === '/mfa-setup') {
    return wrap(
      <MfaSetupPage
        authStatus={authStatus}
        onComplete={async () => {
          await refreshAuth()
          navigate('/security', { replace: true })
        }}
        onLogout={handleLogout}
      />,
    )
  }

  const openHelpSection = (section?: string) => {
    if (section) {
      window.history.pushState(null, '', `/help#${encodeURIComponent(section)}`)
      window.dispatchEvent(new PopStateEvent('popstate'))
    } else {
      navigate('/help')
    }
  }

  return wrap(
    <AppShell
      route={route}
      navigate={navigate}
      user={authStatus.user}
      dnsBaseDomain={authStatus.dnsBaseDomain}
      onLogout={handleLogout}
    >
      {route === '/setup' && authStatus.user.role === 'admin' ? (
        <SetupWizardPage
          onComplete={async (dest = '/admin') => {
            await refreshAuth()
            navigate(dest, { replace: true })
          }}
          onOpenGuide={openHelpSection}
        />
      ) : route === '/admin' && authStatus.user.role === 'admin' ? (
        <AdminPage
          dnsBaseDomain={authStatus.dnsBaseDomain}
          portalUrl={authStatus.portalUrl}
          onSettingsSaved={async () => { await refreshAuth() }}
          initialTab={adminInitialTab}
          initialSettingsSection={adminSettingsSection}
          onOpenGuide={openHelpSection}
          onLaunchWizard={() => navigate('/setup')}
        />
      ) : route === '/help' ? (
        <HelpGuidePage
          authStatus={authStatus}
          onNavigateAdminSettings={
            authStatus.user.role === 'admin'
              ? (section) => {
                  setAdminInitialTab('settings')
                  setAdminSettingsSection(section || 'general')
                  navigate('/admin')
                }
              : undefined
          }
          onLaunchWizard={
            authStatus.user.role === 'admin' ? () => navigate('/setup') : undefined
          }
        />
      ) : route === '/security' ? (
        <SecurityPage authStatus={authStatus} onAuthChanged={async () => { await refreshAuth() }} />
      ) : (
        <DevicesPage authStatus={authStatus} />
      )}
    </AppShell>,
  )
}

export function App() {
  return (
    <ThemeProvider>
      <ToastProvider>
        <SecureDNSApp />
      </ToastProvider>
    </ThemeProvider>
  )
}
export default App

import { useEffect, useState, type ReactNode } from 'react'
import {
  ArrowUpCircle,
  Coffee,
  ExternalLink,
  HelpCircle,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Smartphone,
  X,
} from 'lucide-react'
import { api } from '../api'
import type { AppRoute } from '../router'
import type { UpdateStatus, UserSummary } from '../types'
import { BrandMark, BrandWordmark, DevelopedByPressStart, KOFI_URL, StatusPill, ThemeToggle, useAppVersion } from './UI'

const DISMISSED_UPDATE_KEY = 'securedns_dismissed_update'

interface AppShellProps {
  route: AppRoute
  navigate: (to: AppRoute) => void
  user: UserSummary
  dnsBaseDomain: string
  onLogout: () => void
  children: ReactNode
}

export function AppShell({
  route,
  navigate,
  user,
  dnsBaseDomain,
  onLogout,
  children,
}: AppShellProps) {
  const [mobileOpen, setMobileOpen] = useState(false)
  const [updateStatus, setUpdateStatus] = useState<UpdateStatus | null>(null)
  const [dismissedVersion, setDismissedVersion] = useState<string>(() => {
    try {
      return window.localStorage.getItem(DISMISSED_UPDATE_KEY) || ''
    } catch {
      return ''
    }
  })
  const appVersion = useAppVersion()

  useEffect(() => {
    if (user.role !== 'admin') {
      setUpdateStatus(null)
      return
    }
    let cancelled = false
    api
      .getAdminUpdateStatus()
      .then((res) => {
        if (!cancelled) setUpdateStatus(res)
      })
      .catch(() => {
        // Silently ignore offline/401 errors so background checks never spam toasts.
      })

    const onUpdateEvent = (ev: Event) => {
      const custom = ev as CustomEvent<UpdateStatus>
      if (custom.detail) setUpdateStatus(custom.detail)
    }
    window.addEventListener('securedns:update-status', onUpdateEvent)
    return () => {
      cancelled = true
      window.removeEventListener('securedns:update-status', onUpdateEvent)
    }
  }, [user.role])

  const handleDismissUpdate = () => {
    if (!updateStatus?.latestVersion) return
    setDismissedVersion(updateStatus.latestVersion)
    try {
      window.localStorage.setItem(DISMISSED_UPDATE_KEY, updateStatus.latestVersion)
    } catch {
      // Ignore storage errors (e.g. private browsing restrictions).
    }
  }

  const showUpdateBanner =
    user.role === 'admin' &&
    Boolean(updateStatus?.updateAvailable) &&
    Boolean(updateStatus?.latestVersion) &&
    dismissedVersion !== updateStatus?.latestVersion
  const safeReleaseUrl =
    updateStatus?.releaseUrl && updateStatus.releaseUrl.startsWith('https://')
      ? updateStatus.releaseUrl
      : ''

  const navItems: { label: string; to: AppRoute; icon: typeof Smartphone; adminOnly?: boolean }[] = [
    { label: 'My Devices', to: '/', icon: Smartphone },
    { label: 'Security & MFA', to: '/security', icon: KeyRound },
    { label: 'Help & Guide', to: '/help', icon: HelpCircle },
    { label: 'Admin Portal', to: '/admin', icon: LayoutDashboard, adminOnly: true },
  ]

  const visibleNav = navItems.filter((item) => !item.adminOnly || user.role === 'admin')

  const handleNav = (to: AppRoute) => {
    navigate(to)
    setMobileOpen(false)
  }

  return (
    <div className="flex min-h-screen min-h-dvh w-full max-w-full flex-col overflow-x-clip bg-slate-50 text-slate-900 dark:bg-[#060d18] dark:text-slate-100">
      {/* Background subtle gradient + grid */}
      <div className="pointer-events-none fixed inset-0 -z-10 overflow-hidden">
        <div className="bg-grid-pattern absolute inset-0 opacity-65" />
        <div className="bg-brand-glow absolute inset-0" />
      </div>

      {/* Top Navigation */}
      <header className="glass-panel sticky top-0 z-30 border-b border-slate-200/80 bg-white/85 pt-[env(safe-area-inset-top)] dark:border-sky-400/[0.10] dark:bg-[#070f1d]/85">
        <div className="mx-auto flex h-18 max-w-7xl items-center justify-between gap-3 px-4 sm:px-6 lg:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => handleNav('/')}
              className="flex min-w-0 items-center gap-2.5 text-left transition hover:opacity-90"
            >
              <BrandMark size="sm" />
              <div>
                <div className="flex items-center gap-1.5">
                  <BrandWordmark size="sm" />
                  <span className="hidden rounded-md bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-sky-700 ring-1 ring-inset ring-sky-500/25 sm:inline dark:bg-cyan-400/10 dark:text-cyan-300 dark:ring-cyan-400/25">
                    DoT/DoH
                  </span>
                </div>
                {dnsBaseDomain && (
                  <p className="hidden font-mono text-[10px] text-slate-500 sm:block dark:text-slate-400">
                    *.{dnsBaseDomain}
                  </p>
                )}
              </div>
            </button>

            <nav className="ml-6 hidden items-center gap-1 md:flex" aria-label="Main navigation">
              {visibleNav.map((item) => {
                const Icon = item.icon
                const active = route === item.to
                return (
                  <button
                    key={item.to}
                    type="button"
                    onClick={() => handleNav(item.to)}
                    className={`inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-sm font-medium transition ${
                      active
                        ? 'bg-sky-500/12 text-sky-700 ring-1 ring-inset ring-sky-500/30 dark:bg-sky-500/15 dark:text-cyan-300 dark:ring-cyan-400/30'
                        : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/[0.05] dark:hover:text-slate-100'
                    }`}
                  >
                    <Icon className="h-4 w-4" />
                    {item.label}
                  </button>
                )
              })}
            </nav>
          </div>

          <div className="flex shrink-0 items-center gap-2.5">
            <div className="hidden items-center gap-2.5 rounded-xl border border-slate-200/80 bg-slate-50/80 px-3 py-1.5 sm:flex dark:border-white/[0.07] dark:bg-white/[0.03]">
              <div className="flex h-6 w-6 items-center justify-center rounded-full bg-gradient-to-br from-cyan-400 to-blue-600 text-[11px] font-bold text-slate-950 uppercase">
                {(user.displayName || user.email || '?').charAt(0)}
              </div>
              <div className="max-w-[160px] leading-tight">
                <p className="truncate text-xs font-medium text-slate-900 dark:text-slate-100">
                  {user.displayName || user.email}
                </p>
                <p className="truncate text-[10px] text-slate-500 dark:text-slate-400">
                  {user.email}
                </p>
              </div>
              {user.role === 'admin' && <StatusPill status="admin" label="Admin" />}
            </div>

            <ThemeToggle />

            <button
              type="button"
              onClick={onLogout}
              className="hidden h-9 items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 text-xs font-medium text-slate-700 transition hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700 sm:inline-flex dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300 dark:hover:border-rose-500/30 dark:hover:bg-rose-500/10 dark:hover:text-rose-300"
              title="Sign out"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span>Sign out</span>
            </button>

            <button
              type="button"
              onClick={() => setMobileOpen((v) => !v)}
              className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-600 md:hidden dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300"
              aria-label="Toggle navigation menu"
            >
              {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {/* Mobile Drawer */}
        {mobileOpen && (
          <div className="border-t border-slate-200 bg-white px-4 py-3 md:hidden dark:border-sky-400/[0.10] dark:bg-[#070f1d]">
            <div className="mb-3 flex items-center justify-between rounded-xl bg-slate-100/80 px-3 py-2 dark:bg-white/[0.04]">
              <div className="min-w-0">
                <p className="truncate text-sm font-medium text-slate-900 dark:text-white">
                  {user.displayName || user.email}
                </p>
                <p className="truncate text-xs text-slate-500 dark:text-slate-400">{user.email}</p>
              </div>
              {user.role === 'admin' && <StatusPill status="admin" label="Admin" />}
            </div>
            <nav className="flex flex-col gap-1">
              {visibleNav.map((item) => {
                const Icon = item.icon
                const active = route === item.to
                return (
                  <button
                    key={item.to}
                    type="button"
                    onClick={() => handleNav(item.to)}
                    className={`flex items-center gap-2.5 rounded-xl px-3.5 py-2.5 text-sm font-medium transition ${
                      active
                        ? 'bg-sky-500/12 text-sky-700 ring-1 ring-inset ring-sky-500/25 dark:bg-sky-500/15 dark:text-cyan-300 dark:ring-cyan-400/25'
                        : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-white/[0.05]'
                    }`}
                  >
                    <Icon className="h-4 w-4" />
                    {item.label}
                  </button>
                )
              })}
              <button
                type="button"
                onClick={onLogout}
                className="mt-1 flex items-center gap-2.5 rounded-xl px-3.5 py-2.5 text-sm font-medium text-rose-600 transition hover:bg-rose-50 dark:text-rose-400 dark:hover:bg-rose-500/10"
              >
                <LogOut className="h-4 w-4" />
                Sign out
              </button>
            </nav>
          </div>
        )}
      </header>

      {showUpdateBanner && updateStatus && (
        <div
          role="status"
          className="border-b border-sky-500/20 bg-sky-500/[0.08] dark:border-cyan-400/20 dark:bg-cyan-500/[0.08]"
        >
          <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2 px-4 py-2 text-xs sm:px-6 lg:px-8">
            <div className="flex min-w-0 items-center gap-2 text-sky-900 dark:text-cyan-100">
              <ArrowUpCircle className="h-4 w-4 shrink-0 text-sky-600 dark:text-cyan-400" />
              <p className="truncate sm:whitespace-normal">
                <span className="font-semibold">
                  Update available: SecureDNS {updateStatus.latestVersion}
                </span>
                {updateStatus.currentVersion && (
                  <span className="ml-2 text-sky-700/80 dark:text-cyan-200/75">
                    Current: <span className="font-mono">{updateStatus.currentVersion}</span>
                  </span>
                )}
              </p>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              {safeReleaseUrl && (
                <a
                  href={safeReleaseUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded-lg border border-sky-500/30 bg-white/80 px-2.5 py-1 text-[11px] font-semibold text-sky-700 transition hover:bg-white dark:border-cyan-400/30 dark:bg-white/[0.06] dark:text-cyan-200 dark:hover:bg-white/[0.12]"
                >
                  <span>View Release</span>
                  <ExternalLink className="h-3 w-3 shrink-0" />
                </a>
              )}
              <button
                type="button"
                onClick={handleDismissUpdate}
                aria-label="Dismiss update notification"
                title="Dismiss until a newer release is available"
                className="inline-flex h-6 w-6 items-center justify-center rounded-md text-sky-700/75 transition hover:bg-sky-500/15 hover:text-sky-900 dark:text-cyan-200/75 dark:hover:bg-white/10 dark:hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </div>
      )}

      <main className="mx-auto w-full min-w-0 max-w-7xl flex-1 px-3.5 py-5 sm:px-6 sm:py-8 lg:px-8">
        {children}
      </main>

      <footer className="mt-auto border-t border-slate-200/70 bg-white/50 pb-[env(safe-area-inset-bottom)] dark:border-sky-400/[0.08] dark:bg-[#050b14]/60">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-2.5 px-4 py-5 sm:flex-row sm:px-6 lg:px-8">
          <DevelopedByPressStart compact />
          <div className="flex flex-wrap items-center justify-center gap-x-2 gap-y-1 text-xs text-slate-400 dark:text-slate-500">
            {user.role === 'admin' && (
              <>
                <a
                  href={KOFI_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 transition hover:text-amber-600 dark:hover:text-amber-300"
                >
                  <Coffee className="h-3 w-3 shrink-0" />
                  <span>Support on Ko-fi</span>
                </a>
                <span aria-hidden="true">&middot;</span>
              </>
            )}
            <p>
              SecureDNS &middot; Private Encrypted DNS Relay
              {appVersion ? <span className="ml-2 font-mono opacity-80">{appVersion}</span> : null}
            </p>
          </div>
        </div>
      </footer>
    </div>
  )
}

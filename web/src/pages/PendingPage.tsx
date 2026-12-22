import { useEffect, useState } from 'react'
import { Clock, Loader2, LogOut, RefreshCw, ShieldAlert } from 'lucide-react'
import { AuthLayout } from '../components/AuthLayout'
import { StatusPill } from '../components/UI'
import type { UserSummary } from '../types'

export function PendingPage({
  user,
  onRefresh,
  onLogout,
}: {
  user: UserSummary | null
  onRefresh: () => Promise<void>
  onLogout: () => Promise<void>
}) {
  const [refreshing, setRefreshing] = useState(false)
  const [lastChecked, setLastChecked] = useState<Date>(new Date())
  const isDenied = user?.status === 'denied' || user?.status === 'suspended'

  const checkStatus = async () => {
    setRefreshing(true)
    try {
      await onRefresh()
      setLastChecked(new Date())
    } finally {
      setRefreshing(false)
    }
  }

  useEffect(() => {
    if (isDenied) return
    const id = window.setInterval(() => {
      onRefresh().then(() => setLastChecked(new Date())).catch(() => {})
    }, 15000)
    return () => window.clearInterval(id)
  }, [isDenied, onRefresh])

  return (
    <AuthLayout
      title={isDenied ? 'Access Unavailable' : 'Waiting for Approval'}
      subtitle={
        isDenied
          ? 'Your account does not currently have access to this SecureDNS relay.'
          : 'Your sign-in request has been received and is pending administrator review.'
      }
    >
      <div className="flex flex-col items-center text-center">
        <div
          className={`mb-4 flex h-14 w-14 items-center justify-center rounded-2xl ring-1 ${
            isDenied
              ? 'bg-rose-500/10 text-rose-500 ring-rose-500/25'
              : 'bg-amber-500/10 text-amber-500 ring-amber-500/25'
          }`}
        >
          {isDenied ? (
            <ShieldAlert className="h-7 w-7" />
          ) : (
            <Clock className="h-7 w-7 animate-pulse" />
          )}
        </div>

        {user && (
          <div className="mb-4 w-full rounded-xl border border-slate-200/80 bg-slate-50 px-4 py-3 text-left dark:border-white/[0.07] dark:bg-white/[0.03]">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <p className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                  {user.displayName || user.email}
                </p>
                <p className="truncate font-mono text-xs text-slate-500 dark:text-slate-400">
                  {user.email}
                </p>
              </div>
              <StatusPill status={user.status} />
            </div>
          </div>
        )}

        <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
          {isDenied
            ? 'If you believe this is a mistake, contact the SecureDNS administrator to restore your access.'
            : 'Your account is awaiting administrator approval. Once approved, this page will update automatically.'}
        </p>

        {!isDenied && (
          <p className="mt-2 font-mono text-[11px] text-slate-400 dark:text-slate-500">
            Last checked {lastChecked.toLocaleTimeString()}
          </p>
        )}

        <div className="mt-6 flex w-full flex-col gap-2.5 sm:flex-row">
          <button
            type="button"
            onClick={checkStatus}
            disabled={refreshing}
            className="inline-flex flex-1 items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
          >
            {refreshing ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <RefreshCw className="h-4 w-4" />
            )}
            Refresh Status
          </button>
          <button
            type="button"
            onClick={onLogout}
            className="inline-flex items-center justify-center gap-2 rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-sm font-medium text-slate-700 transition hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200 dark:hover:bg-white/[0.08]"
          >
            <LogOut className="h-4 w-4" />
            Sign out
          </button>
        </div>
      </div>
    </AuthLayout>
  )
}

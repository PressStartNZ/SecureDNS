import type { ReactNode } from 'react'
import { Lock } from 'lucide-react'
import { BrandMark, BrandWordmark, DevelopedByPressStart, ThemeToggle, useAppVersion } from './UI'

export function AuthLayout({
  title,
  subtitle,
  children,
  maxWidth = 'max-w-md',
}: {
  title: string
  subtitle?: string
  children: ReactNode
  maxWidth?: string
}) {
  const appVersion = useAppVersion()
  return (
    <div className="relative flex min-h-screen min-h-dvh w-full max-w-full flex-col items-center justify-center overflow-x-clip bg-slate-50 px-3.5 pt-[max(2rem,env(safe-area-inset-top))] pb-[max(2rem,env(safe-area-inset-bottom))] text-slate-900 sm:px-4 sm:py-10 dark:bg-[#060d18] dark:text-slate-100">
      <div className="pointer-events-none fixed inset-0 -z-10 overflow-hidden">
        <div className="bg-grid-pattern absolute inset-0 opacity-75" />
        <div className="bg-brand-glow absolute inset-0" />
      </div>

      <div className="fixed top-[max(1rem,env(safe-area-inset-top))] right-[max(1rem,env(safe-area-inset-right))] z-20">
        <ThemeToggle />
      </div>

      <div className={`animate-fade-in-up w-full min-w-0 ${maxWidth}`}>
        <div className="mb-6 flex flex-col items-center text-center">
          <div className="relative flex items-center justify-center">
            <div className="pointer-events-none absolute h-36 w-36 rounded-full bg-cyan-500/20 blur-2xl sm:h-40 sm:w-40 dark:bg-cyan-400/25" />
            <BrandMark size="xl" />
          </div>
          <div className="mt-3 flex flex-wrap items-center justify-center gap-2.5">
            <h1>
              <BrandWordmark size="lg" />
            </h1>
            <span className="rounded-md bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-sky-700 ring-1 ring-inset ring-sky-500/25 dark:bg-cyan-400/10 dark:text-cyan-300 dark:ring-cyan-400/25">
              Private Relay
            </span>
          </div>
          <h2 className="mt-4 text-xl font-bold text-slate-900 sm:text-2xl dark:text-white">{title}</h2>
          {subtitle && (
            <p className="mt-1 max-w-sm text-sm text-slate-500 dark:text-slate-400">{subtitle}</p>
          )}
        </div>

        <div className="glass-panel min-w-0 rounded-2xl border border-slate-200/80 bg-white/95 p-5 shadow-xl shadow-slate-900/5 sm:p-7 dark:border-sky-400/[0.13] dark:bg-[#0a1526]/90 dark:shadow-black/50">
          {children}
        </div>

        <p className="mt-5 flex items-center justify-center gap-1.5 text-xs text-slate-500 dark:text-slate-400/80">
          <Lock className="h-3 w-3 text-sky-500 dark:text-cyan-400" />
          End-to-end encrypted DNS-over-TLS &amp; DNS-over-HTTPS
        </p>

        <div className="mt-6 flex flex-col items-center gap-3 border-t border-slate-200/70 pt-5 dark:border-sky-400/[0.08]">
          <DevelopedByPressStart />
          {appVersion && (
            <p className="font-mono text-[11px] text-slate-400/80 dark:text-slate-500">
              {appVersion}
            </p>
          )}
        </div>
      </div>
    </div>
  )
}

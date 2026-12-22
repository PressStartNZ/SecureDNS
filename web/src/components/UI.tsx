import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import {
  Check,
  Coffee,
  Copy,
  ExternalLink,
  Loader2,
  Moon,
  Sun,
  X,
} from 'lucide-react'
import { useTheme } from '../theme'

export function BrandMark({ size = 'md' }: { size?: 'sm' | 'md' | 'lg' | 'xl' }) {
  const dims =
    size === 'sm'
      ? 'h-11 w-11'
      : size === 'lg'
        ? 'h-24 w-24'
        : size === 'xl'
          ? 'h-32 w-32 sm:h-36 sm:w-36'
          : 'h-14 w-14'
  return (
    <img
      src="/logo-mark.png"
      alt="SecureDNS"
      className={`${dims} brand-shield-glow shrink-0 select-none object-contain`}
      draggable={false}
    />
  )
}

export function BrandWordmark({
  size = 'md',
  className = '',
}: {
  size?: 'sm' | 'md' | 'lg'
  className?: string
}) {
  const textSize =
    size === 'sm'
      ? 'text-lg sm:text-xl'
      : size === 'lg'
        ? 'text-4xl sm:text-5xl'
        : 'text-2xl'
  return (
    <span className={`font-bold tracking-tight ${textSize} ${className}`}>
      <span className="text-cyan-500 dark:text-white">Secure</span>
      <span className="bg-gradient-to-r from-sky-500 to-blue-600 bg-clip-text text-transparent dark:from-cyan-400 dark:to-blue-500">
        DNS
      </span>
    </span>
  )
}

const AppVersionContext = createContext<string>('')

export function AppVersionProvider({ value, children }: { value: string; children: ReactNode }) {
  return <AppVersionContext.Provider value={value}>{children}</AppVersionContext.Provider>
}

export function useAppVersion() {
  return useContext(AppVersionContext)
}

export const KOFI_URL = 'https://ko-fi.com/pressstartnz'

export function SupportKofiCard({
  compact = false,
  className = '',
}: {
  compact?: boolean
  className?: string
}) {
  return (
    <div
      className={`rounded-2xl border border-slate-200/80 bg-white/90 ${compact ? 'p-3.5' : 'p-4'} shadow-sm shadow-slate-900/5 dark:border-sky-400/[0.11] dark:bg-[#0a1526]/90 dark:shadow-none ${className}`}
    >
      <div className="flex items-start gap-3">
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-amber-500/12 text-amber-600 ring-1 ring-inset ring-amber-500/25 dark:bg-amber-400/12 dark:text-amber-300 dark:ring-amber-400/25">
          <Coffee className="h-4 w-4" />
        </div>
        <div className="min-w-0 flex-1">
          <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
            Support SecureDNS
          </h3>
          <p className="mt-1 text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
            SecureDNS is free for personal use. If it helps keep your devices private and ad-free,
            consider buying me a coffee.
          </p>
          <a
            href={KOFI_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="mt-3 inline-flex w-full items-center justify-center gap-1.5 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs font-semibold text-amber-700 transition hover:border-amber-500/45 hover:bg-amber-500/15 sm:w-auto dark:border-amber-400/25 dark:bg-amber-400/10 dark:text-amber-300 dark:hover:border-amber-400/40 dark:hover:bg-amber-400/15"
          >
            <Coffee className="h-3.5 w-3.5 shrink-0" />
            <span>Support on Ko-fi</span>
            <ExternalLink className="h-3 w-3 shrink-0 opacity-75" />
          </a>
        </div>
      </div>
    </div>
  )
}

export function DevelopedByPressStart({ compact = false }: { compact?: boolean }) {
  const logoHeight = compact ? 'h-12 sm:h-14' : 'h-14 sm:h-16'
  return (
    <div className="inline-flex items-center gap-3.5">
      <span className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-600 sm:text-sm dark:text-slate-200">
        Developed by
      </span>
      <img
        src="/pressstart-light.png"
        alt="Press Start"
        className={`${logoHeight} block w-auto shrink-0 select-none object-contain opacity-95 transition hover:opacity-100 dark:hidden`}
        draggable={false}
      />
      <img
        src="/pressstart-dark.png"
        alt="Press Start"
        className={`${logoHeight} hidden w-auto shrink-0 select-none object-contain opacity-95 transition hover:opacity-100 dark:block`}
        draggable={false}
      />
    </div>
  )
}

export function ThemeToggle({ className = '' }: { className?: string }) {
  const { theme, toggleTheme } = useTheme()
  return (
    <button
      type="button"
      onClick={toggleTheme}
      className={`inline-flex h-9 w-9 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-600 transition hover:border-slate-300 hover:bg-slate-50 hover:text-slate-900 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300 dark:hover:border-white/20 dark:hover:bg-white/[0.08] dark:hover:text-white ${className}`}
      title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
      aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
    >
      {theme === 'dark' ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4 text-slate-700" />}
    </button>
  )
}

export function StatusPill({ status, label }: { status: string; label?: string }) {
  const s = (status || '').toLowerCase()
  let classes =
    'bg-slate-500/10 text-slate-600 ring-slate-500/25 dark:bg-slate-400/10 dark:text-slate-300 dark:ring-slate-400/20'
  let dot = 'bg-slate-400'

  if (['active', 'approved', 'online', 'healthy', 'ok', 'connected', 'enabled', 'verified'].includes(s)) {
    classes =
      'bg-emerald-500/10 text-emerald-700 ring-emerald-500/25 dark:bg-emerald-400/10 dark:text-emerald-300 dark:ring-emerald-400/25'
    dot = 'bg-emerald-500 dark:bg-emerald-400'
  } else if (s === 'admin') {
    classes =
      'bg-sky-500/15 text-sky-700 ring-sky-500/30 dark:bg-sky-400/15 dark:text-sky-300 dark:ring-sky-400/30'
    dot = 'bg-sky-500 dark:bg-cyan-400'
  } else if (['pending', 'warning', 'selfsigned', 'self-signed', 'expiring', 'paused'].includes(s)) {
    classes =
      'bg-amber-500/10 text-amber-700 ring-amber-500/30 dark:bg-amber-400/10 dark:text-amber-300 dark:ring-amber-400/25'
    dot = 'bg-amber-500 dark:bg-amber-400'
  } else if (['revoked', 'denied', 'suspended', 'error', 'offline', 'disconnected', 'unhealthy', 'failed'].includes(s)) {
    classes =
      'bg-rose-500/10 text-rose-700 ring-rose-500/25 dark:bg-rose-400/10 dark:text-rose-300 dark:ring-rose-400/25'
    dot = 'bg-rose-500 dark:bg-rose-400'
  } else if (['info', 'user', 'acme', 'npm', 'split_horizon_domain'].includes(s)) {
    classes =
      'bg-cyan-500/10 text-cyan-700 ring-cyan-500/25 dark:bg-cyan-400/10 dark:text-cyan-300 dark:ring-cyan-400/25'
    dot = 'bg-cyan-500 dark:bg-cyan-400'
  }

  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium capitalize ring-1 ring-inset ${classes}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${dot}`} />
      {label ?? status}
    </span>
  )
}

export function CopyButton({
  value,
  label,
  className = '',
  size = 'sm',
}: {
  value: string
  label?: string
  className?: string
  size?: 'xs' | 'sm' | 'md'
}) {
  const [copied, setCopied] = useState(false)

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      const ta = document.createElement('textarea')
      ta.value = value
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      document.execCommand('copy')
      document.body.removeChild(ta)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    }
  }

  const sizeClass =
    size === 'xs'
      ? 'h-7 px-2 text-xs gap-1'
      : size === 'md'
        ? 'h-9 px-3.5 text-sm gap-1.5'
        : 'h-8 px-2.5 text-xs gap-1.5'

  return (
    <button
      type="button"
      onClick={handleCopy}
      className={`inline-flex shrink-0 items-center justify-center rounded-lg border font-medium transition ${
        copied
          ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
          : 'border-slate-200 bg-white text-slate-700 hover:border-slate-300 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.05] dark:text-slate-200 dark:hover:border-white/20 dark:hover:bg-white/[0.1]'
      } ${sizeClass} ${className}`}
      title={copied ? 'Copied!' : 'Copy to clipboard'}
    >
      {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
      {label !== undefined ? <span>{copied ? 'Copied' : label}</span> : null}
    </button>
  )
}

export function Card({
  children,
  className = '',
}: {
  children: ReactNode
  className?: string
}) {
  return (
    <div
      className={`rounded-2xl border border-slate-200/80 bg-white shadow-sm shadow-slate-900/5 dark:border-sky-400/[0.11] dark:bg-[#0a1526]/90 dark:shadow-none ${className}`}
    >
      {children}
    </div>
  )
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 py-12 text-slate-500 dark:text-slate-400">
      <Loader2 className="h-6 w-6 animate-spin text-sky-500 dark:text-cyan-400" />
      {label && <p className="text-sm">{label}</p>}
    </div>
  )
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  action,
}: {
  icon: React.ComponentType<{ className?: string }>
  title: string
  description: string
  action?: ReactNode
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-slate-300 bg-slate-50/70 px-6 py-12 text-center dark:border-white/10 dark:bg-white/[0.015]">
      <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-2xl bg-slate-200/70 text-slate-500 dark:bg-white/[0.06] dark:text-slate-400">
        <Icon className="h-6 w-6" />
      </div>
      <h3 className="text-sm font-semibold text-slate-900 dark:text-white">{title}</h3>
      <p className="mt-1 max-w-sm text-sm text-slate-500 dark:text-slate-400">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}

export function Modal({
  open,
  onClose,
  title,
  subtitle,
  children,
  maxWidth = 'max-w-lg',
}: {
  open: boolean
  onClose: () => void
  title: string
  subtitle?: string
  children: ReactNode
  maxWidth?: string
}) {
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    document.addEventListener('keydown', onKey)
    const prev = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => {
      document.removeEventListener('keydown', onKey)
      document.body.style.overflow = prev
    }
  }, [open, onClose])

  if (!open) return null

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-6"
      role="dialog"
      aria-modal="true"
    >
      <div
        className="fixed inset-0 bg-slate-950/60 backdrop-blur-sm transition-opacity dark:bg-black/75"
        onClick={onClose}
      />
      <div
        className={`animate-modal-in relative z-10 flex max-h-[92dvh] w-full min-w-0 ${maxWidth} flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-sky-400/[0.14] dark:bg-[#0b1629]`}
      >
        <div className="flex items-start justify-between gap-3 border-b border-slate-200/80 px-4 py-3.5 sm:px-5 sm:py-4 dark:border-white/[0.07]">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">{title}</h2>
            {subtitle && (
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{subtitle}</p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="shrink-0 rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-white/[0.08] dark:hover:text-slate-200"
            aria-label="Close modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="overflow-y-auto px-4 py-4 sm:px-5">{children}</div>
      </div>
    </div>
  )
}

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = 'Confirm',
  danger = false,
  loading = false,
  onConfirm,
  onCancel,
}: {
  open: boolean
  title: string
  message: string
  confirmLabel?: string
  danger?: boolean
  loading?: boolean
  onConfirm: () => void
  onCancel: () => void
}) {
  return (
    <Modal open={open} onClose={onCancel} title={title} maxWidth="max-w-md">
      <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">{message}</p>
      <div className="mt-5 flex justify-end gap-2.5">
        <button
          type="button"
          onClick={onCancel}
          disabled={loading}
          className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-50 disabled:opacity-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200 dark:hover:bg-white/[0.08]"
        >
          Cancel
        </button>
        <button
          type="button"
          onClick={onConfirm}
          disabled={loading}
          className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-sm font-semibold text-white transition disabled:opacity-60 ${
            danger
              ? 'bg-rose-600 hover:bg-rose-500'
              : 'bg-gradient-to-r from-cyan-500 to-blue-600 shadow-sm shadow-sky-500/25 hover:from-cyan-400 hover:to-blue-500'
          }`}
        >
          {loading && <Loader2 className="h-4 w-4 animate-spin" />}
          {confirmLabel}
        </button>
      </div>
    </Modal>
  )
}

export function evaluatePasswordStrength(password: string): {
  score: number
  label: string
  color: string
  checks: { label: string; ok: boolean }[]
} {
  const checks = [
    { label: 'At least 12 characters', ok: password.length >= 12 },
    { label: 'Uppercase & lowercase letters', ok: /[a-z]/.test(password) && /[A-Z]/.test(password) },
    { label: 'Includes a number', ok: /\d/.test(password) },
    { label: 'Includes a symbol', ok: /[^A-Za-z0-9]/.test(password) },
  ]
  const raw = checks.filter((c) => c.ok).length
  const bonus = password.length >= 16 ? 1 : 0
  const score = password.length === 0 ? 0 : Math.min(4, Math.max(1, raw + (password.length >= 8 ? 0 : -1) + (raw === 4 ? 0 : bonus > 0 && raw >= 2 ? 1 : 0)))

  if (password.length === 0) return { score: 0, label: 'Enter a password', color: 'bg-slate-300 dark:bg-white/10', checks }
  if (score <= 1) return { score: 1, label: 'Weak', color: 'bg-rose-500', checks }
  if (score === 2) return { score: 2, label: 'Fair', color: 'bg-amber-500', checks }
  if (score === 3) return { score: 3, label: 'Strong', color: 'bg-cyan-500', checks }
  return { score: 4, label: 'Excellent', color: 'bg-emerald-500', checks }
}

export function PasswordStrengthMeter({ password }: { password: string }) {
  const result = evaluatePasswordStrength(password)
  return (
    <div className="mt-2 space-y-2">
      <div className="flex items-center justify-between text-xs">
        <span className="text-slate-500 dark:text-slate-400">Password strength</span>
        <span className="font-medium text-slate-700 dark:text-slate-200">{result.label}</span>
      </div>
      <div className="grid grid-cols-4 gap-1.5">
        {[1, 2, 3, 4].map((level) => (
          <div
            key={level}
            className={`h-1.5 rounded-full transition-colors ${
              result.score >= level ? result.color : 'bg-slate-200 dark:bg-white/10'
            }`}
          />
        ))}
      </div>
      <div className="grid grid-cols-2 gap-x-3 gap-y-1 pt-0.5">
        {result.checks.map((c) => (
          <div
            key={c.label}
            className={`flex items-center gap-1.5 text-[11px] ${
              c.ok
                ? 'text-emerald-600 dark:text-emerald-400'
                : 'text-slate-400 dark:text-slate-500'
            }`}
          >
            <span className={`h-1.5 w-1.5 rounded-full ${c.ok ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-600'}`} />
            <span>{c.label}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

export function formatRelativeTime(value?: string): string {
  if (!value) return 'Never'
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return value
  const diffSec = Math.round((Date.now() - d.getTime()) / 1000)
  if (diffSec < 10) return 'Just now'
  if (diffSec < 60) return `${diffSec}s ago`
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`
  if (diffSec < 86400 * 30) return `${Math.floor(diffSec / 86400)}d ago`
  return d.toLocaleDateString()
}

export function formatDateTime(value?: string): string {
  if (!value) return '—'
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return value
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

export function formatNumber(value?: number): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return '0'
  return new Intl.NumberFormat().format(value)
}

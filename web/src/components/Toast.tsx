import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react'
import { CheckCircle2, Info, AlertTriangle, X } from 'lucide-react'

type ToastKind = 'success' | 'error' | 'info'

interface ToastItem {
  id: number
  kind: ToastKind
  message: string
}

interface ToastContextValue {
  push: (message: string, kind?: ToastKind) => void
  success: (message: string) => void
  error: (message: string) => void
  info: (message: string) => void
  clear: () => void
}

const ToastContext = createContext<ToastContextValue | null>(null)
let nextId = 1

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([])

  const dismiss = useCallback((id: number) => {
    setItems((prev) => prev.filter((item) => item.id !== id))
  }, [])

  const push = useCallback(
    (message: string, kind: ToastKind = 'info') => {
      const id = nextId++
      setItems((prev) => [...prev.slice(-3), { id, kind, message }])
      window.setTimeout(() => dismiss(id), kind === 'error' ? 6000 : 3800)
    },
    [dismiss],
  )

  const success = useCallback((m: string) => push(m, 'success'), [push])
  const error = useCallback((m: string) => push(m, 'error'), [push])
  const info = useCallback((m: string) => push(m, 'info'), [push])
  const clear = useCallback(() => setItems([]), [])

  const value = useMemo<ToastContextValue>(
    () => ({ push, success, error, info, clear }),
    [push, success, error, info, clear],
  )

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div
        aria-live="polite"
        className="pointer-events-none fixed inset-x-4 bottom-[max(1rem,env(safe-area-inset-bottom))] z-50 flex max-w-sm flex-col gap-2 sm:right-4 sm:left-auto sm:w-full"
      >
        {items.map((item) => {
          const styles =
            item.kind === 'success'
              ? 'border-emerald-500/30 bg-white/95 text-slate-900 dark:bg-[#0a1526]/95 dark:text-slate-100'
              : item.kind === 'error'
                ? 'border-rose-500/40 bg-white/95 text-slate-900 dark:bg-[#1a1019]/95 dark:text-rose-100'
                : 'border-cyan-500/30 bg-white/95 text-slate-900 dark:bg-[#0a1526]/95 dark:text-slate-100'
          const Icon =
            item.kind === 'success' ? CheckCircle2 : item.kind === 'error' ? AlertTriangle : Info
          const iconColor =
            item.kind === 'success'
              ? 'text-emerald-500'
              : item.kind === 'error'
                ? 'text-rose-500'
                : 'text-cyan-500'
          return (
            <div
              key={item.id}
              className={`pointer-events-auto animate-fade-in-up glass-panel flex items-start gap-2.5 rounded-xl border px-3.5 py-3 shadow-xl shadow-slate-950/20 ${styles}`}
            >
              <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconColor}`} />
              <p className="flex-1 text-sm leading-snug">{item.message}</p>
              <button
                type="button"
                onClick={() => dismiss(item.id)}
                className="rounded-md p-0.5 text-slate-400 transition hover:bg-slate-200/60 hover:text-slate-700 dark:hover:bg-white/10 dark:hover:text-slate-200"
                aria-label="Dismiss notification"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )
        })}
      </div>
    </ToastContext.Provider>
  )
}

export function useToast() {
  const ctx = useContext(ToastContext)
  if (!ctx) throw new Error('useToast must be used inside ToastProvider')
  return ctx
}

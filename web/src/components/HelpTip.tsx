import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { ArrowRight, HelpCircle, X } from 'lucide-react'

interface HelpTipProps {
  title?: string
  children: ReactNode
  example?: string
  helpSection?: string
  onOpenGuide?: (section?: string) => void
  className?: string
}

/**
 * Compact contextual (?) help trigger that opens a mobile-safe popover explaining
 * a setting, concept, or feature — with an optional link into the full Help Guide.
 */
export function HelpTip({
  title,
  children,
  example,
  helpSection,
  onOpenGuide,
  className = '',
}: HelpTipProps) {
  const [open, setOpen] = useState(false)
  const wrapperRef = useRef<HTMLSpanElement>(null)
  const panelId = useId()

  useEffect(() => {
    if (!open) return
    const onPointerDown = (e: MouseEvent | TouchEvent) => {
      if (wrapperRef.current && !wrapperRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false)
    }
    document.addEventListener('mousedown', onPointerDown)
    document.addEventListener('touchstart', onPointerDown)
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('mousedown', onPointerDown)
      document.removeEventListener('touchstart', onPointerDown)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [open])

  const openGuide = () => {
    setOpen(false)
    if (onOpenGuide) {
      onOpenGuide(helpSection)
    } else if (typeof window !== 'undefined') {
      const target = helpSection ? `/help#${encodeURIComponent(helpSection)}` : '/help'
      window.history.pushState(null, '', target)
      window.dispatchEvent(new PopStateEvent('popstate'))
    }
  }

  return (
    <span ref={wrapperRef} className={`relative inline-flex items-center align-middle ${className}`}>
      <button
        type="button"
        onClick={(e) => {
          e.stopPropagation()
          setOpen((v) => !v)
        }}
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        aria-label={title ? `Help: ${title}` : 'Show help'}
        className="inline-flex h-5 w-5 items-center justify-center rounded-full text-slate-400 transition hover:bg-sky-500/10 hover:text-sky-600 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500/40 dark:text-slate-500 dark:hover:bg-cyan-400/10 dark:hover:text-cyan-300"
      >
        <HelpCircle className="h-3.5 w-3.5" />
      </button>

      {open && (
        <>
          {/* Mobile bottom-sheet style overlay so popovers never clip off-screen on 360px/375px phones */}
          <div className="fixed inset-x-3 bottom-[max(1rem,env(safe-area-inset-bottom))] z-50 rounded-2xl border border-slate-200 bg-white p-4 text-left shadow-2xl shadow-slate-950/25 sm:hidden dark:border-sky-400/25 dark:bg-[#0c1a30]">
            <div className="mb-1.5 flex items-start justify-between gap-2">
              <p className="text-sm font-semibold text-slate-900 dark:text-white">
                {title || 'Quick Help'}
              </p>
              <button
                type="button"
                onClick={() => setOpen(false)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-white/10 dark:hover:text-white"
                aria-label="Close help"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
              {children}
            </div>
            {example && (
              <code className="mt-2.5 block break-all rounded-lg border border-slate-200/80 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] text-sky-700 dark:border-sky-400/15 dark:bg-[#060d18] dark:text-cyan-300">
                {example}
              </code>
            )}
            {helpSection && (
              <button
                type="button"
                onClick={openGuide}
                className="mt-3 inline-flex items-center gap-1 text-xs font-semibold text-sky-600 hover:underline dark:text-cyan-300"
              >
                Read full guide
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          {/* Desktop / tablet floating popover */}
          <div
            id={panelId}
            role="tooltip"
            className="animate-fade-in-up absolute top-full left-0 z-50 mt-2 hidden w-72 max-w-[calc(100vw-2rem)] rounded-xl border border-slate-200 bg-white p-3.5 text-left shadow-xl shadow-slate-950/20 sm:block dark:border-sky-400/20 dark:bg-[#0c1a30]"
          >
            <div className="mb-1 flex items-start justify-between gap-2">
              <p className="text-xs font-semibold text-slate-900 dark:text-white">
                {title || 'Quick Help'}
              </p>
              <button
                type="button"
                onClick={() => setOpen(false)}
                className="rounded p-0.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-white/10 dark:hover:text-white"
                aria-label="Close help"
              >
                <X className="h-3 w-3" />
              </button>
            </div>
            <div className="text-[11px] leading-relaxed text-slate-600 dark:text-slate-300">
              {children}
            </div>
            {example && (
              <code className="mt-2 block break-all rounded-md border border-slate-200/80 bg-slate-50 px-2 py-1 font-mono text-[10px] text-sky-700 dark:border-sky-400/15 dark:bg-[#060d18] dark:text-cyan-300">
                {example}
              </code>
            )}
            {helpSection && (
              <button
                type="button"
                onClick={openGuide}
                className="mt-2.5 inline-flex items-center gap-1 text-[11px] font-semibold text-sky-600 hover:underline dark:text-cyan-300"
              >
                Read full guide
                <ArrowRight className="h-3 w-3" />
              </button>
            )}
          </div>
        </>
      )}
    </span>
  )
}

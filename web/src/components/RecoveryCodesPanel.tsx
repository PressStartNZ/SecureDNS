import { useState } from 'react'
import { AlertTriangle, Check, Copy, Download, ShieldAlert } from 'lucide-react'
import { Modal } from './UI'

export function RecoveryCodesPanel({
  codes,
  onDone,
  doneLabel = 'I have saved my recovery codes',
}: {
  codes: string[]
  onDone: () => void
  doneLabel?: string
}) {
  const [copied, setCopied] = useState(false)
  const [confirmed, setConfirmed] = useState(false)

  const text = [
    'SecureDNS Recovery Codes',
    '========================',
    'Each code can be used once if you lose access to your authenticator app or passkey.',
    `Generated: ${new Date().toISOString()}`,
    '',
    ...codes,
    '',
  ].join('\n')

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(codes.join('\n'))
    } catch {
      const ta = document.createElement('textarea')
      ta.value = codes.join('\n')
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      document.execCommand('copy')
      document.body.removeChild(ta)
    }
    setCopied(true)
    window.setTimeout(() => setCopied(false), 2000)
  }

  const handleDownload = () => {
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `securedns-recovery-codes-${new Date().toISOString().slice(0, 10)}.txt`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-4">
      <div className="flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-amber-800 dark:text-amber-200">
        <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-amber-600 dark:text-amber-400" />
        <div className="text-xs leading-relaxed">
          <p className="font-semibold">Save these single-use recovery codes now</p>
          <p className="mt-0.5 opacity-90">
            They are shown only once. Store them in your password manager or print them somewhere safe.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-2 rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-sky-400/[0.12] dark:bg-[#060d18]">
        {codes.map((code, i) => (
          <div
            key={`${code}-${i}`}
            className="flex items-center gap-2 rounded-lg bg-white px-2.5 py-2 font-mono text-xs font-medium tracking-wider text-slate-900 ring-1 ring-slate-200/80 dark:bg-white/[0.04] dark:text-cyan-300 dark:ring-white/[0.07]"
          >
            <span className="select-none text-[10px] text-slate-400">{String(i + 1).padStart(2, '0')}</span>
            <span className="truncate">{code}</span>
          </div>
        ))}
      </div>

      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex flex-1 items-center justify-center gap-2 rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-sm font-medium text-slate-800 transition hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.05] dark:text-slate-100 dark:hover:bg-white/[0.1]"
        >
          {copied ? <Check className="h-4 w-4 text-emerald-500" /> : <Copy className="h-4 w-4" />}
          {copied ? 'Copied all codes' : 'Copy all'}
        </button>
        <button
          type="button"
          onClick={handleDownload}
          className="inline-flex flex-1 items-center justify-center gap-2 rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-sm font-medium text-slate-800 transition hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.05] dark:text-slate-100 dark:hover:bg-white/[0.1]"
        >
          <Download className="h-4 w-4" />
          Download .txt
        </button>
      </div>

      <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 text-xs text-slate-600 dark:border-white/[0.07] dark:bg-white/[0.02] dark:text-slate-300">
        <input
          type="checkbox"
          checked={confirmed}
          onChange={(e) => setConfirmed(e.target.checked)}
          className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-600 focus:ring-sky-500"
        />
        <span>I have saved these recovery codes in a secure location and understand they will not be displayed again.</span>
      </label>

      <button
        type="button"
        disabled={!confirmed}
        onClick={onDone}
        className="w-full rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500 disabled:cursor-not-allowed disabled:opacity-45"
      >
        {doneLabel}
      </button>
    </div>
  )
}

export function RecoveryCodesModal({
  open,
  codes,
  onClose,
}: {
  open: boolean
  codes: string[]
  onClose: () => void
}) {
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Your New Recovery Codes"
      subtitle="Previous recovery codes have been invalidated."
      maxWidth="max-w-lg"
    >
      {codes.length > 0 ? (
        <RecoveryCodesPanel codes={codes} onDone={onClose} doneLabel="Done" />
      ) : (
        <div className="flex items-center gap-2 text-sm text-amber-500">
          <AlertTriangle className="h-4 w-4" /> No recovery codes were returned.
        </div>
      )}
    </Modal>
  )
}

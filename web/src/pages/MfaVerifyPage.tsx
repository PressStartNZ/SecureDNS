import { useState, type FormEvent } from 'react'
import { startAuthentication } from '@simplewebauthn/browser'
import {
  AlertCircle,
  Fingerprint,
  KeyRound,
  LifeBuoy,
  Loader2,
  LogOut,
  Smartphone,
} from 'lucide-react'
import { api, ApiError } from '../api'
import { AuthLayout } from '../components/AuthLayout'
import type { AuthStatus } from '../types'

type MfaTab = 'passkey' | 'totp' | 'recovery'

export function MfaVerifyPage({
  authStatus,
  onVerified,
  onLogout,
}: {
  authStatus: AuthStatus
  onVerified: () => Promise<void>
  onLogout: () => Promise<void>
}) {
  const hasPasskey = (authStatus.user?.passkeyCount ?? 0) > 0 && authStatus.passkeyEnabled
  const hasTotp = Boolean(authStatus.user?.totpEnabled)

  const defaultTab: MfaTab = hasPasskey ? 'passkey' : hasTotp ? 'totp' : 'recovery'
  const [tab, setTab] = useState<MfaTab>(defaultTab)
  const [code, setCode] = useState('')
  const [recoveryCode, setRecoveryCode] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const handlePasskey = async () => {
    setError('')
    setLoading(true)
    try {
      const optionsResp = (await api.webauthnLoginBegin()) as Record<string, unknown>
      const optionsJSON = (optionsResp.publicKey ?? optionsResp) as Parameters<typeof startAuthentication>[0]['optionsJSON']
      const assertion = await startAuthentication({ optionsJSON })
      await api.webauthnLoginFinish(assertion)
      await onVerified()
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message)
      } else if (err instanceof Error && err.name === 'NotAllowedError') {
        setError('Passkey verification was cancelled or timed out.')
      } else {
        setError(err instanceof Error ? err.message : 'Passkey verification failed.')
      }
    } finally {
      setLoading(false)
    }
  }

  const handleTotp = async (e: FormEvent) => {
    e.preventDefault()
    const clean = code.replace(/\s+/g, '')
    if (clean.length !== 6) {
      setError('Enter the 6-digit code from your authenticator app.')
      return
    }
    setError('')
    setLoading(true)
    try {
      await api.totpVerify(clean)
      await onVerified()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Invalid verification code.')
    } finally {
      setLoading(false)
    }
  }

  const handleRecovery = async (e: FormEvent) => {
    e.preventDefault()
    if (!recoveryCode.trim()) {
      setError('Enter one of your recovery codes.')
      return
    }
    setError('')
    setLoading(true)
    try {
      await api.recoveryVerify(recoveryCode.trim())
      await onVerified()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Invalid or already used recovery code.')
    } finally {
      setLoading(false)
    }
  }

  const tabs: { id: MfaTab; label: string; icon: typeof Fingerprint }[] = [
    ...(hasPasskey ? [{ id: 'passkey' as MfaTab, label: 'Passkey', icon: Fingerprint }] : []),
    ...(hasTotp ? [{ id: 'totp' as MfaTab, label: 'Authenticator', icon: Smartphone }] : []),
    { id: 'recovery', label: 'Recovery', icon: LifeBuoy },
  ]

  return (
    <AuthLayout
      title="Two-Factor Verification"
      subtitle={`Verify it's you to continue as ${authStatus.user?.email ?? 'your account'}.`}
    >
      <div className="mb-5 flex gap-1 rounded-xl border border-slate-200 bg-slate-100/80 p-1 dark:border-white/[0.07] dark:bg-white/[0.03]">
        {tabs.map((t) => {
          const Icon = t.icon
          const active = tab === t.id
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => {
                setTab(t.id)
                setError('')
              }}
              className={`flex flex-1 items-center justify-center gap-1.5 rounded-lg px-2 py-2 text-xs font-medium transition ${
                active
                  ? 'bg-white text-slate-900 shadow-sm dark:bg-white/10 dark:text-white'
                  : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              <span>{t.label}</span>
            </button>
          )
        })}
      </div>

      {error && (
        <div className="mb-4 flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-700 dark:text-rose-200">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
          <span>{error}</span>
        </div>
      )}

      {tab === 'passkey' && (
        <div className="space-y-4 text-center">
          <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-cyan-500/10 text-cyan-500 ring-1 ring-cyan-500/20">
            <Fingerprint className="h-7 w-7" />
          </div>
          <p className="text-sm text-slate-600 dark:text-slate-300">
            Use your device biometrics, security key, or synced passkey to complete sign-in.
          </p>
          <button
            type="button"
            onClick={handlePasskey}
            disabled={loading}
            className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Fingerprint className="h-4 w-4" />}
            Verify with Passkey
          </button>
        </div>
      )}

      {tab === 'totp' && (
        <form onSubmit={handleTotp} className="space-y-4">
          <div>
            <label htmlFor="totp-code" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
              6-Digit Authenticator Code
            </label>
            <input
              id="totp-code"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={7}
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/[^\d]/g, '').slice(0, 6))}
              placeholder="000000"
              className="w-full rounded-xl border border-slate-200 bg-white px-4 py-3 text-center font-mono text-2xl tracking-[0.45em] text-slate-900 placeholder:text-slate-300 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white dark:placeholder:text-slate-600"
            />
          </div>
          <button
            type="submit"
            disabled={loading || code.length !== 6}
            className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-50"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}
            Verify Code
          </button>
        </form>
      )}

      {tab === 'recovery' && (
        <form onSubmit={handleRecovery} className="space-y-4">
          <div>
            <label htmlFor="recovery-code" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Single-Use Recovery Code
            </label>
            <input
              id="recovery-code"
              type="text"
              autoComplete="off"
              value={recoveryCode}
              onChange={(e) => setRecoveryCode(e.target.value.toUpperCase())}
              placeholder="XXXX-XXXX-XXXX"
              className="w-full rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-center font-mono text-base tracking-widest text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white dark:placeholder:text-slate-600"
            />
            <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
              Each recovery code can only be used once.
            </p>
          </div>
          <button
            type="submit"
            disabled={loading || !recoveryCode.trim()}
            className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-50"
          >
            {loading && <Loader2 className="h-4 w-4 animate-spin" />}
            Verify Recovery Code
          </button>
        </form>
      )}

      <div className="mt-5 border-t border-slate-200/80 pt-4 text-center dark:border-white/[0.07]">
        <button
          type="button"
          onClick={onLogout}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 transition hover:text-rose-500 dark:text-slate-400 dark:hover:text-rose-400"
        >
          <LogOut className="h-3.5 w-3.5" />
          Sign out &amp; switch account
        </button>
      </div>
    </AuthLayout>
  )
}

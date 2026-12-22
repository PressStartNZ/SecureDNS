import { useEffect, useState, type FormEvent } from 'react'
import { startRegistration } from '@simplewebauthn/browser'
import QRCode from 'qrcode'
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Fingerprint,
  KeyRound,
  Loader2,
  LogOut,
  Smartphone,
} from 'lucide-react'
import { api, ApiError } from '../api'
import { AuthLayout } from '../components/AuthLayout'
import { RecoveryCodesPanel } from '../components/RecoveryCodesPanel'
import { CopyButton, StatusPill } from '../components/UI'
import { useToast } from '../components/Toast'
import type { AuthStatus, TotpSetupResponse } from '../types'

export function TotpEnrollmentWidget({
  onEnrolled,
  onCancel,
}: {
  onEnrolled: (recoveryCodes: string[]) => void
  onCancel?: () => void
}) {
  const [setup, setSetup] = useState<TotpSetupResponse | null>(null)
  const [qrDataUrl, setQrDataUrl] = useState('')
  const [code, setCode] = useState('')
  const [loading, setLoading] = useState(true)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    api
      .totpSetup()
      .then(async (res) => {
        if (cancelled) return
        setSetup(res)
        if (res.otpauthUrl) {
          const url = await QRCode.toDataURL(res.otpauthUrl, {
            width: 220,
            margin: 2,
            color: { dark: '#060d18', light: '#ffffff' },
          })
          if (!cancelled) setQrDataUrl(url)
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof ApiError ? err.message : 'Failed to initialize authenticator app setup.')
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [])

  const handleConfirm = async (e: FormEvent) => {
    e.preventDefault()
    const clean = code.replace(/\s+/g, '')
    if (clean.length !== 6) {
      setError('Please enter the 6-digit code shown in your app.')
      return
    }
    setError('')
    setSubmitting(true)
    try {
      const res = await api.totpConfirm(clean)
      onEnrolled(res.recoveryCodes || [])
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Invalid verification code.')
    } finally {
      setSubmitting(false)
    }
  }

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center gap-2 py-8 text-slate-400">
        <Loader2 className="h-6 w-6 animate-spin text-sky-500 dark:text-cyan-400" />
        <p className="text-xs">Generating authenticator secret...</p>
      </div>
    )
  }

  return (
    <div className="space-y-4">
      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-700 dark:text-rose-200">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
          <span>{error}</span>
        </div>
      )}

      {setup && (
        <>
          <div className="flex flex-col items-center gap-4 rounded-xl border border-slate-200/80 bg-slate-50 p-4 sm:flex-row dark:border-white/[0.08] dark:bg-white/[0.03]">
            {qrDataUrl && (
              <div className="shrink-0 overflow-hidden rounded-xl bg-white p-2 shadow-sm ring-1 ring-slate-200">
                <img src={qrDataUrl} alt="Authenticator QR Code" className="h-36 w-36" />
              </div>
            )}
            <div className="min-w-0 flex-1 space-y-2.5 text-center sm:text-left">
              <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                Scan this QR code with <strong>1Password</strong>, <strong>Bitwarden</strong>,{' '}
                <strong>Google Authenticator</strong>, or <strong>Authy</strong>.
              </p>
              <div>
                <p className="mb-1 text-[11px] font-medium uppercase tracking-wider text-slate-400">
                  Manual entry key
                </p>
                <div className="flex items-center gap-2">
                  <code className="min-w-0 flex-1 truncate rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:border-sky-400/[0.14] dark:bg-[#060d18] dark:text-cyan-300">
                    {setup.secret}
                  </code>
                  <CopyButton value={setup.secret} label="Copy" size="xs" />
                </div>
              </div>
            </div>
          </div>

          <form onSubmit={handleConfirm} className="space-y-3">
            <div>
              <label htmlFor="totp-confirm-code" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Enter the 6-digit code to verify
              </label>
              <input
                id="totp-confirm-code"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/[^\d]/g, '').slice(0, 6))}
                placeholder="000000"
                className="w-full rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-center font-mono text-xl tracking-[0.4em] text-slate-900 placeholder:text-slate-300 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white dark:placeholder:text-slate-600"
              />
            </div>

            <div className="flex gap-2">
              {onCancel && (
                <button
                  type="button"
                  onClick={onCancel}
                  className="rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-sm font-medium text-slate-700 transition hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200 dark:hover:bg-white/[0.08]"
                >
                  Cancel
                </button>
              )}
              <button
                type="submit"
                disabled={submitting || code.length !== 6}
                className="inline-flex flex-1 items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-50"
              >
                {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
                Verify &amp; Enable Authenticator
              </button>
            </div>
          </form>
        </>
      )}
    </div>
  )
}

export function MfaSetupPage({
  authStatus,
  onComplete,
  onLogout,
}: {
  authStatus: AuthStatus
  onComplete: () => Promise<void>
  onLogout: () => Promise<void>
}) {
  const toast = useToast()
  const [passkeyName, setPasskeyName] = useState('')
  const [passkeyLoading, setPasskeyLoading] = useState(false)
  const [passkeyDone, setPasskeyDone] = useState((authStatus.user?.passkeyCount ?? 0) > 0)
  const [totpOpen, setTotpOpen] = useState(false)
  const [totpDone, setTotpDone] = useState(Boolean(authStatus.user?.totpEnabled))
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null)
  const [error, setError] = useState('')

  const hasAnyMfa = passkeyDone || totpDone

  const handleRegisterPasskey = async () => {
    setError('')
    setPasskeyLoading(true)
    try {
      const optionsResp = (await api.webauthnRegisterBegin()) as Record<string, unknown>
      const optionsJSON = (optionsResp.publicKey ?? optionsResp) as Parameters<typeof startRegistration>[0]['optionsJSON']
      const attestation = await startRegistration({ optionsJSON })
      const label = passkeyName.trim() || 'Primary Passkey'
      const res = await api.webauthnRegisterFinish(label, attestation)
      setPasskeyDone(true)
      setPasskeyName('')
      toast.success(`Passkey "${label}" registered.`)
      if (res?.recoveryCodes && res.recoveryCodes.length > 0) {
        setRecoveryCodes(res.recoveryCodes)
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message)
      } else if (err instanceof Error && err.name === 'NotAllowedError') {
        setError('Passkey registration was cancelled or timed out.')
      } else {
        setError(err instanceof Error ? err.message : 'Unable to register passkey.')
      }
    } finally {
      setPasskeyLoading(false)
    }
  }

  if (recoveryCodes) {
    return (
      <AuthLayout
        title="Save Recovery Codes"
        subtitle="Keep these backup codes somewhere safe before entering your portal."
        maxWidth="max-w-lg"
      >
        <RecoveryCodesPanel
          codes={recoveryCodes}
          onDone={async () => {
            setRecoveryCodes(null)
            await onComplete()
          }}
          doneLabel="Continue to SecureDNS"
        />
      </AuthLayout>
    )
  }

  return (
    <AuthLayout
      title="Secure Your Account with MFA"
      subtitle="Enroll at least one multi-factor method — a Passkey, an Authenticator App, or both."
      maxWidth="max-w-xl"
    >
      {error && (
        <div className="mb-4 flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-700 dark:text-rose-200">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
          <span>{error}</span>
        </div>
      )}

      <div className="space-y-4">
        {/* Passkey Card */}
        {authStatus.passkeyEnabled && (
          <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-4 dark:border-white/[0.08] dark:bg-white/[0.025]">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-500 ring-1 ring-cyan-500/20">
                  <Fingerprint className="h-5 w-5" />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                      Passkey (Recommended)
                    </h3>
                    {passkeyDone && <StatusPill status="active" label="Added" />}
                  </div>
                  <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                    Touch ID, Face ID, Windows Hello, 1Password, or YubiKey.
                  </p>
                </div>
              </div>
            </div>

            <div className="mt-3 flex flex-col gap-2 sm:flex-row">
              <input
                type="text"
                value={passkeyName}
                onChange={(e) => setPasskeyName(e.target.value)}
                placeholder="Label (e.g. MacBook Touch ID)"
                className="flex-1 rounded-xl border border-slate-200 bg-white px-3 py-2 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18] dark:text-white dark:placeholder:text-slate-500"
              />
              <button
                type="button"
                onClick={handleRegisterPasskey}
                disabled={passkeyLoading}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-sm font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
              >
                {passkeyLoading ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Fingerprint className="h-4 w-4" />
                )}
                {passkeyDone ? 'Add Another' : 'Register Passkey'}
              </button>
            </div>
          </div>
        )}

        {/* TOTP Card */}
        <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-4 dark:border-white/[0.08] dark:bg-white/[0.025]">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-sky-500/10 text-sky-500 ring-1 ring-sky-500/20 dark:text-blue-400">
                <Smartphone className="h-5 w-5" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                    Authenticator App (TOTP)
                  </h3>
                  {totpDone && <StatusPill status="active" label="Enabled" />}
                </div>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  6-digit rotating codes + generates 10 single-use recovery codes.
                </p>
              </div>
            </div>
            {!totpOpen && !totpDone && (
              <button
                type="button"
                onClick={() => {
                  setError('')
                  setTotpOpen(true)
                }}
                className="shrink-0 rounded-xl border border-sky-500/30 bg-sky-500/10 px-3.5 py-2 text-xs font-semibold text-sky-700 transition hover:bg-sky-500/20 dark:border-cyan-400/30 dark:text-cyan-300 dark:hover:bg-cyan-500/20"
              >
                Set up
              </button>
            )}
          </div>

          {totpOpen && !totpDone && (
            <div className="mt-4 border-t border-slate-200/80 pt-4 dark:border-white/[0.07]">
              <TotpEnrollmentWidget
                onCancel={() => setTotpOpen(false)}
                onEnrolled={(codes) => {
                  setTotpDone(true)
                  setTotpOpen(false)
                  toast.success('Authenticator app enabled!')
                  if (codes.length > 0) {
                    setRecoveryCodes(codes)
                  }
                }}
              />
            </div>
          )}
        </div>

        {/* Status summary + Continue */}
        <div className="flex flex-col gap-3 pt-2">
          {hasAnyMfa && (
            <div className="flex items-center gap-2 rounded-xl bg-emerald-500/10 px-3.5 py-2.5 text-xs font-medium text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              MFA is enrolled. You can always add more methods later under Security &amp; MFA.
            </div>
          )}

          <button
            type="button"
            disabled={!hasAnyMfa}
            onClick={async () => {
              await onComplete()
            }}
            className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <KeyRound className="h-4 w-4" />
            Continue to Portal
            <ArrowRight className="h-4 w-4" />
          </button>

          <button
            type="button"
            onClick={onLogout}
            className="mx-auto inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 transition hover:text-rose-500 dark:text-slate-400 dark:hover:text-rose-400"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign out
          </button>
        </div>
      </div>
    </AuthLayout>
  )
}

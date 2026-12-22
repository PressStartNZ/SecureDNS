import { useState, type FormEvent } from 'react'
import { startAuthentication } from '@simplewebauthn/browser'
import {
  AlertCircle,
  ChevronDown,
  ChevronUp,
  Fingerprint,
  KeyRound,
  Loader2,
} from 'lucide-react'
import { api, ApiError } from '../api'
import { AuthLayout } from '../components/AuthLayout'
import type { AuthStatus } from '../types'

function GoogleIcon() {
  return (
    <svg className="h-4 w-4" viewBox="0 0 24 24" aria-hidden="true">
      <path
        fill="#4285F4"
        d="M23.49 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58v3h3.86c2.26-2.09 3.56-5.17 3.56-8.82z"
      />
      <path
        fill="#34A853"
        d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96H1.29v3.09C3.26 21.3 7.31 24 12 24z"
      />
      <path
        fill="#FBBC05"
        d="M5.27 14.29c-.25-.72-.38-1.49-.38-2.29s.14-1.57.38-2.29V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.98-3.09z"
      />
      <path
        fill="#EA4335"
        d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"
      />
    </svg>
  )
}

const LOGIN_ERROR_MESSAGES: Record<string, string> = {
  google_denied: 'Google Sign-In was cancelled or access was denied.',
  google_disabled: 'Google Sign-In is not enabled on this SecureDNS instance.',
  invalid_state: 'Your sign-in session expired or failed validation. Please try again.',
  missing_code: 'Google did not return an authorization code. Please try again.',
  token_exchange: 'Could not complete sign-in with Google. Please try again.',
  invalid_id_token: 'Google returned an invalid identity token. Please try again.',
  unverified_email: 'Your Google account email address is not verified.',
  account_denied: 'Your access request was denied by the administrator.',
  account_suspended: 'Your account has been suspended. Contact the administrator.',
  google_already_registered:
    'That Google account is already linked to another user.',
}

function formatLoginError(raw: string | null): string {
  if (!raw) return ''
  return LOGIN_ERROR_MESSAGES[raw] || raw
}

export function LoginPage({
  authStatus,
  onSignedIn,
}: {
  authStatus: AuthStatus
  onSignedIn: () => Promise<void>
}) {
  const [passwordOpen, setPasswordOpen] = useState(!authStatus.googleEnabled)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [loadingPassword, setLoadingPassword] = useState(false)
  const [loadingPasskey, setLoadingPasskey] = useState(false)
  const [error, setError] = useState(() => {
    const params = new URLSearchParams(window.location.search)
    const msg = formatLoginError(params.get('error'))
    if (params.has('error')) {
      params.delete('error')
      const next = `${window.location.pathname}${params.toString() ? `?${params.toString()}` : ''}`
      window.history.replaceState(null, '', next)
    }
    return msg
  })

  const handlePasskeyLogin = async () => {
    setError('')
    setLoadingPasskey(true)
    try {
      const optionsResp = (await api.webauthnLoginBegin()) as Record<string, unknown>
      const optionsJSON = (optionsResp.publicKey ?? optionsResp) as Parameters<typeof startAuthentication>[0]['optionsJSON']
      const assertion = await startAuthentication({ optionsJSON })
      await api.webauthnLoginFinish(assertion)
      await onSignedIn()
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message)
      } else if (err instanceof Error && err.name === 'NotAllowedError') {
        setError('Passkey sign-in was cancelled or timed out.')
      } else {
        setError(err instanceof Error ? err.message : 'Passkey authentication failed.')
      }
    } finally {
      setLoadingPasskey(false)
    }
  }

  const handlePasswordLogin = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    setLoadingPassword(true)
    try {
      await api.login({ email: email.trim(), password })
      await onSignedIn()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Invalid email or password.')
    } finally {
      setLoadingPassword(false)
    }
  }

  return (
    <AuthLayout
      title="Sign in to your portal"
      subtitle="Manage private encrypted DNS for your devices."
    >
      {error && (
        <div className="mb-4 flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-700 dark:text-rose-200">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
          <span>{error}</span>
        </div>
      )}

      <div className="space-y-3">
        {authStatus.googleEnabled && (
          <a
            href="/api/auth/google/start"
            className="flex min-h-[42px] w-full items-center justify-center gap-2.5 rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-sm font-semibold text-slate-900 shadow-sm transition hover:bg-slate-50 dark:border-white/15 dark:bg-white dark:text-slate-900 dark:hover:bg-slate-100"
          >
            <GoogleIcon />
            Continue with Google
          </a>
        )}

        {authStatus.passkeyEnabled && (
          <button
            type="button"
            onClick={handlePasskeyLogin}
            disabled={loadingPasskey}
            className="flex min-h-[42px] w-full items-center justify-center gap-2 rounded-xl border border-sky-500/30 bg-sky-500/10 px-4 py-2.5 text-sm font-semibold text-sky-800 transition hover:bg-sky-500/20 disabled:opacity-60 dark:border-cyan-400/30 dark:bg-cyan-500/10 dark:text-cyan-200 dark:hover:bg-cyan-500/20"
          >
            {loadingPasskey ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Fingerprint className="h-4 w-4" />
            )}
            Sign in with Passkey
          </button>
        )}

        {!authStatus.googleEnabled && (
          <p className="rounded-xl border border-slate-200/80 bg-slate-50 px-3 py-2 text-center text-xs text-slate-500 dark:border-white/[0.06] dark:bg-white/[0.02] dark:text-slate-400">
            Google Sign-In is not configured on this instance.
          </p>
        )}
      </div>

      {/* Collapsible Email / Password Form */}
      <div className="mt-5 border-t border-slate-200/80 pt-4 dark:border-white/[0.07]">
        <button
          type="button"
          onClick={() => setPasswordOpen((v) => !v)}
          className="flex min-h-[36px] w-full items-center justify-between rounded-lg px-1 py-1 text-xs font-medium text-slate-500 transition hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200"
        >
          <span className="inline-flex items-center gap-1.5">
            <KeyRound className="h-3.5 w-3.5" />
            Email &amp; password sign-in
          </span>
          {passwordOpen ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
        </button>

        {passwordOpen && (
          <form onSubmit={handlePasswordLogin} className="mt-3 space-y-3">
            <div>
              <label htmlFor="login-email" className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Email
              </label>
              <input
                id="login-email"
                type="email"
                autoComplete="username webauthn"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
                className="w-full rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white dark:placeholder:text-slate-500"
              />
            </div>

            <div>
              <label htmlFor="login-password" className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Password
              </label>
              <input
                id="login-password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white dark:placeholder:text-slate-500"
              />
            </div>

            <button
              type="submit"
              disabled={loadingPassword}
              className="inline-flex min-h-[42px] w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
            >
              {loadingPassword && <Loader2 className="h-4 w-4 animate-spin" />}
              Sign in
            </button>
          </form>
        )}
      </div>
    </AuthLayout>
  )
}

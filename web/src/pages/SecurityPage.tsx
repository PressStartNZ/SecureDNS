import { useCallback, useEffect, useState } from 'react'
import { startRegistration } from '@simplewebauthn/browser'
import {
  Fingerprint,
  KeyRound,
  LifeBuoy,
  Link2,
  Loader2,
  Plus,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  Trash2,
  Unlink,
} from 'lucide-react'
import { api, ApiError } from '../api'
import { RecoveryCodesModal } from '../components/RecoveryCodesPanel'
import {
  Card,
  ConfirmDialog,
  Modal,
  Spinner,
  StatusPill,
  formatRelativeTime,
} from '../components/UI'
import { useToast } from '../components/Toast'
import { HelpTip } from '../components/HelpTip'
import type { AuthStatus, PasskeyCredential } from '../types'
import { TotpEnrollmentWidget } from './MfaSetupPage'

export function SecurityPage({
  authStatus,
  onAuthChanged,
}: {
  authStatus: AuthStatus
  onAuthChanged: () => Promise<void>
}) {
  const toast = useToast()
  const [passkeys, setPasskeys] = useState<PasskeyCredential[]>([])
  const [loading, setLoading] = useState(true)
  const [passkeyName, setPasskeyName] = useState('')
  const [addingPasskey, setAddingPasskey] = useState(false)
  const [deletePasskeyTarget, setDeletePasskeyTarget] = useState<PasskeyCredential | null>(null)
  const [deletingPasskey, setDeletingPasskey] = useState(false)

  const [totpModalOpen, setTotpModalOpen] = useState(false)
  const [disableTotpOpen, setDisableTotpOpen] = useState(false)
  const [disablingTotp, setDisablingTotp] = useState(false)

  const [regenLoading, setRegenLoading] = useState(false)
  const [newRecoveryCodes, setNewRecoveryCodes] = useState<string[] | null>(null)
  const [unlinkGoogleOpen, setUnlinkGoogleOpen] = useState(false)
  const [unlinkingGoogle, setUnlinkingGoogle] = useState(false)

  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const linked = params.get('linked')
    const linkError = params.get('link_error')
    if (!linked && !linkError) return

    if (linked === '1') {
      toast.success('Google account linked! You can now sign in with Google as an administrator.')
      onAuthChanged().catch(() => {})
    } else if (linkError === 'google_already_registered') {
      toast.error(
        'That Google account is already registered to another user. Open Admin Portal → Users to merge the two accounts.',
      )
    } else if (linkError) {
      toast.error(`Could not link Google account (${linkError}).`)
    }

    params.delete('linked')
    params.delete('link_error')
    const cleanUrl = `${window.location.pathname}${params.toString() ? `?${params.toString()}` : ''}`
    window.history.replaceState(null, '', cleanUrl)
  }, [toast, onAuthChanged])

  const loadPasskeys = useCallback(async () => {
    setLoading(true)
    try {
      const list = await api.listPasskeys()
      setPasskeys(list)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return
      toast.error(err instanceof ApiError ? err.message : 'Failed to load passkeys.')
    } finally {
      setLoading(false)
    }
  }, [toast])

  useEffect(() => {
    loadPasskeys()
  }, [loadPasskeys])

  const handleAddPasskey = async () => {
    setAddingPasskey(true)
    try {
      const optionsResp = (await api.webauthnRegisterBegin()) as Record<string, unknown>
      const optionsJSON = (optionsResp.publicKey ?? optionsResp) as Parameters<typeof startRegistration>[0]['optionsJSON']
      const attestation = await startRegistration({ optionsJSON })
      const label = passkeyName.trim() || `Passkey ${passkeys.length + 1}`
      const res = await api.webauthnRegisterFinish(label, attestation)
      setPasskeyName('')
      toast.success(`Passkey "${label}" added.`)
      await Promise.all([loadPasskeys(), onAuthChanged()])
      if (res?.recoveryCodes && res.recoveryCodes.length > 0) {
        setNewRecoveryCodes(res.recoveryCodes)
      }
    } catch (err) {
      if (err instanceof ApiError) {
        toast.error(err.message)
      } else if (err instanceof Error && err.name === 'NotAllowedError') {
        toast.info('Passkey registration cancelled.')
      } else {
        toast.error(err instanceof Error ? err.message : 'Failed to register passkey.')
      }
    } finally {
      setAddingPasskey(false)
    }
  }

  const handleDeletePasskey = async () => {
    if (!deletePasskeyTarget) return
    setDeletingPasskey(true)
    try {
      await api.deletePasskey(deletePasskeyTarget.id)
      toast.success('Passkey removed.')
      setDeletePasskeyTarget(null)
      await Promise.all([loadPasskeys(), onAuthChanged()])
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to delete passkey.')
    } finally {
      setDeletingPasskey(false)
    }
  }

  const handleDisableTotp = async () => {
    setDisablingTotp(true)
    try {
      await api.totpDisable()
      toast.success('Authenticator app disabled.')
      setDisableTotpOpen(false)
      await onAuthChanged()
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to disable TOTP.')
    } finally {
      setDisablingTotp(false)
    }
  }

  const handleRegenerateCodes = async () => {
    setRegenLoading(true)
    try {
      const res = await api.recoveryRegenerate()
      setNewRecoveryCodes(res.recoveryCodes || [])
      toast.success('Generated new recovery codes.')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to regenerate recovery codes.')
    } finally {
      setRegenLoading(false)
    }
  }

  const handleUnlinkGoogle = async () => {
    setUnlinkingGoogle(true)
    try {
      await api.unlinkGoogle()
      toast.success('Google account unlinked.')
      setUnlinkGoogleOpen(false)
      await onAuthChanged()
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to unlink Google account.')
    } finally {
      setUnlinkingGoogle(false)
    }
  }

  const totpEnabled = Boolean(authStatus.user?.totpEnabled)
  const isAdmin = authStatus.user?.role === 'admin'
  const googleLinked = Boolean(authStatus.user?.googleLinked)
  const canUnlinkGoogle = Boolean(authStatus.user?.hasPassword)

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          Security &amp; MFA
        </h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Protect your account with hardware passkeys, TOTP authenticator apps, and single-use recovery codes.
        </p>
      </div>

      {/* Account Security Summary */}
      <Card className="flex min-w-0 flex-col gap-4 p-4 sm:flex-row sm:items-center sm:justify-between sm:p-5">
        <div className="flex min-w-0 items-center gap-3.5">
          <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl bg-sky-500/10 text-sky-500 ring-1 ring-sky-500/25 dark:bg-cyan-400/10 dark:text-cyan-400 dark:ring-cyan-400/25">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                {authStatus.user?.displayName || authStatus.user?.email}
              </h2>
              <StatusPill status={authStatus.mfaEnrolled ? 'active' : 'warning'} label={authStatus.mfaEnrolled ? 'MFA Protected' : 'MFA Needed'} />
            </div>
            <p className="mt-0.5 truncate font-mono text-xs text-slate-500 dark:text-slate-400">
              {authStatus.user?.email}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2 text-xs">
          <span className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 font-medium text-slate-700 dark:border-white/10 dark:bg-white/[0.03] dark:text-slate-300">
            Passkeys: <strong>{passkeys.length}</strong>
          </span>
          <span className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 font-medium text-slate-700 dark:border-white/10 dark:bg-white/[0.03] dark:text-slate-300">
            TOTP: <strong>{totpEnabled ? 'On' : 'Off'}</strong>
          </span>
        </div>
      </Card>

      {isAdmin && authStatus.googleEnabled && (
        <Card className="flex min-w-0 flex-col gap-4 p-4 sm:flex-row sm:items-center sm:justify-between sm:p-5">
          <div className="flex min-w-0 items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-sky-500/10 text-sky-500 ring-1 ring-sky-500/20 dark:bg-cyan-400/10 dark:text-cyan-400 dark:ring-cyan-400/20">
              <Link2 className="h-5 w-5" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  Linked Google Account
                </h2>
                <StatusPill
                  status={googleLinked ? 'active' : 'pending'}
                  label={googleLinked ? 'Linked' : 'Not Linked'}
                />
              </div>
              <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                {googleLinked ? (
                  <>
                    Linked to{' '}
                    <span className="font-mono font-medium text-slate-700 dark:text-cyan-300">
                      {authStatus.user?.googleEmail || authStatus.user?.email}
                    </span>
                    . You can sign in using Google while keeping your Admin privileges.
                  </>
                ) : (
                  'Link your Google account to sign in with 1 click using Google while keeping full Admin privileges.'
                )}
              </p>
            </div>
          </div>

          <div className="shrink-0">
            {googleLinked ? (
              <button
                type="button"
                disabled={!canUnlinkGoogle}
                onClick={() => setUnlinkGoogleOpen(true)}
                title={
                  canUnlinkGoogle
                    ? 'Unlink your Google account'
                    : 'Cannot unlink Google without a password set (prevents lockout).'
                }
                className="inline-flex min-h-[40px] w-full items-center justify-center gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2 text-xs font-semibold text-rose-700 transition hover:bg-rose-500/20 disabled:cursor-not-allowed disabled:opacity-45 sm:w-auto dark:text-rose-300"
              >
                <Unlink className="h-3.5 w-3.5" />
                Unlink Google
              </button>
            ) : (
              <a
                href="/api/auth/google/link"
                className="inline-flex min-h-[40px] w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-xs font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500 sm:w-auto"
              >
                <Link2 className="h-3.5 w-3.5" />
                Link Google Account
              </a>
            )}
          </div>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Passkeys Section */}
        <Card className="p-5">
          <div className="mb-4 flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-500 ring-1 ring-cyan-500/20">
              <Fingerprint className="h-5 w-5" />
            </div>
            <div>
              <h2 className="inline-flex items-center gap-1.5 text-base font-semibold text-slate-900 dark:text-white">
                Passkeys
                <HelpTip title="Passkeys (WebAuthn)" helpSection="mfa-help">
                  Sign in with Face ID, Touch ID, Windows Hello, or a hardware security key.
                  Passkeys cannot be phished and are the fastest way to log in.
                </HelpTip>
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Sign in securely with biometrics or security keys.
              </p>
            </div>
          </div>

          {authStatus.passkeyEnabled && (
            <div className="mb-4 flex flex-col gap-2 sm:flex-row">
              <input
                type="text"
                value={passkeyName}
                onChange={(e) => setPasskeyName(e.target.value)}
                placeholder="Label (e.g. Pixel Fingerprint)"
                className="flex-1 rounded-xl border border-slate-200 bg-white px-3 py-2 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white dark:placeholder:text-slate-500"
              />
              <button
                type="button"
                onClick={handleAddPasskey}
                disabled={addingPasskey}
                className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-3.5 py-2 text-sm font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
              >
                {addingPasskey ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Plus className="h-4 w-4" />
                )}
                Add Passkey
              </button>
            </div>
          )}

          {loading ? (
            <Spinner />
          ) : passkeys.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 px-4 py-6 text-center text-xs text-slate-500 dark:border-white/10 dark:text-slate-400">
              No passkeys registered yet.
            </div>
          ) : (
            <ul className="space-y-2">
              {passkeys.map((pk) => (
                <li
                  key={pk.id}
                  className="flex items-center justify-between gap-3 rounded-xl border border-slate-200/80 bg-slate-50/70 px-3.5 py-3 dark:border-white/[0.06] dark:bg-white/[0.025]"
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <KeyRound className="h-4 w-4 shrink-0 text-cyan-500" />
                    <div className="min-w-0">
                      <p className="truncate text-sm font-medium text-slate-900 dark:text-white">
                        {pk.name}
                      </p>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400">
                        Added {formatRelativeTime(pk.createdAt)}
                        {pk.lastUsedAt ? ` · Used ${formatRelativeTime(pk.lastUsedAt)}` : ''}
                      </p>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setDeletePasskeyTarget(pk)}
                    className="rounded-lg p-1.5 text-slate-400 transition hover:bg-rose-500/10 hover:text-rose-500"
                    title="Remove passkey"
                    aria-label={`Remove ${pk.name}`}
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>

        {/* TOTP + Recovery Codes */}
        <div className="space-y-5">
          <Card className="p-5">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-sky-500/10 text-sky-500 ring-1 ring-sky-500/20 dark:text-blue-400">
                  <Smartphone className="h-5 w-5" />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h2 className="inline-flex items-center gap-1.5 text-base font-semibold text-slate-900 dark:text-white">
                      Authenticator App (TOTP)
                      <HelpTip title="Authenticator App (TOTP)" helpSection="mfa-help">
                        Works with Bitwarden, 1Password, Google Authenticator, or Authy as a primary
                        or backup second factor.
                      </HelpTip>
                    </h2>
                    <StatusPill status={totpEnabled ? 'active' : 'pending'} label={totpEnabled ? 'Enabled' : 'Disabled'} />
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Time-based 6-digit verification codes.
                  </p>
                </div>
              </div>
            </div>

            <div className="mt-4 flex flex-wrap gap-2">
              {totpEnabled ? (
                <button
                  type="button"
                  onClick={() => setDisableTotpOpen(true)}
                  className="inline-flex items-center gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2 text-xs font-semibold text-rose-700 transition hover:bg-rose-500/20 dark:text-rose-300"
                >
                  Disable Authenticator App
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => setTotpModalOpen(true)}
                  className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-sm font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500"
                >
                  <Plus className="h-4 w-4" />
                  Enable Authenticator App
                </button>
              )}
            </div>
          </Card>

          <Card className="p-5">
            <div className="flex items-start gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-amber-500/10 text-amber-500 ring-1 ring-amber-500/20">
                <LifeBuoy className="h-5 w-5" />
              </div>
              <div className="flex-1">
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  Recovery Codes
                </h2>
                <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                  Single-use backup codes in case you lose your phone or passkey. Regenerating
                  invalidates all previous codes immediately.
                </p>
                <button
                  type="button"
                  onClick={handleRegenerateCodes}
                  disabled={regenLoading}
                  className="mt-4 inline-flex items-center gap-2 rounded-xl border border-slate-200 bg-white px-4 py-2 text-xs font-semibold text-slate-800 transition hover:bg-slate-50 disabled:opacity-60 dark:border-white/10 dark:bg-white/[0.05] dark:text-slate-100 dark:hover:bg-white/[0.1]"
                >
                  {regenLoading ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <RefreshCw className="h-3.5 w-3.5" />
                  )}
                  Regenerate Recovery Codes
                </button>
              </div>
            </div>
          </Card>
        </div>
      </div>

      {/* Modals */}
      <Modal
        open={totpModalOpen}
        onClose={() => setTotpModalOpen(false)}
        title="Enable Authenticator App"
        subtitle="Scan the QR code with your TOTP app and verify a 6-digit code."
        maxWidth="max-w-lg"
      >
        <TotpEnrollmentWidget
          onCancel={() => setTotpModalOpen(false)}
          onEnrolled={async (codes) => {
            setTotpModalOpen(false)
            toast.success('Authenticator app enabled!')
            await onAuthChanged()
            if (codes.length > 0) setNewRecoveryCodes(codes)
          }}
        />
      </Modal>

      <RecoveryCodesModal
        open={Boolean(newRecoveryCodes)}
        codes={newRecoveryCodes ?? []}
        onClose={() => setNewRecoveryCodes(null)}
      />

      <ConfirmDialog
        open={Boolean(deletePasskeyTarget)}
        title="Remove Passkey?"
        message={`Remove "${deletePasskeyTarget?.name ?? ''}" from your account? Make sure you have another MFA method before removing your last passkey.`}
        confirmLabel="Remove"
        danger
        loading={deletingPasskey}
        onConfirm={handleDeletePasskey}
        onCancel={() => setDeletePasskeyTarget(null)}
      />

      <ConfirmDialog
        open={disableTotpOpen}
        title="Disable Authenticator App?"
        message="You will no longer be able to verify sign-ins using 6-digit TOTP codes until you re-enable it."
        confirmLabel="Disable TOTP"
        danger
        loading={disablingTotp}
        onConfirm={handleDisableTotp}
        onCancel={() => setDisableTotpOpen(false)}
      />

      <ConfirmDialog
        open={unlinkGoogleOpen}
        title="Unlink Google Account?"
        message="You will still be able to sign in with your email and password, but Google Sign-In will no longer be linked to this administrator account."
        confirmLabel="Unlink Google"
        danger
        loading={unlinkingGoogle}
        onConfirm={handleUnlinkGoogle}
        onCancel={() => setUnlinkGoogleOpen(false)}
      />
    </div>
  )
}

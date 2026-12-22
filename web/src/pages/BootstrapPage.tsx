import { useRef, useState, type FormEvent } from 'react'
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Eye,
  EyeOff,
  FileKey2,
  Loader2,
  ShieldCheck,
  Upload,
} from 'lucide-react'
import { api, ApiError } from '../api'
import { AuthLayout } from '../components/AuthLayout'
import { BackupSummaryCard } from '../components/BackupRestoreSection'
import { PasswordStrengthMeter, evaluatePasswordStrength } from '../components/UI'
import type { BackupSummary } from '../types'

type BootstrapTab = 'create' | 'restore'

export function BootstrapPage({ onComplete }: { onComplete: () => Promise<void> }) {
  const [tab, setTab] = useState<BootstrapTab>('create')

  // Create admin state
  const [displayName, setDisplayName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [configRestoredMsg, setConfigRestoredMsg] = useState('')

  // Restore state
  const fileInputRef = useRef<HTMLInputElement>(null)
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [masterKey, setMasterKey] = useState('')
  const [showKey, setShowKey] = useState(false)
  const [inspecting, setInspecting] = useState(false)
  const [restoring, setRestoring] = useState(false)
  const [restoreError, setRestoreError] = useState('')
  const [summary, setSummary] = useState<BackupSummary | null>(null)

  const strength = evaluatePasswordStrength(password)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError('')

    if (!displayName.trim() || !email.trim()) {
      setError('Please enter your display name and email address.')
      return
    }
    if (password.length < 10) {
      setError('Please choose a password with at least 10 characters.')
      return
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.')
      return
    }

    setLoading(true)
    try {
      await api.bootstrap({
        displayName: displayName.trim(),
        email: email.trim(),
        password,
      })
      await onComplete()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to create administrator account.')
    } finally {
      setLoading(false)
    }
  }

  const handleInspect = async () => {
    setRestoreError('')
    setSummary(null)
    if (!selectedFile) {
      setRestoreError('Please select a SecureDNS .bak backup file.')
      return
    }
    if (!masterKey.trim()) {
      setRestoreError('Please enter the previous Master Key used to encrypt this backup.')
      return
    }
    setInspecting(true)
    try {
      const res = await api.inspectBootstrapBackup(selectedFile, masterKey)
      setSummary(res.summary)
    } catch (err) {
      setRestoreError(err instanceof ApiError ? err.message : 'Unable to decrypt or validate backup file.')
    } finally {
      setInspecting(false)
    }
  }

  const handleRestore = async () => {
    if (!selectedFile || !masterKey.trim()) return
    setRestoreError('')
    setRestoring(true)
    try {
      const res = await api.restoreBootstrapBackup(selectedFile, masterKey)
      if (res.type === 'configdata' && !res.needsBootstrap) {
        await onComplete()
        return
      }
      // Config-only backup restored: switch to Create Admin Account tab.
      setSummary(null)
      setSelectedFile(null)
      setMasterKey('')
      if (fileInputRef.current) fileInputRef.current.value = ''
      setConfigRestoredMsg(
        'Configuration backup restored and encrypted with this server’s Master Key. Create your administrator account below to finish setup.',
      )
      setTab('create')
    } catch (err) {
      setRestoreError(err instanceof ApiError ? err.message : 'Failed to restore backup.')
    } finally {
      setRestoring(false)
    }
  }

  return (
    <AuthLayout
      title={tab === 'create' ? 'Initial Administrator Setup' : 'Restore from Encrypted Backup'}
      subtitle={
        tab === 'create'
          ? "Create the primary administrator account for your SecureDNS relay. Next, you'll secure it with a Passkey or Authenticator App."
          : 'Upload a SecureDNS .bak backup and provide the previous Master Key to validate and decrypt it onto this fresh install.'
      }
      maxWidth="max-w-lg"
    >
      {/* Mode switch */}
      <div className="mb-5 grid grid-cols-2 gap-1 rounded-xl border border-slate-200 bg-slate-100/80 p-1 dark:border-sky-400/[0.12] dark:bg-[#060d18]/70">
        <button
          type="button"
          onClick={() => setTab('create')}
          className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold transition ${
            tab === 'create'
              ? 'bg-white text-slate-900 shadow-xs dark:bg-sky-500/20 dark:text-cyan-200'
              : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
          }`}
        >
          <ShieldCheck className="h-3.5 w-3.5" />
          Create Admin Account
        </button>
        <button
          type="button"
          onClick={() => setTab('restore')}
          className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold transition ${
            tab === 'restore'
              ? 'bg-white text-slate-900 shadow-xs dark:bg-sky-500/20 dark:text-cyan-200'
              : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
          }`}
        >
          <Upload className="h-3.5 w-3.5" />
          Restore from Backup
        </button>
      </div>

      {tab === 'create' ? (
        <>
          {configRestoredMsg ? (
            <div className="mb-4 flex items-start gap-2.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-800 dark:text-emerald-200">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
              <span>{configRestoredMsg}</span>
            </div>
          ) : (
            <div className="mb-5 flex items-center gap-3 rounded-xl border border-sky-500/25 bg-sky-500/[0.07] px-3.5 py-2.5 text-xs text-sky-800 dark:border-cyan-400/20 dark:bg-cyan-500/[0.07] dark:text-cyan-200">
              <ShieldCheck className="h-4 w-4 shrink-0 text-sky-500 dark:text-cyan-400" />
              <span>
                <strong>Step 1 of 3:</strong> Create admin credentials · Step 2: Enroll MFA · Step 3: Guided Setup Wizard
              </span>
            </div>
          )}

          {error && (
            <div className="mb-4 flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-700 dark:text-rose-200">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="bootstrap-name" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Display Name
              </label>
              <input
                id="bootstrap-name"
                type="text"
                autoComplete="name"
                required
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="Alex Rivera"
                className="w-full rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white dark:placeholder:text-slate-500"
              />
            </div>

            <div>
              <label htmlFor="bootstrap-email" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Admin Email
              </label>
              <input
                id="bootstrap-email"
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@example.com"
                className="w-full rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white dark:placeholder:text-slate-500"
              />
            </div>

            <div>
              <label htmlFor="bootstrap-password" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Password
              </label>
              <div className="relative">
                <input
                  id="bootstrap-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Use a long, unique passphrase"
                  className="w-full rounded-xl border border-slate-200 bg-white py-2.5 pr-10 pl-3.5 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white dark:placeholder:text-slate-500"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  className="absolute top-1/2 right-2.5 -translate-y-1/2 rounded-lg p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              <PasswordStrengthMeter password={password} />
            </div>

            <div>
              <label htmlFor="bootstrap-confirm" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Confirm Password
              </label>
              <input
                id="bootstrap-confirm"
                type={showPassword ? 'text' : 'password'}
                autoComplete="new-password"
                required
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter your password"
                className="w-full rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white dark:placeholder:text-slate-500"
              />
              {confirmPassword.length > 0 && confirmPassword !== password && (
                <p className="mt-1 text-xs text-rose-500">Passwords do not match.</p>
              )}
            </div>

            <button
              type="submit"
              disabled={loading || strength.score < 2}
              className="mt-2 inline-flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-lg shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {loading ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Creating Administrator...
                </>
              ) : (
                <>
                  Create Admin Account &amp; Continue
                  <ArrowRight className="h-4 w-4" />
                </>
              )}
            </button>
          </form>
        </>
      ) : (
        <div className="space-y-4">
          <div className="rounded-xl border border-sky-500/25 bg-sky-500/[0.07] px-3.5 py-2.5 text-xs text-sky-800 dark:border-cyan-400/20 dark:bg-cyan-500/[0.07] dark:text-cyan-200">
            Restoring requires the <strong>previous Master Key</strong> that encrypted your backup file.
            All restored secrets are automatically re-encrypted under this server&apos;s active Master Key.
          </div>

          {restoreError && (
            <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-700 dark:text-rose-200">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
              <span>{restoreError}</span>
            </div>
          )}

          <div>
            <label htmlFor="boot-bk-file" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Encrypted Backup File (.bak)
            </label>
            <input
              ref={fileInputRef}
              id="boot-bk-file"
              type="file"
              accept=".bak,application/octet-stream"
              onChange={(e) => {
                setSelectedFile(e.target.files?.[0] ?? null)
                setSummary(null)
                setRestoreError('')
              }}
              className="block w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-700 file:mr-3 file:rounded-lg file:border-0 file:bg-sky-500/10 file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-sky-700 hover:file:bg-sky-500/20 dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-slate-200 dark:file:bg-cyan-400/15 dark:file:text-cyan-300"
            />
          </div>

          <div>
            <label htmlFor="boot-bk-key" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Previous Master Key (hex or base64)
            </label>
            <div className="relative">
              <input
                id="boot-bk-key"
                type={showKey ? 'text' : 'password'}
                autoComplete="off"
                value={masterKey}
                onChange={(e) => {
                  setMasterKey(e.target.value)
                  setSummary(null)
                  setRestoreError('')
                }}
                placeholder="64 hex characters or base64 key"
                className="w-full rounded-xl border border-slate-200 bg-white py-2.5 pr-10 pl-3.5 font-mono text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white dark:placeholder:text-slate-500"
              />
              <button
                type="button"
                onClick={() => setShowKey((v) => !v)}
                className="absolute top-1/2 right-2.5 -translate-y-1/2 rounded-lg p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                aria-label={showKey ? 'Hide Master Key' : 'Show Master Key'}
              >
                {showKey ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          <button
            type="button"
            disabled={inspecting || !selectedFile || !masterKey.trim()}
            onClick={handleInspect}
            className="inline-flex min-h-[42px] w-full items-center justify-center gap-2 rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-sm font-semibold text-slate-700 transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-white/10 dark:bg-white/[0.05] dark:text-slate-200 dark:hover:bg-white/[0.1]"
          >
            {inspecting ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Decrypting &amp; Validating...
              </>
            ) : (
              <>
                <FileKey2 className="h-4 w-4" />
                Validate &amp; Preview Backup
              </>
            )}
          </button>

          {summary && (
            <div className="space-y-3">
              <BackupSummaryCard summary={summary} />
              <button
                type="button"
                disabled={restoring}
                onClick={handleRestore}
                className="inline-flex min-h-[42px] w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-lg shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {restoring ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Restoring SecureDNS...
                  </>
                ) : (
                  <>
                    <ShieldCheck className="h-4 w-4" />
                    {summary.type === 'configdata' ? 'Restore Full Working Copy' : 'Restore Configuration & Continue'}
                  </>
                )}
              </button>
            </div>
          )}
        </div>
      )}
    </AuthLayout>
  )
}

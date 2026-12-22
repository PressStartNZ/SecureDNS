import { useCallback, useEffect, useRef, useState } from 'react'
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Clock,
  Download,
  Eye,
  EyeOff,
  FileKey2,
  HardDriveDownload,
  KeyRound,
  Loader2,
  Lock,
  ShieldCheck,
  Upload,
} from 'lucide-react'
import { api, ApiError } from '../api'
import { useToast } from './Toast'
import { HelpTip } from './HelpTip'
import { ConfirmDialog, Spinner, StatusPill, formatDateTime, formatRelativeTime } from './UI'
import type { BackupStatusResponse, BackupSummary, BackupType } from '../types'

interface BackupRestoreSectionProps {
  onSettingsSaved: () => Promise<void>
  onOpenGuide: (section?: string) => void
}

const inputCls =
  'w-full rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18]/75 dark:text-white dark:placeholder:text-slate-500'

function triggerBlobDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function typeLabel(t: BackupType | ''): string {
  if (t === 'config') return 'Config Only'
  if (t === 'configdata') return 'Config & Data'
  return 'None'
}

export function BackupSummaryCard({ summary }: { summary: BackupSummary }) {
  const isFull = summary.type === 'configdata'
  return (
    <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/[0.06] p-4 text-xs dark:border-emerald-400/25 dark:bg-emerald-500/[0.08]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 font-semibold text-emerald-800 dark:text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />
          Backup Decrypted &amp; Verified
        </div>
        <span className="rounded-md bg-emerald-500/15 px-2 py-0.5 text-[11px] font-semibold text-emerald-800 dark:text-emerald-200">
          {isFull ? 'Config & Data (Full)' : 'Config Only'}
        </span>
      </div>

      <div className="mt-3 grid grid-cols-1 gap-2 text-slate-700 sm:grid-cols-2 dark:text-slate-200">
        <div>
          <span className="text-slate-500 dark:text-slate-400">Created: </span>
          <strong className="font-medium">{formatDateTime(summary.createdAt)}</strong>
        </div>
        <div>
          <span className="text-slate-500 dark:text-slate-400">Source Version: </span>
          <code className="font-mono text-[11px]">{summary.appVersion || 'unknown'}</code>
        </div>
        {summary.portalUrl && (
          <div className="truncate">
            <span className="text-slate-500 dark:text-slate-400">Portal URL: </span>
            <code className="font-mono text-[11px]">{summary.portalUrl}</code>
          </div>
        )}
        {summary.dnsBaseDomain && (
          <div className="truncate">
            <span className="text-slate-500 dark:text-slate-400">Base Domain: </span>
            <code className="font-mono text-[11px]">{summary.dnsBaseDomain}</code>
          </div>
        )}
      </div>

      <div className="mt-3 flex flex-wrap gap-1.5">
        <span className="rounded-lg bg-white/80 px-2 py-1 font-medium text-slate-700 ring-1 ring-inset ring-slate-200/80 dark:bg-[#060d18]/60 dark:text-slate-200 dark:ring-white/10">
          {summary.settingsCount} settings
        </span>
        <span className="rounded-lg bg-white/80 px-2 py-1 font-medium text-slate-700 ring-1 ring-inset ring-slate-200/80 dark:bg-[#060d18]/60 dark:text-slate-200 dark:ring-white/10">
          {summary.filterRulesCount} filter rules
        </span>
        <span className="rounded-lg bg-white/80 px-2 py-1 font-medium text-slate-700 ring-1 ring-inset ring-slate-200/80 dark:bg-[#060d18]/60 dark:text-slate-200 dark:ring-white/10">
          {summary.certFilesCount} TLS cert files
        </span>
        {isFull && (
          <>
            <span className="rounded-lg bg-white/80 px-2 py-1 font-medium text-slate-700 ring-1 ring-inset ring-slate-200/80 dark:bg-[#060d18]/60 dark:text-slate-200 dark:ring-white/10">
              {summary.usersCount} users ({summary.adminUsersCount} admin)
            </span>
            <span className="rounded-lg bg-white/80 px-2 py-1 font-medium text-slate-700 ring-1 ring-inset ring-slate-200/80 dark:bg-[#060d18]/60 dark:text-slate-200 dark:ring-white/10">
              {summary.passkeysCount} passkeys
            </span>
            <span className="rounded-lg bg-white/80 px-2 py-1 font-medium text-slate-700 ring-1 ring-inset ring-slate-200/80 dark:bg-[#060d18]/60 dark:text-slate-200 dark:ring-white/10">
              {summary.devicesCount} devices ({summary.activeDevicesCount} active)
            </span>
            <span className="rounded-lg bg-white/80 px-2 py-1 font-medium text-slate-700 ring-1 ring-inset ring-slate-200/80 dark:bg-[#060d18]/60 dark:text-slate-200 dark:ring-white/10">
              {summary.auditLogsCount} audit logs
            </span>
            <span className="rounded-lg bg-white/80 px-2 py-1 font-medium text-slate-700 ring-1 ring-inset ring-slate-200/80 dark:bg-[#060d18]/60 dark:text-slate-200 dark:ring-white/10">
              {summary.blockedProbesCount} probe logs
            </span>
          </>
        )}
      </div>
    </div>
  )
}

export function BackupRestoreSection({
  onSettingsSaved,
  onOpenGuide,
}: BackupRestoreSectionProps) {
  const toast = useToast()
  const fileInputRef = useRef<HTMLInputElement>(null)

  const [loading, setLoading] = useState(true)
  const [status, setStatus] = useState<BackupStatusResponse | null>(null)
  const [exportingType, setExportingType] = useState<BackupType | null>(null)

  // Restore state
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [masterKey, setMasterKey] = useState('')
  const [showKey, setShowKey] = useState(false)
  const [inspecting, setInspecting] = useState(false)
  const [restoring, setRestoring] = useState(false)
  const [inspectedSummary, setInspectedSummary] = useState<BackupSummary | null>(null)
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [restoreWarnings, setRestoreWarnings] = useState<string[]>([])

  const loadStatus = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.getAdminBackupStatus()
      setStatus(res)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return
      toast.error(err instanceof ApiError ? err.message : 'Failed to load backup status.')
    } finally {
      setLoading(false)
    }
  }, [toast])

  useEffect(() => {
    loadStatus()
  }, [loadStatus])

  const handleExport = async (type: BackupType) => {
    setExportingType(type)
    try {
      const res = await api.exportAdminBackup(type)
      triggerBlobDownload(res.blob, res.filename)
      toast.success(`Encrypted ${typeLabel(type)} backup downloaded (${res.filename}).`)
      await loadStatus()
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to export backup.')
    } finally {
      setExportingType(null)
    }
  }

  const handleInspect = async () => {
    if (!selectedFile) {
      toast.error('Please select a SecureDNS .bak backup file.')
      return
    }
    if (!masterKey.trim()) {
      toast.error('Please enter the previous Master Key to decrypt and validate the backup.')
      return
    }
    setInspecting(true)
    setInspectedSummary(null)
    setRestoreWarnings([])
    try {
      const res = await api.inspectAdminBackup(selectedFile, masterKey)
      setInspectedSummary(res.summary)
      toast.success('Backup decrypted and validated successfully.')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to validate backup file.')
    } finally {
      setInspecting(false)
    }
  }

  const handleConfirmRestore = async () => {
    if (!selectedFile || !masterKey.trim()) return
    setRestoring(true)
    setRestoreWarnings([])
    try {
      const res = await api.restoreAdminBackup(selectedFile, masterKey)
      setConfirmOpen(false)
      setSelectedFile(null)
      setMasterKey('')
      setInspectedSummary(null)
      if (fileInputRef.current) fileInputRef.current.value = ''

      const w = res.warnings ?? []
      if (res.requiresRelogin) {
        toast.success('Full backup restored! Please sign in with the restored credentials.')
        await onSettingsSaved()
        return
      }
      setRestoreWarnings(w)
      if (w.length > 0) {
        toast.info(`Configuration restored with ${w.length} warning(s).`)
      } else {
        toast.success('Configuration backup restored and applied live!')
      }
      await loadStatus()
      await onSettingsSaved()
    } catch (err) {
      setConfirmOpen(false)
      toast.error(err instanceof ApiError ? err.message : 'Failed to restore backup.')
    } finally {
      setRestoring(false)
    }
  }

  if (loading || !status) {
    return <Spinner label="Loading backup status..." />
  }

  const hasAnyBackup = Boolean(status.lastBackupAt)

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Encrypted Backup &amp; Restore
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Export AES-256-GCM encrypted off-site backups sealed with your Master Key, or restore a working snapshot onto this instance.
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-700 ring-1 ring-inset ring-emerald-500/25 dark:text-emerald-300">
          <Lock className="h-3 w-3" />
          AES-256-GCM · HKDF-SHA256
        </span>
      </div>

      {/* Last Backup Status Banner */}
      <div
        className={`rounded-2xl border p-4 text-xs ${
          hasAnyBackup
            ? 'border-sky-500/25 bg-sky-500/[0.06] text-sky-900 dark:border-cyan-400/20 dark:bg-cyan-500/[0.06] dark:text-cyan-100'
            : 'border-amber-500/35 bg-amber-500/10 text-amber-900 dark:text-amber-200'
        }`}
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-2.5">
            {hasAnyBackup ? (
              <Clock className="mt-0.5 h-4 w-4 shrink-0 text-sky-500 dark:text-cyan-400" />
            ) : (
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
            )}
            <div className="space-y-1">
              {hasAnyBackup ? (
                <>
                  <div className="flex flex-wrap items-center gap-2 font-semibold">
                    <span>Last backup taken {formatRelativeTime(status.lastBackupAt)}</span>
                    <StatusPill
                      status="active"
                      label={typeLabel(status.lastBackupType)}
                    />
                  </div>
                  <p className="text-slate-600 dark:text-slate-300">
                    {formatDateTime(status.lastBackupAt)}
                    {status.lastBackupBy ? ` · by ${status.lastBackupBy}` : ''}
                  </p>
                  {status.lastBackupFilename && (
                    <p className="font-mono text-[11px] text-sky-800 dark:text-cyan-300">
                      {status.lastBackupFilename}
                    </p>
                  )}
                </>
              ) : (
                <>
                  <p className="font-semibold">No backup has been taken yet</p>
                  <p className="opacity-90">
                    Download a Config or Config &amp; Data backup below and store it securely off-site together with a separate copy of your Master Key.
                  </p>
                </>
              )}
              {status.lastRestoredAt && (
                <p className="pt-1 text-[11px] opacity-80">
                  Last restore: {formatDateTime(status.lastRestoredAt)} ({typeLabel(status.lastRestoredType)})
                </p>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Export Cards */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {/* Config Only */}
        <div className="flex flex-col justify-between rounded-2xl border border-slate-200/90 bg-slate-50/70 p-4 dark:border-sky-400/[0.12] dark:bg-white/[0.025]">
          <div className="space-y-2.5">
            <div className="flex items-center gap-2">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-sky-500/12 text-sky-600 dark:bg-cyan-400/10 dark:text-cyan-300">
                <Archive className="h-4 w-4" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  Config Only Backup
                </h3>
                <p className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                  securedns_backup_config_YYYYMMDD_HHMM.bak
                </p>
              </div>
            </div>
            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
              All Admin Console settings (including encrypted secrets), custom Local DNS Shield filter rules, and ACME wildcard TLS certificate files. Ideal when keeping settings portable without user/query history.
            </p>
            <div className="flex flex-wrap gap-1.5 text-[11px] text-slate-600 dark:text-slate-300">
              <span className="rounded-md bg-white px-2 py-0.5 ring-1 ring-inset ring-slate-200 dark:bg-[#060d18]/70 dark:ring-white/10">
                {status.counts.settings} settings
              </span>
              <span className="rounded-md bg-white px-2 py-0.5 ring-1 ring-inset ring-slate-200 dark:bg-[#060d18]/70 dark:ring-white/10">
                {status.counts.filterRules} filter rules
              </span>
              <span className="rounded-md bg-white px-2 py-0.5 ring-1 ring-inset ring-slate-200 dark:bg-[#060d18]/70 dark:ring-white/10">
                {status.counts.certFiles} cert files
              </span>
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Last config backup:{' '}
              <strong className="font-medium text-slate-700 dark:text-slate-200">
                {status.lastConfigBackupAt ? formatDateTime(status.lastConfigBackupAt) : 'Never'}
              </strong>
            </p>
          </div>
          <button
            type="button"
            disabled={exportingType !== null}
            onClick={() => handleExport('config')}
            className="mt-4 inline-flex min-h-[40px] w-full items-center justify-center gap-2 rounded-xl border border-sky-500/35 bg-white px-4 py-2 text-xs font-semibold text-sky-700 shadow-xs transition hover:bg-sky-50 disabled:opacity-60 dark:border-cyan-400/30 dark:bg-sky-500/10 dark:text-cyan-200 dark:hover:bg-sky-500/20"
          >
            {exportingType === 'config' ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Download className="h-4 w-4" />
            )}
            Download Config Backup
          </button>
        </div>

        {/* Config & Data */}
        <div className="flex flex-col justify-between rounded-2xl border border-sky-500/30 bg-sky-500/[0.04] p-4 dark:border-cyan-400/25 dark:bg-cyan-500/[0.04]">
          <div className="space-y-2.5">
            <div className="flex items-center gap-2">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-blue-600 text-white shadow-sm shadow-sky-500/25">
                <HardDriveDownload className="h-4 w-4" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  Config &amp; Data Backup
                </h3>
                <p className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                  securedns_backup_configdata_YYYYMMDD_HHMM.bak
                </p>
              </div>
            </div>
            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
              Complete working-copy snapshot: everything in Config Only plus all users, passwords, TOTP/Passkey MFA credentials, recovery codes, devices &amp; tokens, audit logs, and blocked probe logs.
            </p>
            <div className="flex flex-wrap gap-1.5 text-[11px] text-slate-600 dark:text-slate-300">
              <span className="rounded-md bg-white px-2 py-0.5 ring-1 ring-inset ring-slate-200 dark:bg-[#060d18]/70 dark:ring-white/10">
                {status.counts.users} users
              </span>
              <span className="rounded-md bg-white px-2 py-0.5 ring-1 ring-inset ring-slate-200 dark:bg-[#060d18]/70 dark:ring-white/10">
                {status.counts.passkeys} passkeys
              </span>
              <span className="rounded-md bg-white px-2 py-0.5 ring-1 ring-inset ring-slate-200 dark:bg-[#060d18]/70 dark:ring-white/10">
                {status.counts.devices} devices
              </span>
              <span className="rounded-md bg-white px-2 py-0.5 ring-1 ring-inset ring-slate-200 dark:bg-[#060d18]/70 dark:ring-white/10">
                {status.counts.auditLogs} audit logs
              </span>
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Last full backup:{' '}
              <strong className="font-medium text-slate-700 dark:text-slate-200">
                {status.lastConfigDataBackupAt ? formatDateTime(status.lastConfigDataBackupAt) : 'Never'}
              </strong>
            </p>
          </div>
          <button
            type="button"
            disabled={exportingType !== null}
            onClick={() => handleExport('configdata')}
            className="mt-4 inline-flex min-h-[40px] w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-xs font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
          >
            {exportingType === 'configdata' ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Download className="h-4 w-4" />
            )}
            Download Config &amp; Data Backup
          </button>
        </div>
      </div>

      {/* Master Key Notice */}
      <div className="flex items-start gap-2.5 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 text-xs text-slate-600 dark:border-white/[0.08] dark:bg-white/[0.025] dark:text-slate-300">
        <KeyRound className="mt-0.5 h-4 w-4 shrink-0 text-sky-500 dark:text-cyan-400" />
        <p className="leading-relaxed">
          Backups are encrypted using your active Master Key (
          <strong>
            {status.masterKeySource === 'env'
              ? 'MASTER_KEY environment variable'
              : `${status.dataDir}/master.key`}
          </strong>
          ). Store your Master Key separately in a password manager — without it, a backup file{' '}
          <strong>cannot be decrypted or restored</strong>. Active browser sessions are intentionally excluded from backups.
        </p>
      </div>

      {/* Restore Section */}
      <div className="space-y-4 rounded-2xl border border-slate-200/90 bg-white/60 p-4 sm:p-5 dark:border-sky-400/[0.12] dark:bg-white/[0.02]">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="inline-flex items-center gap-1.5 text-sm font-semibold text-slate-900 dark:text-white">
              <Upload className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
              Restore from Encrypted Backup
              <HelpTip title="Master Key Validation" helpSection="backup-and-restore" onOpenGuide={onOpenGuide}>
                To restore any <code>.bak</code> file, you must supply the <strong>Master Key</strong> that encrypted it.
                This verifies authorization and decrypts the archive. Restored secrets are automatically re-encrypted under this instance&apos;s active Master Key.
              </HelpTip>
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Upload a SecureDNS <code>.bak</code> file and enter its previous Master Key to inspect before restoring.
            </p>
          </div>
        </div>

        {restoreWarnings.length > 0 && (
          <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-900 dark:text-amber-200">
            <p className="font-semibold">Restore completed with warnings:</p>
            <ul className="mt-1 list-disc space-y-0.5 pl-4">
              {restoreWarnings.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
          </div>
        )}

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="bk-file" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Backup File (.bak)
            </label>
            <input
              ref={fileInputRef}
              id="bk-file"
              type="file"
              accept=".bak,application/octet-stream"
              onChange={(e) => {
                const file = e.target.files?.[0] ?? null
                setSelectedFile(file)
                setInspectedSummary(null)
              }}
              className="block w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-700 file:mr-3 file:rounded-lg file:border-0 file:bg-sky-500/10 file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-sky-700 hover:file:bg-sky-500/20 dark:border-sky-400/[0.14] dark:bg-[#060d18]/75 dark:text-slate-200 dark:file:bg-cyan-400/15 dark:file:text-cyan-300"
            />
          </div>

          <div>
            <label htmlFor="bk-key" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Previous Master Key (hex or base64)
            </label>
            <div className="relative">
              <input
                id="bk-key"
                type={showKey ? 'text' : 'password'}
                autoComplete="off"
                value={masterKey}
                onChange={(e) => {
                  setMasterKey(e.target.value)
                  setInspectedSummary(null)
                }}
                placeholder="64 hex characters or base64 key"
                className={`${inputCls} pr-10 font-mono`}
              />
              <button
                type="button"
                onClick={() => setShowKey((v) => !v)}
                aria-label={showKey ? 'Hide Master Key' : 'Show Master Key'}
                className="absolute top-1/2 right-2.5 -translate-y-1/2 rounded-lg p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
              >
                {showKey ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={inspecting || !selectedFile || !masterKey.trim()}
            onClick={handleInspect}
            className="inline-flex min-h-[40px] items-center justify-center gap-2 rounded-xl border border-slate-200 bg-white px-4 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 disabled:opacity-50 dark:border-white/10 dark:bg-white/[0.05] dark:text-slate-200 dark:hover:bg-white/[0.1]"
          >
            {inspecting ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileKey2 className="h-4 w-4" />}
            Validate &amp; Inspect Backup
          </button>

          {inspectedSummary && (
            <button
              type="button"
              disabled={restoring}
              onClick={() => setConfirmOpen(true)}
              className="inline-flex min-h-[40px] items-center justify-center gap-2 rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white shadow-sm transition hover:bg-rose-500 disabled:opacity-50"
            >
              {restoring ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
              Restore Backup
            </button>
          )}
        </div>

        {inspectedSummary && (
          <div className="space-y-2.5">
            <BackupSummaryCard summary={inspectedSummary} />
            <p className="text-xs text-amber-700 dark:text-amber-300">
              {inspectedSummary.type === 'configdata'
                ? 'Warning: Restoring a Config & Data backup replaces ALL current settings, filter rules, users, MFA credentials, devices, audit logs, and probe logs. All active browser sessions will be signed out.'
                : 'Note: Restoring a Config Only backup replaces current settings, filter rules, and certificate files while keeping existing users, devices, and sessions intact.'}
            </p>
          </div>
        )}
      </div>

      <div className="flex items-center justify-start pt-1">
        <button
          type="button"
          onClick={() => onOpenGuide('backup-and-restore')}
          className="text-xs font-semibold text-sky-600 hover:underline dark:text-cyan-300"
        >
          Open backup &amp; disaster recovery guide →
        </button>
      </div>

      <ConfirmDialog
        open={confirmOpen}
        title={
          inspectedSummary?.type === 'configdata'
            ? 'Replace Everything with Full Backup?'
            : 'Restore Configuration Backup?'
        }
        message={
          inspectedSummary?.type === 'configdata'
            ? 'This will overwrite all current settings, filter rules, users, MFA credentials, devices, audit logs, and blocked probe logs with the backup snapshot. You will be signed out and must sign in with the restored credentials.'
            : 'This will overwrite current Admin Console settings, filter rules, and ACME TLS certificate files with the backup snapshot. Existing users, devices, and sessions will remain unchanged.'
        }
        confirmLabel={inspectedSummary?.type === 'configdata' ? 'Yes, Restore Full Backup' : 'Yes, Restore Configuration'}
        danger={inspectedSummary?.type === 'configdata'}
        loading={restoring}
        onCancel={() => setConfirmOpen(false)}
        onConfirm={handleConfirmRestore}
      />
    </div>
  )
}

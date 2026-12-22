import { useCallback, useEffect, useState } from 'react'
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Container,
  ExternalLink,
  Globe,
  Info,
  KeyRound,
  Loader2,
  Lock,
  MessageSquare,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Server,
  Shield,
  ShieldCheck,
  TestTube2,
  Trash2,
  X,
  XCircle,
} from 'lucide-react'
import { api, ApiError } from '../api'
import { useToast } from './Toast'
import { HelpTip } from './HelpTip'
import { BackupRestoreSection } from './BackupRestoreSection'
import { Card, CopyButton, Spinner, StatusPill, SupportKofiCard, formatRelativeTime, useAppVersion } from './UI'
import type {
  AdminSettingsResponse,
  AdminSettingsUpdatePayload,
  PiholeTestResult,
  SettingSource,
  UpdateStatus,
} from '../types'

export type SettingsSection =
  | 'general'
  | 'pihole'
  | 'tls'
  | 'google'
  | 'discord'
  | 'shield'
  | 'backup'
  | 'container'

interface AdminSettingsTabProps {
  initialSection?: SettingsSection
  onSettingsSaved: () => Promise<void>
  onOpenGuide: (section?: string) => void
  onJumpToFilters?: () => void
  onLaunchWizard?: () => void
}

function SourceBadge({
  source,
  settingKey,
  onReset,
}: {
  source?: SettingSource
  settingKey?: string
  onReset?: (key: string) => void
}) {
  if (!source) return null
  const label = source === 'db' ? 'Saved' : source === 'env' ? 'From Env' : 'Default'
  const cls =
    source === 'db'
      ? 'bg-emerald-500/10 text-emerald-700 ring-emerald-500/25 dark:text-emerald-300'
      : source === 'env'
        ? 'bg-sky-500/10 text-sky-700 ring-sky-500/25 dark:text-cyan-300'
        : 'bg-slate-500/10 text-slate-500 ring-slate-400/20 dark:text-slate-400'
  return (
    <span className="inline-flex items-center gap-1">
      <span className={`rounded-md px-1.5 py-0.5 text-[10px] font-semibold ring-1 ring-inset ${cls}`}>
        {label}
      </span>
      {source === 'db' && settingKey && onReset && (
        <button
          type="button"
          onClick={() => onReset(settingKey)}
          title="Reset to environment variable or default"
          className="inline-flex items-center gap-0.5 rounded px-1 py-0.5 text-[10px] font-medium text-slate-400 transition hover:bg-slate-200/70 hover:text-slate-700 dark:hover:bg-white/10 dark:hover:text-slate-200"
        >
          <RotateCcw className="h-2.5 w-2.5" />
          Reset
        </button>
      )}
    </span>
  )
}

const inputCls =
  'w-full rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18]/75 dark:text-white dark:placeholder:text-slate-500'

export function AdminSettingsTab({
  initialSection = 'general',
  onSettingsSaved,
  onOpenGuide,
  onJumpToFilters,
  onLaunchWizard,
}: AdminSettingsTabProps) {
  const toast = useToast()
  const appVersion = useAppVersion()
  const [section, setSection] = useState<SettingsSection>(initialSection)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [data, setData] = useState<AdminSettingsResponse | null>(null)

  // Editable form state
  const [portalUrl, setPortalUrl] = useState('')
  const [dnsBaseDomain, setDnsBaseDomain] = useState('')
  const [trustProxy, setTrustProxy] = useState(true)
  const [probeRetentionDays, setProbeRetentionDays] = useState('30')

  const [piholeDnsAddr, setPiholeDnsAddr] = useState('')
  const [piholeApiUrl, setPiholeApiUrl] = useState('')
  const [piholeApiPassword, setPiholeApiPassword] = useState('')
  const [deviceSubnetPrefix, setDeviceSubnetPrefix] = useState('')
  const [upstreamFallbackDns, setUpstreamFallbackDns] = useState('')

  const [tlsMode, setTlsMode] = useState('selfsigned')
  const [tlsNpmDir, setTlsNpmDir] = useState('')
  const [tlsCertFile, setTlsCertFile] = useState('')
  const [tlsKeyFile, setTlsKeyFile] = useState('')
  const [mobileconfigSignMode, setMobileconfigSignMode] = useState('auto')
  const [mobileconfigSignCertPem, setMobileconfigSignCertPem] = useState('')
  const [mobileconfigSignKeyPem, setMobileconfigSignKeyPem] = useState('')
  const [acmeEmail, setAcmeEmail] = useState('')
  const [acmeDnsProvider, setAcmeDnsProvider] = useState('')
  const [acmeStaging, setAcmeStaging] = useState(false)
  const [acmeDisableCname, setAcmeDisableCname] = useState(true)
  const [acmePropagationResolvers, setAcmePropagationResolvers] = useState('')
  const [acmeCreds, setAcmeCreds] = useState<Record<string, string>>({})

  const [googleClientId, setGoogleClientId] = useState('')
  const [googleClientSecret, setGoogleClientSecret] = useState('')

  const [discordBotToken, setDiscordBotToken] = useState('')
  const [discordChannelId, setDiscordChannelId] = useState('')
  const [discordAllowedUserIds, setDiscordAllowedUserIds] = useState('')
  const [discordWebhookUrl, setDiscordWebhookUrl] = useState('')

  const [localBlockedSuffixes, setLocalBlockedSuffixes] = useState('')
  const [localBlockedCidrs, setLocalBlockedCidrs] = useState('')
  const [trustedLanCidrs, setTrustedLanCidrs] = useState<string[]>([])
  const [trustedCidrInput, setTrustedCidrInput] = useState('')

  // Actions state
  const [testingPihole, setTestingPihole] = useState(false)
  const [piholeTest, setPiholeTest] = useState<PiholeTestResult | null>(null)
  const [syncingPihole, setSyncingPihole] = useState(false)
  const [reloadingTls, setReloadingTls] = useState(false)
  const [testingDiscord, setTestingDiscord] = useState(false)
  const [updateStatus, setUpdateStatus] = useState<UpdateStatus | null>(null)
  const [checkingUpdate, setCheckingUpdate] = useState(false)
  const [warnings, setWarnings] = useState<string[]>([])

  useEffect(() => {
    setSection(initialSection)
  }, [initialSection])

  const hydrate = useCallback((res: AdminSettingsResponse) => {
    setData(res)
    const s = res.settings
    setPortalUrl(s.portalUrl || '')
    setDnsBaseDomain(s.dnsBaseDomain || '')
    setTrustProxy(Boolean(s.trustProxy))
    setProbeRetentionDays(String(s.probeRetentionDays ?? 30))
    setPiholeDnsAddr(s.piholeDnsAddr || '')
    setPiholeApiUrl(s.piholeApiUrl || '')
    setPiholeApiPassword('')
    setDeviceSubnetPrefix(s.deviceSubnetPrefix || '')
    setUpstreamFallbackDns(s.upstreamFallbackDns || '')
    setTlsMode(s.tlsMode || 'selfsigned')
    setTlsNpmDir(s.tlsNpmLetsEncryptDir || '')
    setTlsCertFile(s.tlsCertFile || '')
    setTlsKeyFile(s.tlsKeyFile || '')
    setMobileconfigSignMode(s.mobileconfigSignMode || 'auto')
    setMobileconfigSignCertPem('')
    setMobileconfigSignKeyPem('')
    setAcmeEmail(s.acmeEmail || '')
    setAcmeDnsProvider(s.acmeDnsProvider || '')
    setAcmeStaging(Boolean(s.acmeStaging))
    setAcmeDisableCname(Boolean(s.acmeDisableCname))
    setAcmePropagationResolvers(s.acmePropagationResolvers || '')
    setAcmeCreds({ ...(s.acmeDnsCreds || {}) })
    setGoogleClientId(s.googleClientId || '')
    setGoogleClientSecret('')
    setDiscordBotToken('')
    setDiscordChannelId(s.discordChannelId || '')
    setDiscordAllowedUserIds(s.discordAllowedUserIds || '')
    setDiscordWebhookUrl('')
    setLocalBlockedSuffixes(s.localBlockedSuffixes || '')
    setLocalBlockedCidrs(s.localBlockedCidrs || '')
    setTrustedLanCidrs(
      (s.trustedLanCidrs || '')
        .split(/[\s,;]+/)
        .map((c) => c.trim())
        .filter(Boolean),
    )
    setTrustedCidrInput('')
  }, [])

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.getAdminSettings()
      hydrate(res)
      api
        .getAdminUpdateStatus()
        .then((u) => setUpdateStatus(u))
        .catch(() => {
          // Ignore update status errors during settings load.
        })
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return
      toast.error(err instanceof ApiError ? err.message : 'Failed to load settings.')
    } finally {
      setLoading(false)
    }
  }, [hydrate, toast])

  useEffect(() => {
    load()
  }, [load])

  const savePayload = async (payload: AdminSettingsUpdatePayload, successMsg = 'Settings saved and applied live!') => {
    setSaving(true)
    setWarnings([])
    try {
      const res = await api.updateAdminSettings(payload)
      hydrate(res)
      const w = res.warnings ?? []
      setWarnings(w)
      if (w.length > 0) {
        toast.info(`Settings saved with ${w.length} warning(s). Check banner for details.`)
      } else {
        toast.success(successMsg)
      }
      await onSettingsSaved()
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to save settings.')
    } finally {
      setSaving(false)
    }
  }

  const handleResetKey = async (key: string) => {
    await savePayload({ resetKeys: [key] }, 'Setting reset to environment variable / default.')
  }

  const handleClearSecret = async (key: string, label: string) => {
    await savePayload({ clearSecrets: [key] }, `${label} cleared.`)
  }

  const handleSaveCurrentSection = async () => {
    switch (section) {
      case 'general': {
        const parsedDays = Number.parseInt(probeRetentionDays.trim(), 10)
        if (!Number.isFinite(parsedDays) || parsedDays < 1 || parsedDays > 365) {
          toast.error('Blocked probe retention must be between 1 and 365 days.')
          return
        }
        await savePayload({ portalUrl, dnsBaseDomain, trustProxy, probeRetentionDays: parsedDays })
        break
      }
      case 'pihole':
        await savePayload({
          piholeDnsAddr,
          piholeApiUrl,
          piholeApiPassword: piholeApiPassword || undefined,
          deviceSubnetPrefix,
          upstreamFallbackDns,
        })
        break
      case 'tls': {
        const credsToSend: Record<string, string> = {}
        const provider = data?.acmeProviders.find((p) => p.id === acmeDnsProvider)
        if (provider) {
          for (const f of provider.fields) {
            const val = acmeCreds[f.key]
            if (f.secret) {
              if (val && val.length > 0) credsToSend[f.key] = val
            } else if (val !== undefined) {
              credsToSend[f.key] = val
            }
          }
        }
        await savePayload({
          tlsMode,
          tlsNpmLetsEncryptDir: tlsNpmDir,
          tlsCertFile,
          tlsKeyFile,
          mobileconfigSignMode,
          mobileconfigSignCertPem: mobileconfigSignCertPem.trim() || undefined,
          mobileconfigSignKeyPem: mobileconfigSignKeyPem.trim() || undefined,
          acmeEmail,
          acmeDnsProvider,
          acmeStaging,
          acmeDisableCname,
          acmePropagationResolvers,
          acmeDnsCreds: Object.keys(credsToSend).length > 0 ? credsToSend : undefined,
        })
        break
      }
      case 'google':
        await savePayload({
          googleClientId,
          googleClientSecret: googleClientSecret || undefined,
        })
        break
      case 'discord':
        await savePayload({
          discordBotToken: discordBotToken || undefined,
          discordChannelId,
          discordAllowedUserIds,
          discordWebhookUrl: discordWebhookUrl || undefined,
        })
        break
      case 'shield':
        await savePayload({
          localBlockedSuffixes,
          localBlockedCidrs,
          trustedLanCidrs: trustedLanCidrs.join(', '),
          upstreamFallbackDns,
        })
        break
      default:
        break
    }
  }

  const handleTestPihole = async () => {
    setTestingPihole(true)
    setPiholeTest(null)
    try {
      const res = await api.testPiholeSettings({
        piholeApiUrl,
        piholeApiPassword: piholeApiPassword || undefined,
        piholeDnsAddr,
      })
      setPiholeTest(res)
      if (res.apiConnected && res.dnsReachable) {
        toast.success('Pi-hole API and DNS both responded successfully!')
      } else {
        toast.info('Pi-hole diagnostic finished — see results below.')
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Pi-hole test failed.')
    } finally {
      setTestingPihole(false)
    }
  }

  const handleSyncPihole = async () => {
    setSyncingPihole(true)
    try {
      await api.syncPihole()
      toast.success('Active devices synced to Pi-hole.')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Pi-hole sync failed.')
    } finally {
      setSyncingPihole(false)
    }
  }

  const handleReloadTls = async () => {
    setReloadingTls(true)
    try {
      const res = await api.reloadTlsSettings()
      if (res.ok) {
        toast.success('TLS certificate reloaded successfully.')
        await load()
        await onSettingsSaved()
      } else {
        toast.error(res.error || 'TLS reload failed.')
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'TLS reload failed.')
    } finally {
      setReloadingTls(false)
    }
  }

  const handleTestDiscord = async () => {
    setTestingDiscord(true)
    try {
      await api.testDiscord()
      toast.success('Test Discord notification sent!')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Discord test failed.')
    } finally {
      setTestingDiscord(false)
    }
  }

  const handleCheckUpdates = async () => {
    setCheckingUpdate(true)
    try {
      const res = await api.checkAdminUpdate()
      setUpdateStatus(res)
      window.dispatchEvent(new CustomEvent<UpdateStatus>('securedns:update-status', { detail: res }))
      if (!res.enabled) {
        toast.info('Update checks are disabled (UPDATE_CHECK_ENABLED=false).')
      } else if (res.error) {
        toast.error(res.error)
      } else if (res.updateAvailable && res.latestVersion) {
        toast.info(`Update available: SecureDNS ${res.latestVersion}`)
      } else {
        toast.success("You're running the latest version of SecureDNS.")
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to check for updates.')
    } finally {
      setCheckingUpdate(false)
    }
  }

  if (loading || !data) {
    return <Spinner label="Loading settings..." />
  }

  const sources = data.sources || {}
  const activeProvider = data.acmeProviders.find((p) => p.id === acmeDnsProvider)
  const cert = data.certStatus

  const sections: { id: SettingsSection; label: string; icon: typeof Globe }[] = [
    { id: 'general', label: 'General & Network', icon: Globe },
    { id: 'pihole', label: 'Pi-hole & DNS', icon: Server },
    { id: 'tls', label: 'TLS & Certificates', icon: Lock },
    { id: 'google', label: 'Google Sign-In', icon: KeyRound },
    { id: 'discord', label: 'Discord Approvals', icon: MessageSquare },
    { id: 'shield', label: 'Local DNS Shield', icon: Shield },
    { id: 'backup', label: 'Backup & Restore', icon: Archive },
    { id: 'container', label: 'Container Info', icon: Container },
  ]

  const effectivePortalUrl = (portalUrl || data.settings.portalUrl).trim() || 'https://securedns.yourdomain.com'
  const effectiveDomain = (dnsBaseDomain || data.settings.dnsBaseDomain).trim() || 'dns.yourdomain.com'
  const effectiveSubnet = (deviceSubnetPrefix || data.settings.deviceSubnetPrefix).trim() || '198.18.200.0/24'
  const effectiveResolvers = (acmePropagationResolvers || data.settings.acmePropagationResolvers).trim() || '1.1.1.1:53, 8.8.8.8:53'
  const redirectUri = `${effectivePortalUrl.replace(/\/+$/, '')}/api/auth/google/callback`

  return (
    <div className="space-y-5">
      {warnings.length > 0 && (
        <div className="rounded-2xl border border-amber-500/35 bg-amber-500/10 p-4 text-xs text-amber-900 dark:text-amber-200">
          <div className="mb-1 flex items-center gap-2 font-semibold">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-500" />
            Settings saved with warnings
          </div>
          <ul className="list-disc space-y-1 pl-5">
            {warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Precedence note */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-sky-500/20 bg-sky-500/[0.06] px-4 py-3 text-xs text-sky-900 dark:border-cyan-400/20 dark:bg-cyan-500/[0.06] dark:text-cyan-100">
        <div className="flex min-w-0 flex-1 items-start gap-2.5">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-500 dark:text-cyan-400" />
          <p className="leading-relaxed">
            Settings saved here are stored in SQLite (secrets encrypted with AES-256-GCM) and{' '}
            <strong>override environment variables live</strong> without restarting the container.
            You can click <strong>Reset</strong> on any saved field to revert to its environment variable or default.
          </p>
        </div>
        {onLaunchWizard && (
          <button
            type="button"
            onClick={onLaunchWizard}
            className="inline-flex min-h-[34px] shrink-0 items-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-3 py-1.5 text-xs font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500"
          >
            Launch Setup Wizard
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Section navigation */}
        <div className="space-y-4 lg:col-span-3">
          <nav className="flex w-full max-w-full gap-1.5 overflow-x-auto pb-1 lg:flex-col lg:overflow-visible">
            {sections.map((s) => {
              const Icon = s.icon
              const active = section === s.id
              return (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => setSection(s.id)}
                  className={`inline-flex min-h-[40px] shrink-0 items-center gap-2.5 rounded-xl px-3.5 py-2 text-left text-xs font-semibold transition sm:text-sm ${
                    active
                      ? 'bg-sky-500/12 text-sky-700 ring-1 ring-inset ring-sky-500/30 dark:bg-sky-500/15 dark:text-cyan-300 dark:ring-cyan-400/30'
                      : 'border border-slate-200/80 bg-white text-slate-600 hover:bg-slate-50 lg:border-transparent lg:bg-transparent dark:border-sky-400/[0.09] dark:bg-white/[0.02] dark:text-slate-400 dark:hover:bg-white/[0.06] dark:hover:text-slate-200'
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span className="whitespace-nowrap">{s.label}</span>
                </button>
              )
            })}
          </nav>
          <SupportKofiCard className="hidden lg:block" />
        </div>

        {/* Active section editor */}
        <Card className="min-w-0 p-4 sm:p-6 lg:col-span-9">
          {/* GENERAL */}
          {section === 'general' && (
            <div className="space-y-5">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  General &amp; Network
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Public portal address and base domain used for per-device Private DNS hostnames.
                </p>
              </div>

              <div className="space-y-4">
                <div>
                  <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor="s-portal-url" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                      Portal URL
                      <HelpTip title="Portal URL" example={effectivePortalUrl} helpSection="dns-and-ports" onOpenGuide={onOpenGuide}>
                        The public HTTPS URL used to access this portal, build Apple DoH profiles,
                        register Passkeys (WebAuthn), and configure Google OAuth callbacks (currently{' '}
                        <code>{redirectUri}</code>).
                      </HelpTip>
                    </label>
                    <SourceBadge source={sources.portal_url} settingKey="portal_url" onReset={handleResetKey} />
                  </div>
                  <input id="s-portal-url" type="url" value={portalUrl} onChange={(e) => setPortalUrl(e.target.value)} placeholder="https://securedns.yourdomain.com" className={inputCls} />
                </div>

                <div>
                  <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor="s-base-domain" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                      DNS Base Domain
                      <HelpTip title="DNS Base Domain" example={effectiveDomain} helpSection="dns-and-ports" onOpenGuide={onOpenGuide}>
                        Every approved device receives a random subdomain under this domain:
                        <strong> &lt;token&gt;.{effectiveDomain}</strong>. Point a wildcard{' '}
                        <code>A</code> record (<code>*.{effectiveDomain}</code>) to your public IP.
                        Leave the apex unconfigured for stealth.
                      </HelpTip>
                    </label>
                    <SourceBadge source={sources.dns_base_domain} settingKey="dns_base_domain" onReset={handleResetKey} />
                  </div>
                  <input id="s-base-domain" type="text" value={dnsBaseDomain} onChange={(e) => setDnsBaseDomain(e.target.value)} placeholder="dns.yourdomain.com" className={`${inputCls} font-mono`} />
                </div>

                <label className="flex items-start gap-3 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 dark:border-white/[0.07] dark:bg-white/[0.025]">
                  <input type="checkbox" checked={trustProxy} onChange={(e) => setTrustProxy(e.target.checked)} className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-600 focus:ring-sky-500" />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1 text-xs font-semibold text-slate-900 dark:text-white">
                        Trust Reverse Proxy Headers
                        <HelpTip title="Trust Proxy Headers" helpSection="security-and-stealth" onOpenGuide={onOpenGuide}>
                          Enable when running behind Cloudflare, Nginx Proxy Manager, Caddy, or Traefik.
                          Reads <code>CF-Connecting-IP</code> first, then <code>X-Forwarded-For</code> so
                          rate limits, audit logs, and IP bans see real visitor IPs. Turn OFF if exposed directly.
                        </HelpTip>
                      </span>
                      <SourceBadge source={sources.trust_proxy} settingKey="trust_proxy" onReset={handleResetKey} />
                    </div>
                    <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                      Honors <code>CF-Connecting-IP</code>, <code>X-Forwarded-For</code>, and <code>X-Real-IP</code>.
                    </p>
                  </div>
                </label>

                <div>
                  <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor="s-probe-retention" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                      Blocked Probe Log Retention (Days)
                      <HelpTip title="Blocked Probe Retention" example="30" helpSection="security-and-stealth" onOpenGuide={onOpenGuide}>
                        Number of days to keep blocked DoT/DoH probe attempts in SQLite so they persist across
                        reboots (1–365 days, default 30). Entries older than this window are pruned automatically.
                      </HelpTip>
                    </label>
                    <SourceBadge source={sources.probe_retention_days} settingKey="probe_retention_days" onReset={handleResetKey} />
                  </div>
                  <div className="flex items-center gap-2.5">
                    <input
                      id="s-probe-retention"
                      type="number"
                      min={1}
                      max={365}
                      step={1}
                      value={probeRetentionDays}
                      onChange={(e) => setProbeRetentionDays(e.target.value)}
                      className={`${inputCls} max-w-[160px] font-mono`}
                    />
                    <span className="text-xs text-slate-500 dark:text-slate-400">days (1–365)</span>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                    Persisted securely in SQLite with bounded batching and a 50,000-row safety cap.
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* PI-HOLE */}
          {section === 'pihole' && (
            <div className="space-y-5">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  Pi-hole v6 &amp; Upstream DNS
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Connect SecureDNS to your Pi-hole v6 instance for ad-blocking and per-device attribution via EDNS0 ECS.
                </p>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor="s-ph-dns" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                      Pi-hole DNS Address
                      <HelpTip title="Pi-hole DNS Address" example="host.docker.internal:53" helpSection="pihole-setup" onOpenGuide={onOpenGuide}>
                        IP or hostname and port of your Pi-hole DNS resolver. Use{' '}
                        <code>host.docker.internal:53</code> if Pi-hole runs on the same Docker host
                        with host networking, or the container/LAN IP (e.g. <code>192.168.1.10:53</code>).
                      </HelpTip>
                    </label>
                    <SourceBadge source={sources.pihole_dns_addr} settingKey="pihole_dns_addr" onReset={handleResetKey} />
                  </div>
                  <input id="s-ph-dns" type="text" value={piholeDnsAddr} onChange={(e) => setPiholeDnsAddr(e.target.value)} placeholder="host.docker.internal:53" className={`${inputCls} font-mono`} />
                </div>

                <div>
                  <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor="s-ph-api" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                      Pi-hole v6 API URL
                      <HelpTip title="Pi-hole v6 API URL" example="http://host.docker.internal:8085" helpSection="pihole-setup" onOpenGuide={onOpenGuide}>
                        Base HTTP URL of your Pi-hole v6 web/API server (no trailing slash).
                        Used to check <code>dns.EDNS0ECS</code> and sync device names &amp; virtual IPs.
                      </HelpTip>
                    </label>
                    <SourceBadge source={sources.pihole_api_url} settingKey="pihole_api_url" onReset={handleResetKey} />
                  </div>
                  <input id="s-ph-api" type="url" value={piholeApiUrl} onChange={(e) => setPiholeApiUrl(e.target.value)} placeholder="http://host.docker.internal:8085" className={`${inputCls} font-mono`} />
                </div>
              </div>

              <div>
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="s-ph-pw" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                    Pi-hole API / App Password
                    <HelpTip title="Pi-hole v6 App Password" helpSection="pihole-setup" onOpenGuide={onOpenGuide}>
                      Create an App Password in Pi-hole → Settings → Web Interface / API.
                      Encrypted at rest with AES-256-GCM. Leave blank when saving to keep the existing password.
                    </HelpTip>
                  </label>
                  <div className="flex items-center gap-1.5">
                    <StatusPill status={data.settings.piholeApiPasswordSet ? 'active' : 'pending'} label={data.settings.piholeApiPasswordSet ? 'Set' : 'Not set'} />
                    <SourceBadge source={sources.pihole_api_password} settingKey="pihole_api_password" onReset={handleResetKey} />
                  </div>
                </div>
                <div className="flex gap-2">
                  <input
                    id="s-ph-pw"
                    type="password"
                    autoComplete="new-password"
                    value={piholeApiPassword}
                    onChange={(e) => setPiholeApiPassword(e.target.value)}
                    placeholder={data.settings.piholeApiPasswordSet ? '•••••••• (leave blank to keep)' : 'Paste Pi-hole v6 App Password'}
                    className={inputCls}
                  />
                  {data.settings.piholeApiPasswordSet && (
                    <button
                      type="button"
                      onClick={() => handleClearSecret('pihole_api_password', 'Pi-hole password')}
                      title="Clear saved password"
                      className="inline-flex shrink-0 items-center justify-center rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 text-rose-600 hover:bg-rose-500/20 dark:text-rose-300"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  )}
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor="s-subnet" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                      Virtual Device Subnet (CIDR)
                      <HelpTip title="Virtual Device Subnet" example={effectiveSubnet} helpSection="pihole-setup" onOpenGuide={onOpenGuide}>
                        Each approved device is assigned a unique virtual IP from{' '}
                        <code>{effectiveSubnet}</code> and sent to Pi-hole via EDNS0 ECS so Pi-hole
                        tracks per-device queries. If you use <strong>Tailscale</strong> (
                        <code>100.64.0.0/10</code>), use <code>198.18.200.0/24</code> (RFC 2544) to
                        avoid overlap. Applies to newly registered devices.
                      </HelpTip>
                    </label>
                    <SourceBadge source={sources.device_subnet_prefix} settingKey="device_subnet_prefix" onReset={handleResetKey} />
                  </div>
                  <input id="s-subnet" type="text" value={deviceSubnetPrefix} onChange={(e) => setDeviceSubnetPrefix(e.target.value)} placeholder="198.18.200.0/24" className={`${inputCls} font-mono`} />
                </div>

                <div>
                  <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor="s-fallback" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                      Split-Horizon Fallback DNS (optional)
                      <HelpTip title="Split-Horizon Fallback DNS" example="1.1.1.1:53" helpSection="security-and-stealth" onOpenGuide={onOpenGuide}>
                        Public resolver used <strong>only</strong> for domains explicitly listed as{' '}
                        <code>split_horizon_domain</code> rules in the Local DNS Shield tab.
                        Useful when a domain resolves to a private LAN IP inside Pi-hole but has a public IP externally.
                      </HelpTip>
                    </label>
                    <SourceBadge source={sources.upstream_fallback_dns} settingKey="upstream_fallback_dns" onReset={handleResetKey} />
                  </div>
                  <input id="s-fallback" type="text" value={upstreamFallbackDns} onChange={(e) => setUpstreamFallbackDns(e.target.value)} placeholder="e.g. 1.1.1.1:53" className={`${inputCls} font-mono`} />
                </div>
              </div>

              <div className="flex flex-wrap gap-2.5 pt-1">
                <button
                  type="button"
                  onClick={handleTestPihole}
                  disabled={testingPihole}
                  className="inline-flex min-h-[40px] items-center gap-2 rounded-xl border border-sky-500/30 bg-sky-500/10 px-4 py-2 text-xs font-semibold text-sky-700 transition hover:bg-sky-500/20 disabled:opacity-60 dark:border-cyan-400/30 dark:bg-cyan-500/10 dark:text-cyan-300"
                >
                  {testingPihole ? <Loader2 className="h-4 w-4 animate-spin" /> : <TestTube2 className="h-4 w-4" />}
                  Test Connection (API + DNS)
                </button>
                <button
                  type="button"
                  onClick={handleSyncPihole}
                  disabled={syncingPihole}
                  className="inline-flex min-h-[40px] items-center gap-2 rounded-xl border border-slate-200 bg-white px-4 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 disabled:opacity-60 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200 dark:hover:bg-white/[0.08]"
                >
                  {syncingPihole ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
                  Sync Devices Now
                </button>
              </div>

              {piholeTest && (
                <div className="grid grid-cols-1 gap-3 rounded-xl border border-slate-200/80 bg-slate-50/80 p-3.5 text-xs sm:grid-cols-2 dark:border-white/[0.08] dark:bg-[#060d18]/70">
                  <div className="space-y-1">
                    <div className="flex items-center gap-1.5 font-semibold text-slate-900 dark:text-white">
                      {piholeTest.apiConnected ? (
                        <CheckCircle2 className="h-4 w-4 text-emerald-500" />
                      ) : (
                        <XCircle className="h-4 w-4 text-rose-500" />
                      )}
                      Pi-hole v6 API
                    </div>
                    <p className="text-slate-600 dark:text-slate-300">
                      {piholeTest.apiConnected ? piholeTest.message || 'Connected' : piholeTest.apiError || 'Connection failed'}
                    </p>
                    {piholeTest.edns0ECSEnabled === false && (
                      <p className="font-medium text-amber-600 dark:text-amber-400">
                        Tip: Set <code>FTLCONF_dns_EDNS0ECS=true</code> on your Pi-hole container.
                      </p>
                    )}
                  </div>
                  <div className="space-y-1">
                    <div className="flex items-center gap-1.5 font-semibold text-slate-900 dark:text-white">
                      {piholeTest.dnsReachable ? (
                        <CheckCircle2 className="h-4 w-4 text-emerald-500" />
                      ) : (
                        <XCircle className="h-4 w-4 text-rose-500" />
                      )}
                      DNS Forwarding ({piholeTest.dnsAddr || piholeDnsAddr})
                    </div>
                    <p className="text-slate-600 dark:text-slate-300">
                      {piholeTest.dnsReachable
                        ? `Resolved example.com in ${piholeTest.dnsLatencyMs} ms`
                        : piholeTest.dnsError || 'No DNS response'}
                    </p>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TLS & CERTIFICATES */}
          {section === 'tls' && (
            <div className="space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                    TLS &amp; Wildcard Certificates
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                    Android Private DNS and iOS DoT require a publicly trusted wildcard certificate for <code>*.{dnsBaseDomain || 'dns.yourdomain.com'}</code>.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleReloadTls}
                  disabled={reloadingTls}
                  className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-60 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
                >
                  {reloadingTls ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
                  Reload / Renew Cert
                </button>
              </div>

              {/* Current Cert Status Banner */}
              {cert && (
                <div className={`rounded-xl border p-3.5 text-xs ${
                  cert.lastError
                    ? 'border-rose-500/30 bg-rose-500/10 text-rose-800 dark:text-rose-200'
                    : cert.selfSigned
                      ? 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-200'
                      : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200'
                }`}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 font-semibold">
                      <ShieldCheck className="h-4 w-4" />
                      Active Certificate: {cert.subject || 'None'} ({cert.mode})
                    </span>
                    <StatusPill
                      status={cert.selfSigned ? 'warning' : cert.lastError ? 'error' : 'active'}
                      label={cert.selfSigned ? 'Self-Signed' : `${cert.daysLeft ?? 0}d left`}
                    />
                  </div>
                  {cert.lastError && <p className="mt-1.5 font-mono text-[11px]">{cert.lastError}</p>}
                </div>
              )}

              <div>
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="s-tls-mode" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                    Certificate Mode
                    <HelpTip title="TLS Certificate Mode" helpSection="wildcard-tls" onOpenGuide={onOpenGuide}>
                      <strong>ACME DNS-01</strong> automatically issues &amp; renews a free Let&apos;s Encrypt
                      wildcard cert directly inside SecureDNS (easiest for standalone Docker).{' '}
                      <strong>NPM</strong> auto-discovers certs from Nginx Proxy Manager&apos;s mounted{' '}
                      <code>/etc/letsencrypt</code> folder. <strong>Self-signed</strong> is for initial testing only.
                    </HelpTip>
                  </label>
                  <SourceBadge source={sources.tls_mode} settingKey="tls_mode" onReset={handleResetKey} />
                </div>
                <select id="s-tls-mode" value={tlsMode} onChange={(e) => setTlsMode(e.target.value)} className={inputCls}>
                  <option value="acme">acme — Built-in Let&apos;s Encrypt DNS-01 (Recommended)</option>
                  <option value="npm">npm — Nginx Proxy Manager / Existing Cert Files</option>
                  <option value="selfsigned">selfsigned — Ephemeral Testing Certificate</option>
                </select>
              </div>

              {tlsMode === 'acme' && (
                <div className="space-y-4 rounded-xl border border-slate-200/80 bg-slate-50/60 p-4 dark:border-white/[0.07] dark:bg-white/[0.02]">
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <div>
                      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                        <label htmlFor="s-acme-email" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          ACME Account Email
                        </label>
                        <SourceBadge source={sources.acme_email} settingKey="acme_email" onReset={handleResetKey} />
                      </div>
                      <input id="s-acme-email" type="email" value={acmeEmail} onChange={(e) => setAcmeEmail(e.target.value)} placeholder="you@yourdomain.com" className={inputCls} />
                    </div>
                    <div>
                      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                        <label htmlFor="s-acme-provider" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          DNS Provider
                        </label>
                        <SourceBadge source={sources.acme_dns_provider} settingKey="acme_dns_provider" onReset={handleResetKey} />
                      </div>
                      <select id="s-acme-provider" value={acmeDnsProvider} onChange={(e) => setAcmeDnsProvider(e.target.value)} className={inputCls}>
                        <option value="">Select a DNS provider...</option>
                        {data.acmeProviders.map((p) => (
                          <option key={p.id} value={p.id}>
                            {p.label}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  {activeProvider && (
                    <div className="space-y-3 rounded-xl border border-sky-500/20 bg-white/80 p-3.5 dark:border-cyan-400/15 dark:bg-[#060d18]/60">
                      <p className="text-xs text-slate-600 dark:text-slate-300">{activeProvider.help}</p>
                      {activeProvider.fields.map((f) => {
                        const isSet = Boolean(data.settings.acmeDnsCredsSet?.[f.key])
                        const settingKey = `acme_dns_cred.${f.key}`
                        return (
                          <div key={f.key}>
                            <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                              <label htmlFor={`s-cred-${f.key}`} className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                                {f.label}
                                {f.help && <HelpTip title={f.label}>{f.help}</HelpTip>}
                              </label>
                              <div className="flex items-center gap-1.5">
                                {f.secret && <StatusPill status={isSet ? 'active' : 'pending'} label={isSet ? 'Set' : 'Not set'} />}
                                <SourceBadge source={sources[settingKey]} settingKey={settingKey} onReset={handleResetKey} />
                              </div>
                            </div>
                            <div className="flex gap-2">
                              <input
                                id={`s-cred-${f.key}`}
                                type={f.secret ? 'password' : 'text'}
                                autoComplete="new-password"
                                value={acmeCreds[f.key] ?? ''}
                                onChange={(e) => setAcmeCreds((prev) => ({ ...prev, [f.key]: e.target.value }))}
                                placeholder={f.secret && isSet ? '•••••••• (leave blank to keep)' : f.placeholder || ''}
                                className={inputCls}
                              />
                              {f.secret && isSet && (
                                <button
                                  type="button"
                                  onClick={() => handleClearSecret(settingKey, f.label)}
                                  className="inline-flex shrink-0 items-center justify-center rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 text-rose-600 hover:bg-rose-500/20 dark:text-rose-300"
                                  title={`Clear ${f.label}`}
                                >
                                  <Trash2 className="h-4 w-4" />
                                </button>
                              )}
                            </div>
                          </div>
                        )
                      })}
                    </div>
                  )}

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300">
                      <input type="checkbox" checked={acmeDisableCname} onChange={(e) => setAcmeDisableCname(e.target.checked)} className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-600" />
                      <span>
                        <strong>Disable CNAME Support</strong> (recommended so DNS-01 stays inside your zone)
                      </span>
                    </label>
                    <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300">
                      <input type="checkbox" checked={acmeStaging} onChange={(e) => setAcmeStaging(e.target.checked)} className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-600" />
                      <span>
                        <strong>Let&apos;s Encrypt Staging</strong> (for testing without rate limits)
                      </span>
                    </label>
                  </div>

                  <div>
                    <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                      <label htmlFor="s-acme-res" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                        Propagation Check Resolvers
                        <HelpTip title="ACME Propagation Resolvers" example={effectiveResolvers}>
                          Public DNS resolvers queried by SecureDNS while waiting for your TXT validation
                          record to propagate. Avoids local Docker DNS caching delays.
                        </HelpTip>
                      </label>
                      <SourceBadge source={sources.acme_propagation_resolvers} settingKey="acme_propagation_resolvers" onReset={handleResetKey} />
                    </div>
                    <input id="s-acme-res" type="text" value={acmePropagationResolvers} onChange={(e) => setAcmePropagationResolvers(e.target.value)} placeholder="1.1.1.1:53, 8.8.8.8:53" className={`${inputCls} font-mono`} />
                  </div>
                </div>
              )}

              {tlsMode === 'npm' && (
                <div className="space-y-4 rounded-xl border border-slate-200/80 bg-slate-50/60 p-4 dark:border-white/[0.07] dark:bg-white/[0.02]">
                  <div>
                    <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                      <label htmlFor="s-npm-dir" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                        NPM Let&apos;s Encrypt Directory
                      </label>
                      <SourceBadge source={sources.tls_npm_letsencrypt_dir} settingKey="tls_npm_letsencrypt_dir" onReset={handleResetKey} />
                    </div>
                    <input id="s-npm-dir" type="text" value={tlsNpmDir} onChange={(e) => setTlsNpmDir(e.target.value)} placeholder="/etc/letsencrypt" className={`${inputCls} font-mono`} />
                  </div>
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <div>
                      <label htmlFor="s-cert-file" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                        Explicit Cert File (optional)
                      </label>
                      <input id="s-cert-file" type="text" value={tlsCertFile} onChange={(e) => setTlsCertFile(e.target.value)} placeholder="/certs/fullchain.pem" className={`${inputCls} font-mono`} />
                    </div>
                    <div>
                      <label htmlFor="s-key-file" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                        Explicit Key File (optional)
                      </label>
                      <input id="s-key-file" type="text" value={tlsKeyFile} onChange={(e) => setTlsKeyFile(e.target.value)} placeholder="/certs/privkey.pem" className={`${inputCls} font-mono`} />
                    </div>
                  </div>
                </div>
              )}

              {/* Apple .mobileconfig PKCS#7 Signing */}
              <div className="space-y-4 rounded-xl border border-slate-200/80 bg-slate-50/60 p-4 dark:border-sky-400/15 dark:bg-white/[0.02]">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <h3 className="inline-flex items-center gap-1.5 text-sm font-semibold text-slate-900 dark:text-white">
                      Apple .mobileconfig Profile Signing
                      <HelpTip title="PKCS#7 Profile Signing" helpSection="wildcard-tls" onOpenGuide={onOpenGuide}>
                        Wraps downloaded iOS/macOS <code>.mobileconfig</code> profiles in a SHA-256 PKCS#7/CMS
                        signature with the full certificate chain. <strong>Auto</strong> reuses your active
                        trusted wildcard TLS cert (skipped if self-signed). Choose <strong>Custom</strong> to
                        upload a dedicated Apple Developer or commercial S/MIME signing cert/key (private key
                        is encrypted at rest with AES-256-GCM).
                      </HelpTip>
                    </h3>
                    <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                      Automatically signs iOS, iPadOS, and macOS configuration profiles on download.
                    </p>
                  </div>
                  <StatusPill
                    status={data.settings.mobileconfigSignActive ? 'active' : 'pending'}
                    label={
                      data.settings.mobileconfigSignActive
                        ? `Signed · ${data.settings.mobileconfigSignActiveSigner || 'active'}`
                        : 'Unsigned'
                    }
                  />
                </div>

                <div>
                  <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor="s-mc-sign-mode" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                      Signing Mode
                    </label>
                    <SourceBadge source={sources.mobileconfig_sign_mode} settingKey="mobileconfig_sign_mode" onReset={handleResetKey} />
                  </div>
                  <select
                    id="s-mc-sign-mode"
                    value={mobileconfigSignMode}
                    onChange={(e) => setMobileconfigSignMode(e.target.value)}
                    className={inputCls}
                  >
                    <option value="auto">Auto — use active trusted wildcard TLS cert (Recommended)</option>
                    <option value="custom">Custom — upload dedicated signing certificate &amp; key (PEM)</option>
                    <option value="off">Off — serve unsigned XML profiles</option>
                  </select>
                </div>

                {mobileconfigSignMode === 'custom' && (
                  <div className="space-y-4">
                    {data.settings.mobileconfigSignCertSet && data.settings.mobileconfigSignCertSubject && (
                      <div className="rounded-lg border border-sky-500/20 bg-white/80 p-3 text-xs dark:border-cyan-400/20 dark:bg-[#060d18]">
                        <div className="flex flex-wrap justify-between gap-2">
                          <span className="text-slate-500 dark:text-slate-400">Subject</span>
                          <code className="font-mono text-slate-900 dark:text-cyan-300">{data.settings.mobileconfigSignCertSubject}</code>
                        </div>
                        {data.settings.mobileconfigSignCertIssuer && (
                          <div className="mt-1 flex flex-wrap justify-between gap-2">
                            <span className="text-slate-500 dark:text-slate-400">Issuer</span>
                            <code className="font-mono text-slate-700 dark:text-slate-300">{data.settings.mobileconfigSignCertIssuer}</code>
                          </div>
                        )}
                        {data.settings.mobileconfigSignCertExpiresAt && (
                          <div className="mt-1 flex flex-wrap justify-between gap-2">
                            <span className="text-slate-500 dark:text-slate-400">Expires</span>
                            <code className="font-mono text-slate-700 dark:text-slate-300">
                              {new Date(data.settings.mobileconfigSignCertExpiresAt).toLocaleDateString()}
                            </code>
                          </div>
                        )}
                      </div>
                    )}

                    <div>
                      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                        <label htmlFor="s-mc-cert-pem" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          Signing Certificate Chain (PEM)
                        </label>
                        <div className="flex items-center gap-1.5">
                          <StatusPill status={data.settings.mobileconfigSignCertSet ? 'active' : 'pending'} label={data.settings.mobileconfigSignCertSet ? 'Set' : 'Not set'} />
                          <SourceBadge source={sources.mobileconfig_sign_cert_pem} settingKey="mobileconfig_sign_cert_pem" onReset={handleResetKey} />
                          {data.settings.mobileconfigSignCertSet && (
                            <button
                              type="button"
                              onClick={() => handleClearSecret('mobileconfig_sign_cert_pem', 'Signing certificate')}
                              className="text-[11px] font-medium text-rose-600 hover:underline dark:text-rose-400"
                            >
                              Clear
                            </button>
                          )}
                        </div>
                      </div>
                      <textarea
                        id="s-mc-cert-pem"
                        rows={4}
                        value={mobileconfigSignCertPem}
                        onChange={(e) => setMobileconfigSignCertPem(e.target.value)}
                        placeholder={
                          data.settings.mobileconfigSignCertSet
                            ? 'Certificate chain saved (paste new PEM fullchain to replace)'
                            : '-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'
                        }
                        className={`${inputCls} font-mono text-xs`}
                      />
                    </div>

                    <div>
                      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                        <label htmlFor="s-mc-key-pem" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          Signing Private Key (PEM, encrypted at rest)
                        </label>
                        <div className="flex items-center gap-1.5">
                          <StatusPill status={data.settings.mobileconfigSignKeySet ? 'active' : 'pending'} label={data.settings.mobileconfigSignKeySet ? 'Set' : 'Not set'} />
                          <SourceBadge source={sources.mobileconfig_sign_key_pem} settingKey="mobileconfig_sign_key_pem" onReset={handleResetKey} />
                          {data.settings.mobileconfigSignKeySet && (
                            <button
                              type="button"
                              onClick={() => handleClearSecret('mobileconfig_sign_key_pem', 'Signing private key')}
                              className="text-[11px] font-medium text-rose-600 hover:underline dark:text-rose-400"
                            >
                              Clear
                            </button>
                          )}
                        </div>
                      </div>
                      <textarea
                        id="s-mc-key-pem"
                        rows={4}
                        autoComplete="off"
                        value={mobileconfigSignKeyPem}
                        onChange={(e) => setMobileconfigSignKeyPem(e.target.value)}
                        placeholder={
                          data.settings.mobileconfigSignKeySet
                            ? 'Encrypted private key saved (leave blank to keep)'
                            : '-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----'
                        }
                        className={`${inputCls} font-mono text-xs`}
                      />
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* GOOGLE OAUTH */}
          {section === 'google' && (
            <div className="space-y-5">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  Google Sign-In (OIDC)
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Optional: lets friends &amp; family sign in with Google to request access and register their own devices.
                </p>
              </div>

              <div className="rounded-xl border border-sky-500/20 bg-sky-500/[0.06] p-3.5 dark:border-cyan-400/20 dark:bg-cyan-500/[0.06]">
                <p className="mb-1.5 text-xs font-medium text-sky-800 dark:text-cyan-300">
                  Authorized Redirect URI (paste this into Google Cloud Console)
                </p>
                <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                  <code className="flex-1 break-all rounded-lg border border-sky-500/20 bg-white px-3 py-2 font-mono text-xs text-slate-900 dark:border-cyan-400/20 dark:bg-[#060d18] dark:text-cyan-300">
                    {redirectUri}
                  </code>
                  <CopyButton value={redirectUri} label="Copy URI" size="sm" />
                </div>
              </div>

              <div>
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="s-g-id" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                    Google Client ID
                    <HelpTip title="Google OAuth Client ID" helpSection="google-oauth" onOpenGuide={onOpenGuide}>
                      Create an OAuth 2.0 Web Application client in Google Cloud Console and add the
                      Redirect URI above.
                    </HelpTip>
                  </label>
                  <SourceBadge source={sources.google_client_id} settingKey="google_client_id" onReset={handleResetKey} />
                </div>
                <input id="s-g-id" type="text" value={googleClientId} onChange={(e) => setGoogleClientId(e.target.value)} placeholder="xxxx.apps.googleusercontent.com" className={`${inputCls} font-mono`} />
              </div>

              <div>
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="s-g-secret" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Google Client Secret
                  </label>
                  <div className="flex items-center gap-1.5">
                    <StatusPill status={data.settings.googleClientSecretSet ? 'active' : 'pending'} label={data.settings.googleClientSecretSet ? 'Set' : 'Not set'} />
                    <SourceBadge source={sources.google_client_secret} settingKey="google_client_secret" onReset={handleResetKey} />
                  </div>
                </div>
                <div className="flex gap-2">
                  <input
                    id="s-g-secret"
                    type="password"
                    autoComplete="new-password"
                    value={googleClientSecret}
                    onChange={(e) => setGoogleClientSecret(e.target.value)}
                    placeholder={data.settings.googleClientSecretSet ? '•••••••• (leave blank to keep)' : 'GOCSPX-...'}
                    className={inputCls}
                  />
                  {data.settings.googleClientSecretSet && (
                    <button
                      type="button"
                      onClick={() => handleClearSecret('google_client_secret', 'Google Client Secret')}
                      className="inline-flex shrink-0 items-center justify-center rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 text-rose-600 hover:bg-rose-500/20 dark:text-rose-300"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* DISCORD */}
          {section === 'discord' && (
            <div className="space-y-5">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  Discord Approvals &amp; Alerts
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Receive instant Discord notifications with 1-click Approve / Deny buttons when users or devices request access.
                </p>
              </div>

              <div>
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="s-d-token" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                    Discord Bot Token
                    <HelpTip title="Dedicated Discord Bot Token" helpSection="discord-setup" onOpenGuide={onOpenGuide}>
                      Always create a <strong>dedicated</strong> bot for SecureDNS (do not share a token
                      with another running bot, such as a Pi-hole bot).
                    </HelpTip>
                  </label>
                  <div className="flex items-center gap-1.5">
                    <StatusPill status={data.settings.discordBotTokenSet ? 'active' : 'pending'} label={data.settings.discordBotTokenSet ? 'Set' : 'Not set'} />
                    <SourceBadge source={sources.discord_bot_token} settingKey="discord_bot_token" onReset={handleResetKey} />
                  </div>
                </div>
                <div className="flex gap-2">
                  <input
                    id="s-d-token"
                    type="password"
                    autoComplete="new-password"
                    value={discordBotToken}
                    onChange={(e) => setDiscordBotToken(e.target.value)}
                    placeholder={data.settings.discordBotTokenSet ? '•••••••• (leave blank to keep)' : 'Discord bot token'}
                    className={inputCls}
                  />
                  {data.settings.discordBotTokenSet && (
                    <button
                      type="button"
                      onClick={() => handleClearSecret('discord_bot_token', 'Discord bot token')}
                      className="inline-flex shrink-0 items-center justify-center rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 text-rose-600 hover:bg-rose-500/20 dark:text-rose-300"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  )}
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor="s-d-chan" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                      Channel ID
                    </label>
                    <SourceBadge source={sources.discord_channel_id} settingKey="discord_channel_id" onReset={handleResetKey} />
                  </div>
                  <input id="s-d-chan" type="text" value={discordChannelId} onChange={(e) => setDiscordChannelId(e.target.value)} placeholder="123456789012345678" className={`${inputCls} font-mono`} />
                </div>
                <div>
                  <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor="s-d-users" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                      Allowed User IDs
                      <HelpTip title="Authorized Discord User IDs" helpSection="discord-setup" onOpenGuide={onOpenGuide}>
                        Comma-separated Discord user IDs allowed to click Approve / Deny buttons.
                        Enable Developer Mode in Discord Settings → Advanced, then right-click your name → Copy User ID.
                      </HelpTip>
                    </label>
                    <SourceBadge source={sources.discord_allowed_user_ids} settingKey="discord_allowed_user_ids" onReset={handleResetKey} />
                  </div>
                  <input id="s-d-users" type="text" value={discordAllowedUserIds} onChange={(e) => setDiscordAllowedUserIds(e.target.value)} placeholder="111111111, 222222222" className={`${inputCls} font-mono`} />
                </div>
              </div>

              <div>
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="s-d-wh" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                    Fallback Webhook URL (optional)
                    <HelpTip title="Discord Webhook Fallback" helpSection="discord-setup" onOpenGuide={onOpenGuide}>
                      Optional webhook used if the Bot is disabled or temporarily offline. Sends
                      notifications with a link to review requests in this portal.
                    </HelpTip>
                  </label>
                  <div className="flex items-center gap-1.5">
                    <StatusPill status={data.settings.discordWebhookUrlSet ? 'active' : 'pending'} label={data.settings.discordWebhookUrlSet ? 'Set' : 'Not set'} />
                    <SourceBadge source={sources.discord_webhook_url} settingKey="discord_webhook_url" onReset={handleResetKey} />
                  </div>
                </div>
                <div className="flex gap-2">
                  <input
                    id="s-d-wh"
                    type="password"
                    autoComplete="new-password"
                    value={discordWebhookUrl}
                    onChange={(e) => setDiscordWebhookUrl(e.target.value)}
                    placeholder={data.settings.discordWebhookUrlSet ? '•••••••• (leave blank to keep)' : 'https://discord.com/api/webhooks/...'}
                    className={inputCls}
                  />
                  {data.settings.discordWebhookUrlSet && (
                    <button
                      type="button"
                      onClick={() => handleClearSecret('discord_webhook_url', 'Discord webhook URL')}
                      className="inline-flex shrink-0 items-center justify-center rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 text-rose-600 hover:bg-rose-500/20 dark:text-rose-300"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  )}
                </div>
              </div>

              <button
                type="button"
                onClick={handleTestDiscord}
                disabled={testingDiscord}
                className="inline-flex min-h-[40px] items-center gap-2 rounded-xl border border-slate-200 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-60 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
              >
                {testingDiscord ? <Loader2 className="h-4 w-4 animate-spin" /> : <TestTube2 className="h-4 w-4" />}
                Send Test Notification
              </button>
            </div>
          )}

          {/* LOCAL DNS SHIELD DEFAULTS */}
          {section === 'shield' && (
            <div className="space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                    Local DNS Shield Baseline
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                    Global defaults blocking internal LAN names and private IPs from leaking to external devices.
                    <code> 0.0.0.0</code> and <code>::</code> are always preserved so Pi-hole ad-blocking continues to work.
                  </p>
                </div>
                {onJumpToFilters && (
                  <button
                    type="button"
                    onClick={onJumpToFilters}
                    className="rounded-xl border border-sky-500/30 bg-sky-500/10 px-3 py-1.5 text-xs font-semibold text-sky-700 hover:bg-sky-500/20 dark:text-cyan-300"
                  >
                    Manage Custom Rules →
                  </button>
                )}
              </div>

              <div>
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="s-suffixes" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                    Blocked Local Suffixes
                    <HelpTip title="Blocked Local Suffixes" example=".local, .lan, .home, .home.arpa, .internal" helpSection="security-and-stealth" onOpenGuide={onOpenGuide}>
                      Comma-separated domain suffixes immediately blocked with NXDOMAIN so remote devices
                      cannot probe internal mDNS or home network hostnames.
                    </HelpTip>
                  </label>
                  <SourceBadge source={sources.local_blocked_suffixes} settingKey="local_blocked_suffixes" onReset={handleResetKey} />
                </div>
                <input id="s-suffixes" type="text" value={localBlockedSuffixes} onChange={(e) => setLocalBlockedSuffixes(e.target.value)} placeholder=".local, .lan, .home, .home.arpa, .internal" className={`${inputCls} font-mono`} />
              </div>

              <div>
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                  <label htmlFor="s-cidrs" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                    Extra Blocked CIDRs (optional)
                    <HelpTip title="Extra Blocked CIDRs" example="10.99.0.0/16, 2001:db8::/32" helpSection="security-and-stealth" onOpenGuide={onOpenGuide}>
                      RFC 1918, loopback, link-local, CGNAT, ULA, and multicast ranges are always blocked.
                      Add any extra subnets here if needed.
                    </HelpTip>
                  </label>
                  <SourceBadge source={sources.local_blocked_cidrs} settingKey="local_blocked_cidrs" onReset={handleResetKey} />
                </div>
                <input id="s-cidrs" type="text" value={localBlockedCidrs} onChange={(e) => setLocalBlockedCidrs(e.target.value)} placeholder="e.g. 10.99.0.0/16" className={`${inputCls} font-mono`} />
              </div>

              <div className="space-y-3 rounded-xl border border-slate-200/80 bg-slate-50/60 p-4 dark:border-sky-400/15 dark:bg-white/[0.02]">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <label htmlFor="s-trusted-cidr-add" className="inline-flex items-center gap-1 text-xs font-semibold text-slate-900 dark:text-white">
                      Trusted LAN CIDRs (for &ldquo;LAN Only&rdquo; device mode)
                      <HelpTip title="Trusted LAN CIDRs" example="10.1.1.0/24, 100.64.0.0/10" helpSection="security-and-stealth" onOpenGuide={onOpenGuide}>
                        Devices set to <strong>LAN Only</strong> under <strong>Admin Portal → Devices</strong> can resolve
                        local/private DNS records when connecting from any of these IPv4/IPv6 ranges (home Wi-Fi, VLANs,
                        Tailscale/WireGuard, etc.). When remote, private-IP answers automatically fall back to the
                        External Fallback DNS below.
                      </HelpTip>
                    </label>
                    <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      Add one or multiple IPv4/IPv6 CIDRs (comma or space separated).
                    </p>
                  </div>
                  <SourceBadge source={sources.trusted_lan_cidrs} settingKey="trusted_lan_cidrs" onReset={handleResetKey} />
                </div>

                {trustedLanCidrs.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {trustedLanCidrs.map((cidr) => (
                      <span
                        key={cidr}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/25 bg-white px-2.5 py-1 font-mono text-xs text-sky-800 dark:border-cyan-400/25 dark:bg-[#060d18] dark:text-cyan-300"
                      >
                        {cidr}
                        <button
                          type="button"
                          onClick={() => setTrustedLanCidrs((prev) => prev.filter((c) => c !== cidr))}
                          aria-label={`Remove ${cidr}`}
                          className="rounded p-0.5 text-slate-400 hover:bg-rose-500/10 hover:text-rose-600 dark:hover:text-rose-300"
                        >
                          <X className="h-3 w-3" />
                        </button>
                      </span>
                    ))}
                  </div>
                ) : (
                  <p className="rounded-lg border border-dashed border-slate-300 px-3 py-2 text-xs text-slate-500 dark:border-white/15 dark:text-slate-400">
                    No trusted LAN CIDRs configured — <strong>LAN Only</strong> devices will always be treated as remote.
                  </p>
                )}

                <div className="flex gap-2">
                  <input
                    id="s-trusted-cidr-add"
                    type="text"
                    value={trustedCidrInput}
                    onChange={(e) => setTrustedCidrInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault()
                        const parts = trustedCidrInput.split(/[\s,;]+/).map((p) => p.trim()).filter(Boolean)
                        if (parts.length === 0) return
                        setTrustedLanCidrs((prev) => Array.from(new Set([...prev, ...parts])))
                        setTrustedCidrInput('')
                      }
                    }}
                    placeholder="e.g. 10.1.1.0/24 or 100.64.0.0/10"
                    className={`${inputCls} font-mono`}
                  />
                  <button
                    type="button"
                    onClick={() => {
                      const parts = trustedCidrInput.split(/[\s,;]+/).map((p) => p.trim()).filter(Boolean)
                      if (parts.length === 0) return
                      setTrustedLanCidrs((prev) => Array.from(new Set([...prev, ...parts])))
                      setTrustedCidrInput('')
                    }}
                    className="inline-flex shrink-0 items-center gap-1 rounded-xl border border-sky-500/30 bg-sky-500/10 px-3.5 text-xs font-semibold text-sky-700 hover:bg-sky-500/20 dark:border-cyan-400/30 dark:bg-cyan-500/10 dark:text-cyan-300"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    Add
                  </button>
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {[
                    { label: 'Tailscale', cidr: '100.64.0.0/10' },
                    { label: '10/8', cidr: '10.0.0.0/8' },
                    { label: '172.16/12', cidr: '172.16.0.0/12' },
                    { label: '192.168/16', cidr: '192.168.0.0/16' },
                    { label: 'IPv6 ULA', cidr: 'fc00::/7' },
                  ]
                    .filter((preset) => !trustedLanCidrs.includes(preset.cidr))
                    .map((preset) => (
                      <button
                        key={preset.cidr}
                        type="button"
                        onClick={() => setTrustedLanCidrs((prev) => (prev.includes(preset.cidr) ? prev : [...prev, preset.cidr]))}
                        className="rounded-lg border border-slate-200 bg-white px-2 py-1 font-mono text-[10px] font-medium text-slate-600 transition hover:border-sky-400/50 hover:text-sky-700 dark:border-white/10 dark:bg-[#060d18] dark:text-slate-300 dark:hover:text-cyan-300"
                      >
                        + {preset.label} ({preset.cidr})
                      </button>
                    ))}
                </div>

                <div className="border-t border-slate-200/70 pt-3 dark:border-white/[0.07]">
                  <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                    <label htmlFor="s-shield-fallback" className="inline-flex items-center gap-1 text-xs font-medium text-slate-700 dark:text-slate-300">
                      External Fallback DNS (for remote split-horizon lookup)
                      <HelpTip title="External Fallback DNS" example="1.1.1.1:53" helpSection="security-and-stealth" onOpenGuide={onOpenGuide}>
                        When a <strong>LAN Only</strong> device is remote (outside Trusted LAN CIDRs) and Pi-hole returns
                        a private IP for a public domain, SecureDNS automatically re-queries this resolver to return the
                        external IP instead. Pi-hole ad-blocking (<code>0.0.0.0</code> / <code>::</code>) is preserved.
                      </HelpTip>
                    </label>
                    <SourceBadge source={sources.upstream_fallback_dns} settingKey="upstream_fallback_dns" onReset={handleResetKey} />
                  </div>
                  <input
                    id="s-shield-fallback"
                    type="text"
                    value={upstreamFallbackDns}
                    onChange={(e) => setUpstreamFallbackDns(e.target.value)}
                    placeholder="e.g. 1.1.1.1:53"
                    className={`${inputCls} font-mono`}
                  />
                </div>
              </div>
            </div>
          )}

          {/* BACKUP & RESTORE */}
          {section === 'backup' && (
            <BackupRestoreSection
              onSettingsSaved={onSettingsSaved}
              onOpenGuide={onOpenGuide}
            />
          )}

          {/* CONTAINER INFO (READ-ONLY) */}
          {section === 'container' && (
            <div className="space-y-4">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                  Container &amp; Bootstrap Info (Read-Only)
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  These low-level values control socket binding, storage path, and database encryption before the UI loads, so they stay container-level.
                </p>
              </div>

              <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-4 dark:border-sky-400/[0.12] dark:bg-white/[0.025]">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                        Version &amp; Updates
                      </h3>
                      {updateStatus ? (
                        !updateStatus.enabled ? (
                          <StatusPill status="default" label="Checks disabled" />
                        ) : updateStatus.error ? (
                          <StatusPill status="warning" label="Check error" />
                        ) : updateStatus.updateAvailable && updateStatus.latestVersion ? (
                          <StatusPill status="info" label={`Update available: ${updateStatus.latestVersion}`} />
                        ) : updateStatus.checkedAt ? (
                          <StatusPill status="ok" label="Up to date" />
                        ) : (
                          <StatusPill status="default" label="Not checked yet" />
                        )
                      ) : null}
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-300">
                      Current build:{' '}
                      <span className="font-mono font-semibold text-slate-900 dark:text-cyan-300">
                        {appVersion || updateStatus?.currentVersion || 'dev'}
                      </span>
                      {updateStatus?.checkedAt && (
                        <span className="ml-2 text-slate-500 dark:text-slate-400">
                          &middot; Last checked {formatRelativeTime(updateStatus.checkedAt)}
                        </span>
                      )}
                    </p>
                    {updateStatus?.error && (
                      <p className="text-xs text-amber-700 dark:text-amber-300">{updateStatus.error}</p>
                    )}
                    {updateStatus?.updateAvailable && (
                      <p className="text-[11px] text-slate-500 dark:text-slate-400">
                        Pull the latest Docker image and recreate the container (e.g. via Portainer with{' '}
                        <span className="font-medium">Re-pull image and redeploy</span>) to update.
                      </p>
                    )}
                  </div>
                  <div className="flex shrink-0 flex-wrap items-center gap-2">
                    {updateStatus?.updateAvailable &&
                      updateStatus.releaseUrl &&
                      updateStatus.releaseUrl.startsWith('https://') && (
                        <a
                          href={updateStatus.releaseUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex min-h-[36px] items-center gap-1.5 rounded-xl border border-sky-500/30 bg-sky-500/10 px-3 py-1.5 text-xs font-semibold text-sky-700 transition hover:bg-sky-500/15 dark:border-cyan-400/25 dark:bg-cyan-400/10 dark:text-cyan-300 dark:hover:bg-cyan-400/15"
                        >
                          <span>View Release Notes</span>
                          <ExternalLink className="h-3.5 w-3.5 shrink-0" />
                        </a>
                      )}
                    <button
                      type="button"
                      onClick={handleCheckUpdates}
                      disabled={checkingUpdate || (updateStatus !== null && !updateStatus.enabled)}
                      className="inline-flex min-h-[36px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-60 dark:border-white/10 dark:bg-white/[0.05] dark:text-slate-200 dark:hover:bg-white/[0.1]"
                    >
                      {checkingUpdate ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <RefreshCw className="h-3.5 w-3.5" />
                      )}
                      <span>Check for Updates</span>
                    </button>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                {[
                  { label: 'Data Directory (DATA_DIR)', value: data.containerInfo.dataDir },
                  { label: 'HTTP Listen (HTTP_LISTEN)', value: data.containerInfo.httpListen },
                  { label: 'DoT Listen (DOT_LISTEN)', value: data.containerInfo.dotListen },
                  { label: 'Timezone (TZ)', value: data.containerInfo.tz },
                  {
                    label: 'Encryption Master Key (MASTER_KEY)',
                    value:
                      data.containerInfo.masterKeySource === 'env'
                        ? 'Set via Environment Variable'
                        : `Auto-generated file (${data.containerInfo.dataDir}/master.key)`,
                  },
                  {
                    label: 'Require Master Key Env',
                    value: data.containerInfo.requireMasterKey ? 'true' : 'false',
                  },
                ].map((item) => (
                  <div key={item.label} className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 dark:border-white/[0.06] dark:bg-white/[0.025]">
                    <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400">{item.label}</p>
                    <p className="mt-1 break-all font-mono text-xs font-semibold text-slate-900 dark:text-cyan-300">
                      {item.value}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Save bar */}
          {section !== 'container' && section !== 'backup' && (
            <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-slate-200/70 pt-4 dark:border-white/[0.07]">
              <button
                type="button"
                onClick={() => onOpenGuide(section === 'pihole' ? 'pihole-setup' : section === 'tls' ? 'wildcard-tls' : section === 'google' ? 'google-oauth' : section === 'discord' ? 'discord-setup' : 'getting-started')}
                className="text-xs font-semibold text-sky-600 hover:underline dark:text-cyan-300"
              >
                Open setup guide for this section →
              </button>
              <button
                type="button"
                onClick={handleSaveCurrentSection}
                disabled={saving}
                className="inline-flex min-h-[42px] items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-5 py-2.5 text-sm font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
              >
                {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
                Save &amp; Apply
              </button>
            </div>
          )}
        </Card>
      </div>

      <SupportKofiCard compact className="lg:hidden" />
    </div>
  )
}

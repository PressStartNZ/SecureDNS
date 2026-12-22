import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import {
  Activity,
  AlertTriangle,
  Ban,
  Check,
  ChevronLeft,
  ChevronRight,
  Clock,
  ExternalLink,
  EyeOff,
  FileText,
  Filter,
  GitMerge,
  Globe,
  Home,
  Info,
  Loader2,
  Lock,
  MessageSquare,
  Pause,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  Search,
  Send,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldOff,
  Smartphone,
  Trash2,
  UserCheck,
  Users,
  X,
} from 'lucide-react'
import { api, ApiError } from '../api'
import {
  Card,
  ConfirmDialog,
  CopyButton,
  EmptyState,
  Modal,
  Spinner,
  StatusPill,
  formatDateTime,
  formatNumber,
  formatRelativeTime,
} from '../components/UI'
import { useToast } from '../components/Toast'
import { AdminSettingsTab, type SettingsSection } from '../components/AdminSettingsTab'
import { HelpTip } from '../components/HelpTip'
import type {
  AdminOverview,
  AuditLogEntry,
  BannedIPEntry,
  BlockedProbeEvent,
  Device,
  DeviceLocalDNSMode,
  FilterRule,
  FilterRuleType,
  IPWhoisResponse,
  UserSummary,
} from '../types'

type AdminTab = 'overview' | 'pending' | 'users' | 'devices' | 'stealth' | 'filters' | 'audit' | 'settings'

const VALID_SETTINGS_SECTIONS = new Set<SettingsSection>([
  'general', 'pihole', 'tls', 'google', 'discord', 'shield', 'backup', 'container',
])

function toSettingsSection(raw?: string): SettingsSection {
  if (raw && VALID_SETTINGS_SECTIONS.has(raw as SettingsSection)) {
    return raw as SettingsSection
  }
  return 'general'
}

const AUDIT_PAGE_SIZE = 50
const PROBES_PAGE_SIZE = 100

const PROBE_REASON_LABELS: Record<string, string> = {
  banned_ip: 'Banned IP',
  not_tls_or_no_sni: 'No SNI / Non-TLS',
  invalid_domain: 'Invalid Domain',
  unknown_or_inactive_token: 'Unknown Token',
  doh_missing_token: 'Missing DoH Token',
  doh_invalid_token: 'Invalid DoH Token',
}

function formatExpiryCountdown(expiresAt?: string): string {
  if (!expiresAt) return '—'
  const ms = new Date(expiresAt).getTime() - Date.now()
  if (Number.isNaN(ms)) return expiresAt
  if (ms <= 0) return 'Expiring'
  const sec = Math.ceil(ms / 1000)
  if (sec < 60) return `${sec}s left`
  const min = Math.floor(sec / 60)
  const rem = sec % 60
  return rem > 0 ? `${min}m ${rem}s left` : `${min}m left`
}

function OriginBadge({
  isLocal,
  countryCode,
  countryName,
}: {
  isLocal?: boolean
  countryCode?: string
  countryName?: string
}) {
  if (isLocal || countryCode === 'LAN') {
    return (
      <span
        title="Internal / LAN IP address"
        className="inline-flex items-center gap-1 rounded-md bg-emerald-500/10 px-2 py-0.5 text-[11px] font-semibold text-emerald-700 ring-1 ring-inset ring-emerald-500/25 dark:bg-emerald-500/15 dark:text-emerald-300"
      >
        <Home className="h-3 w-3 shrink-0" />
        LAN
      </span>
    )
  }
  if (countryCode) {
    const label = countryName && countryName !== countryCode ? countryName : countryCode
    return (
      <span
        title={`${label} (${countryCode})`}
        className="inline-flex items-center gap-1.5 text-xs text-slate-700 dark:text-slate-200"
      >
        <span className="inline-flex items-center rounded bg-slate-200/80 px-1.5 py-0.5 font-mono text-[10px] font-bold tracking-wider text-slate-700 dark:bg-white/[0.08] dark:text-cyan-300">
          {countryCode}
        </span>
        <span className="max-w-[140px] truncate">{label}</span>
      </span>
    )
  }
  return (
    <span className="inline-flex items-center gap-1 text-[11px] text-slate-400 dark:text-slate-500">
      <Globe className="h-3 w-3 shrink-0" />
      Unknown
    </span>
  )
}

function ProbeIPDisplay({
  ip,
  isLocal,
  danger = false,
  onWhois,
}: {
  ip: string
  isLocal?: boolean
  danger?: boolean
  onWhois: (ip: string) => void
}) {
  const colorCls = danger
    ? 'text-rose-600 dark:text-rose-400'
    : 'text-slate-900 dark:text-white'
  if (!ip || isLocal) {
    return <code className={`font-mono font-semibold ${colorCls}`}>{ip || '—'}</code>
  }
  return (
    <button
      type="button"
      onClick={() => onWhois(ip)}
      title="Click for WHOIS lookup"
      className={`group inline-flex items-center gap-1 rounded-md font-mono font-semibold underline decoration-dotted underline-offset-4 transition hover:text-sky-600 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-500/40 dark:hover:text-cyan-300 ${colorCls}`}
    >
      <span>{ip}</span>
      <Search className="h-3 w-3 shrink-0 opacity-45 transition group-hover:opacity-100" />
    </button>
  )
}

export function AdminPage({
  dnsBaseDomain,
  portalUrl,
  onSettingsSaved,
  initialTab,
  initialSettingsSection,
  onOpenGuide,
  onLaunchWizard,
}: {
  dnsBaseDomain: string
  portalUrl?: string
  onSettingsSaved?: () => Promise<void>
  initialTab?: 'overview' | 'settings'
  initialSettingsSection?: string
  onOpenGuide?: (section?: string) => void
  onLaunchWizard?: () => void
}) {
  const toast = useToast()
  const [tab, setTab] = useState<AdminTab>(initialTab || 'overview')
  const [settingsSection, setSettingsSection] = useState<SettingsSection>(() => toSettingsSection(initialSettingsSection))
  const [checklistDismissed, setChecklistDismissed] = useState(() => {
    try {
      return window.localStorage.getItem('securedns_setup_checklist_dismissed') === '1'
    } catch {
      return false
    }
  })

  useEffect(() => {
    if (initialTab) setTab(initialTab)
  }, [initialTab])

  useEffect(() => {
    if (initialSettingsSection) setSettingsSection(toSettingsSection(initialSettingsSection))
  }, [initialSettingsSection])

  const openSettingsSection = (sec: SettingsSection) => {
    setSettingsSection(sec)
    setTab('settings')
  }

  const dismissChecklist = () => {
    setChecklistDismissed(true)
    try {
      window.localStorage.setItem('securedns_setup_checklist_dismissed', '1')
    } catch {
      // ignore storage errors
    }
  }
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)

  const [overview, setOverview] = useState<AdminOverview | null>(null)
  const runtime = overview?.runtime
  const effectivePortalUrl = runtime?.portalUrl || portalUrl || ''
  const effectiveBaseDomain = runtime?.dnsBaseDomain || dnsBaseDomain || ''
  const activeSubnet = runtime?.deviceSubnetPrefix || '198.18.200.0/24'
  const activePiholeDns = runtime?.piholeDnsAddr || ''
  const activeAcmeProvider = runtime?.acmeDnsProvider || ''
  const activeFallbackDns = runtime?.upstreamFallbackDns || ''
  const activeLocalSuffixes = runtime?.localBlockedSuffixes ?? []
  const activeTrustedLanCidrs = runtime?.trustedLanCidrs ?? []
  const activeDotPort = (() => {
    const raw = runtime?.dotListen || ':853'
    const idx = raw.lastIndexOf(':')
    const p = idx >= 0 ? raw.slice(idx + 1).trim() : ''
    return /^\d+$/.test(p) ? p : '853'
  })()
  const rootDomainHint = (() => {
    const clean = effectiveBaseDomain.trim().replace(/^\.+|\.+$/g, '')
    const parts = clean.split('.')
    if (parts.length >= 3) return parts.slice(1).join('.')
    return 'example.com'
  })()
  const [users, setUsers] = useState<UserSummary[]>([])
  const [devices, setDevices] = useState<Device[]>([])
  const [filters, setFilters] = useState<FilterRule[]>([])
  const [probes, setProbes] = useState<BlockedProbeEvent[]>([])
  const [probesTotal, setProbesTotal] = useState<number>(0)
  const [probesOffset, setProbesOffset] = useState(0)
  const [hideLanProbes, setHideLanProbes] = useState(true)
  const [hiddenLanCount, setHiddenLanCount] = useState(0)
  const [probeRetentionDays, setProbeRetentionDays] = useState<number>(30)
  const [bannedIPs, setBannedIPs] = useState<BannedIPEntry[]>([])
  const [probesLoading, setProbesLoading] = useState(false)
  const hideLanProbesRef = useRef(hideLanProbes)
  hideLanProbesRef.current = hideLanProbes
  const probesReqSeq = useRef(0)
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([])
  const [auditTotal, setAuditTotal] = useState<number | undefined>(undefined)
  const [auditOffset, setAuditOffset] = useState(0)
  const [auditLoading, setAuditLoading] = useState(false)

  // Search & filters
  const [userSearch, setUserSearch] = useState('')
  const [deviceSearch, setDeviceSearch] = useState('')
  const [filterTypeFilter, setFilterTypeFilter] = useState<'all' | FilterRuleType>('all')
  const [auditSearch, setAuditSearch] = useState('')
  const [probeSearch, setProbeSearch] = useState('')
  const [whoisIP, setWhoisIP] = useState<string | null>(null)
  const [whoisData, setWhoisData] = useState<IPWhoisResponse | null>(null)
  const [whoisLoading, setWhoisLoading] = useState(false)
  const [whoisError, setWhoisError] = useState<string | null>(null)
  const whoisReqSeq = useRef(0)

  // Add filter form
  const [newRuleType, setNewRuleType] = useState<FilterRuleType>('block_suffix')
  const [newRuleValue, setNewRuleValue] = useState('')
  const [newRuleComment, setNewRuleComment] = useState('')
  const [addingRule, setAddingRule] = useState(false)

  // Merge accounts modal
  const [mergeOpen, setMergeOpen] = useState(false)
  const [mergeSourceId, setMergeSourceId] = useState('')
  const [mergeTargetId, setMergeTargetId] = useState('')
  const [merging, setMerging] = useState(false)

  // Busy actions
  const [busyId, setBusyId] = useState<string | null>(null)
  const [syncingPihole, setSyncingPihole] = useState(false)
  const [testingDiscord, setTestingDiscord] = useState(false)
  const [reconnectingDiscord, setReconnectingDiscord] = useState(false)
  const [confirmState, setConfirmState] = useState<{
    title: string
    message: string
    confirmLabel: string
    danger?: boolean
    action: () => Promise<void>
  } | null>(null)
  const [confirmBusy, setConfirmBusy] = useState(false)

  const loadCore = useCallback(
    async (quiet = false) => {
      if (!quiet) setLoading(true)
      else setRefreshing(true)
      try {
        const [ov, us, ds, fs] = await Promise.all([
          api.getAdminOverview(),
          api.listAdminUsers(),
          api.listAdminDevices(),
          api.listAdminFilters(),
        ])
        setOverview(ov)
        setUsers(us)
        setDevices(ds)
        setFilters(fs)
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) return
        toast.error(err instanceof ApiError ? err.message : 'Failed to load admin data.')
      } finally {
        setLoading(false)
        setRefreshing(false)
      }
    },
    [toast],
  )

  const loadProbes = useCallback(
    async (offset = 0, hideLan?: boolean) => {
      const effectiveHideLan = hideLan ?? hideLanProbesRef.current
      const reqId = ++probesReqSeq.current
      setProbesLoading(true)
      try {
        const res = await api.listAdminProbes(PROBES_PAGE_SIZE, offset, effectiveHideLan)
        if (probesReqSeq.current !== reqId) return
        setProbes(res.probes)
        setProbesTotal(typeof res.total === 'number' ? res.total : res.probes.length)
        setHiddenLanCount(typeof res.hiddenLanCount === 'number' ? res.hiddenLanCount : 0)
        setProbesOffset(offset)
        if (typeof res.retentionDays === 'number' && res.retentionDays > 0) {
          setProbeRetentionDays(res.retentionDays)
        }
        setBannedIPs(res.bannedIPs)
      } catch (err) {
        if (probesReqSeq.current !== reqId) return
        if (err instanceof ApiError && err.status === 401) return
        toast.error(err instanceof ApiError ? err.message : 'Failed to load stealth probe logs.')
      } finally {
        if (probesReqSeq.current === reqId) {
          setProbesLoading(false)
        }
      }
    },
    [toast],
  )

  const handleToggleHideLanProbes = (nextHide: boolean) => {
    if (nextHide === hideLanProbes) return
    setHideLanProbes(nextHide)
    hideLanProbesRef.current = nextHide
    void loadProbes(0, nextHide)
  }

  const loadAudit = useCallback(
    async (offset = 0) => {
      setAuditLoading(true)
      try {
        const res = await api.listAdminAudit(AUDIT_PAGE_SIZE, offset)
        setAuditLogs(res.logs)
        setAuditTotal(res.total)
        setAuditOffset(offset)
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) return
        toast.error(err instanceof ApiError ? err.message : 'Failed to load audit log.')
      } finally {
        setAuditLoading(false)
      }
    },
    [toast],
  )

  useEffect(() => {
    loadCore()
    loadProbes()
    loadAudit(0)
  }, [loadCore, loadProbes, loadAudit])

  const pendingUsers = useMemo(() => users.filter((u) => u.status === 'pending'), [users])
  const pendingDevices = useMemo(() => devices.filter((d) => d.status === 'pending'), [devices])
  const totalPending = pendingUsers.length + pendingDevices.length

  const filteredUsers = useMemo(() => {
    const q = userSearch.trim().toLowerCase()
    if (!q) return users
    return users.filter(
      (u) =>
        u.email.toLowerCase().includes(q) ||
        u.displayName.toLowerCase().includes(q) ||
        (u.googleEmail || '').toLowerCase().includes(q) ||
        u.status.toLowerCase().includes(q) ||
        u.role.toLowerCase().includes(q),
    )
  }, [users, userSearch])

  const filteredDevices = useMemo(() => {
    const q = deviceSearch.trim().toLowerCase()
    if (!q) return devices
    return devices.filter(
      (d) =>
        d.name.toLowerCase().includes(q) ||
        (d.ownerEmail || d.userEmail || '').toLowerCase().includes(q) ||
        (d.ownerName || d.userDisplayName || '').toLowerCase().includes(q) ||
        (d.virtualIp || '').toLowerCase().includes(q) ||
        (d.piholeHostname || '').toLowerCase().includes(q) ||
        (d.platform || '').toLowerCase().includes(q) ||
        (d.status || '').toLowerCase().includes(q),
    )
  }, [devices, deviceSearch])

  const filteredRules = useMemo(() => {
    if (filterTypeFilter === 'all') return filters
    return filters.filter((f) => f.ruleType === filterTypeFilter)
  }, [filters, filterTypeFilter])

  const filteredProbes = useMemo(() => {
    const base = hideLanProbes
      ? probes.filter((p) => !p.isLocal && p.countryCode !== 'LAN')
      : probes
    const q = probeSearch.trim().toLowerCase()
    if (!q) return base
    return base.filter(
      (p) =>
        (p.ip || '').toLowerCase().includes(q) ||
        (p.sni || '').toLowerCase().includes(q) ||
        (p.protocol || '').toLowerCase().includes(q) ||
        (p.reason || '').toLowerCase().includes(q) ||
        (p.countryCode || '').toLowerCase().includes(q) ||
        (p.countryName || '').toLowerCase().includes(q) ||
        (p.isLocal && 'lan'.includes(q)),
    )
  }, [probes, probeSearch, hideLanProbes])

  const openWhois = useCallback(async (ip: string) => {
    const reqId = ++whoisReqSeq.current
    setWhoisIP(ip)
    setWhoisData(null)
    setWhoisError(null)
    setWhoisLoading(true)
    try {
      const res = await api.adminLookupIPWhois(ip)
      if (whoisReqSeq.current !== reqId) return
      setWhoisData(res)
      if (res.countryCode) {
        setProbes((prev) =>
          prev.map((p) =>
            p.ip === ip && !p.countryCode
              ? { ...p, countryCode: res.countryCode, countryName: res.countryName }
              : p,
          ),
        )
        setBannedIPs((prev) =>
          prev.map((b) =>
            b.ip === ip && !b.countryCode
              ? { ...b, countryCode: res.countryCode, countryName: res.countryName }
              : b,
          ),
        )
      }
    } catch (err) {
      if (whoisReqSeq.current !== reqId) return
      setWhoisError(err instanceof ApiError ? err.message : 'WHOIS lookup failed.')
    } finally {
      if (whoisReqSeq.current === reqId) {
        setWhoisLoading(false)
      }
    }
  }, [])

  const closeWhois = useCallback(() => {
    whoisReqSeq.current++
    setWhoisIP(null)
    setWhoisData(null)
    setWhoisError(null)
    setWhoisLoading(false)
  }, [])

  const filteredAudit = useMemo(() => {
    const q = auditSearch.trim().toLowerCase()
    if (!q) return auditLogs
    return auditLogs.filter((entry) => JSON.stringify(entry).toLowerCase().includes(q))
  }, [auditLogs, auditSearch])

  const openMergeModal = (defaultUserId?: string) => {
    const source = defaultUserId || users[0]?.id || ''
    const target = users.find((u) => u.id !== source && u.role === 'admin')?.id || users.find((u) => u.id !== source)?.id || ''
    setMergeSourceId(source)
    setMergeTargetId(target)
    setMergeOpen(true)
  }

  const handleMergeUsers = async (e: FormEvent) => {
    e.preventDefault()
    if (!mergeSourceId || !mergeTargetId || mergeSourceId === mergeTargetId) return
    setMerging(true)
    try {
      await api.adminMergeUsers(mergeTargetId, mergeSourceId)
      toast.success('Accounts merged successfully! Devices, passkeys, and credentials combined.')
      setMergeOpen(false)
      await Promise.all([loadCore(true), loadAudit(auditOffset)])
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to merge accounts.')
    } finally {
      setMerging(false)
    }
  }

  const runUserAction = async (id: string, action: 'approve' | 'deny' | 'suspend') => {
    setBusyId(`u:${id}:${action}`)
    try {
      await api.adminUserAction(id, action)
      toast.success(`User ${action === 'approve' ? 'approved' : action === 'deny' ? 'denied' : 'suspended'}.`)
      await Promise.all([loadCore(true), loadAudit(auditOffset)])
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : `Failed to ${action} user.`)
    } finally {
      setBusyId(null)
    }
  }

  const runDeviceAction = async (
    id: string,
    action: 'approve' | 'deny' | 'pause' | 'resume' | 'revoke' | 'rotate',
  ) => {
    setBusyId(`d:${id}:${action}`)
    try {
      await api.adminDeviceAction(id, action)
      const labelMap = {
        approve: 'Device approved and activated.',
        deny: 'Device request denied.',
        pause: 'Device paused.',
        resume: 'Device resumed.',
        revoke: 'Device revoked.',
        rotate: 'Device token rotated.',
      }
      toast.success(labelMap[action])
      await Promise.all([loadCore(true), loadAudit(auditOffset)])
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : `Failed to ${action} device.`)
    } finally {
      setBusyId(null)
    }
  }

  const handleChangeDeviceLocalDnsMode = async (d: Device, mode: DeviceLocalDNSMode) => {
    setBusyId(`d:${d.id}:local-dns`)
    try {
      await api.setAdminDeviceLocalDns(d.id, mode)
      const msg =
        mode === 'lan'
          ? `${d.name} set to LAN Only (external fallback when remote).`
          : mode === 'always'
            ? `Local DNS always allowed for ${d.name}.`
            : `${d.name} set to Shielded (local DNS blocked).`
      toast.success(msg)
      await Promise.all([loadCore(true), loadAudit(auditOffset)])
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to update Local DNS mode.')
    } finally {
      setBusyId(null)
    }
  }

  const handleUnbanIP = async (ip: string) => {
    setBusyId(`ban:${ip}`)
    try {
      await api.adminUnbanIP(ip)
      toast.success(`Unbanned ${ip}.`)
      await Promise.all([loadProbes(), loadCore(true), loadAudit(auditOffset)])
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : `Failed to unban ${ip}.`)
    } finally {
      setBusyId(null)
    }
  }

  const handleAddFilter = async (e: FormEvent) => {
    e.preventDefault()
    if (!newRuleValue.trim()) return
    setAddingRule(true)
    try {
      await api.createAdminFilter({
        ruleType: newRuleType,
        value: newRuleValue.trim(),
        comment: newRuleComment.trim(),
        enabled: true,
      })
      setNewRuleValue('')
      setNewRuleComment('')
      toast.success('Filter rule added.')
      await Promise.all([loadCore(true), loadAudit(auditOffset)])
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to create filter rule.')
    } finally {
      setAddingRule(false)
    }
  }

  const handleSyncPihole = async () => {
    setSyncingPihole(true)
    try {
      await api.syncPihole()
      toast.success('Pi-hole device sync completed.')
      await loadCore(true)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Pi-hole sync failed.')
    } finally {
      setSyncingPihole(false)
    }
  }

  const handleTestDiscord = async () => {
    setTestingDiscord(true)
    try {
      await api.testDiscord()
      toast.success('Test Discord notification sent.')
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Discord test failed.')
    } finally {
      setTestingDiscord(false)
    }
  }

  const handleReconnectDiscord = async () => {
    setReconnectingDiscord(true)
    try {
      const res = await api.reconnectDiscord()
      await loadCore(true)
      if (res.ok) {
        toast.success('Discord bot reconnected.')
      } else {
        toast.error(res.error || 'Discord bot reconnect failed.')
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Discord bot reconnect failed.')
    } finally {
      setReconnectingDiscord(false)
    }
  }

  const execConfirm = async () => {
    if (!confirmState) return
    setConfirmBusy(true)
    try {
      await confirmState.action()
      setConfirmState(null)
    } finally {
      setConfirmBusy(false)
    }
  }

  // Health derivations (defensive against field aliases)
  const pihole = overview?.piholeHealth
  const piholeOk = Boolean(pihole?.connected ?? pihole?.healthy ?? pihole?.ok ?? pihole?.status === 'ok')
  const piholeError = pihole?.lastError || pihole?.error

  const cert = overview?.certStatus
  const certSelfSigned = Boolean(
    cert?.selfSigned ?? cert?.isSelfSigned ?? (cert?.mode || '').toLowerCase() === 'selfsigned',
  )
  const certDays =
    typeof cert?.daysLeft === 'number'
      ? cert.daysLeft
      : typeof cert?.daysRemaining === 'number'
        ? cert.daysRemaining
        : typeof cert?.daysUntilExpiry === 'number'
          ? cert.daysUntilExpiry
          : undefined
  const certSans = cert?.sans ?? cert?.dnsNames ?? []
  const certError = cert?.lastError || cert?.error

  const discord = overview?.discordStatus
  const discordBotOn = Boolean(discord?.botConnected ?? discord?.botEnabled)
  const discordBotConfigured = Boolean(discord?.botConfigured ?? discord?.botEnabled)
  const discordWebhookOn = Boolean(discord?.webhookConfigured ?? discord?.webhookEnabled)
  const discordConfigured = discordBotConfigured || discordWebhookOn || Boolean(discord?.configured)
  const discordError = discord?.lastError || discord?.error

  const stats = overview?.stats
  const activeBanCount = Math.max(bannedIPs.length, stats?.bannedIPs ?? 0)

  const tabs: { id: AdminTab; label: string; icon: typeof Activity; badge?: number; badgeColor?: string }[] = [
    { id: 'overview', label: 'Overview', icon: Activity },
    { id: 'pending', label: 'Pending Queue', icon: Clock, badge: totalPending, badgeColor: 'bg-amber-500 text-slate-950' },
    { id: 'users', label: 'Users', icon: Users },
    { id: 'devices', label: 'Devices', icon: Smartphone },
    { id: 'stealth', label: 'Stealth & Probes', icon: EyeOff, badge: activeBanCount, badgeColor: 'bg-rose-500 text-white' },
    { id: 'filters', label: 'Local DNS Shield', icon: Shield },
    { id: 'audit', label: 'Audit Log', icon: FileText },
    { id: 'settings', label: 'Settings', icon: Settings },
  ]

  const renderUserActions = (u: UserSummary, compact = false) => (
    <div className={`flex flex-wrap items-center gap-1.5 ${compact ? '' : 'justify-end'}`}>
      {u.status !== 'approved' && u.status !== 'active' && (
        <button
          type="button"
          onClick={() => runUserAction(u.id, 'approve')}
          className="min-h-[34px] rounded-lg bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-700 hover:bg-emerald-500/20 lg:min-h-0 dark:text-emerald-300"
        >
          Approve
        </button>
      )}
      {u.status === 'pending' && (
        <button
          type="button"
          onClick={() => runUserAction(u.id, 'deny')}
          className="min-h-[34px] rounded-lg bg-rose-500/10 px-2.5 py-1 text-[11px] font-semibold text-rose-700 hover:bg-rose-500/20 lg:min-h-0 dark:text-rose-300"
        >
          Deny
        </button>
      )}
      {(u.status === 'approved' || u.status === 'active') && u.role !== 'admin' && (
        <button
          type="button"
          onClick={() => runUserAction(u.id, 'suspend')}
          className="min-h-[34px] rounded-lg bg-amber-500/10 px-2.5 py-1 text-[11px] font-semibold text-amber-700 hover:bg-amber-500/20 lg:min-h-0 dark:text-amber-300"
        >
          Suspend
        </button>
      )}
      <button
        type="button"
        onClick={() =>
          setConfirmState({
            title: u.role === 'admin' ? 'Demote Admin to User?' : 'Promote User to Admin?',
            message:
              u.role === 'admin'
                ? `Remove administrator privileges from ${u.email}? The last remaining admin cannot be demoted.`
                : `Grant full administrator privileges to ${u.email}? They will be able to approve users, manage devices, and change security rules.`,
            confirmLabel: u.role === 'admin' ? 'Demote to User' : 'Promote to Admin',
            danger: u.role === 'admin',
            action: async () => {
              await api.adminSetUserRole(u.id, u.role === 'admin' ? 'user' : 'admin')
              toast.success(
                u.role === 'admin'
                  ? `${u.email} demoted to user.`
                  : `${u.email} promoted to admin.`,
              )
              await Promise.all([loadCore(true), loadAudit(auditOffset)])
            },
          })
        }
        className="inline-flex min-h-[34px] items-center gap-1 rounded-lg bg-sky-500/10 px-2 py-1 text-[11px] font-semibold text-sky-700 transition hover:bg-sky-500/20 lg:min-h-0 dark:bg-cyan-400/10 dark:text-cyan-300 dark:hover:bg-cyan-400/20"
        title={u.role === 'admin' ? 'Demote to user' : 'Promote to admin'}
      >
        {u.role === 'admin' ? (
          <>
            <ShieldOff className="h-3.5 w-3.5" />
            <span>Demote</span>
          </>
        ) : (
          <>
            <UserCheck className="h-3.5 w-3.5" />
            <span>Promote</span>
          </>
        )}
      </button>
      {users.length >= 2 && (
        <button
          type="button"
          onClick={() => openMergeModal(u.id)}
          className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 transition hover:bg-slate-50 lg:min-h-0 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300 dark:hover:bg-white/[0.08]"
          title="Link / Merge account"
        >
          <GitMerge className="h-3.5 w-3.5" />
          <span>Merge</span>
        </button>
      )}
      {u.role !== 'admin' && (
        <button
          type="button"
          onClick={() =>
            setConfirmState({
              title: 'Delete User?',
              message: `Permanently delete ${u.email} and all of their devices?`,
              confirmLabel: 'Delete User',
              danger: true,
              action: async () => {
                await api.deleteAdminUser(u.id)
                toast.success('User deleted.')
                await Promise.all([loadCore(true), loadAudit(auditOffset)])
              },
            })
          }
          className="inline-flex min-h-[34px] min-w-[34px] items-center justify-center rounded-lg p-1.5 text-slate-400 transition hover:bg-rose-500/10 hover:text-rose-500 lg:min-h-0 lg:min-w-0"
          title="Delete user"
        >
          <Trash2 className="h-3.5 w-3.5" />
        </button>
      )}
    </div>
  )

  const renderDeviceActions = (d: Device, compact = false) => (
    <div className={`flex flex-wrap items-center gap-1 ${compact ? '' : 'justify-end'}`}>
      {d.status === 'pending' && (
        <>
          <button
            type="button"
            onClick={() => runDeviceAction(d.id, 'approve')}
            className="min-h-[34px] rounded-lg bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-700 hover:bg-emerald-500/20 lg:min-h-0 dark:text-emerald-300"
          >
            Approve
          </button>
          <button
            type="button"
            onClick={() => runDeviceAction(d.id, 'deny')}
            className="min-h-[34px] rounded-lg bg-rose-500/10 px-2.5 py-1 text-[11px] font-semibold text-rose-700 hover:bg-rose-500/20 lg:min-h-0 dark:text-rose-300"
          >
            Deny
          </button>
        </>
      )}
      {d.status === 'active' && (
        <button
          type="button"
          onClick={() => runDeviceAction(d.id, 'pause')}
          className="inline-flex min-h-[34px] min-w-[34px] items-center justify-center rounded-lg p-1.5 text-amber-600 transition hover:bg-amber-500/15 lg:min-h-0 lg:min-w-0 dark:text-amber-400"
          title="Pause device"
        >
          <Pause className="h-3.5 w-3.5" />
        </button>
      )}
      {d.status === 'paused' && (
        <button
          type="button"
          onClick={() => runDeviceAction(d.id, 'resume')}
          className="inline-flex min-h-[34px] min-w-[34px] items-center justify-center rounded-lg p-1.5 text-emerald-600 transition hover:bg-emerald-500/15 lg:min-h-0 lg:min-w-0 dark:text-emerald-400"
          title="Resume device"
        >
          <Play className="h-3.5 w-3.5" />
        </button>
      )}
      {(d.status === 'active' || d.status === 'paused') && (
        <>
          <button
            type="button"
            onClick={() =>
              setConfirmState({
                title: 'Rotate Device Token?',
                message: `Rotating "${d.name}" invalidates its current DNS hostname & URL immediately. The user will need to reconfigure the device.`,
                confirmLabel: 'Rotate Token',
                action: async () => {
                  await runDeviceAction(d.id, 'rotate')
                },
              })
            }
            className="inline-flex min-h-[34px] min-w-[34px] items-center justify-center rounded-lg p-1.5 text-cyan-600 transition hover:bg-cyan-500/15 lg:min-h-0 lg:min-w-0 dark:text-cyan-400"
            title="Rotate token"
          >
            <RotateCw className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() =>
              setConfirmState({
                title: 'Revoke Device?',
                message: `Immediately revoke "${d.name}"? Subsequent DNS requests will be silently dropped.`,
                confirmLabel: 'Revoke',
                danger: true,
                action: async () => {
                  await runDeviceAction(d.id, 'revoke')
                },
              })
            }
            className="inline-flex min-h-[34px] min-w-[34px] items-center justify-center rounded-lg p-1.5 text-rose-600 transition hover:bg-rose-500/15 lg:min-h-0 lg:min-w-0 dark:text-rose-400"
            title="Revoke device"
          >
            <Ban className="h-3.5 w-3.5" />
          </button>
        </>
      )}
      <button
        type="button"
        onClick={() =>
          setConfirmState({
            title: 'Delete Device?',
            message: `Permanently delete "${d.name}" and remove it from Pi-hole?`,
            confirmLabel: 'Delete',
            danger: true,
            action: async () => {
              await api.deleteAdminDevice(d.id)
              toast.success('Device deleted.')
              await Promise.all([loadCore(true), loadAudit(auditOffset)])
            },
          })
        }
        className="inline-flex min-h-[34px] min-w-[34px] items-center justify-center rounded-lg p-1.5 text-slate-400 transition hover:bg-rose-500/10 hover:text-rose-500 lg:min-h-0 lg:min-w-0"
        title="Delete device"
      >
        <Trash2 className="h-3.5 w-3.5" />
      </button>
    </div>
  )

  return (
    <div className="min-w-0 space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Admin Portal
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Monitor relay health, approve access requests, manage devices, and enforce local DNS shielding.
          </p>
        </div>
        <button
          type="button"
          onClick={() => {
            loadCore(true)
            loadProbes()
            loadAudit(auditOffset)
          }}
          disabled={refreshing}
          className="inline-flex min-h-[40px] items-center gap-2 self-start rounded-xl border border-slate-200 bg-white px-4 text-sm font-medium text-slate-700 transition hover:bg-slate-50 disabled:opacity-60 sm:self-auto dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200 dark:hover:bg-white/[0.08]"
        >
          <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* Sub-navigation */}
      <div className="flex w-full max-w-full gap-1.5 overflow-x-auto pb-1">
        {tabs.map((t) => {
          const Icon = t.icon
          const active = tab === t.id
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => {
                setTab(t.id)
                if (t.id === 'stealth') loadProbes()
              }}
              className={`inline-flex min-h-[38px] shrink-0 items-center gap-2 rounded-xl px-3.5 py-2 text-xs font-semibold transition sm:text-sm ${
                active
                  ? 'bg-sky-500/12 text-sky-700 ring-1 ring-inset ring-sky-500/30 dark:bg-sky-500/15 dark:text-cyan-300 dark:ring-cyan-400/30'
                  : 'border border-slate-200/80 bg-white text-slate-600 hover:bg-slate-50 dark:border-sky-400/[0.09] dark:bg-white/[0.025] dark:text-slate-400 dark:hover:bg-white/[0.06] dark:hover:text-slate-200'
              }`}
            >
              <Icon className="h-4 w-4" />
              <span>{t.label}</span>
              {typeof t.badge === 'number' && t.badge > 0 && (
                <span className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] font-bold leading-none ${t.badgeColor || 'bg-amber-500 text-slate-950'}`}>
                  {t.badge}
                </span>
              )}
            </button>
          )
        })}
      </div>

      {loading ? (
        <Spinner label="Loading admin telemetry..." />
      ) : (
        <>
          {/* OVERVIEW */}
          {tab === 'overview' && (
            <div className="space-y-6">
              {/* First-Run Setup Checklist */}
              {(() => {
                const portalReady = Boolean(
                  effectivePortalUrl &&
                    !effectivePortalUrl.startsWith('http://localhost') &&
                    !effectivePortalUrl.startsWith('http://127.0.0.1'),
                )
                const domainReady = Boolean(effectiveBaseDomain && effectiveBaseDomain !== 'dns.example.com')
                const tlsReady = !certSelfSigned && !certError
                const activePiholeApi = pihole?.url || runtime?.piholeApiUrl || ''
                const activeTlsMode = cert?.mode || runtime?.tlsMode || 'unknown'
                const items: { label: string; detail?: string; ok: boolean; section: SettingsSection; optional?: boolean }[] = [
                  { label: 'Public Portal URL configured', detail: portalReady ? effectivePortalUrl : undefined, ok: portalReady, section: 'general' },
                  { label: 'Private DNS base domain configured', detail: domainReady ? `*.${effectiveBaseDomain}` : undefined, ok: domainReady, section: 'general' },
                  { label: 'Trusted wildcard TLS certificate active', detail: tlsReady ? activeTlsMode : undefined, ok: tlsReady, section: 'tls' },
                  { label: 'Pi-hole v6 API connected', detail: piholeOk && activePiholeApi ? activePiholeApi : undefined, ok: piholeOk, section: 'pihole' },
                  {
                    label: 'Discord approvals configured (optional)',
                    detail: discordBotOn ? 'Bot Live' : discordWebhookOn ? 'Webhook' : undefined,
                    ok: discordConfigured,
                    section: 'discord',
                    optional: true,
                  },
                ]
                const needsSetup = items.some((it) => !it.optional && !it.ok)
                if (checklistDismissed || !needsSetup) return null
                return (
                  <Card className="border-sky-500/30 bg-sky-500/[0.04] p-4 sm:p-5 dark:border-cyan-400/25 dark:bg-cyan-500/[0.05]">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                          First-Time Setup Checklist
                        </h2>
                        <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
                          Complete the items below or launch the Setup Wizard to finish configuring SecureDNS.
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {onLaunchWizard && (
                          <button
                            type="button"
                            onClick={onLaunchWizard}
                            className="rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 px-3 py-1 text-xs font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500"
                          >
                            Launch Setup Wizard
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => onOpenGuide?.('standalone-docker')}
                          className="rounded-lg border border-sky-500/30 bg-white px-2.5 py-1 text-xs font-semibold text-sky-700 hover:bg-sky-50 dark:border-cyan-400/25 dark:bg-[#060d18] dark:text-cyan-300"
                        >
                          Open Setup Guide
                        </button>
                        <button
                          type="button"
                          onClick={dismissChecklist}
                          className="rounded-lg p-1 text-slate-400 hover:bg-slate-200/60 hover:text-slate-700 dark:hover:bg-white/10 dark:hover:text-white"
                          aria-label="Dismiss setup checklist"
                        >
                          <X className="h-4 w-4" />
                        </button>
                      </div>
                    </div>
                    <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
                      {items.map((it) => (
                        <div
                          key={it.label}
                          className="flex items-center justify-between gap-2 rounded-xl border border-slate-200/80 bg-white/85 px-3 py-2 text-xs dark:border-white/[0.07] dark:bg-[#060d18]/65"
                        >
                          <span className="flex min-w-0 items-center gap-2 text-slate-800 dark:text-slate-200">
                            {it.ok ? (
                              <Check className="h-4 w-4 shrink-0 text-emerald-500" />
                            ) : (
                              <Clock className="h-4 w-4 shrink-0 text-amber-500" />
                            )}
                            <span className="min-w-0">
                              <span className="block truncate">{it.label}</span>
                              {it.detail && (
                                <code className="block truncate font-mono text-[10px] text-slate-500 dark:text-cyan-300/80">
                                  {it.detail}
                                </code>
                              )}
                            </span>
                          </span>
                          {!it.ok && (
                            <button
                              type="button"
                              onClick={() => openSettingsSection(it.section)}
                              className="shrink-0 font-semibold text-sky-600 hover:underline dark:text-cyan-300"
                            >
                              Configure →
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  </Card>
                )
              })()}

              {certSelfSigned && (
                <div className="flex flex-wrap items-start justify-between gap-3 rounded-2xl border border-amber-500/35 bg-amber-500/10 p-4 text-amber-900 dark:text-amber-200">
                  <div className="flex items-start gap-3">
                    <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-500" />
                    <div className="text-sm">
                      <p className="font-semibold">Self-Signed TLS Certificate Active</p>
                      <p className="mt-0.5 text-xs opacity-90">
                        Android Private DNS and iOS/macOS DoT profiles require a publicly trusted
                        wildcard certificate{effectiveBaseDomain ? <> for <code>*.{effectiveBaseDomain}</code></> : ''} (e.g. Let&apos;s Encrypt via Nginx Proxy Manager or built-in ACME DNS-01).
                      </p>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => openSettingsSection('tls')}
                    className="shrink-0 rounded-lg border border-amber-500/40 bg-white/80 px-3 py-1.5 text-xs font-semibold text-amber-900 transition hover:bg-white dark:bg-[#060d18]/70 dark:text-amber-200 dark:hover:bg-[#060d18]"
                  >
                    Configure TLS →
                  </button>
                </div>
              )}

              {/* KPI Cards */}
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
                {[
                  {
                    label: 'Total DNS Queries',
                    value: stats?.totalQueries ?? 0,
                    icon: Activity,
                    color: 'text-sky-500 bg-sky-500/10 dark:text-cyan-400',
                    meta: activePiholeDns ? `Upstream ${activePiholeDns}` : undefined,
                  },
                  {
                    label: 'Active Devices',
                    value: stats?.activeDevices ?? 0,
                    icon: Smartphone,
                    color: 'text-cyan-500 bg-cyan-500/10',
                    targetTab: 'devices' as AdminTab,
                    meta: `Subnet ${activeSubnet}`,
                  },
                  {
                    label: 'Blocked Probes',
                    value: stats?.blockedProbes ?? 0,
                    icon: EyeOff,
                    color: 'text-amber-500 bg-amber-500/10',
                    targetTab: 'stealth' as AdminTab,
                    hint: `DoT :${activeDotPort} · View details`,
                  },
                  {
                    label: 'Local DNS Blocks',
                    value: stats?.blockedLocalQueries ?? 0,
                    icon: ShieldBan,
                    color: 'text-violet-500 bg-violet-500/10',
                    targetTab: 'filters' as AdminTab,
                    hint: 'View rules',
                  },
                  {
                    label: 'Banned IPs',
                    value: stats?.bannedIPs ?? 0,
                    icon: Ban,
                    color: 'text-rose-500 bg-rose-500/10',
                    targetTab: 'stealth' as AdminTab,
                    hint: 'Manage bans',
                  },
                ].map((kpi) => {
                  const Icon = kpi.icon
                  const inner = (
                    <>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                          {kpi.label}
                        </span>
                        <div className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg ${kpi.color}`}>
                          <Icon className="h-3.5 w-3.5" />
                        </div>
                      </div>
                      <p className="mt-2 font-mono text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
                        {formatNumber(kpi.value)}
                      </p>
                      {kpi.meta && (
                        <p className="mt-1 truncate font-mono text-[10px] text-slate-500 dark:text-slate-400">
                          {kpi.meta}
                        </p>
                      )}
                      {kpi.hint && (
                        <p className="mt-1 text-[10px] font-medium text-sky-600 dark:text-cyan-400">
                          {kpi.hint} →
                        </p>
                      )}
                    </>
                  )
                  if (kpi.targetTab) {
                    return (
                      <button
                        key={kpi.label}
                        type="button"
                        onClick={() => {
                          setTab(kpi.targetTab!)
                          if (kpi.targetTab === 'stealth') loadProbes()
                        }}
                        className="min-w-0 rounded-2xl border border-slate-200/80 bg-white p-4 text-left shadow-sm shadow-slate-900/5 transition hover:border-sky-500/40 hover:bg-slate-50/70 dark:border-sky-400/[0.11] dark:bg-[#0a1526]/90 dark:shadow-none dark:hover:border-cyan-400/35 dark:hover:bg-[#0d1c33]"
                      >
                        {inner}
                      </button>
                    )
                  }
                  return (
                    <Card key={kpi.label} className="min-w-0 p-4">
                      {inner}
                    </Card>
                  )
                })}
              </div>

              {totalPending > 0 && (
                <Card className="flex flex-col items-start justify-between gap-3 border-amber-500/30 bg-amber-500/[0.06] p-4 sm:flex-row sm:items-center dark:border-amber-500/25 dark:bg-amber-500/[0.06]">
                  <div className="flex items-center gap-3">
                    <Clock className="h-5 w-5 shrink-0 text-amber-500" />
                    <div className="text-sm">
                      <span className="font-semibold text-slate-900 dark:text-white">
                        {pendingUsers.length} user{pendingUsers.length === 1 ? '' : 's'} &amp;{' '}
                        {pendingDevices.length} device{pendingDevices.length === 1 ? '' : 's'}
                      </span>{' '}
                      <span className="text-slate-600 dark:text-slate-300">
                        waiting for your approval.
                      </span>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setTab('pending')}
                    className="min-h-[38px] rounded-xl bg-amber-500 px-3.5 py-2 text-xs font-bold text-slate-950 transition hover:bg-amber-400"
                  >
                    Review Queue
                  </button>
                </Card>
              )}

              {/* System Health Cards */}
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                {/* Pi-hole v6 */}
                {(() => {
                  const piholeConfigured = piholeOk || pihole?.configured === true
                  return (
                <Card className="flex min-w-0 flex-col justify-between overflow-hidden p-5">
                  <div className="min-w-0">
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2.5">
                        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-emerald-500/10 text-emerald-500">
                          <Server className="h-4 w-4" />
                        </div>
                        <div className="min-w-0">
                          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                            Pi-hole v6 API
                          </h3>
                          <p className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            {piholeConfigured ? (pihole?.url || runtime?.piholeApiUrl || 'Configured') : 'Not configured yet'}
                          </p>
                        </div>
                      </div>
                      <StatusPill
                        status={piholeOk ? 'healthy' : piholeConfigured ? 'offline' : 'pending'}
                        label={piholeOk ? 'Online' : piholeConfigured ? 'Issue' : 'Not Set'}
                      />
                    </div>

                    <div className="mt-4 space-y-1.5 text-xs text-slate-600 dark:text-slate-300">
                      {piholeConfigured && activePiholeDns && (
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-slate-500 dark:text-slate-400">Upstream DNS</span>
                          <span className="truncate font-mono font-medium">{activePiholeDns}</span>
                        </div>
                      )}
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-slate-500 dark:text-slate-400">Device Subnet</span>
                        <span className="truncate font-mono font-medium">{activeSubnet}</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-slate-500 dark:text-slate-400">EDNS0 ECS</span>
                        <span className="font-mono font-medium">
                          {pihole?.edns0ECSEnabled === true
                            ? 'Enabled'
                            : pihole?.edns0ECSEnabled === false
                              ? 'Disabled!'
                              : piholeConfigured
                                ? 'Unknown'
                                : 'Not Set'}
                        </span>
                      </div>
                      {piholeConfigured && pihole?.message && (
                        <p className="break-words text-[11px] text-slate-500 dark:text-slate-400">{pihole.message}</p>
                      )}
                      {piholeConfigured && piholeError && (
                        <p className="overflow-hidden break-words [overflow-wrap:anywhere] rounded-lg bg-rose-500/10 px-2.5 py-1.5 font-mono text-[11px] text-rose-600 dark:text-rose-300">
                          {piholeError}
                        </p>
                      )}
                    </div>
                  </div>

                  {piholeConfigured ? (
                    <button
                      type="button"
                      onClick={handleSyncPihole}
                      disabled={syncingPihole}
                      className="mt-4 inline-flex min-h-[38px] w-full items-center justify-center gap-2 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs font-semibold text-slate-800 transition hover:bg-slate-100 disabled:opacity-60 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-100 dark:hover:bg-white/[0.08]"
                    >
                      <RefreshCw className={`h-3.5 w-3.5 ${syncingPihole ? 'animate-spin' : ''}`} />
                      {syncingPihole ? 'Syncing...' : 'Sync Now'}
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => openSettingsSection('pihole')}
                      className="mt-4 inline-flex min-h-[38px] w-full items-center justify-center gap-2 rounded-xl border border-sky-500/30 bg-sky-500/10 px-3.5 py-2 text-xs font-semibold text-sky-700 transition hover:bg-sky-500/20 dark:border-cyan-400/25 dark:bg-cyan-500/10 dark:text-cyan-300 dark:hover:bg-cyan-500/20"
                    >
                      Configure Pi-hole →
                    </button>
                  )}
                </Card>
                  )
                })()}

                {/* Wildcard TLS Certificate */}
                <Card className="flex min-w-0 flex-col justify-between overflow-hidden p-5">
                  <div>
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2.5">
                        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-500">
                          <Lock className="h-4 w-4" />
                        </div>
                        <div className="min-w-0">
                          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                            Wildcard TLS Cert
                          </h3>
                          <p className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            Mode: {cert?.mode || runtime?.tlsMode || 'unknown'}
                            {(cert?.mode || runtime?.tlsMode) === 'acme' && activeAcmeProvider
                              ? ` (${activeAcmeProvider})`
                              : ''}
                          </p>
                        </div>
                      </div>
                      <StatusPill
                        status={
                          certError
                            ? 'error'
                            : certSelfSigned
                              ? 'warning'
                              : typeof certDays === 'number' && certDays < 20
                                ? 'expiring'
                                : 'healthy'
                        }
                        label={certSelfSigned ? 'Self-Signed' : certError ? 'Error' : 'Valid'}
                      />
                    </div>

                    <div className="mt-4 space-y-1.5 text-xs text-slate-600 dark:text-slate-300">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-slate-500 dark:text-slate-400">Expires in</span>
                        <span className="font-mono font-semibold">
                          {typeof certDays === 'number' ? `${certDays} days` : '—'}
                        </span>
                      </div>
                      {cert?.issuer && (
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-slate-500 dark:text-slate-400">Issuer</span>
                          <span className="truncate font-mono text-[11px]">{cert.issuer}</span>
                        </div>
                      )}
                      {certSans.length > 0 && (
                        <div className="pt-1">
                          <span className="block text-[10px] uppercase tracking-wider text-slate-400">
                            SANs
                          </span>
                          <div className="mt-1 flex flex-wrap gap-1">
                            {certSans.slice(0, 4).map((san) => (
                              <span
                                key={san}
                                className="rounded-md bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700 dark:bg-white/[0.06] dark:text-cyan-300"
                              >
                                {san}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}
                      {certError && (
                        <p className="overflow-hidden break-words [overflow-wrap:anywhere] rounded-lg bg-rose-500/10 px-2.5 py-1.5 font-mono text-[11px] text-rose-600 dark:text-rose-300">
                          {certError}
                        </p>
                      )}
                    </div>
                  </div>

                  {effectiveBaseDomain && (
                    <p className="mt-4 truncate font-mono text-[11px] text-slate-400">
                      Expected: *.{effectiveBaseDomain}
                    </p>
                  )}
                </Card>

                {/* Discord Integration */}
                <Card className="flex min-w-0 flex-col justify-between overflow-hidden p-5">
                  <div>
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2.5">
                        <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-indigo-500/10 text-indigo-500 dark:text-indigo-400">
                          <MessageSquare className="h-4 w-4" />
                        </div>
                        <div className="min-w-0">
                          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                            Discord Notifications
                          </h3>
                          <p className="text-[11px] text-slate-500 dark:text-slate-400">
                            Approval buttons &amp; alerts
                          </p>
                        </div>
                      </div>
                      <StatusPill
                        status={
                          discordBotOn
                            ? 'connected'
                            : discordWebhookOn
                              ? 'enabled'
                              : discordConfigured
                                ? 'warning'
                                : 'offline'
                        }
                        label={
                          discordBotOn
                            ? 'Bot Live'
                            : discordWebhookOn
                              ? 'Webhook'
                              : discordConfigured
                                ? 'Configured'
                                : 'Not Set'
                        }
                      />
                    </div>

                    <div className="mt-4 space-y-1.5 text-xs text-slate-600 dark:text-slate-300">
                      <div className="flex items-center justify-between">
                        <span className="text-slate-500 dark:text-slate-400">Interactive Bot</span>
                        <span className="font-mono font-medium">
                          {discordBotOn ? 'Connected' : discordBotConfigured ? 'Disconnected' : 'Off'}
                        </span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-slate-500 dark:text-slate-400">Webhook Fallback</span>
                        <span className="font-mono font-medium">
                          {discordWebhookOn ? 'Configured' : 'Off'}
                        </span>
                      </div>
                      {discord?.channelId && (
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-slate-500 dark:text-slate-400">Channel ID</span>
                          <span className="truncate font-mono font-medium">{discord.channelId}</span>
                        </div>
                      )}
                      {typeof discord?.allowedUsersCount === 'number' && (
                        <div className="flex items-center justify-between">
                          <span className="text-slate-500 dark:text-slate-400">Allowed Approvers</span>
                          <span className="font-mono font-medium">{discord.allowedUsersCount}</span>
                        </div>
                      )}
                      {discordError && (
                        <p className="overflow-hidden break-words [overflow-wrap:anywhere] rounded-lg bg-rose-500/10 px-2.5 py-1.5 font-mono text-[11px] text-rose-600 dark:text-rose-300">
                          {discordError}
                        </p>
                      )}
                    </div>
                  </div>

                  {discordBotConfigured && !discordBotOn ? (
                    <div className="mt-4 flex gap-2">
                      <button
                        type="button"
                        onClick={handleReconnectDiscord}
                        disabled={reconnectingDiscord}
                        className="inline-flex min-h-[38px] flex-1 items-center justify-center gap-2 rounded-xl border border-sky-500/30 bg-sky-500/10 px-3.5 py-2 text-xs font-semibold text-sky-700 transition hover:bg-sky-500/20 disabled:opacity-50 dark:border-cyan-400/25 dark:bg-cyan-400/10 dark:text-cyan-300 dark:hover:bg-cyan-400/20"
                      >
                        <RefreshCw className={`h-3.5 w-3.5 ${reconnectingDiscord ? 'animate-spin' : ''}`} />
                        Reconnect
                      </button>
                      <button
                        type="button"
                        onClick={handleTestDiscord}
                        disabled={testingDiscord || !discordConfigured}
                        className="inline-flex min-h-[38px] flex-1 items-center justify-center gap-2 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs font-semibold text-slate-800 transition hover:bg-slate-100 disabled:opacity-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-100 dark:hover:bg-white/[0.08]"
                      >
                        {testingDiscord ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <Send className="h-3.5 w-3.5" />
                        )}
                        Send Test
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={handleTestDiscord}
                      disabled={testingDiscord || !discordConfigured}
                      className="mt-4 inline-flex min-h-[38px] w-full items-center justify-center gap-2 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs font-semibold text-slate-800 transition hover:bg-slate-100 disabled:opacity-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-100 dark:hover:bg-white/[0.08]"
                    >
                      {testingDiscord ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Send className="h-3.5 w-3.5" />
                      )}
                      Send Test
                    </button>
                  )}
                </Card>
              </div>
            </div>
          )}

          {/* PENDING QUEUE */}
          {tab === 'pending' && (
            <div className="space-y-6">
              {totalPending === 0 ? (
                <EmptyState
                  icon={Check}
                  title="All caught up!"
                  description="There are no pending user or device approval requests right now."
                />
              ) : (
                <>
                  {pendingUsers.length > 0 && (
                    <div className="space-y-3">
                      <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                        Pending Users ({pendingUsers.length})
                      </h2>
                      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                        {pendingUsers.map((u) => (
                          <Card
                            key={u.id}
                            className="flex min-w-0 flex-col justify-between gap-4 border-amber-500/30 p-4 dark:border-amber-500/25"
                          >
                            <div className="flex items-start justify-between gap-2">
                              <div className="min-w-0">
                                <p className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                                  {u.displayName || u.email}
                                </p>
                                <p className="truncate font-mono text-xs text-slate-500 dark:text-slate-400">
                                  {u.email}
                                </p>
                                <p className="mt-1 text-[11px] text-slate-400">
                                  Requested {formatRelativeTime(u.createdAt)}
                                </p>
                              </div>
                              <StatusPill status="pending" />
                            </div>
                            <div className="flex gap-2">
                              <button
                                type="button"
                                disabled={busyId === `u:${u.id}:approve`}
                                onClick={() => runUserAction(u.id, 'approve')}
                                className="inline-flex min-h-[40px] flex-1 items-center justify-center gap-1.5 rounded-xl bg-emerald-600 px-3 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-60"
                              >
                                <Check className="h-3.5 w-3.5" />
                                Approve
                              </button>
                              <button
                                type="button"
                                disabled={busyId === `u:${u.id}:deny`}
                                onClick={() => runUserAction(u.id, 'deny')}
                                className="inline-flex min-h-[40px] flex-1 items-center justify-center gap-1.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs font-semibold text-rose-700 transition hover:bg-rose-500/20 disabled:opacity-60 dark:text-rose-300"
                              >
                                <X className="h-3.5 w-3.5" />
                                Deny
                              </button>
                            </div>
                          </Card>
                        ))}
                      </div>
                    </div>
                  )}

                  {pendingDevices.length > 0 && (
                    <div className="space-y-3">
                      <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                        Pending Devices ({pendingDevices.length})
                      </h2>
                      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                        {pendingDevices.map((d) => (
                          <Card
                            key={d.id}
                            className="flex min-w-0 flex-col justify-between gap-4 border-amber-500/30 p-4 dark:border-amber-500/25"
                          >
                            <div className="flex items-start justify-between gap-2">
                              <div className="min-w-0">
                                <p className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                                  {d.name}
                                </p>
                                <p className="truncate text-xs text-slate-500 dark:text-slate-400">
                                  Owner: {d.ownerName || d.userDisplayName || d.ownerEmail || d.userEmail || 'Unknown'} ·{' '}
                                  <span className="capitalize">{d.platform}</span>
                                </p>
                                {d.virtualIp && (
                                  <p className="mt-1 font-mono text-[11px] text-cyan-600 dark:text-cyan-400">
                                    {d.virtualIp}
                                  </p>
                                )}
                              </div>
                              <StatusPill status="pending" />
                            </div>
                            <div className="flex gap-2">
                              <button
                                type="button"
                                disabled={busyId === `d:${d.id}:approve`}
                                onClick={() => runDeviceAction(d.id, 'approve')}
                                className="inline-flex min-h-[40px] flex-1 items-center justify-center gap-1.5 rounded-xl bg-emerald-600 px-3 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-60"
                              >
                                <Check className="h-3.5 w-3.5" />
                                Approve
                              </button>
                              <button
                                type="button"
                                disabled={busyId === `d:${d.id}:deny`}
                                onClick={() => runDeviceAction(d.id, 'deny')}
                                className="inline-flex min-h-[40px] flex-1 items-center justify-center gap-1.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs font-semibold text-rose-700 transition hover:bg-rose-500/20 disabled:opacity-60 dark:text-rose-300"
                              >
                                <X className="h-3.5 w-3.5" />
                                Deny
                              </button>
                            </div>
                          </Card>
                        ))}
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
          )}

          {/* USERS */}
          {tab === 'users' && (
            <Card className="min-w-0 overflow-hidden">
              <div className="flex flex-col gap-3 border-b border-slate-200/80 p-4 sm:flex-row sm:items-center sm:justify-between dark:border-white/[0.07]">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                  Users ({filteredUsers.length})
                </h2>
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative flex-1 sm:w-64 sm:flex-none">
                    <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400" />
                    <input
                      type="text"
                      value={userSearch}
                      onChange={(e) => setUserSearch(e.target.value)}
                      placeholder="Search users..."
                      className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 pr-3 pl-9 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:outline-none sm:text-xs dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white"
                    />
                  </div>
                  {users.length >= 2 && (
                    <button
                      type="button"
                      onClick={() => openMergeModal()}
                      className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl bg-sky-500/10 px-3 py-2 text-xs font-semibold text-sky-700 ring-1 ring-inset ring-sky-500/25 transition hover:bg-sky-500/20 dark:bg-cyan-400/10 dark:text-cyan-300 dark:ring-cyan-400/25"
                    >
                      <GitMerge className="h-3.5 w-3.5" />
                      Link / Merge
                    </button>
                  )}
                </div>
              </div>

              {/* Mobile / Tablet cards */}
              <div className="divide-y divide-slate-200/70 lg:hidden dark:divide-white/[0.05]">
                {filteredUsers.map((u) => (
                  <div key={u.id} className="space-y-3 p-4">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <p className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                          {u.displayName || u.email}
                        </p>
                        <p className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {u.email}
                        </p>
                        {u.googleLinked && (
                          <p className="mt-0.5 truncate text-[11px] text-sky-600 dark:text-cyan-400">
                            Google linked{u.googleEmail && u.googleEmail !== u.email ? `: ${u.googleEmail}` : ''}
                          </p>
                        )}
                      </div>
                      <div className="flex shrink-0 flex-col items-end gap-1">
                        <StatusPill status={u.role} />
                        <StatusPill status={u.status} />
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-500 dark:text-slate-400">
                      <span>
                        MFA:{' '}
                        <strong className="font-mono text-slate-700 dark:text-slate-200">
                          {[u.totpEnabled ? 'TOTP' : null, u.passkeyCount > 0 ? `${u.passkeyCount} PK` : null]
                            .filter(Boolean)
                            .join(' · ') || 'None'}
                        </strong>
                      </span>
                      <span>Last login: {formatRelativeTime(u.lastLoginAt || u.createdAt)}</span>
                    </div>
                    {renderUserActions(u, true)}
                  </div>
                ))}
              </div>

              {/* Desktop table */}
              <div className="hidden overflow-x-auto lg:block">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200/80 bg-slate-50/70 text-[11px] uppercase tracking-wider text-slate-500 dark:border-white/[0.07] dark:bg-white/[0.02] dark:text-slate-400">
                    <tr>
                      <th className="px-4 py-3 font-medium">User</th>
                      <th className="px-4 py-3 font-medium">Role</th>
                      <th className="px-4 py-3 font-medium">Status</th>
                      <th className="px-4 py-3 font-medium">MFA</th>
                      <th className="px-4 py-3 font-medium">Last Login</th>
                      <th className="px-4 py-3 text-right font-medium">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/70 dark:divide-white/[0.05]">
                    {filteredUsers.map((u) => (
                      <tr key={u.id} className="transition hover:bg-slate-50/60 dark:hover:bg-white/[0.02]">
                        <td className="px-4 py-3">
                          <p className="font-semibold text-slate-900 dark:text-white">
                            {u.displayName || u.email}
                          </p>
                          <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            {u.email}
                          </p>
                          {u.googleLinked && (
                            <span className="mt-0.5 inline-block rounded bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 dark:bg-cyan-400/10 dark:text-cyan-300">
                              Google: {u.googleEmail || 'linked'}
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3">
                          <StatusPill status={u.role} />
                        </td>
                        <td className="px-4 py-3">
                          <StatusPill status={u.status} />
                        </td>
                        <td className="px-4 py-3 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                          {[
                            u.totpEnabled ? 'TOTP' : null,
                            u.passkeyCount > 0 ? `${u.passkeyCount} PK` : null,
                          ]
                            .filter(Boolean)
                            .join(' · ') || 'None'}
                        </td>
                        <td className="px-4 py-3 text-slate-500 dark:text-slate-400">
                          {formatRelativeTime(u.lastLoginAt || u.createdAt)}
                        </td>
                        <td className="px-4 py-3">{renderUserActions(u)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}

          {/* DEVICES */}
          {tab === 'devices' && (
            <div className="space-y-4">
              <div className="flex items-start gap-3 rounded-2xl border border-sky-500/20 bg-sky-500/[0.06] px-4 py-3 text-xs text-sky-900 dark:border-cyan-400/20 dark:bg-cyan-500/[0.06] dark:text-cyan-100">
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-500 dark:text-cyan-400" />
                <p className="leading-relaxed">
                  Each device is assigned a permanent internal <strong>Virtual IP</strong> used as its Pi-hole client ID via
                  EDNS0 ECS. It stays fixed even when your phone switches between Wi-Fi, 5G, or public networks.{' '}
                  <HelpTip title="Virtual IP & EDNS0 ECS" example={activeSubnet} helpSection="pihole-setup" onOpenGuide={onOpenGuide}>
                    SecureDNS injects each device&apos;s Virtual IP (from <code>{activeSubnet}</code>) via EDNS0 Client Subnet so Pi-hole
                    attributes every query to the individual device. Admins can also enable <strong>Local DNS</strong> per device
                    to let trusted phones/laptops resolve internal LAN entries while keeping other devices shielded.
                  </HelpTip>
                </p>
              </div>

              <Card className="min-w-0 overflow-hidden">
                <div className="flex flex-col gap-3 border-b border-slate-200/80 p-4 sm:flex-row sm:items-center sm:justify-between dark:border-white/[0.07]">
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                    All Devices ({filteredDevices.length})
                  </h2>
                  <div className="relative w-full sm:w-72">
                    <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400" />
                    <input
                      type="text"
                      value={deviceSearch}
                      onChange={(e) => setDeviceSearch(e.target.value)}
                      placeholder="Search name, IP, owner..."
                      className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 pr-3 pl-9 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:outline-none sm:text-xs dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white"
                    />
                  </div>
                </div>

                {/* Mobile / Tablet cards */}
                <div className="divide-y divide-slate-200/70 lg:hidden dark:divide-white/[0.05]">
                  {filteredDevices.map((d) => (
                    <div key={d.id} className="space-y-3 p-4">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <p className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                            {d.name}{' '}
                            <span className="text-xs font-normal capitalize text-slate-400">
                              ({d.platform})
                            </span>
                          </p>
                          <p className="truncate text-xs text-slate-500 dark:text-slate-400">
                            {d.ownerName || d.userDisplayName || d.ownerEmail || d.userEmail || '—'}
                          </p>
                        </div>
                        <StatusPill status={d.status} />
                      </div>
                      <div className="grid grid-cols-2 gap-2 text-xs">
                        <div className="rounded-lg bg-slate-50 px-2.5 py-2 dark:bg-white/[0.025]">
                          <span className="block text-[10px] text-slate-400">Virtual IP</span>
                          {d.virtualIp ? (
                            <div className="mt-0.5 flex items-center gap-1">
                              <code className="truncate font-mono text-[11px] text-cyan-700 dark:text-cyan-300">
                                {d.virtualIp}
                              </code>
                              <CopyButton value={d.virtualIp} size="xs" />
                            </div>
                          ) : (
                            <span className="text-slate-400">—</span>
                          )}
                        </div>
                        <div className="rounded-lg bg-slate-50 px-2.5 py-2 dark:bg-white/[0.025]">
                          <span className="block text-[10px] text-slate-400">Queries · Last seen</span>
                          <span className="mt-0.5 block font-mono text-[11px] font-semibold text-slate-800 dark:text-slate-200">
                            {formatNumber(d.queryCount)} · {formatRelativeTime(d.lastSeenAt)}
                          </span>
                        </div>
                      </div>
                      {d.piholeHostname && (
                        <p className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          Pi-hole: {d.piholeHostname}
                        </p>
                      )}
                      <div className="flex items-center justify-between gap-2 rounded-lg bg-slate-50 px-2.5 py-2 text-xs dark:bg-white/[0.025]">
                        <span className="inline-flex items-center gap-1 text-slate-500 dark:text-slate-400">
                          Local DNS
                          <HelpTip title="Local DNS Mode" helpSection="security-and-stealth" onOpenGuide={onOpenGuide}>
                            <strong>Shielded</strong>: always block local/LAN records.{' '}
                            <strong>LAN Only</strong>: allow local DNS on trusted LAN CIDRs
                            {activeTrustedLanCidrs.length > 0 ? <> (<code>{activeTrustedLanCidrs.join(', ')}</code>)</> : null};
                            when remote, automatically look up public domains via external fallback
                            {activeFallbackDns ? <> (<code>{activeFallbackDns}</code>)</> : null}.{' '}
                            <strong>Always</strong>: allow local DNS everywhere (e.g. over VPN).
                          </HelpTip>
                        </span>
                        <select
                          aria-label={`Local DNS mode for ${d.name}`}
                          disabled={busyId === `d:${d.id}:local-dns`}
                          value={d.localDnsMode || (d.allowLocalDns ? 'always' : 'off')}
                          onChange={(e) => handleChangeDeviceLocalDnsMode(d, e.target.value as DeviceLocalDNSMode)}
                          className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold focus:outline-none disabled:opacity-60 ${
                            (d.localDnsMode || (d.allowLocalDns ? 'always' : 'off')) === 'lan'
                              ? 'border-cyan-500/40 bg-cyan-500/15 text-cyan-700 dark:border-cyan-400/40 dark:bg-[#092234] dark:text-cyan-300'
                              : (d.localDnsMode || (d.allowLocalDns ? 'always' : 'off')) === 'always'
                                ? 'border-amber-500/40 bg-amber-500/15 text-amber-700 dark:border-amber-400/40 dark:bg-[#231b0b] dark:text-amber-300'
                                : 'border-slate-300 bg-white text-slate-600 dark:border-white/15 dark:bg-[#060d18] dark:text-slate-300'
                          }`}
                        >
                          <option value="off" className="bg-white text-slate-900 dark:bg-[#0a1526] dark:text-slate-100">Shielded</option>
                          <option value="lan" className="bg-white text-slate-900 dark:bg-[#0a1526] dark:text-slate-100">LAN Only</option>
                          <option value="always" className="bg-white text-slate-900 dark:bg-[#0a1526] dark:text-slate-100">Always</option>
                        </select>
                      </div>
                      {renderDeviceActions(d, true)}
                    </div>
                  ))}
                </div>

                {/* Desktop table */}
                <div className="hidden overflow-x-auto lg:block">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-200/80 bg-slate-50/70 text-[11px] uppercase tracking-wider text-slate-500 dark:border-white/[0.07] dark:bg-white/[0.02] dark:text-slate-400">
                      <tr>
                        <th className="px-4 py-3 font-medium">Device &amp; Owner</th>
                        <th className="px-4 py-3 font-medium">Virtual IP</th>
                        <th className="px-4 py-3 font-medium">Pi-hole Hostname</th>
                        <th className="px-4 py-3 font-medium">Status</th>
                        <th className="px-4 py-3 font-medium">
                          <span className="inline-flex items-center gap-1">
                            Local DNS
                            <HelpTip title="Local DNS Mode" helpSection="security-and-stealth" onOpenGuide={onOpenGuide}>
                              Admin-only control: <strong>Shielded</strong> blocks local names everywhere;{' '}
                              <strong>LAN Only</strong> allows local DNS on trusted LAN CIDRs
                              {activeTrustedLanCidrs.length > 0 ? <> (<code>{activeTrustedLanCidrs.join(', ')}</code>)</> : null}{' '}
                              and falls back externally when remote; <strong>Always</strong> allows local DNS everywhere.
                            </HelpTip>
                          </span>
                        </th>
                        <th className="px-4 py-3 font-medium">Queries</th>
                        <th className="px-4 py-3 font-medium">Last Seen</th>
                        <th className="px-4 py-3 text-right font-medium">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200/70 dark:divide-white/[0.05]">
                      {filteredDevices.map((d) => (
                        <tr key={d.id} className="transition hover:bg-slate-50/60 dark:hover:bg-white/[0.02]">
                          <td className="px-4 py-3">
                            <p className="font-semibold text-slate-900 dark:text-white">
                              {d.name}{' '}
                              <span className="font-normal capitalize text-slate-400">
                                ({d.platform})
                              </span>
                            </p>
                            <p className="text-[11px] text-slate-500 dark:text-slate-400">
                              {d.ownerName || d.userDisplayName || d.ownerEmail || d.userEmail || '—'}
                            </p>
                          </td>
                          <td className="px-4 py-3">
                            {d.virtualIp ? (
                              <div className="inline-flex items-center gap-1.5">
                                <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-cyan-700 dark:bg-white/[0.05] dark:text-cyan-300">
                                  {d.virtualIp}
                                </code>
                                <CopyButton value={d.virtualIp} size="xs" />
                              </div>
                            ) : (
                              <span className="text-slate-400">—</span>
                            )}
                          </td>
                          <td className="px-4 py-3 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                            {d.piholeHostname || '—'}
                          </td>
                          <td className="px-4 py-3">
                            <StatusPill status={d.status} />
                          </td>
                          <td className="px-4 py-3">
                            <select
                              aria-label={`Local DNS mode for ${d.name}`}
                              disabled={busyId === `d:${d.id}:local-dns`}
                              value={d.localDnsMode || (d.allowLocalDns ? 'always' : 'off')}
                              onChange={(e) => handleChangeDeviceLocalDnsMode(d, e.target.value as DeviceLocalDNSMode)}
                              className={`rounded-lg border px-2 py-1 text-[11px] font-semibold focus:outline-none disabled:opacity-60 ${
                                (d.localDnsMode || (d.allowLocalDns ? 'always' : 'off')) === 'lan'
                                  ? 'border-cyan-500/40 bg-cyan-500/15 text-cyan-700 dark:border-cyan-400/40 dark:bg-[#092234] dark:text-cyan-300'
                                  : (d.localDnsMode || (d.allowLocalDns ? 'always' : 'off')) === 'always'
                                    ? 'border-amber-500/40 bg-amber-500/15 text-amber-700 dark:border-amber-400/40 dark:bg-[#231b0b] dark:text-amber-300'
                                    : 'border-slate-300 bg-white text-slate-600 dark:border-white/15 dark:bg-[#060d18] dark:text-slate-300'
                              }`}
                            >
                              <option value="off" className="bg-white text-slate-900 dark:bg-[#0a1526] dark:text-slate-100">Shielded</option>
                              <option value="lan" className="bg-white text-slate-900 dark:bg-[#0a1526] dark:text-slate-100">LAN Only</option>
                              <option value="always" className="bg-white text-slate-900 dark:bg-[#0a1526] dark:text-slate-100">Always</option>
                            </select>
                          </td>
                          <td className="px-4 py-3 font-mono font-medium text-slate-800 dark:text-slate-200">
                            {formatNumber(d.queryCount)}
                          </td>
                          <td className="px-4 py-3 text-slate-500 dark:text-slate-400">
                            {formatRelativeTime(d.lastSeenAt)}
                          </td>
                          <td className="px-4 py-3">{renderDeviceActions(d)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Card>
            </div>
          )}

          {/* STEALTH & PROBES */}
          {tab === 'stealth' && (
            <div className="space-y-5">
              <div className="flex items-start gap-3 rounded-2xl border border-sky-500/20 bg-sky-500/[0.06] px-4 py-3.5 text-xs text-sky-900 dark:border-cyan-400/20 dark:bg-cyan-500/[0.06] dark:text-cyan-100">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-sky-500 dark:text-cyan-400" />
                <div className="leading-relaxed">
                  <strong>Stealth Drop &amp; Auto-Ban Protection:</strong> Unauthorized DoT connections
                  (missing, invalid, or inactive SNI) are closed silently with <strong>0 bytes sent</strong>.
                  If an IP triggers <strong>10 invalid DoT probes within 1 minute</strong>, it is
                  automatically banned for <strong>15 minutes</strong>. Blocked attempts are persisted in
                  SQLite for <strong>{probeRetentionDays} {probeRetentionDays === 1 ? 'day' : 'days'}</strong> across
                  reboots (
                  <button
                    type="button"
                    onClick={() => openSettingsSection('general')}
                    className="font-semibold underline decoration-dotted underline-offset-2 hover:text-sky-700 dark:hover:text-cyan-300"
                  >
                    change in Settings
                  </button>
                  ).{' '}
                  <HelpTip title="About No SNI / Non-TLS Probes" helpSection="security-and-stealth" onOpenGuide={onOpenGuide}>
                    Internet-wide scanners constantly probe port <code>{activeDotPort}</code> without a hostname (SNI). SecureDNS
                    drops them before TLS with <strong>0 bytes sent</strong>. Phones on home Wi-Fi may also
                    send harmless opportunistic checks when reconnecting.
                  </HelpTip>
                </div>
              </div>

              {/* Active IP Bans */}
              <Card className="min-w-0 overflow-hidden">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/80 p-4 dark:border-white/[0.07]">
                  <div className="flex items-center gap-2">
                    <Ban className="h-4 w-4 text-rose-500" />
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                      Active IP Bans ({bannedIPs.length})
                    </h2>
                  </div>
                  <button
                    type="button"
                    onClick={() => loadProbes(probesOffset)}
                    disabled={probesLoading}
                    className="inline-flex min-h-[34px] items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${probesLoading ? 'animate-spin' : ''}`} />
                    Refresh
                  </button>
                </div>

                {bannedIPs.length === 0 ? (
                  <div className="p-6 text-center text-xs text-slate-500 dark:text-slate-400">
                    No IP addresses are currently banned.
                  </div>
                ) : (
                  <>
                    {/* Mobile cards */}
                    <div className="divide-y divide-slate-200/70 lg:hidden dark:divide-white/[0.05]">
                      {bannedIPs.map((ban) => (
                        <div key={ban.ip} className="flex items-center justify-between gap-3 p-4">
                          <div className="min-w-0 space-y-1.5">
                            <div className="flex flex-wrap items-center gap-2">
                              <ProbeIPDisplay ip={ban.ip} isLocal={ban.isLocal} danger onWhois={openWhois} />
                              <StatusPill status="denied" label={`${ban.strikes} strikes`} />
                            </div>
                            <div className="flex flex-wrap items-center gap-2">
                              <OriginBadge
                                isLocal={ban.isLocal}
                                countryCode={ban.countryCode}
                                countryName={ban.countryName}
                              />
                              <span
                                title={formatRelativeTime(ban.bannedAt)}
                                className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400"
                              >
                                · Banned {formatDateTime(ban.bannedAt)} · {formatExpiryCountdown(ban.expiresAt)}
                              </span>
                            </div>
                          </div>
                          <button
                            type="button"
                            disabled={busyId === `ban:${ban.ip}`}
                            onClick={() => handleUnbanIP(ban.ip)}
                            className="inline-flex min-h-[36px] shrink-0 items-center gap-1.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-700 hover:bg-emerald-500/20 disabled:opacity-60 dark:text-emerald-300"
                          >
                            {busyId === `ban:${ban.ip}` ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <Check className="h-3.5 w-3.5" />
                            )}
                            Unban
                          </button>
                        </div>
                      ))}
                    </div>

                    {/* Desktop table */}
                    <div className="hidden overflow-x-auto lg:block">
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-slate-200/80 bg-slate-50/70 text-[11px] uppercase tracking-wider text-slate-500 dark:border-white/[0.07] dark:bg-white/[0.02] dark:text-slate-400">
                          <tr>
                            <th className="px-4 py-3 font-medium">IP Address</th>
                            <th className="px-4 py-3 font-medium">Origin</th>
                            <th className="px-4 py-3 font-medium">Strikes</th>
                            <th className="px-4 py-3 font-medium">Banned</th>
                            <th className="px-4 py-3 font-medium">Expires</th>
                            <th className="px-4 py-3 text-right font-medium">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200/70 dark:divide-white/[0.05]">
                          {bannedIPs.map((ban) => (
                            <tr key={ban.ip} className="hover:bg-slate-50/60 dark:hover:bg-white/[0.02]">
                              <td className="whitespace-nowrap px-4 py-3">
                                <ProbeIPDisplay ip={ban.ip} isLocal={ban.isLocal} danger onWhois={openWhois} />
                              </td>
                              <td className="whitespace-nowrap px-4 py-3">
                                <OriginBadge
                                  isLocal={ban.isLocal}
                                  countryCode={ban.countryCode}
                                  countryName={ban.countryName}
                                />
                              </td>
                              <td className="px-4 py-3">
                                <StatusPill status="denied" label={`${ban.strikes} strikes`} />
                              </td>
                              <td
                                title={formatRelativeTime(ban.bannedAt)}
                                className="whitespace-nowrap px-4 py-3 font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400"
                              >
                                {formatDateTime(ban.bannedAt)}
                              </td>
                              <td className="px-4 py-3 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                                {formatExpiryCountdown(ban.expiresAt)}
                              </td>
                              <td className="px-4 py-3 text-right">
                                <button
                                  type="button"
                                  disabled={busyId === `ban:${ban.ip}`}
                                  onClick={() => handleUnbanIP(ban.ip)}
                                  className="inline-flex items-center gap-1 rounded-lg bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-700 hover:bg-emerald-500/20 disabled:opacity-60 dark:text-emerald-300"
                                >
                                  Unban
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </>
                )}
              </Card>

              {/* Recent Blocked Probes */}
              <Card className="min-w-0 overflow-hidden">
                <div className="flex flex-col gap-3 border-b border-slate-200/80 p-4 sm:flex-row sm:items-center sm:justify-between dark:border-white/[0.07]">
                  <div className="flex flex-wrap items-center gap-2">
                    <EyeOff className="h-4 w-4 text-amber-500" />
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                      Blocked Probes ({probeSearch.trim() ? `${filteredProbes.length} matched` : formatNumber(probesTotal)})
                    </h2>
                    {hideLanProbes && hiddenLanCount > 0 && (
                      <span className="inline-flex items-center gap-1 rounded-md bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-700 ring-1 ring-inset ring-emerald-500/20 dark:bg-emerald-500/15 dark:text-emerald-300">
                        {formatNumber(hiddenLanCount)} LAN hidden
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <div
                      role="group"
                      aria-label="LAN probe entries filter"
                      className="inline-flex items-center rounded-xl border border-slate-200 bg-slate-100/80 p-0.5 dark:border-sky-400/[0.14] dark:bg-[#060d18]/70"
                    >
                      <button
                        type="button"
                        aria-pressed={hideLanProbes}
                        onClick={() => handleToggleHideLanProbes(true)}
                        className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold transition ${
                          hideLanProbes
                            ? 'bg-white text-sky-700 shadow-xs dark:bg-cyan-400/15 dark:text-cyan-300'
                            : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                        }`}
                      >
                        <Home className="h-3 w-3 shrink-0" />
                        Hide LAN
                      </button>
                      <button
                        type="button"
                        aria-pressed={!hideLanProbes}
                        onClick={() => handleToggleHideLanProbes(false)}
                        className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold transition ${
                          !hideLanProbes
                            ? 'bg-white text-sky-700 shadow-xs dark:bg-cyan-400/15 dark:text-cyan-300'
                            : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                        }`}
                      >
                        Show LAN
                      </button>
                    </div>
                    <div className="relative w-full sm:w-64">
                      <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400" />
                      <input
                        type="text"
                        value={probeSearch}
                        onChange={(e) => setProbeSearch(e.target.value)}
                        placeholder="Filter IP, country, SNI, reason..."
                        className="w-full rounded-xl border border-slate-200 bg-slate-50 py-1.5 pr-3 pl-9 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:outline-none sm:text-xs dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white"
                      />
                    </div>
                  </div>
                </div>

                {probesLoading && probes.length === 0 ? (
                  <Spinner label="Loading blocked probes..." />
                ) : filteredProbes.length === 0 ? (
                  <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
                    {probeSearch.trim() ? (
                      'No blocked probes match your search filter.'
                    ) : hideLanProbes && hiddenLanCount > 0 ? (
                      <div className="space-y-2">
                        <p>
                          No external blocked probes recorded.{' '}
                          <span className="font-semibold text-slate-700 dark:text-slate-200">
                            {formatNumber(hiddenLanCount)} LAN {hiddenLanCount === 1 ? 'entry is' : 'entries are'} hidden.
                          </span>
                        </p>
                        <button
                          type="button"
                          onClick={() => handleToggleHideLanProbes(false)}
                          className="inline-flex items-center gap-1 rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-1 text-xs font-semibold text-sky-700 transition hover:bg-sky-500/20 dark:border-cyan-400/25 dark:bg-cyan-400/10 dark:text-cyan-300 dark:hover:bg-cyan-400/20"
                        >
                          Show LAN entries
                        </button>
                      </div>
                    ) : (
                      'No blocked probes recorded yet.'
                    )}
                  </div>
                ) : (
                  <>
                    {/* Mobile / Tablet cards */}
                    <div className="divide-y divide-slate-200/70 lg:hidden dark:divide-white/[0.05]">
                      {filteredProbes.map((p, idx) => (
                        <div key={`${p.timestamp}-${p.ip}-${idx}`} className="space-y-1.5 p-4 text-xs">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <ProbeIPDisplay ip={p.ip} isLocal={p.isLocal} onWhois={openWhois} />
                              <OriginBadge
                                isLocal={p.isLocal}
                                countryCode={p.countryCode}
                                countryName={p.countryName}
                              />
                              <StatusPill status="info" label={p.protocol || 'DoT'} />
                            </div>
                            <span
                              title={formatRelativeTime(p.timestamp)}
                              className="font-mono text-[11px] tabular-nums text-slate-400"
                            >
                              {formatDateTime(p.timestamp)}
                            </span>
                          </div>
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <code className="min-w-0 truncate font-mono text-[11px] text-slate-600 dark:text-cyan-300">
                              {p.sni || '(no SNI)'}
                            </code>
                            <StatusPill
                              status={p.reason === 'banned_ip' ? 'denied' : 'warning'}
                              label={PROBE_REASON_LABELS[p.reason] || p.reason}
                            />
                          </div>
                        </div>
                      ))}
                    </div>

                    {/* Desktop table */}
                    <div className="hidden overflow-x-auto lg:block">
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-slate-200/80 bg-slate-50/70 text-[11px] uppercase tracking-wider text-slate-500 dark:border-white/[0.07] dark:bg-white/[0.02] dark:text-slate-400">
                          <tr>
                            <th className="px-4 py-3 font-medium">Date &amp; Time</th>
                            <th className="px-4 py-3 font-medium">Source IP</th>
                            <th className="px-4 py-3 font-medium">Origin</th>
                            <th className="px-4 py-3 font-medium">Protocol</th>
                            <th className="px-4 py-3 font-medium">Attempted SNI / Host</th>
                            <th className="px-4 py-3 font-medium">Reason</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200/70 dark:divide-white/[0.05]">
                          {filteredProbes.map((p, idx) => (
                            <tr key={`${p.timestamp}-${p.ip}-${idx}`} className="hover:bg-slate-50/60 dark:hover:bg-white/[0.02]">
                              <td
                                title={formatRelativeTime(p.timestamp)}
                                className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400"
                              >
                                {formatDateTime(p.timestamp)}
                              </td>
                              <td className="whitespace-nowrap px-4 py-2.5">
                                <ProbeIPDisplay ip={p.ip} isLocal={p.isLocal} onWhois={openWhois} />
                              </td>
                              <td className="whitespace-nowrap px-4 py-2.5">
                                <OriginBadge
                                  isLocal={p.isLocal}
                                  countryCode={p.countryCode}
                                  countryName={p.countryName}
                                />
                              </td>
                              <td className="px-4 py-2.5">
                                <StatusPill status="info" label={p.protocol || 'DoT'} />
                              </td>
                              <td className="max-w-xs truncate px-4 py-2.5 font-mono text-[11px] text-slate-600 dark:text-cyan-300">
                                {p.sni || '(none)'}
                              </td>
                              <td className="px-4 py-2.5">
                                <StatusPill
                                  status={p.reason === 'banned_ip' ? 'denied' : 'warning'}
                                  label={PROBE_REASON_LABELS[p.reason] || p.reason}
                                />
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>

                    {/* Pagination */}
                    {probesTotal > PROBES_PAGE_SIZE && (
                      <div className="flex items-center justify-between border-t border-slate-200/80 px-4 py-3 text-xs text-slate-500 dark:border-white/[0.07] dark:text-slate-400">
                        <span>
                          Showing {probes.length === 0 ? 0 : probesOffset + 1}–
                          {probesOffset + probes.length} of {formatNumber(probesTotal)}
                        </span>
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            disabled={probesOffset === 0 || probesLoading}
                            onClick={() => loadProbes(Math.max(0, probesOffset - PROBES_PAGE_SIZE))}
                            className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
                          >
                            <ChevronLeft className="h-3.5 w-3.5" />
                            Prev
                          </button>
                          <button
                            type="button"
                            disabled={
                              probesLoading ||
                              probes.length < PROBES_PAGE_SIZE ||
                              probesOffset + PROBES_PAGE_SIZE >= probesTotal
                            }
                            onClick={() => loadProbes(probesOffset + PROBES_PAGE_SIZE)}
                            className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
                          >
                            Next
                            <ChevronRight className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>
                    )}
                  </>
                )}
              </Card>
            </div>
          )}

          {/* LOCAL DNS SHIELD */}
          {tab === 'filters' && (
            <div className="space-y-5">
              <div className="flex items-start gap-3 rounded-2xl border border-sky-500/20 bg-sky-500/[0.06] px-4 py-3 text-xs text-sky-900 dark:border-cyan-400/20 dark:bg-cyan-500/[0.06] dark:text-cyan-100">
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-500 dark:text-cyan-400" />
                <p className="leading-relaxed">
                  Local DNS Shield automatically blocks <code className="font-mono">.local</code>,{' '}
                  <code className="font-mono">.lan</code>
                  {activeLocalSuffixes.length > 0 && (
                    <>
                      ,{' '}
                      {activeLocalSuffixes.map((suf, idx) => (
                        <span key={suf}>
                          <code className="font-mono">{suf}</code>
                          {idx < activeLocalSuffixes.length - 1 ? ', ' : ''}
                        </span>
                      ))}
                    </>
                  )}
                  , single-label hostnames, and private LAN
                  IP responses (RFC1918/ULA/link-local/CGNAT) while preserving{' '}
                  <code className="font-mono">0.0.0.0</code> / <code className="font-mono">::</code>{' '}
                  NULL responses so Pi-hole ad-blocking continues to work normally.{' '}
                  <HelpTip title="Local DNS Shield & Split-Horizon" helpSection="security-and-stealth" onOpenGuide={onOpenGuide}>
                    Use <code>block_suffix</code> or <code>block_cidr</code> to prevent leaking internal LAN records.
                    Use <code>split_horizon_domain</code> with a Fallback DNS server in Settings
                    {activeFallbackDns ? <> (currently <code>{activeFallbackDns}</code>)</> : null} to return the
                    public IP of a domain that resolves privately inside your home network.
                  </HelpTip>
                </p>
              </div>

              <Card className="p-4 sm:p-5">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                  Add Filter Rule
                </h2>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Block private hostnames/suffixes, block CIDRs in DNS responses, or allow split-horizon public fallback.
                </p>
                <form
                  onSubmit={handleAddFilter}
                  className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-12"
                >
                  <select
                    value={newRuleType}
                    onChange={(e) => setNewRuleType(e.target.value as FilterRuleType)}
                    className="rounded-xl border border-slate-200 bg-white px-3 py-2 text-base text-slate-900 focus:border-sky-500 focus:outline-none sm:text-sm md:col-span-3 dark:border-sky-400/[0.14] dark:bg-[#060d18] dark:text-white"
                  >
                    <option value="block_suffix">block_suffix</option>
                    <option value="block_cidr">block_cidr</option>
                    <option value="split_horizon_domain">split_horizon_domain</option>
                  </select>
                  <input
                    type="text"
                    required
                    value={newRuleValue}
                    onChange={(e) => setNewRuleValue(e.target.value)}
                    placeholder={
                      newRuleType === 'block_cidr'
                        ? 'e.g. 10.10.0.0/16'
                        : newRuleType === 'split_horizon_domain'
                          ? `e.g. cloud.${rootDomainHint}`
                          : 'e.g. .homelab'
                    }
                    className="rounded-xl border border-slate-200 bg-white px-3.5 py-2 font-mono text-base text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-sky-500 focus:outline-none sm:text-sm md:col-span-4 dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white"
                  />
                  <input
                    type="text"
                    value={newRuleComment}
                    onChange={(e) => setNewRuleComment(e.target.value)}
                    placeholder="Comment (optional)"
                    className="rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:outline-none sm:text-sm md:col-span-3 dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white"
                  />
                  <button
                    type="submit"
                    disabled={addingRule || !newRuleValue.trim()}
                    className="inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-sm font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60 md:col-span-2"
                  >
                    {addingRule ? (
                      <Loader2 className="h-4 w-4 animate-spin" />
                    ) : (
                      <Plus className="h-4 w-4" />
                    )}
                    Add Rule
                  </button>
                </form>
              </Card>

              <Card className="min-w-0 overflow-hidden">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/80 p-4 dark:border-white/[0.07]">
                  <div className="flex items-center gap-2">
                    <Filter className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                      Active Rules ({filteredRules.length})
                    </h2>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {(['all', 'block_suffix', 'block_cidr', 'split_horizon_domain'] as const).map(
                      (rt) => (
                        <button
                          key={rt}
                          type="button"
                          onClick={() => setFilterTypeFilter(rt)}
                          className={`rounded-lg px-2.5 py-1 font-mono text-[11px] font-medium transition ${
                            filterTypeFilter === rt
                              ? 'bg-sky-500/15 text-sky-700 dark:bg-cyan-400/15 dark:text-cyan-300'
                              : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-white/[0.05] dark:text-slate-400 dark:hover:bg-white/[0.1]'
                          }`}
                        >
                          {rt}
                        </button>
                      ),
                    )}
                  </div>
                </div>
                {filteredRules.length === 0 ? (
                  <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
                    No custom filter rules match this view. Default RFC1918, `.local`, `.lan`, and private reverse-DNS protections remain active.
                  </div>
                ) : (
                  <div className="divide-y divide-slate-200/70 dark:divide-white/[0.05]">
                    {filteredRules.map((rule) => (
                      <div
                        key={rule.id}
                        className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                      >
                        <div className="flex min-w-0 flex-wrap items-center gap-2.5">
                          <StatusPill
                            status={
                              rule.ruleType === 'split_horizon_domain'
                                ? 'info'
                                : rule.ruleType === 'block_cidr'
                                  ? 'warning'
                                  : 'active'
                            }
                            label={rule.ruleType}
                          />
                          <code className="break-all font-mono text-sm font-medium text-slate-900 dark:text-white">
                            {rule.value}
                          </code>
                          {rule.comment && (
                            <span className="text-xs text-slate-500 dark:text-slate-400">
                              — {rule.comment}
                            </span>
                          )}
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            setConfirmState({
                              title: 'Delete Filter Rule?',
                              message: `Remove "${rule.value}" (${rule.ruleType}) from Local DNS Shield?`,
                              confirmLabel: 'Delete Rule',
                              danger: true,
                              action: async () => {
                                await api.deleteAdminFilter(rule.id)
                                toast.success('Filter rule removed.')
                                await Promise.all([loadCore(true), loadAudit(auditOffset)])
                              },
                            })
                          }
                          className="inline-flex min-h-[34px] items-center gap-1 self-start rounded-lg px-2.5 py-1.5 text-xs font-medium text-rose-600 transition hover:bg-rose-500/10 sm:self-auto dark:text-rose-400"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          Remove
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </Card>
            </div>
          )}

          {/* AUDIT LOG */}
          {tab === 'audit' && (
            <Card className="min-w-0 overflow-hidden">
              <div className="flex flex-col gap-3 border-b border-slate-200/80 p-4 sm:flex-row sm:items-center sm:justify-between dark:border-white/[0.07]">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                  Security Audit Log
                </h2>
                <div className="flex items-center gap-2">
                  <div className="relative flex-1 sm:w-64 sm:flex-none">
                    <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400" />
                    <input
                      type="text"
                      value={auditSearch}
                      onChange={(e) => setAuditSearch(e.target.value)}
                      placeholder="Filter events..."
                      className="w-full rounded-xl border border-slate-200 bg-slate-50 py-1.5 pr-3 pl-9 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:outline-none sm:text-xs dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={() => loadAudit(auditOffset)}
                    className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300"
                    title="Reload audit log"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${auditLoading ? 'animate-spin' : ''}`} />
                  </button>
                </div>
              </div>

              {auditLoading ? (
                <Spinner label="Loading audit events..." />
              ) : filteredAudit.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
                  No audit log entries found.
                </div>
              ) : (
                <>
                  {/* Mobile / Tablet cards */}
                  <div className="divide-y divide-slate-200/70 lg:hidden dark:divide-white/[0.05]">
                    {filteredAudit.map((entry, idx) => {
                      const ts = entry.createdAt || entry.timestamp
                      const actor = entry.actorEmail || entry.actor || entry.actorId || 'system'
                      const action = entry.action || entry.event || 'event'
                      const target =
                        entry.target ||
                        [entry.targetType, entry.targetId].filter(Boolean).join(':') ||
                        ''
                      const detailsVal = entry.details ?? entry.metadata
                      const detailsStr =
                        typeof detailsVal === 'string'
                          ? detailsVal
                          : detailsVal
                            ? JSON.stringify(detailsVal)
                            : ''
                      const ip = entry.ipAddress || entry.ip || entry.clientIp
                      return (
                        <div key={String(entry.id ?? idx)} className="space-y-1 p-4 text-xs">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono text-[11px] font-semibold text-sky-700 dark:text-cyan-300">
                              {action}
                            </span>
                            <span className="font-mono text-[10px] text-slate-400">
                              {ts ? formatRelativeTime(ts) : '—'}
                            </span>
                          </div>
                          <p className="text-slate-700 dark:text-slate-200">
                            {actor}
                            {ip && <span className="ml-1.5 font-mono text-[10px] text-slate-400">({ip})</span>}
                          </p>
                          {(target || detailsStr) && (
                            <p className="break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">
                              {[target, detailsStr].filter(Boolean).join(' · ')}
                            </p>
                          )}
                        </div>
                      )
                    })}
                  </div>

                  {/* Desktop table */}
                  <div className="hidden overflow-x-auto lg:block">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-200/80 bg-slate-50/70 text-[11px] uppercase tracking-wider text-slate-500 dark:border-white/[0.07] dark:bg-white/[0.02] dark:text-slate-400">
                        <tr>
                          <th className="px-4 py-3 font-medium">Time</th>
                          <th className="px-4 py-3 font-medium">Event</th>
                          <th className="px-4 py-3 font-medium">Actor</th>
                          <th className="px-4 py-3 font-medium">Target</th>
                          <th className="px-4 py-3 font-medium">Details</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200/70 dark:divide-white/[0.05]">
                        {filteredAudit.map((entry, idx) => {
                          const ts = entry.createdAt || entry.timestamp
                          const actor = entry.actorEmail || entry.actor || entry.actorId || 'system'
                          const action = entry.action || entry.event || 'event'
                          const target =
                            entry.target ||
                            [entry.targetType, entry.targetId].filter(Boolean).join(':') ||
                            '—'
                          const detailsVal = entry.details ?? entry.metadata
                          const detailsStr =
                            typeof detailsVal === 'string'
                              ? detailsVal
                              : detailsVal
                                ? JSON.stringify(detailsVal)
                                : ''
                          return (
                            <tr key={String(entry.id ?? idx)} className="hover:bg-slate-50/60 dark:hover:bg-white/[0.02]">
                              <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                {ts ? formatRelativeTime(ts) : '—'}
                              </td>
                              <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] font-medium text-sky-700 dark:text-cyan-300">
                                {action}
                              </td>
                              <td className="px-4 py-2.5 text-slate-700 dark:text-slate-200">
                                {actor}
                                {(entry.ipAddress || entry.ip || entry.clientIp) && (
                                  <span className="ml-1.5 font-mono text-[10px] text-slate-400">
                                    ({entry.ipAddress || entry.ip || entry.clientIp})
                                  </span>
                                )}
                              </td>
                              <td className="px-4 py-2.5 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                                {target}
                              </td>
                              <td className="max-w-xs truncate px-4 py-2.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                {detailsStr || '—'}
                              </td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  </div>
                </>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/80 px-4 py-3 text-xs text-slate-500 dark:border-white/[0.07] dark:text-slate-400">
                <span>
                  Showing {auditLogs.length === 0 ? 0 : auditOffset + 1}–
                  {auditOffset + auditLogs.length}
                  {typeof auditTotal === 'number' ? ` of ${auditTotal}` : ''}
                </span>
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    disabled={auditOffset === 0 || auditLoading}
                    onClick={() => loadAudit(Math.max(0, auditOffset - AUDIT_PAGE_SIZE))}
                    className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
                  >
                    <ChevronLeft className="h-3.5 w-3.5" />
                    Prev
                  </button>
                  <button
                    type="button"
                    disabled={
                      auditLoading ||
                      auditLogs.length < AUDIT_PAGE_SIZE ||
                      (typeof auditTotal === 'number' && auditOffset + AUDIT_PAGE_SIZE >= auditTotal)
                    }
                    onClick={() => loadAudit(auditOffset + AUDIT_PAGE_SIZE)}
                    className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
                  >
                    Next
                    <ChevronRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            </Card>
          )}

          {/* SETTINGS */}
          {tab === 'settings' && (
            <AdminSettingsTab
              initialSection={settingsSection}
              onSettingsSaved={async () => {
                await Promise.all([onSettingsSaved?.(), loadCore(true)])
              }}
              onOpenGuide={(sec) => onOpenGuide?.(sec)}
              onJumpToFilters={() => setTab('filters')}
              onLaunchWizard={onLaunchWizard}
            />
          )}
        </>
      )}

      {/* Link / Merge Accounts Modal */}
      <Modal
        open={mergeOpen}
        onClose={() => setMergeOpen(false)}
        title="Link / Merge User Accounts"
        subtitle="Combine two accounts into one — keeping devices, passkeys, Google Sign-In, password, and Admin privileges."
        maxWidth="max-w-lg"
      >
        <form onSubmit={handleMergeUsers} className="space-y-4">
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs leading-relaxed text-amber-800 dark:text-amber-200">
            The <strong>source</strong> account will be removed after transferring all of its
            devices, passkeys, and credentials into the <strong>target</strong> account.
            If either account is an Admin or Approved, the merged account keeps those privileges.
          </div>

          <div>
            <label htmlFor="merge-source" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Source account (merged &amp; removed)
            </label>
            <select
              id="merge-source"
              required
              value={mergeSourceId}
              onChange={(e) => setMergeSourceId(e.target.value)}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2.5 text-base text-slate-900 focus:border-sky-500 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18] dark:text-white"
            >
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.displayName || u.email} ({u.email}) — {u.role}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="merge-target" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Target account (kept)
            </label>
            <select
              id="merge-target"
              required
              value={mergeTargetId}
              onChange={(e) => setMergeTargetId(e.target.value)}
              className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2.5 text-base text-slate-900 focus:border-sky-500 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18] dark:text-white"
            >
              {users.map((u) => (
                <option key={u.id} value={u.id} disabled={u.id === mergeSourceId}>
                  {u.displayName || u.email} ({u.email}) — {u.role}
                </option>
              ))}
            </select>
          </div>

          {mergeSourceId && mergeTargetId && mergeSourceId === mergeTargetId && (
            <p className="text-xs text-rose-500">Source and target accounts must be different.</p>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setMergeOpen(false)}
              disabled={merging}
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200 dark:hover:bg-white/[0.08]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={merging || !mergeSourceId || !mergeTargetId || mergeSourceId === mergeTargetId}
              className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-sm font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-50"
            >
              {merging ? <Loader2 className="h-4 w-4 animate-spin" /> : <GitMerge className="h-4 w-4" />}
              Merge Accounts
            </button>
          </div>
        </form>
      </Modal>

      <Modal
        open={Boolean(whoisIP)}
        onClose={closeWhois}
        title={whoisIP ? `WHOIS · ${whoisIP}` : 'WHOIS Lookup'}
        subtitle="Server-side RDAP, BGP/ASN, and reverse DNS lookup for this external IP."
        maxWidth="max-w-2xl"
      >
        {whoisIP && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200/80 bg-slate-50/70 px-3.5 py-2.5 dark:border-white/[0.07] dark:bg-white/[0.02]">
              <div className="flex flex-wrap items-center gap-2.5">
                <code className="font-mono text-sm font-semibold text-slate-900 dark:text-white">
                  {whoisIP}
                </code>
                <CopyButton value={whoisIP} label="Copy IP" />
              </div>
              {whoisData && (
                <div className="flex items-center gap-2">
                  <OriginBadge
                    countryCode={whoisData.countryCode}
                    countryName={whoisData.countryName}
                  />
                  {whoisData.cached && (
                    <span className="rounded-md bg-slate-200/70 px-1.5 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-white/[0.06] dark:text-slate-400">
                      Cached
                    </span>
                  )}
                </div>
              )}
            </div>

            {whoisLoading ? (
              <Spinner label={`Querying RDAP & BGP for ${whoisIP}...`} />
            ) : whoisError ? (
              <div className="space-y-3 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-700 dark:text-rose-200">
                <div className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
                  <p>{whoisError}</p>
                </div>
                <button
                  type="button"
                  onClick={() => openWhois(whoisIP)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-white/80 px-3 py-1.5 text-xs font-semibold text-rose-700 hover:bg-white dark:bg-white/10 dark:text-rose-200 dark:hover:bg-white/15"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Retry Lookup
                </button>
              </div>
            ) : whoisData ? (
              <div className="max-h-[60vh] space-y-4 overflow-y-auto pr-1 text-xs">
                {whoisData.rdapError && (
                  <div className="flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-amber-800 dark:text-amber-200">
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
                    <span>RDAP details unavailable ({whoisData.rdapError}). Showing BGP/ASN &amp; DNS data.</span>
                  </div>
                )}

                {/* Key identity & network facts */}
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  {whoisData.ptr && whoisData.ptr.length > 0 && (
                    <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 sm:col-span-2 dark:border-white/[0.07] dark:bg-white/[0.02]">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        Reverse DNS (PTR)
                      </div>
                      <div className="mt-1 flex flex-wrap gap-1.5">
                        {whoisData.ptr.map((host) => (
                          <code
                            key={host}
                            className="break-all font-mono text-xs font-medium text-sky-700 dark:text-cyan-300"
                          >
                            {host}
                          </code>
                        ))}
                      </div>
                    </div>
                  )}

                  {whoisData.organization && (
                    <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-white/[0.07] dark:bg-white/[0.02]">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        Organization
                      </div>
                      <div className="mt-1 font-semibold text-slate-900 dark:text-white">
                        {whoisData.organization}
                      </div>
                    </div>
                  )}

                  {(whoisData.asn || whoisData.asName) && (
                    <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-white/[0.07] dark:bg-white/[0.02]">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        Autonomous System (ASN)
                      </div>
                      <div className="mt-1 font-mono font-semibold text-slate-900 dark:text-white">
                        {[whoisData.asn, whoisData.asName].filter(Boolean).join(' · ')}
                      </div>
                    </div>
                  )}

                  {(whoisData.networkName || whoisData.handle) && (
                    <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-white/[0.07] dark:bg-white/[0.02]">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        Network / Handle
                      </div>
                      <div className="mt-1 font-mono text-slate-900 dark:text-white">
                        {[whoisData.networkName, whoisData.handle].filter(Boolean).join(' · ')}
                      </div>
                      {whoisData.networkType && (
                        <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                          {whoisData.networkType}
                        </div>
                      )}
                    </div>
                  )}

                  {(whoisData.bgpPrefix || (whoisData.cidrs && whoisData.cidrs.length > 0)) && (
                    <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-white/[0.07] dark:bg-white/[0.02]">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        CIDR / BGP Prefix
                      </div>
                      <div className="mt-1 font-mono text-slate-900 dark:text-white">
                        {whoisData.cidrs && whoisData.cidrs.length > 0
                          ? whoisData.cidrs.join(', ')
                          : whoisData.bgpPrefix}
                      </div>
                      {whoisData.bgpPrefix &&
                        whoisData.cidrs &&
                        whoisData.cidrs.length > 0 &&
                        !whoisData.cidrs.includes(whoisData.bgpPrefix) && (
                          <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            BGP: {whoisData.bgpPrefix}
                          </div>
                        )}
                    </div>
                  )}

                  {(whoisData.startAddress || whoisData.endAddress) && (
                    <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-white/[0.07] dark:bg-white/[0.02]">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        IP Range
                      </div>
                      <div className="mt-1 font-mono text-slate-900 dark:text-white">
                        {whoisData.startAddress} – {whoisData.endAddress}
                      </div>
                    </div>
                  )}

                  {(whoisData.rir || whoisData.registeredAt || whoisData.lastChangedAt) && (
                    <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-white/[0.07] dark:bg-white/[0.02]">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        Registry &amp; Dates
                      </div>
                      <div className="mt-1 space-y-0.5 text-slate-700 dark:text-slate-200">
                        {whoisData.rir && <div>RIR: <span className="font-mono font-semibold">{whoisData.rir}</span></div>}
                        {whoisData.registeredAt && (
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">
                            Registered: {whoisData.registeredAt.slice(0, 10)}
                          </div>
                        )}
                        {whoisData.lastChangedAt && (
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">
                            Updated: {whoisData.lastChangedAt.slice(0, 10)}
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>

                {/* Abuse emails */}
                {whoisData.abuseEmails && whoisData.abuseEmails.length > 0 && (
                  <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-white/[0.07] dark:bg-white/[0.02]">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      Abuse Contact
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-2">
                      {whoisData.abuseEmails.map((email) => (
                        <div key={email} className="inline-flex items-center gap-1.5">
                          <code className="font-mono text-xs text-slate-900 dark:text-cyan-300">
                            {email}
                          </code>
                          <CopyButton value={email} label="Copy" />
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Entities */}
                {whoisData.entities && whoisData.entities.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      Registered Contacts &amp; Entities
                    </div>
                    <div className="divide-y divide-slate-200/70 rounded-xl border border-slate-200/80 dark:divide-white/[0.06] dark:border-white/[0.07]">
                      {whoisData.entities.map((ent, idx) => (
                        <div key={`${ent.handle || ent.name}-${idx}`} className="space-y-1 p-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-semibold text-slate-900 dark:text-white">
                              {ent.name || ent.handle || 'Entity'}
                            </span>
                            {ent.roles && ent.roles.length > 0 && (
                              <div className="flex flex-wrap gap-1">
                                {ent.roles.map((role) => (
                                  <span
                                    key={role}
                                    className="rounded bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-sky-700 dark:text-cyan-300"
                                  >
                                    {role}
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>
                          <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                            {ent.handle && <span className="font-mono">{ent.handle}</span>}
                            {ent.email && <span className="font-mono">{ent.email}</span>}
                            {ent.phone && <span>{ent.phone}</span>}
                          </div>
                          {ent.address && (
                            <p className="text-[11px] text-slate-500 dark:text-slate-400">{ent.address}</p>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Remarks */}
                {whoisData.remarks && whoisData.remarks.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                      Remarks
                    </div>
                    <div className="space-y-1.5 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 text-[11px] leading-relaxed text-slate-600 dark:border-white/[0.07] dark:bg-white/[0.02] dark:text-slate-300">
                      {whoisData.remarks.map((rem, idx) => (
                        <p key={idx}>{rem}</p>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ) : null}

            {/* External intel links */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/80 pt-3 dark:border-white/[0.07]">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                {whoisData?.rdapUrl && (
                  <a
                    href={whoisData.rdapUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200 dark:hover:bg-white/[0.08]"
                  >
                    RDAP JSON
                    <ExternalLink className="h-3 w-3" />
                  </a>
                )}
                <a
                  href={`https://www.abuseipdb.com/check/${encodeURIComponent(whoisIP)}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200 dark:hover:bg-white/[0.08]"
                >
                  AbuseIPDB
                  <ExternalLink className="h-3 w-3" />
                </a>
                <a
                  href={`https://bgp.he.net/ip/${encodeURIComponent(whoisIP)}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200 dark:hover:bg-white/[0.08]"
                >
                  BGP.he.net
                  <ExternalLink className="h-3 w-3" />
                </a>
                <a
                  href={`https://www.shodan.io/host/${encodeURIComponent(whoisIP)}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200 dark:hover:bg-white/[0.08]"
                >
                  Shodan
                  <ExternalLink className="h-3 w-3" />
                </a>
              </div>
              <button
                type="button"
                onClick={closeWhois}
                className="rounded-xl border border-slate-200 bg-white px-3.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200 dark:hover:bg-white/[0.08]"
              >
                Close
              </button>
            </div>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={Boolean(confirmState)}
        title={confirmState?.title ?? ''}
        message={confirmState?.message ?? ''}
        confirmLabel={confirmState?.confirmLabel ?? 'Confirm'}
        danger={confirmState?.danger}
        loading={confirmBusy}
        onConfirm={execConfirm}
        onCancel={() => setConfirmState(null)}
      />
    </div>
  )
}

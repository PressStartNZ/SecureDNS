import { useCallback, useEffect, useState, type FormEvent } from 'react'
import {
  Activity,
  AlertTriangle,
  Clock,
  Download,
  Globe,
  Laptop,
  Loader2,
  Lock,
  Monitor,
  Plus,
  RefreshCw,
  Settings2,
  ShieldCheck,
  Smartphone,
  Tablet,
  Trash2,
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
  formatNumber,
  formatRelativeTime,
} from '../components/UI'
import { useToast } from '../components/Toast'
import { HelpTip } from '../components/HelpTip'
import type { AuthStatus, Device, DevicePlatform } from '../types'

const PLATFORMS: { id: DevicePlatform; label: string; hint: string }[] = [
  { id: 'android', label: 'Android', hint: 'Private DNS (DoT)' },
  { id: 'ios', label: 'iOS / iPadOS', hint: '.mobileconfig Profile' },
  { id: 'macos', label: 'macOS', hint: '.mobileconfig Profile' },
  { id: 'windows', label: 'Windows', hint: 'DNS-over-HTTPS' },
  { id: 'other', label: 'Browser / Other', hint: 'DoT or DoH' },
]

function PlatformIcon({ platform, className = 'h-5 w-5' }: { platform: string; className?: string }) {
  switch (platform.toLowerCase()) {
    case 'ios':
      return <Tablet className={className} />
    case 'macos':
      return <Laptop className={className} />
    case 'windows':
      return <Monitor className={className} />
    case 'android':
      return <Smartphone className={className} />
    default:
      return <Globe className={className} />
  }
}

function getDeviceEndpoints(device: Device, authStatus: AuthStatus) {
  const baseDomain = authStatus.dnsBaseDomain || 'dns.example.com'
  let portalHost = window.location.host
  if (authStatus.portalUrl) {
    try {
      portalHost = new URL(authStatus.portalUrl).host
    } catch {
      // ignore invalid URL
    }
  }
  const token = device.token || ''
  const dotHostname =
    device.dotHostname ||
    device.hostname ||
    (token ? `${token}.${baseDomain}` : `<pending-token>.${baseDomain}`)
  const dohUrl =
    device.dohUrl ||
    (token ? `https://${portalHost}/dns-query/${token}` : `https://${portalHost}/dns-query/<pending-token>`)
  return { dotHostname, dohUrl, hasToken: Boolean(token || device.dotHostname || device.hostname || device.dohUrl) }
}

type EndpointProtocol = 'dot' | 'doh'

function getDefaultProtocol(platform: string): EndpointProtocol {
  switch ((platform || '').toLowerCase()) {
    case 'windows':
    case 'other':
    case 'browser':
      return 'doh'
    case 'android':
    case 'ios':
    case 'macos':
    default:
      return 'dot'
  }
}

type GuideTab = 'android' | 'apple' | 'windows'

function DeviceSetupModal({
  device,
  authStatus,
  onClose,
}: {
  device: Device | null
  authStatus: AuthStatus
  onClose: () => void
}) {
  const initialTab: GuideTab =
    device?.platform === 'ios' || device?.platform === 'macos'
      ? 'apple'
      : device?.platform === 'windows' || device?.platform === 'other'
        ? 'windows'
        : 'android'

  const toast = useToast()
  const [tab, setTab] = useState<GuideTab>(initialTab)
  const [appleProtocol, setAppleProtocol] = useState<'dot' | 'doh'>('dot')
  const [downloadingProfile, setDownloadingProfile] = useState(false)

  useEffect(() => {
    if (!device) return
    if (device.platform === 'ios' || device.platform === 'macos') setTab('apple')
    else if (device.platform === 'windows' || device.platform === 'other') setTab('windows')
    else setTab('android')
  }, [device])

  if (!device) return null

  const { dotHostname, dohUrl, hasToken } = getDeviceEndpoints(device, authStatus)
  const isActive = device.status === 'active'

  const handleDownloadMobileConfig = async () => {
    setDownloadingProfile(true)
    try {
      const { url } = await api.createMobileConfigTicket(device.id, appleProtocol)
      window.location.assign(url)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to prepare configuration profile download.')
    } finally {
      setDownloadingProfile(false)
    }
  }

  return (
    <Modal
      open={Boolean(device)}
      onClose={onClose}
      title={`Setup Guide — ${device.name}`}
      subtitle="Follow the steps below to route this device through your encrypted Private DNS relay."
      maxWidth="max-w-2xl"
    >
      <div className="space-y-4">
        {!isActive ? (
          <div className="flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-800 dark:text-amber-200">
            <Lock className="mt-0.5 h-5 w-5 shrink-0 text-amber-500" />
            <div>
              <p className="font-semibold">
                {device.status === 'pending'
                  ? 'Waiting for Administrator Approval'
                  : `Device is ${device.status}`}
              </p>
              <p className="mt-1 text-xs opacity-90">
                {device.status === 'pending'
                  ? 'Your Private DNS hostname, DoH URL, and setup profile stay hidden until an administrator approves this device so your phone won’t get blocked by our stealth firewall.'
                  : 'DNS access is currently disabled for this device. Contact an administrator if you need access restored.'}
              </p>
            </div>
          </div>
        ) : (
          <>
            <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs leading-relaxed text-amber-900 dark:border-amber-400/25 dark:bg-amber-500/10 dark:text-amber-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500 dark:text-amber-400" />
              <p>
                <strong>Do not share or reuse this DNS address:</strong> This Private DNS hostname, DoH URL,
                and <code>.mobileconfig</code> profile are unique to <strong>{device.name}</strong> and act like a
                password. Never share them with anyone or use them on multiple devices—register each device
                separately, otherwise your access may be disabled.
              </p>
            </div>

            {/* Platform tabs */}
        <div className="grid grid-cols-3 gap-1.5 rounded-xl border border-slate-200 bg-slate-100/80 p-1 dark:border-white/[0.07] dark:bg-white/[0.03]">
          {(
            [
              { id: 'android', label: 'Android' },
              { id: 'apple', label: 'iOS / macOS' },
              { id: 'windows', label: 'Windows / Browsers' },
            ] as { id: GuideTab; label: string }[]
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={`rounded-lg px-2 py-2 text-xs font-semibold transition sm:text-sm ${
                tab === t.id
                  ? 'bg-white text-slate-900 shadow-sm dark:bg-white/10 dark:text-white'
                  : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        {/* Android Tab */}
        {tab === 'android' && (
          <div className="space-y-4">
            <div className="rounded-xl border border-sky-500/25 bg-sky-500/[0.06] p-4 dark:border-cyan-400/20 dark:bg-cyan-500/[0.06]">
              <p className="mb-1.5 inline-flex items-center gap-1 text-xs font-medium text-sky-700 dark:text-cyan-300">
                Private DNS Provider Hostname (DNS-over-TLS)
                <HelpTip title="Private DNS (DoT)" helpSection="device-setup">
                  Android encrypts all system DNS queries over TLS on port 853 using this unique hostname.
                  Paste only the hostname (no <code>https://</code> prefix).
                </HelpTip>
              </p>
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                <code className="flex-1 break-all rounded-lg border border-sky-500/25 bg-white px-3 py-2 font-mono text-xs font-medium text-slate-900 sm:text-sm dark:border-cyan-400/25 dark:bg-[#060d18] dark:text-cyan-300">
                  {dotHostname}
                </code>
                {hasToken && <CopyButton value={dotHostname} label="Copy Hostname" size="md" />}
              </div>
            </div>

            <ol className="space-y-2.5 text-sm text-slate-700 dark:text-slate-300">
              {[
                'Open Settings on your Android device (Android 9+).',
                'Go to Network & internet → Private DNS (on Samsung: Connections → More connection settings → Private DNS).',
                'Select "Private DNS provider hostname".',
                'Paste the exact hostname shown above (no https:// prefix) and tap Save.',
                'You are connected! Queries will now appear in Pi-hole under this device.',
              ].map((step, i) => (
                <li key={step} className="flex items-start gap-3">
                  <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-slate-200/80 font-mono text-xs font-semibold text-slate-700 dark:bg-sky-500/15 dark:text-cyan-300">
                    {i + 1}
                  </span>
                  <span className="pt-0.5 leading-snug">{step}</span>
                </li>
              ))}
            </ol>
          </div>
        )}

        {/* iOS / macOS Tab */}
        {tab === 'apple' && (
          <div className="space-y-4">
            <div className="rounded-xl border border-cyan-500/20 bg-cyan-500/[0.05] p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <p className="inline-flex items-center gap-1 text-sm font-semibold text-slate-900 dark:text-white">
                    Apple Configuration Profile (.mobileconfig)
                    <HelpTip title="DoT vs DoH on Apple Devices" helpSection="device-setup">
                      <strong>DoT</strong> uses port 853 (fast, direct). Choose <strong>DoH</strong> (port 443)
                      if a hotel, work, or school Wi-Fi blocks port 853.
                    </HelpTip>
                  </p>
                  <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                    One-click native encrypted DNS profile for iPhone, iPad, and Mac.
                  </p>
                </div>
                <div className="inline-flex rounded-lg border border-slate-200 bg-white p-0.5 dark:border-sky-400/[0.14] dark:bg-[#060d18]">
                  <button
                    type="button"
                    onClick={() => setAppleProtocol('dot')}
                    className={`rounded-md px-3 py-1 text-xs font-semibold transition ${
                      appleProtocol === 'dot'
                        ? 'bg-gradient-to-r from-cyan-500 to-blue-600 text-white'
                        : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-white'
                    }`}
                  >
                    DoT
                  </button>
                  <button
                    type="button"
                    onClick={() => setAppleProtocol('doh')}
                    className={`rounded-md px-3 py-1 text-xs font-semibold transition ${
                      appleProtocol === 'doh'
                        ? 'bg-gradient-to-r from-cyan-500 to-blue-600 text-white'
                        : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-white'
                    }`}
                  >
                    DoH
                  </button>
                </div>
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={handleDownloadMobileConfig}
                  disabled={downloadingProfile}
                  className="inline-flex min-h-[42px] items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm shadow-sky-500/20 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
                >
                  {downloadingProfile ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <Download className="h-4 w-4" />
                  )}
                  Download .mobileconfig ({appleProtocol.toUpperCase()})
                </button>
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  {appleProtocol === 'dot'
                    ? 'Uses DNS-over-TLS on port 853.'
                    : 'Uses DNS-over-HTTPS on port 443 (great for restrictive networks).'}
                </span>
              </div>
            </div>

            <ol className="space-y-2.5 text-sm text-slate-700 dark:text-slate-300">
              {[
                'Tap Download above on your iPhone, iPad, or Mac (works in Safari and Chrome on iOS).',
                'When prompted, tap Allow to download the configuration profile.',
                'On iOS/iPadOS: open Settings → Profile Downloaded → Install (enter passcode). On macOS: System Settings → Privacy & Security → Profiles → Install.',
                'Verify it is active under Settings → General → VPN & Device Management → DNS.',
              ].map((step, i) => (
                <li key={step} className="flex items-start gap-3">
                  <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-slate-200/80 font-mono text-xs font-semibold text-slate-700 dark:bg-white/[0.08] dark:text-cyan-300">
                    {i + 1}
                  </span>
                  <span className="pt-0.5 leading-snug">{step}</span>
                </li>
              ))}
            </ol>
          </div>
        )}

        {/* Windows / Browsers Tab */}
        {tab === 'windows' && (
          <div className="space-y-4">
            <div className="rounded-xl border border-sky-500/25 bg-sky-500/[0.06] p-4 dark:border-cyan-400/20 dark:bg-cyan-500/[0.06]">
              <p className="mb-1.5 text-xs font-medium text-sky-700 dark:text-cyan-300">
                DNS-over-HTTPS (DoH) URL Template
              </p>
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                <code className="flex-1 break-all rounded-lg border border-sky-500/25 bg-white px-3 py-2 font-mono text-xs font-medium text-slate-900 sm:text-sm dark:border-cyan-400/25 dark:bg-[#060d18] dark:text-cyan-300">
                  {dohUrl}
                </code>
                {hasToken && <CopyButton value={dohUrl} label="Copy URL" size="md" />}
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 dark:border-white/[0.07] dark:bg-white/[0.025]">
                <h4 className="mb-1.5 text-xs font-semibold text-slate-900 dark:text-white">
                  Chrome / Edge / Brave
                </h4>
                <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  Open Settings → Privacy and security → Security → <strong>Use secure DNS</strong> →
                  select <strong>Custom</strong> and paste the DoH URL above.
                </p>
              </div>
              <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 dark:border-white/[0.07] dark:bg-white/[0.025]">
                <h4 className="mb-1.5 text-xs font-semibold text-slate-900 dark:text-white">
                  Firefox
                </h4>
                <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  Open Settings → Privacy &amp; Security → <strong>DNS over HTTPS</strong> → select{' '}
                  <strong>Increased/Max Protection</strong> → Custom and paste the DoH URL.
                </p>
              </div>
            </div>

            <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 dark:border-white/[0.07] dark:bg-white/[0.025]">
              <h4 className="mb-1.5 text-xs font-semibold text-slate-900 dark:text-white">
                Windows 11 System-Wide
              </h4>
              <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                Windows 11 Settings → Network &amp; internet → Wi-Fi/Ethernet → DNS server assignment
                → Manual → enter your server&apos;s public IP and set DNS over HTTPS to{' '}
                <strong>On (manual template)</strong> with the URL above.
              </p>
            </div>
          </div>
        )}
          </>
        )}
      </div>
    </Modal>
  )
}

export function DevicesPage({ authStatus }: { authStatus: AuthStatus }) {
  const toast = useToast()
  const [devices, setDevices] = useState<Device[]>([])
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [registerOpen, setRegisterOpen] = useState(false)
  const [name, setName] = useState('')
  const [platform, setPlatform] = useState<DevicePlatform>('android')
  const [submitting, setSubmitting] = useState(false)
  const [guideDevice, setGuideDevice] = useState<Device | null>(null)
  const [endpointProtocols, setEndpointProtocols] = useState<Record<string, EndpointProtocol>>({})
  const [deleteTarget, setDeleteTarget] = useState<Device | null>(null)
  const [deleting, setDeleting] = useState(false)

  const loadDevices = useCallback(
    async (quiet = false) => {
      if (!quiet) setLoading(true)
      else setRefreshing(true)
      try {
        const list = await api.listMyDevices()
        setDevices(list)
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) return
        toast.error(err instanceof ApiError ? err.message : 'Failed to load devices.')
      } finally {
        setLoading(false)
        setRefreshing(false)
      }
    },
    [toast],
  )

  useEffect(() => {
    loadDevices()
  }, [loadDevices])

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault()
    if (!name.trim()) return
    setSubmitting(true)
    try {
      const created = await api.createMyDevice({ name: name.trim(), platform })
      setRegisterOpen(false)
      setName('')
      setPlatform('android')
      await loadDevices(true)
      if (created?.status === 'active') {
        toast.success(`Device "${created.name}" registered and active!`)
        setGuideDevice(created)
      } else {
        toast.success('Device registered! Pending administrator approval.')
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to register device.')
    } finally {
      setSubmitting(false)
    }
  }

  const handleDelete = async () => {
    if (!deleteTarget) return
    setDeleting(true)
    try {
      await api.deleteMyDevice(deleteTarget.id)
      toast.success(`Removed "${deleteTarget.name}".`)
      setDeleteTarget(null)
      await loadDevices(true)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to delete device.')
    } finally {
      setDeleting(false)
    }
  }

  const activeCount = devices.filter((d) => d.status === 'active').length
  const pendingCount = devices.filter((d) => d.status === 'pending').length
  const totalQueries = devices.reduce((sum, d) => sum + (d.queryCount ?? 0), 0)

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            My Devices
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Register your phones, laptops, and browsers to get unique encrypted DNS endpoints.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => loadDevices(true)}
            disabled={refreshing}
            className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 text-sm font-medium text-slate-700 transition hover:bg-slate-50 disabled:opacity-60 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200 dark:hover:bg-white/[0.08]"
          >
            <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
            <span className="hidden sm:inline">Refresh</span>
          </button>
          <button
            type="button"
            onClick={() => setRegisterOpen(true)}
            className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 text-sm font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500"
          >
            <Plus className="h-4 w-4" />
            Register Device
          </button>
        </div>
      </div>

      {/* Quick Stats */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Card className="flex items-center gap-3.5 p-4">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/10 text-emerald-500">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Active Devices</p>
            <p className="text-xl font-bold text-slate-900 dark:text-white">{activeCount}</p>
          </div>
        </Card>
        <Card className="flex items-center gap-3.5 p-4">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-amber-500/10 text-amber-500">
            <Clock className="h-5 w-5" />
          </div>
          <div>
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Pending Approval</p>
            <p className="text-xl font-bold text-slate-900 dark:text-white">{pendingCount}</p>
          </div>
        </Card>
        <Card className="flex items-center gap-3.5 p-4">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-500">
            <Activity className="h-5 w-5" />
          </div>
          <div>
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Total DNS Queries</p>
            <p className="text-xl font-bold text-slate-900 dark:text-white">
              {formatNumber(totalQueries)}
            </p>
          </div>
        </Card>
      </div>

      {/* Private DNS Non-Sharing Warning */}
      <div className="flex items-start gap-3 rounded-2xl border border-amber-500/30 bg-amber-500/[0.08] px-4 py-3.5 text-xs leading-relaxed text-amber-900 dark:border-amber-400/25 dark:bg-amber-500/[0.08] dark:text-amber-100">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500 dark:text-amber-400" />
        <div>
          <strong className="font-semibold">Keep your Private DNS hostname private:</strong> Each device&apos;s
          Private DNS hostname, DoH URL, and Apple profile is unique to that single device and acts like a
          password. <strong>Do not share it with anyone or use the same hostname on multiple devices</strong>
          —register a separate device for each phone, tablet, or computer, otherwise it may be disabled.
        </div>
      </div>

      {/* Devices Grid */}
      {loading ? (
        <Spinner label="Loading your devices..." />
      ) : devices.length === 0 ? (
        <EmptyState
          icon={Smartphone}
          title="No devices registered yet"
          description="Add your first phone, laptop, or tablet to get a private DoT hostname, Apple .mobileconfig profile, or DoH URL."
          action={
            <button
              type="button"
              onClick={() => setRegisterOpen(true)}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500"
            >
              <Plus className="h-4 w-4" />
              Register your first device
            </button>
          }
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {devices.map((device) => {
            const { dotHostname, dohUrl, hasToken } = getDeviceEndpoints(device, authStatus)
            const protocol = endpointProtocols[device.id] ?? getDefaultProtocol(device.platform)
            const endpointValue = protocol === 'doh' ? dohUrl : dotHostname
            return (
              <Card
                key={device.id}
                className="flex min-w-0 flex-col justify-between p-4 transition hover:border-sky-500/35 sm:p-5 dark:hover:border-cyan-400/30"
              >
                <div>
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-3">
                      <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-sky-500/10 text-sky-600 ring-1 ring-sky-500/20 dark:bg-cyan-400/10 dark:text-cyan-300 dark:ring-cyan-400/20">
                        <PlatformIcon platform={device.platform} />
                      </div>
                      <div className="min-w-0">
                        <h3 className="truncate text-sm font-semibold text-slate-900 dark:text-white">
                          {device.name}
                        </h3>
                        <p className="text-xs capitalize text-slate-500 dark:text-slate-400">
                          {device.platform}
                        </p>
                      </div>
                    </div>
                    <StatusPill status={device.status} />
                  </div>

                  {/* Endpoint preview */}
                  {device.status === 'active' && hasToken ? (
                    <div className="mt-4 rounded-xl border border-slate-200/80 bg-slate-50/80 p-3 dark:border-sky-400/[0.10] dark:bg-[#060d18]/80">
                      <div className="mb-1.5 flex items-center justify-between gap-2">
                        <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                          {protocol === 'doh' ? 'DoH URL' : 'DoT Hostname'}
                        </p>
                        <div
                          className="inline-flex shrink-0 rounded-lg border border-slate-200 bg-white p-0.5 dark:border-sky-400/[0.14] dark:bg-[#0a1526]"
                          role="group"
                          aria-label={`Protocol for ${device.name}`}
                        >
                          <button
                            type="button"
                            onClick={() => setEndpointProtocols((prev) => ({ ...prev, [device.id]: 'dot' }))}
                            aria-pressed={protocol === 'dot'}
                            title="DNS-over-TLS hostname (port 853)"
                            className={`rounded-md px-2 py-0.5 text-[10px] font-semibold transition focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400/60 ${
                              protocol === 'dot'
                                ? 'bg-gradient-to-r from-cyan-500 to-blue-600 text-white'
                                : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-white'
                            }`}
                          >
                            DoT
                          </button>
                          <button
                            type="button"
                            onClick={() => setEndpointProtocols((prev) => ({ ...prev, [device.id]: 'doh' }))}
                            aria-pressed={protocol === 'doh'}
                            title="DNS-over-HTTPS URL (port 443)"
                            className={`rounded-md px-2 py-0.5 text-[10px] font-semibold transition focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400/60 ${
                              protocol === 'doh'
                                ? 'bg-gradient-to-r from-cyan-500 to-blue-600 text-white'
                                : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-white'
                            }`}
                          >
                            DoH
                          </button>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <code
                          title={endpointValue}
                          className="endpoint-scroll min-w-0 flex-1 overflow-x-auto whitespace-nowrap select-all py-0.5 font-mono text-xs text-slate-800 dark:text-cyan-300"
                        >
                          {endpointValue}
                        </code>
                        <CopyButton value={endpointValue} size="xs" />
                      </div>
                    </div>
                  ) : device.status === 'paused' && hasToken ? (
                    <div className="mt-4 rounded-xl border border-amber-500/25 bg-amber-500/[0.06] p-3 dark:border-amber-400/20 dark:bg-amber-500/[0.06]">
                      <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-amber-600 dark:text-amber-400">
                        Paused — Queries Temporarily Blocked
                      </p>
                      <code
                        title={endpointValue}
                        className="endpoint-scroll block overflow-x-auto whitespace-nowrap select-all py-0.5 font-mono text-xs text-slate-700 opacity-75 dark:text-slate-300"
                      >
                        {endpointValue}
                      </code>
                    </div>
                  ) : (
                    <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-dashed border-slate-300/90 bg-slate-50/70 p-3 text-xs text-slate-500 dark:border-sky-400/[0.14] dark:bg-[#060d18]/60 dark:text-slate-400">
                      {device.status === 'pending' ? (
                        <Clock className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
                      ) : (
                        <Lock className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
                      )}
                      <span className="leading-snug">
                        {device.status === 'pending'
                          ? 'DNS hostname is hidden until an administrator approves this device.'
                          : 'DNS access is disabled for this device.'}
                      </span>
                    </div>
                  )}

                  <div className="mt-3.5 grid grid-cols-2 gap-2 text-xs">
                    <div className="rounded-lg bg-slate-50 px-2.5 py-2 dark:bg-white/[0.025]">
                      <span className="block text-[10px] text-slate-400">Queries</span>
                      <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                        {formatNumber(device.queryCount)}
                      </span>
                    </div>
                    <div className="rounded-lg bg-slate-50 px-2.5 py-2 dark:bg-white/[0.025]">
                      <span className="block text-[10px] text-slate-400">Last seen</span>
                      <span className="font-medium text-slate-800 dark:text-slate-200">
                        {formatRelativeTime(device.lastSeenAt)}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="mt-4 flex items-center gap-2 border-t border-slate-200/70 pt-3.5 dark:border-white/[0.06]">
                  {device.status === 'active' ? (
                    <button
                      type="button"
                      onClick={() => setGuideDevice(device)}
                      className="inline-flex min-h-[40px] flex-1 items-center justify-center gap-1.5 rounded-xl bg-sky-500/10 px-3 py-2 text-xs font-semibold text-sky-700 ring-1 ring-inset ring-sky-500/25 transition hover:bg-sky-500/20 dark:bg-cyan-400/10 dark:text-cyan-300 dark:ring-cyan-400/25 dark:hover:bg-cyan-400/20"
                    >
                      <Settings2 className="h-3.5 w-3.5" />
                      Setup Guide
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled
                      className="inline-flex min-h-[40px] flex-1 cursor-not-allowed items-center justify-center gap-1.5 rounded-xl border border-slate-200 bg-slate-100/80 px-3 py-2 text-xs font-semibold text-slate-400 dark:border-white/[0.07] dark:bg-white/[0.03] dark:text-slate-500"
                    >
                      {device.status === 'pending' ? (
                        <>
                          <Clock className="h-3.5 w-3.5" />
                          Awaiting Approval
                        </>
                      ) : (
                        <>
                          <Lock className="h-3.5 w-3.5" />
                          {device.status === 'paused' ? 'Paused' : 'Unavailable'}
                        </>
                      )}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setDeleteTarget(device)}
                    className="inline-flex h-10 w-10 items-center justify-center rounded-xl border border-slate-200 text-slate-500 transition hover:border-rose-300 hover:bg-rose-50 hover:text-rose-600 dark:border-white/10 dark:text-slate-400 dark:hover:border-rose-500/30 dark:hover:bg-rose-500/10 dark:hover:text-rose-400"
                    title="Delete device"
                    aria-label={`Delete ${device.name}`}
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </Card>
            )
          })}
        </div>
      )}

      {/* Register Device Modal */}
      <Modal
        open={registerOpen}
        onClose={() => setRegisterOpen(false)}
        title="Register New Device"
        subtitle="Each device gets a unique cryptographically random DNS hostname and token."
      >
        <form onSubmit={handleRegister} className="space-y-4">
          <div>
            <label htmlFor="device-name" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Device Name
            </label>
            <input
              id="device-name"
              type="text"
              required
              maxLength={64}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Pixel 9 Pro, Sarah's iPhone, Work MacBook"
              className="w-full rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18]/70 dark:text-white dark:placeholder:text-slate-500"
            />
          </div>

          <div>
            <span className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Platform
            </span>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
              {PLATFORMS.map((p) => {
                const selected = platform === p.id
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => setPlatform(p.id)}
                    className={`flex flex-col items-start gap-1 rounded-xl border p-3 text-left transition ${
                      selected
                        ? 'border-sky-500 bg-sky-500/10 text-sky-800 dark:border-cyan-400 dark:bg-cyan-500/12 dark:text-cyan-200'
                        : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.02] dark:text-slate-300 dark:hover:bg-white/[0.05]'
                    }`}
                  >
                    <PlatformIcon platform={p.id} className="h-4 w-4" />
                    <span className="text-xs font-semibold">{p.label}</span>
                    <span className="text-[10px] opacity-70">{p.hint}</span>
                  </button>
                )
              })}
            </div>
          </div>

          <div className="flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-[11px] leading-relaxed text-amber-900 dark:border-amber-400/25 dark:text-amber-200">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-500 dark:text-amber-400" />
            <span>
              Register each phone, tablet, or computer separately. Do not share your Private DNS hostname
              with anyone or reuse it across multiple devices, or access may be disabled.
            </span>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setRegisterOpen(false)}
              className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200 dark:hover:bg-white/[0.08]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting || !name.trim()}
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-sm font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
            >
              {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
              Register Device
            </button>
          </div>
        </form>
      </Modal>

      {/* Setup Guide Modal */}
      <DeviceSetupModal
        device={guideDevice}
        authStatus={authStatus}
        onClose={() => setGuideDevice(null)}
      />

      {/* Delete Confirm */}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete Device?"
        message={`This will immediately revoke DNS access for "${deleteTarget?.name ?? ''}" and remove its endpoint from Pi-hole. This action cannot be undone.`}
        confirmLabel="Delete Device"
        danger
        loading={deleting}
        onConfirm={handleDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  )
}

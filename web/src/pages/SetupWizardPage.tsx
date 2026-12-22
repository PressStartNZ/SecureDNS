import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Container,
  Globe,
  Info,
  KeyRound,
  Loader2,
  Lock,
  MessageSquare,
  Plus,
  Rocket,
  Send,
  Server,
  Shield,
  ShieldCheck,
  SkipForward,
  Sparkles,
  TestTube2,
  X,
  XCircle,
} from 'lucide-react'
import { api, ApiError } from '../api'
import { useToast } from '../components/Toast'
import { Card, CopyButton, Spinner, StatusPill } from '../components/UI'
import type { AdminSettingsResponse, PiholeTestResult } from '../types'

interface SetupWizardPageProps {
  onComplete: (destination?: '/admin' | '/') => Promise<void>
  onOpenGuide: (section?: string) => void
}

type WizardStepId = 'welcome' | 'domain' | 'tls' | 'pihole' | 'shield' | 'google' | 'discord'

const WIZARD_STEPS: {
  id: WizardStepId
  label: string
  shortLabel: string
  optional?: boolean
  icon: typeof Rocket
}[] = [
  { id: 'welcome', label: 'Welcome', shortLabel: 'Start', icon: Rocket },
  { id: 'domain', label: 'Domain & DNS', shortLabel: 'DNS', icon: Globe },
  { id: 'tls', label: 'TLS & ACME', shortLabel: 'TLS', icon: Lock },
  { id: 'pihole', label: 'Pi-hole v6', shortLabel: 'Pi-hole', icon: Server },
  { id: 'shield', label: 'Shield & Logs', shortLabel: 'Shield', icon: Shield },
  { id: 'google', label: 'Google Login', shortLabel: 'Google', optional: true, icon: KeyRound },
  { id: 'discord', label: 'Discord & Finish', shortLabel: 'Discord', optional: true, icon: MessageSquare },
]

const inputCls =
  'w-full rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/25 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#060d18]/75 dark:text-white dark:placeholder:text-slate-500'

function providerGuideSteps(providerId: string, rootDomain: string): string[] {
  switch (providerId) {
    case 'cloudflare':
      return [
        'Log into Cloudflare Dashboard → My Profile → API Tokens → Create Token.',
        'Click "Use template" next to Edit zone DNS.',
        'Under Permissions, ensure both Zone → DNS → Edit AND Zone → Zone → Read are included.',
        `Under Zone Resources, scope the token to Include → Specific zone → ${rootDomain} (least privilege).`,
        'Click Continue to summary → Create Token, copy the generated token, and paste it below.',
      ]
    case 'duckdns':
      return [
        'Sign in at duckdns.org and copy your Account Token shown near the top of the page.',
        'Paste it into the DuckDNS Token field below.',
      ]
    case 'porkbun':
      return [
        'In Porkbun, enable API Access on your domain under Domain Management.',
        'Create an API Key and Secret API Key under Account → API Access and paste both below.',
      ]
    case 'desec':
      return [
        'Log into desec.io → Token Management → Create a new token with permission to manage records for your domain.',
        'Copy the secret token immediately and paste it below.',
      ]
    case 'namecheap':
      return [
        'Enable Namecheap API access under Profile → Tools → Namecheap API Access.',
        'Whitelist your server’s public IPv4 address in Namecheap.',
        'Enter your API User and API Key below (and Client IP if auto-detection differs).',
      ]
    case 'hetzner':
      return [
        'In Hetzner DNS Console → API Tokens, generate a new API token for your managed zone.',
        'Paste the API token below.',
      ]
    case 'digitalocean':
      return [
        'In DigitalOcean → API → Tokens, generate a Personal Access Token with write scope for Domains.',
        'Paste the token below.',
      ]
    case 'godaddy':
      return [
        'Open developer.godaddy.com/keys and create a Production API Key and Secret.',
        'Paste both values below.',
      ]
    case 'rfc2136':
      return [
        'Configure a TSIG key on your authoritative DNS server (e.g., BIND / Knot / PowerDNS) allowing TXT updates on _acme-challenge.',
        'Enter the nameserver (host:port), TSIG key name, base64 secret, and algorithm below.',
      ]
    default:
      return [
        'Select your DNS provider below (Cloudflare is recommended: free DNS hosting, fast propagation, and scoped API tokens).',
      ]
  }
}

export function SetupWizardPage({ onComplete, onOpenGuide }: SetupWizardPageProps) {
  const toast = useToast()
  const [stepIdx, setStepIdx] = useState(0)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [finishing, setFinishing] = useState(false)
  const [data, setData] = useState<AdminSettingsResponse | null>(null)
  const [skippedSteps, setSkippedSteps] = useState<Record<string, boolean>>({})
  const [stepWarnings, setStepWarnings] = useState<string[]>([])

  // Step 2: Domain & Portal
  const [portalUrl, setPortalUrl] = useState('')
  const [dnsBaseDomain, setDnsBaseDomain] = useState('')
  const [trustProxy, setTrustProxy] = useState(true)

  // Step 3: TLS & ACME
  const [tlsMode, setTlsMode] = useState('acme')
  const [tlsNpmDir, setTlsNpmDir] = useState('/etc/letsencrypt')
  const [mobileconfigSignMode, setMobileconfigSignMode] = useState('auto')
  const [acmeEmail, setAcmeEmail] = useState('')
  const [acmeDnsProvider, setAcmeDnsProvider] = useState('cloudflare')
  const [acmeStaging, setAcmeStaging] = useState(false)
  const [acmeDisableCname, setAcmeDisableCname] = useState(true)
  const [acmePropagationResolvers, setAcmePropagationResolvers] = useState('1.1.1.1:53, 8.8.8.8:53')
  const [acmeCreds, setAcmeCreds] = useState<Record<string, string>>({})

  // Step 4: Pi-hole
  const [piholeDnsAddr, setPiholeDnsAddr] = useState('')
  const [piholeApiUrl, setPiholeApiUrl] = useState('')
  const [piholeApiPassword, setPiholeApiPassword] = useState('')
  const [deviceSubnetPrefix, setDeviceSubnetPrefix] = useState('100.64.200.0/16')
  const [upstreamFallbackDns, setUpstreamFallbackDns] = useState('')
  const [testingPihole, setTestingPihole] = useState(false)
  const [piholeTest, setPiholeTest] = useState<PiholeTestResult | null>(null)

  // Step 5: Shield & Logs
  const [trustedLanCidrs, setTrustedLanCidrs] = useState<string[]>([])
  const [trustedCidrInput, setTrustedCidrInput] = useState('')
  const [localBlockedSuffixes, setLocalBlockedSuffixes] = useState('')
  const [probeRetentionDays, setProbeRetentionDays] = useState('30')

  // Step 6: Google
  const [googleClientId, setGoogleClientId] = useState('')
  const [googleClientSecret, setGoogleClientSecret] = useState('')

  // Step 7: Discord
  const [discordBotToken, setDiscordBotToken] = useState('')
  const [discordChannelId, setDiscordChannelId] = useState('')
  const [discordAllowedUserIds, setDiscordAllowedUserIds] = useState('')
  const [discordWebhookUrl, setDiscordWebhookUrl] = useState('')
  const [testingDiscord, setTestingDiscord] = useState(false)

  const hydrate = useCallback((res: AdminSettingsResponse, isInitial = false) => {
    setData(res)
    const s = res.settings
    setPortalUrl(
      s.portalUrl && !s.portalUrl.startsWith('http://localhost') && !s.portalUrl.startsWith('http://127.0.0.1')
        ? s.portalUrl
        : isInitial
          ? ''
          : s.portalUrl || '',
    )
    setDnsBaseDomain(
      s.dnsBaseDomain && s.dnsBaseDomain !== 'dns.example.com'
        ? s.dnsBaseDomain
        : isInitial
          ? ''
          : s.dnsBaseDomain || '',
    )
    setTrustProxy(Boolean(s.trustProxy))
    setTlsMode(isInitial && s.tlsMode === 'selfsigned' ? 'acme' : s.tlsMode || 'acme')
    setTlsNpmDir(s.tlsNpmLetsEncryptDir || '/etc/letsencrypt')
    setMobileconfigSignMode(s.mobileconfigSignMode || 'auto')
    setAcmeEmail(s.acmeEmail || '')
    setAcmeDnsProvider(s.acmeDnsProvider || 'cloudflare')
    setAcmeStaging(Boolean(s.acmeStaging))
    setAcmeDisableCname(Boolean(s.acmeDisableCname))
    setAcmePropagationResolvers(s.acmePropagationResolvers || '1.1.1.1:53, 8.8.8.8:53')
    setAcmeCreds({ ...(s.acmeDnsCreds || {}) })
    setPiholeDnsAddr(
      res.sources?.pihole_dns_addr !== 'default'
        ? s.piholeDnsAddr || ''
        : isInitial
          ? ''
          : s.piholeDnsAddr || '',
    )
    setPiholeApiUrl(
      res.sources?.pihole_api_url !== 'default'
        ? s.piholeApiUrl || ''
        : isInitial
          ? ''
          : s.piholeApiUrl || '',
    )
    setPiholeApiPassword('')
    setDeviceSubnetPrefix(s.deviceSubnetPrefix || '100.64.200.0/16')
    setUpstreamFallbackDns(s.upstreamFallbackDns || '')
    setTrustedLanCidrs(
      (s.trustedLanCidrs || '10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7')
        .split(/[\s,;]+/)
        .map((c) => c.trim())
        .filter(Boolean),
    )
    setLocalBlockedSuffixes(s.localBlockedSuffixes || '')
    setProbeRetentionDays(String(s.probeRetentionDays ?? 30))
    setGoogleClientId(s.googleClientId || '')
    setGoogleClientSecret('')
    setDiscordBotToken('')
    setDiscordChannelId(s.discordChannelId || '')
    setDiscordAllowedUserIds(s.discordAllowedUserIds || '')
    setDiscordWebhookUrl('')
  }, [])

  useEffect(() => {
    let active = true
    api
      .getAdminSettings()
      .then((res) => {
        if (active) hydrate(res, true)
      })
      .catch((err) => {
        if (active) toast.error(err instanceof ApiError ? err.message : 'Failed to load setup settings.')
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [hydrate, toast])

  const currentStep = WIZARD_STEPS[stepIdx]

  // Derive live hostnames for dynamic DNS instructions
  const cleanPortalUrl = portalUrl.trim().replace(/\/+$/, '')
  const portalHost = useMemo(() => {
    try {
      if (cleanPortalUrl) return new URL(cleanPortalUrl).host
    } catch {
      // ignore partial input
    }
    return 'securedns.yourdomain.com'
  }, [cleanPortalUrl])

  const cleanBaseDomain = dnsBaseDomain.trim().toLowerCase().replace(/^\.+|\.+$/g, '') || 'dns.yourdomain.com'
  const rootDomain = useMemo(() => {
    const parts = cleanBaseDomain.split('.')
    if (parts.length >= 3) return parts.slice(1).join('.')
    return cleanBaseDomain
  }, [cleanBaseDomain])

  const redirectUri = `${cleanPortalUrl || 'https://securedns.yourdomain.com'}/api/auth/google/callback`
  const selectedProvider = data?.acmeProviders.find((p) => p.id === acmeDnsProvider)
  const dotPort = useMemo(() => {
    const raw = data?.containerInfo.dotListen || ':853'
    const idx = raw.lastIndexOf(':')
    const p = idx >= 0 ? raw.slice(idx + 1).trim() : '853'
    return /^\d+$/.test(p) ? p : '853'
  }, [data])

  const checklist = data?.checklist

  const markSkipped = (id: WizardStepId) => {
    setSkippedSteps((prev) => ({ ...prev, [id]: true }))
    setStepWarnings([])
    if (stepIdx < WIZARD_STEPS.length - 1) {
      setStepIdx((i) => i + 1)
    }
  }

  const goToStep = (idx: number) => {
    setStepWarnings([])
    setStepIdx(idx)
  }

  const saveDomainStep = async () => {
    if (!cleanPortalUrl || !/^https?:\/\//i.test(cleanPortalUrl)) {
      toast.error('Enter a valid Portal URL starting with https:// (or click Skip for now).')
      return
    }
    if (!dnsBaseDomain.trim() || !dnsBaseDomain.includes('.')) {
      toast.error('Enter a valid Private DNS Base Domain like dns.yourdomain.com (or click Skip for now).')
      return
    }
    setSaving(true)
    setStepWarnings([])
    try {
      const res = await api.updateAdminSettings({
        portalUrl: cleanPortalUrl,
        dnsBaseDomain: cleanBaseDomain,
        trustProxy,
      })
      hydrate(res)
      setSkippedSteps((prev) => ({ ...prev, domain: false }))
      toast.success('Portal URL & DNS base domain saved!')
      setStepIdx((i) => i + 1)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to save domain settings.')
    } finally {
      setSaving(false)
    }
  }

  const saveTlsStep = async (advance = true) => {
    if (tlsMode === 'acme') {
      if (!acmeEmail.trim()) {
        toast.error('Enter an email address for Let’s Encrypt expiry notices (or click Skip for now).')
        return
      }
      if (!acmeDnsProvider) {
        toast.error('Select a DNS provider for the ACME DNS-01 challenge.')
        return
      }
    }
    setSaving(true)
    setStepWarnings([])
    try {
      const credsToSend: Record<string, string> = {}
      if (selectedProvider) {
        for (const f of selectedProvider.fields) {
          const val = acmeCreds[f.key]
          if (f.secret) {
            if (val && val.length > 0) credsToSend[f.key] = val
          } else if (val !== undefined) {
            credsToSend[f.key] = val
          }
        }
      }
      const res = await api.updateAdminSettings({
        tlsMode,
        tlsNpmLetsEncryptDir: tlsNpmDir,
        mobileconfigSignMode,
        acmeEmail: acmeEmail.trim(),
        acmeDnsProvider,
        acmeStaging,
        acmeDisableCname,
        acmePropagationResolvers,
        acmeDnsCreds: Object.keys(credsToSend).length > 0 ? credsToSend : undefined,
      })
      hydrate(res)
      const w = res.warnings ?? []
      setStepWarnings(w)
      setSkippedSteps((prev) => ({ ...prev, tls: false }))
      if (w.length > 0) {
        toast.info('TLS settings saved with a warning—review the status below before continuing.')
      } else {
        toast.success('TLS certificate settings saved and applied!')
        if (advance) setStepIdx((i) => i + 1)
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to save TLS settings.')
    } finally {
      setSaving(false)
    }
  }

  const handleTestPihole = async () => {
    if (!piholeDnsAddr.trim() || !piholeApiUrl.trim()) {
      toast.error('Enter your Pi-hole DNS address and Web/API URL (or click Skip for now).')
      return
    }
    setTestingPihole(true)
    setPiholeTest(null)
    try {
      const res = await api.testPiholeSettings({
        piholeApiUrl: piholeApiUrl.trim(),
        piholeApiPassword: piholeApiPassword || undefined,
        piholeDnsAddr: piholeDnsAddr.trim(),
      })
      setPiholeTest(res)
      if (res.apiConnected && res.dnsReachable) {
        toast.success('Pi-hole API & DNS are reachable!')
      } else {
        toast.info('Pi-hole connection test finished with issues—check details below.')
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Pi-hole connection test failed.')
    } finally {
      setTestingPihole(false)
    }
  }

  const savePiholeStep = async () => {
    if (!piholeDnsAddr.trim() || !piholeApiUrl.trim()) {
      toast.error('Enter your Pi-hole DNS address and Web/API URL (or click Skip for now).')
      return
    }
    setSaving(true)
    setStepWarnings([])
    try {
      const res = await api.updateAdminSettings({
        piholeDnsAddr: piholeDnsAddr.trim(),
        piholeApiUrl: piholeApiUrl.trim(),
        piholeApiPassword: piholeApiPassword || undefined,
        deviceSubnetPrefix: deviceSubnetPrefix.trim(),
        upstreamFallbackDns: upstreamFallbackDns.trim(),
      })
      hydrate(res)
      setSkippedSteps((prev) => ({ ...prev, pihole: false }))
      toast.success('Pi-hole settings saved!')
      setStepIdx((i) => i + 1)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to save Pi-hole settings.')
    } finally {
      setSaving(false)
    }
  }

  const addTrustedCidr = () => {
    const raw = trustedCidrInput.trim()
    if (!raw) return
    const items = raw
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    setTrustedLanCidrs((prev) => {
      const next = [...prev]
      for (const item of items) {
        if (!next.includes(item)) next.push(item)
      }
      return next
    })
    setTrustedCidrInput('')
  }

  const saveShieldStep = async () => {
    const parsedDays = Number.parseInt(probeRetentionDays.trim(), 10)
    if (!Number.isFinite(parsedDays) || parsedDays < 1 || parsedDays > 365) {
      toast.error('Blocked probe retention must be between 1 and 365 days.')
      return
    }
    const pending = trustedCidrInput
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    const mergedTrusted = [...trustedLanCidrs]
    for (const item of pending) {
      if (!mergedTrusted.includes(item)) mergedTrusted.push(item)
    }
    setSaving(true)
    setStepWarnings([])
    try {
      const res = await api.updateAdminSettings({
        trustedLanCidrs: mergedTrusted.join(', '),
        localBlockedSuffixes: localBlockedSuffixes.trim(),
        probeRetentionDays: parsedDays,
      })
      hydrate(res)
      setTrustedCidrInput('')
      setSkippedSteps((prev) => ({ ...prev, shield: false }))
      toast.success('Local DNS Shield & probe retention saved!')
      setStepIdx((i) => i + 1)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to save security settings.')
    } finally {
      setSaving(false)
    }
  }

  const saveGoogleStep = async () => {
    if (!googleClientId.trim() && !data?.settings.googleClientSecretSet && !googleClientSecret) {
      markSkipped('google')
      return
    }
    setSaving(true)
    setStepWarnings([])
    try {
      const res = await api.updateAdminSettings({
        googleClientId: googleClientId.trim(),
        googleClientSecret: googleClientSecret || undefined,
      })
      hydrate(res)
      setSkippedSteps((prev) => ({ ...prev, google: false }))
      toast.success('Google Sign-In settings saved!')
      setStepIdx((i) => i + 1)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to save Google Sign-In settings.')
    } finally {
      setSaving(false)
    }
  }

  const saveDiscordStep = async (sendTest = false) => {
    setSaving(true)
    if (sendTest) setTestingDiscord(true)
    setStepWarnings([])
    try {
      const res = await api.updateAdminSettings({
        discordBotToken: discordBotToken || undefined,
        discordChannelId: discordChannelId.trim(),
        discordAllowedUserIds: discordAllowedUserIds.trim(),
        discordWebhookUrl: discordWebhookUrl || undefined,
      })
      hydrate(res)
      setSkippedSteps((prev) => ({ ...prev, discord: false }))
      if (sendTest) {
        await api.testDiscord()
        toast.success('Discord saved and test notification sent!')
      } else {
        toast.success('Discord settings saved!')
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Discord action failed.')
    } finally {
      setSaving(false)
      setTestingDiscord(false)
    }
  }

  const handleFinishWizard = async (destination: '/admin' | '/' = '/admin') => {
    setFinishing(true)
    try {
      await api.updateAdminSettings({ setupWizardCompleted: true })
      toast.success('Setup wizard complete! You can adjust any setting anytime under Admin → Settings.')
      await onComplete(destination)
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'Failed to finish setup wizard.')
    } finally {
      setFinishing(false)
    }
  }

  if (loading) {
    return (
      <div className="py-16">
        <Spinner label="Loading SecureDNS Setup Wizard..." />
      </div>
    )
  }

  const stepCompleteMap: Record<WizardStepId, boolean> = {
    welcome: stepIdx > 0,
    domain: Boolean(checklist?.portalConfigured && checklist?.domainConfigured),
    tls: Boolean(checklist?.tlsTrusted),
    pihole: Boolean(checklist?.piholeConfigured),
    shield: Boolean(data?.sources?.trusted_lan_cidrs === 'db' || data?.sources?.probe_retention_days === 'db'),
    google: Boolean(checklist?.googleConfigured),
    discord: Boolean(checklist?.discordConfigured),
  }

  return (
    <div className="mx-auto max-w-4xl space-y-6 pb-8">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-1.5 rounded-full border border-sky-500/25 bg-sky-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-sky-700 dark:border-cyan-400/25 dark:bg-cyan-500/10 dark:text-cyan-300">
            <Sparkles className="h-3 w-3" />
            Guided Setup Wizard · Step {stepIdx + 1} of {WIZARD_STEPS.length}
          </div>
          <h1 className="mt-2 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Set Up SecureDNS
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Follow each step to configure DNS records, wildcard TLS, Pi-hole v6, and optional integrations.
            Skip anything you want to configure later.
          </p>
        </div>

        <button
          type="button"
          disabled={finishing}
          onClick={() => handleFinishWizard('/admin')}
          className="inline-flex min-h-[38px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-600 transition hover:bg-slate-50 hover:text-slate-900 disabled:opacity-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300 dark:hover:bg-white/[0.08] dark:hover:text-white"
        >
          {finishing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <X className="h-3.5 w-3.5" />}
          Skip Wizard &amp; Open Admin
        </button>
      </div>

      {/* Stepper Rail */}
      <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4 lg:grid-cols-7">
        {WIZARD_STEPS.map((s, idx) => {
          const Icon = s.icon
          const active = idx === stepIdx
          const done = stepCompleteMap[s.id]
          const skipped = skippedSteps[s.id] && !done
          return (
            <button
              key={s.id}
              type="button"
              onClick={() => goToStep(idx)}
              className={`flex items-center gap-2 rounded-xl border px-2.5 py-2 text-left text-xs transition ${
                active
                  ? 'border-sky-500 bg-sky-500/12 text-sky-800 shadow-sm dark:border-cyan-400 dark:bg-cyan-500/15 dark:text-cyan-200'
                  : done
                    ? 'border-emerald-500/30 bg-emerald-500/[0.07] text-emerald-800 hover:bg-emerald-500/12 dark:border-emerald-400/25 dark:text-emerald-300'
                    : 'border-slate-200/80 bg-white text-slate-600 hover:bg-slate-50 dark:border-white/[0.08] dark:bg-white/[0.02] dark:text-slate-400 dark:hover:bg-white/[0.05]'
              }`}
            >
              <span
                className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-lg text-[11px] font-bold ${
                  active
                    ? 'bg-sky-600 text-white dark:bg-cyan-500 dark:text-[#060d18]'
                    : done
                      ? 'bg-emerald-500 text-white'
                      : 'bg-slate-200/80 text-slate-600 dark:bg-white/[0.08] dark:text-slate-300'
                }`}
              >
                {done ? <Check className="h-3.5 w-3.5" /> : <Icon className="h-3.5 w-3.5" />}
              </span>
              <span className="min-w-0">
                <span className="block truncate font-semibold">{s.shortLabel}</span>
                <span className="block truncate text-[10px] opacity-75">
                  {done ? 'Ready' : skipped ? 'Skipped' : s.optional ? 'Optional' : `Step ${idx + 1}`}
                </span>
              </span>
            </button>
          )
        })}
      </div>

      {/* Warnings Banner */}
      {stepWarnings.length > 0 && (
        <div className="space-y-1.5 rounded-2xl border border-amber-500/35 bg-amber-500/10 p-4 text-xs text-amber-900 dark:text-amber-200">
          <div className="flex items-center gap-2 font-semibold">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-500" />
            Saved with warning(s)
          </div>
          <ul className="list-disc space-y-0.5 pl-5">
            {stepWarnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Main Step Card */}
      <Card className="p-5 sm:p-7">
        {/* STEP 1: WELCOME */}
        {currentStep.id === 'welcome' && (
          <div className="space-y-6">
            <div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                Welcome to SecureDNS
              </h2>
              <p className="mt-1 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Your administrator account and MFA are active. This wizard walks you through everything
                needed to bring your private, stealthy DNS-over-TLS &amp; DNS-over-HTTPS relay online.
                Every setting is saved directly into your encrypted SQLite database—no container restarts required.
              </p>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {[
                {
                  title: '1. Domain & DNS Records',
                  desc: 'Set your portal URL and Private DNS base domain, with exact A/Proxy records and router port forwards.',
                  icon: Globe,
                },
                {
                  title: '2. Wildcard TLS (Let’s Encrypt)',
                  desc: 'Issue a trusted wildcard certificate via built-in ACME DNS-01 (9 DNS providers built in) or NPM.',
                  icon: Lock,
                },
                {
                  title: '3. Pi-hole v6 Upstream',
                  desc: 'Connect DNS + Pi-hole v6 API with EDNS0 ECS for per-device ad-blocking and query attribution.',
                  icon: Server,
                },
                {
                  title: '4. Local DNS Shield & Retention',
                  desc: 'Configure trusted LAN ranges and blocked probe history retention (default 30 days).',
                  icon: Shield,
                },
                {
                  title: '5. Google Sign-In (Optional)',
                  desc: 'Let friends & family request access with Google OAuth instead of managing passwords.',
                  icon: KeyRound,
                },
                {
                  title: '6. Discord Approvals (Optional)',
                  desc: 'Get instant Discord notifications with 1-click Approve / Deny buttons for new users & devices.',
                  icon: MessageSquare,
                },
              ].map((item) => {
                const Icon = item.icon
                return (
                  <div
                    key={item.title}
                    className="flex items-start gap-3 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 dark:border-white/[0.07] dark:bg-white/[0.025]"
                  >
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-sky-500/10 text-sky-600 dark:bg-cyan-400/10 dark:text-cyan-300">
                      <Icon className="h-4 w-4" />
                    </div>
                    <div className="min-w-0">
                      <p className="text-xs font-semibold text-slate-900 dark:text-white">{item.title}</p>
                      <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                        {item.desc}
                      </p>
                    </div>
                  </div>
                )
              })}
            </div>

            {data?.containerInfo && (
              <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-4 text-xs dark:border-white/[0.07] dark:bg-white/[0.025]">
                <div className="mb-2 flex items-center gap-2 font-semibold text-slate-800 dark:text-slate-200">
                  <Container className="h-4 w-4 text-sky-500 dark:text-cyan-400" />
                  Runtime Environment Pre-Flight
                </div>
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                  <div>
                    <span className="block text-[10px] uppercase text-slate-400">HTTP / DoT</span>
                    <code className="font-mono text-slate-800 dark:text-cyan-300">
                      {data.containerInfo.httpListen} / {data.containerInfo.dotListen}
                    </code>
                  </div>
                  <div>
                    <span className="block text-[10px] uppercase text-slate-400">Data Dir</span>
                    <code className="font-mono text-slate-800 dark:text-cyan-300">{data.containerInfo.dataDir}</code>
                  </div>
                  <div>
                    <span className="block text-[10px] uppercase text-slate-400">Timezone</span>
                    <code className="font-mono text-slate-800 dark:text-cyan-300">{data.containerInfo.tz}</code>
                  </div>
                  <div>
                    <span className="block text-[10px] uppercase text-slate-400">Master Key</span>
                    <code className="font-mono text-slate-800 dark:text-cyan-300">
                      {data.containerInfo.masterKeySource === 'env' ? 'Env var (good)' : 'Auto file'}
                    </code>
                  </div>
                </div>
                {data.containerInfo.masterKeySource !== 'env' && (
                  <p className="mt-2.5 flex items-start gap-1.5 text-[11px] text-amber-700 dark:text-amber-300">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <span>
                      Tip: In production, set <code>MASTER_KEY</code> as a container environment variable (with{' '}
                      <code>REQUIRE_MASTER_KEY=true</code>) so your encryption key stays separate from database backups.
                    </span>
                  </p>
                )}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200/80 pt-4 dark:border-white/[0.07]">
              <button
                type="button"
                onClick={() => onOpenGuide('standalone-docker')}
                className="text-xs font-semibold text-sky-600 hover:underline dark:text-cyan-300"
              >
                View full Help &amp; Setup Guide →
              </button>
              <button
                type="button"
                onClick={() => goToStep(1)}
                className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-5 py-2 text-sm font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500"
              >
                Start Setup
                <ArrowRight className="h-4 w-4" />
              </button>
            </div>
          </div>
        )}

        {/* STEP 2: DOMAIN & DNS RECORDS */}
        {currentStep.id === 'domain' && (
          <div className="space-y-6">
            <div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                Step 1: Domain, Portal URL &amp; Required DNS Records
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                Choose the public URL for this portal and the wildcard subdomain used for Private DNS devices.
                The DNS records guide below updates automatically with your exact domains.
              </p>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="w-portal-url" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Public Portal URL
                </label>
                <input
                  id="w-portal-url"
                  type="url"
                  value={portalUrl}
                  onChange={(e) => setPortalUrl(e.target.value)}
                  placeholder="https://securedns.yourdomain.com"
                  className={inputCls}
                />
                <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  Used for web login, Passkeys, Google OAuth, and DoH endpoints.
                </p>
              </div>
              <div>
                <label htmlFor="w-base-domain" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Private DNS Base Domain
                </label>
                <input
                  id="w-base-domain"
                  type="text"
                  value={dnsBaseDomain}
                  onChange={(e) => setDnsBaseDomain(e.target.value)}
                  placeholder="dns.yourdomain.com"
                  className={`${inputCls} font-mono`}
                />
                <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  Devices receive random hostnames like <code>&lt;token&gt;.{cleanBaseDomain}</code>.
                </p>
              </div>
            </div>

            <label className="flex items-start gap-3 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 dark:border-white/[0.07] dark:bg-white/[0.025]">
              <input
                type="checkbox"
                checked={trustProxy}
                onChange={(e) => setTrustProxy(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-600 focus:ring-sky-500"
              />
              <div className="text-xs">
                <span className="font-semibold text-slate-900 dark:text-white">
                  Trust Reverse Proxy Headers (Recommended)
                </span>
                <p className="mt-0.5 text-slate-500 dark:text-slate-400">
                  Keep ON if running behind a reverse proxy or CDN (e.g., Nginx Proxy Manager, Caddy, Traefik, or a cloud proxy) so rate limits,
                  audit logs, and probe origin lookups see real visitor IPs (<code>CF-Connecting-IP</code> /{' '}
                  <code>X-Forwarded-For</code>).
                </p>
              </div>
            </label>

            {/* Required DNS Records Blueprint */}
            <div className="space-y-3 rounded-2xl border border-sky-500/25 bg-sky-500/[0.05] p-4 dark:border-cyan-400/20 dark:bg-cyan-500/[0.05]">
              <div className="flex items-center gap-2 text-xs font-semibold text-sky-900 dark:text-cyan-200">
                <Info className="h-4 w-4 shrink-0 text-sky-500 dark:text-cyan-400" />
                DNS Records You Must Create at Your DNS Provider
              </div>

              <div className="space-y-2.5 text-xs">
                <div className="rounded-xl border border-slate-200/80 bg-white/90 p-3 dark:border-white/[0.07] dark:bg-[#060d18]/75">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-sky-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-sky-700 dark:text-cyan-300">
                        A / CNAME
                      </span>
                      <code className="font-mono font-semibold text-slate-900 dark:text-white">{portalHost}</code>
                      <CopyButton value={portalHost} size="xs" />
                    </div>
                    <span className="rounded-md bg-orange-500/15 px-2 py-0.5 text-[10px] font-semibold text-orange-700 dark:text-orange-300">
                      HTTP Proxy / CDN OK
                    </span>
                  </div>
                  <p className="mt-1.5 leading-relaxed text-slate-600 dark:text-slate-300">
                    <strong>Target:</strong> Your public WAN IP (or DDNS host) → Reverse proxy forwards HTTPS{' '}
                    <code>443</code> to <code>securedns:8080</code>.{' '}
                    <strong>Why:</strong> Serves this web portal, Apple <code>.mobileconfig</code> downloads, and
                    DNS-over-HTTPS (<code>/dns-query/&lt;token&gt;</code>) and can safely sit behind a CDN or WAF proxy.
                  </p>
                </div>

                <div className="rounded-xl border border-amber-500/30 bg-white/90 p-3 dark:border-amber-400/25 dark:bg-[#060d18]/75">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-amber-700 dark:text-amber-300">
                        A RECORD ONLY
                      </span>
                      <code className="font-mono font-semibold text-slate-900 dark:text-white">
                        *.{cleanBaseDomain}
                      </code>
                      <CopyButton value={`*.${cleanBaseDomain}`} size="xs" />
                    </div>
                    <span className="rounded-md bg-slate-500/15 px-2 py-0.5 text-[10px] font-semibold text-slate-700 dark:text-slate-200">
                      DNS Only (Unproxied) REQUIRED
                    </span>
                  </div>
                  <p className="mt-1.5 leading-relaxed text-slate-600 dark:text-slate-300">
                    <strong>Target:</strong> Your public WAN IPv4 address.{' '}
                    <strong>Why:</strong> Android Private DNS &amp; Apple DoT connect directly to TCP port{' '}
                    <code>{dotPort}</code>, which HTTP/CDN proxies cannot pass (disable any proxy toggle for this record). Must be an{' '}
                    <strong>A record (not a CNAME)</strong> so Let&apos;s Encrypt DNS-01 stays inside your DNS zone.
                  </p>
                </div>

                <div className="rounded-xl border border-dashed border-slate-300/90 bg-white/60 p-3 dark:border-white/10 dark:bg-[#060d18]/45">
                  <p className="leading-relaxed text-slate-600 dark:text-slate-300">
                    <strong>Stealth Tip — Leave apex unconfigured:</strong> Do <em>not</em> create a record for bare{' '}
                    <code>{cleanBaseDomain}</code>. Only <code>*.{cleanBaseDomain}</code> should resolve so random
                    scanners hitting the apex get nothing.
                  </p>
                </div>
              </div>

              <div className="rounded-xl border border-slate-200/80 bg-white/80 p-3 text-xs dark:border-white/[0.07] dark:bg-[#060d18]/60">
                <p className="font-semibold text-slate-900 dark:text-white">Router Port Forwards Required</p>
                <ul className="mt-1 list-disc space-y-0.5 pl-4 text-slate-600 dark:text-slate-300">
                  <li>
                    <strong>TCP {dotPort} → host:{dotPort}</strong> (Required for Private DNS / DoT — protected by
                    pre-TLS 0-byte stealth drop &amp; auto-banning)
                  </li>
                  <li>
                    <strong>TCP 443 → reverse proxy:443</strong> (Required for HTTPS Portal &amp; DoH)
                  </li>
                  <li>
                    <strong>Never forward</strong> ports <code>53</code>, <code>8080</code>, <code>8085</code>, or{' '}
                    <code>22</code> to the internet.
                  </li>
                </ul>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/80 pt-4 dark:border-white/[0.07]">
              <button
                type="button"
                onClick={() => goToStep(0)}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                Back
              </button>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => markSkipped('domain')}
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300"
                >
                  <SkipForward className="h-3.5 w-3.5" />
                  Skip for now
                </button>
                <button
                  type="button"
                  disabled={saving}
                  onClick={saveDomainStep}
                  className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-xs font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
                >
                  {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : <Check className="h-4 w-4" />}
                  Save &amp; Continue
                </button>
              </div>
            </div>
          </div>
        )}

        {/* STEP 3: TLS & ACME */}
        {currentStep.id === 'tls' && (
          <div className="space-y-6">
            <div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                Step 2: Wildcard TLS Certificate (Let&apos;s Encrypt ACME)
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                Android Private DNS and Apple iOS/macOS strictly require a <strong>publicly trusted wildcard
                certificate</strong> for <code>*.{cleanBaseDomain}</code>. Self-signed certificates work for local
                testing only.
              </p>
            </div>

            {/* Active cert live status */}
            {data?.certStatus && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200/80 bg-slate-50/80 px-3.5 py-2.5 text-xs dark:border-white/[0.07] dark:bg-white/[0.025]">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusPill
                    status={data.certStatus.selfSigned || data.certStatus.lastError ? 'pending' : 'active'}
                    label={
                      data.certStatus.selfSigned
                        ? 'Self-Signed (Fallback)'
                        : data.certStatus.lastError
                          ? 'Certificate Issue'
                          : `Trusted · ${data.certStatus.mode}`
                    }
                  />
                  {data.certStatus.subject && (
                    <code className="font-mono text-slate-700 dark:text-cyan-300">{data.certStatus.subject}</code>
                  )}
                  {data.certStatus.daysLeft !== undefined && data.certStatus.daysLeft > 0 && !data.certStatus.selfSigned && (
                    <span className="text-slate-500 dark:text-slate-400">({data.certStatus.daysLeft}d left)</span>
                  )}
                </div>
                {data.certStatus.lastError && (
                  <p className="w-full text-rose-600 dark:text-rose-300">{data.certStatus.lastError}</p>
                )}
              </div>
            )}

            {/* Mode Cards */}
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              {[
                {
                  id: 'acme',
                  title: 'Built-in ACME DNS-01',
                  badge: 'Recommended',
                  desc: 'Auto-issues & renews a Let’s Encrypt wildcard cert inside SecureDNS.',
                },
                {
                  id: 'npm',
                  title: 'Nginx Proxy Manager',
                  badge: 'Existing Certs',
                  desc: 'Reuses Let’s Encrypt wildcard certs mounted read-only at /etc/letsencrypt.',
                },
                {
                  id: 'selfsigned',
                  title: 'Self-Signed',
                  badge: 'Testing Only',
                  desc: 'Generates a temporary local cert. Phones will reject it until switched.',
                },
              ].map((m) => (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => setTlsMode(m.id)}
                  className={`rounded-xl border p-3.5 text-left transition ${
                    tlsMode === m.id
                      ? 'border-sky-500 bg-sky-500/10 dark:border-cyan-400 dark:bg-cyan-500/12'
                      : 'border-slate-200 bg-white hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.02] dark:hover:bg-white/[0.05]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-900 dark:text-white">{m.title}</span>
                    <span className="rounded bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-sky-700 dark:text-cyan-300">
                      {m.badge}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] leading-snug text-slate-500 dark:text-slate-400">{m.desc}</p>
                </button>
              ))}
            </div>

            {tlsMode === 'acme' && (
              <div className="space-y-4">
                <div className="rounded-xl border border-sky-500/20 bg-sky-500/[0.05] p-4 text-xs dark:border-cyan-400/20 dark:bg-cyan-500/[0.05]">
                  <p className="font-semibold text-sky-900 dark:text-cyan-200">
                    Why DNS-01 &amp; Which DNS Provider Should I Use?
                  </p>
                  <p className="mt-1 leading-relaxed text-slate-600 dark:text-slate-300">
                    Let&apos;s Encrypt only issues <strong>wildcard certificates</strong> (<code>*.{cleanBaseDomain}</code>)
                    via a <strong>DNS-01 TXT challenge</strong>—SecureDNS creates a temporary{' '}
                    <code>_acme-challenge</code> TXT record via your DNS provider&apos;s API and removes it automatically.{' '}
                    <strong>Cloudflare</strong> is strongly recommended (free DNS plan, fast propagation, fine-grained
                    per-zone API tokens), though 8 other providers are built in.
                  </p>
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <label htmlFor="w-acme-email" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                      ACME Account Email
                    </label>
                    <input
                      id="w-acme-email"
                      type="email"
                      value={acmeEmail}
                      onChange={(e) => setAcmeEmail(e.target.value)}
                      placeholder="you@yourdomain.com"
                      className={inputCls}
                    />
                  </div>
                  <div>
                    <label htmlFor="w-acme-provider" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                      DNS Provider
                    </label>
                    <select
                      id="w-acme-provider"
                      value={acmeDnsProvider}
                      onChange={(e) => setAcmeDnsProvider(e.target.value)}
                      className={inputCls}
                    >
                      {(data?.acmeProviders ?? []).map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.label}{p.id === 'cloudflare' ? ' (Recommended)' : ''}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                {/* Provider-specific setup steps */}
                <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-4 text-xs dark:border-white/[0.07] dark:bg-white/[0.025]">
                  <p className="font-semibold text-slate-900 dark:text-white">
                    How to get your {selectedProvider?.label || 'DNS Provider'} API credentials:
                  </p>
                  <ol className="mt-2 list-decimal space-y-1.5 pl-4 leading-relaxed text-slate-600 dark:text-slate-300">
                    {providerGuideSteps(acmeDnsProvider, rootDomain).map((st, idx) => (
                      <li key={idx}>{st}</li>
                    ))}
                  </ol>
                </div>

                {/* Dynamic provider credential inputs */}
                {selectedProvider && (
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    {selectedProvider.fields.map((f) => {
                      const alreadySet = f.secret && Boolean(data?.settings.acmeDnsCredsSet?.[f.key])
                      return (
                        <div key={f.key}>
                          <div className="mb-1.5 flex items-center justify-between gap-2">
                            <label htmlFor={`w-cred-${f.key}`} className="text-xs font-medium text-slate-700 dark:text-slate-300">
                              {f.label}
                            </label>
                            {alreadySet && <StatusPill status="active" label="Saved" />}
                          </div>
                          <input
                            id={`w-cred-${f.key}`}
                            type={f.secret ? 'password' : 'text'}
                            value={acmeCreds[f.key] ?? ''}
                            onChange={(e) => setAcmeCreds((prev) => ({ ...prev, [f.key]: e.target.value }))}
                            placeholder={alreadySet ? 'Leave blank to keep saved token' : f.placeholder || ''}
                            className={`${inputCls} font-mono`}
                          />
                          {f.help && <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">{f.help}</p>}
                        </div>
                      )
                    })}
                  </div>
                )}

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <label className="flex items-start gap-2.5 rounded-xl border border-slate-200/80 bg-slate-50/60 p-3 text-xs dark:border-white/[0.07] dark:bg-white/[0.02]">
                    <input
                      type="checkbox"
                      checked={acmeDisableCname}
                      onChange={(e) => setAcmeDisableCname(e.target.checked)}
                      className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-600"
                    />
                    <span>
                      <strong className="text-slate-900 dark:text-white">Disable CNAME Support</strong>
                      <span className="mt-0.5 block text-[11px] text-slate-500 dark:text-slate-400">
                        Keep ON (prevents lego from following CNAMEs out of your DNS zone).
                      </span>
                    </span>
                  </label>
                  <label className="flex items-start gap-2.5 rounded-xl border border-slate-200/80 bg-slate-50/60 p-3 text-xs dark:border-white/[0.07] dark:bg-white/[0.02]">
                    <input
                      type="checkbox"
                      checked={acmeStaging}
                      onChange={(e) => setAcmeStaging(e.target.checked)}
                      className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-600"
                    />
                    <span>
                      <strong className="text-slate-900 dark:text-white">Use Let&apos;s Encrypt Staging</strong>
                      <span className="mt-0.5 block text-[11px] text-slate-500 dark:text-slate-400">
                        Enable only for dry-run testing to avoid rate limits; turn OFF for production.
                      </span>
                    </span>
                  </label>
                </div>

                <div>
                  <label htmlFor="w-prop-resolvers" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                    DNS Propagation Resolvers
                  </label>
                  <input
                    id="w-prop-resolvers"
                    type="text"
                    value={acmePropagationResolvers}
                    onChange={(e) => setAcmePropagationResolvers(e.target.value)}
                    placeholder="1.1.1.1:53, 8.8.8.8:53"
                    className={`${inputCls} font-mono`}
                  />
                </div>
              </div>
            )}

            {tlsMode === 'npm' && (
              <div className="space-y-3">
                <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 text-xs leading-relaxed text-slate-600 dark:border-white/[0.07] dark:bg-white/[0.025] dark:text-slate-300">
                  Mount Nginx Proxy Manager&apos;s Let&apos;s Encrypt directory read-only into the container (e.g.,{' '}
                  <code>/path/to/npm/letsencrypt:/etc/letsencrypt:ro</code>) and make sure UID <code>1000</code> can
                  read the wildcard certificate for <code>*.{cleanBaseDomain}</code>.
                </div>
                <div>
                  <label htmlFor="w-npm-dir" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                    NPM Let&apos;s Encrypt Directory
                  </label>
                  <input
                    id="w-npm-dir"
                    type="text"
                    value={tlsNpmDir}
                    onChange={(e) => setTlsNpmDir(e.target.value)}
                    placeholder="/etc/letsencrypt"
                    className={`${inputCls} font-mono`}
                  />
                </div>
              </div>
            )}

            {tlsMode === 'selfsigned' && (
              <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-900 dark:text-amber-200">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
                <span>
                  Self-signed mode is ideal for local evaluation. When ready for phones and tablets, switch to{' '}
                  <strong>Built-in ACME DNS-01</strong> or <strong>Nginx Proxy Manager</strong> under{' '}
                  <strong>Admin → Settings → TLS &amp; Certificates</strong>.
                </span>
              </div>
            )}

            <div>
              <label htmlFor="w-mc-sign" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Apple <code>.mobileconfig</code> Profile Signing
              </label>
              <select
                id="w-mc-sign"
                value={mobileconfigSignMode}
                onChange={(e) => setMobileconfigSignMode(e.target.value)}
                className={inputCls}
              >
                <option value="auto">Auto — Sign with active trusted TLS certificate (Recommended)</option>
                <option value="off">Off — Unsigned profiles</option>
                <option value="custom">Custom — Configure custom PEM certificate in Settings later</option>
              </select>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/80 pt-4 dark:border-white/[0.07]">
              <button
                type="button"
                onClick={() => goToStep(1)}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                Back
              </button>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => markSkipped('tls')}
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300"
                >
                  <SkipForward className="h-3.5 w-3.5" />
                  Skip for now
                </button>
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => saveTlsStep(true)}
                  className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-xs font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
                >
                  {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : <Check className="h-4 w-4" />}
                  {tlsMode === 'acme' ? 'Save & Issue Certificate' : 'Save & Continue'}
                </button>
              </div>
            </div>
          </div>
        )}

        {/* STEP 4: PI-HOLE v6 */}
        {currentStep.id === 'pihole' && (
          <div className="space-y-6">
            <div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                Step 3: Connect to Pi-hole v6
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                Connect SecureDNS to your Pi-hole server so every phone, tablet, and computer gets ad-blocking and
                shows up individually in your Pi-hole query log.
              </p>
            </div>

            {/* Pi-hole prep checklist */}
            <div className="space-y-2.5 rounded-2xl border border-sky-500/20 bg-sky-500/[0.05] p-4 text-xs dark:border-cyan-400/20 dark:bg-cyan-500/[0.05]">
              <p className="font-semibold text-sky-900 dark:text-cyan-200">
                Quick Setup Inside Pi-hole (Do These First):
              </p>
              <ol className="list-decimal space-y-1.5 pl-4 leading-relaxed text-slate-600 dark:text-slate-300">
                <li>
                  <strong>Turn on per-device tracking:</strong> In Pi-hole, go to{' '}
                  <strong>Settings → All Settings</strong> (switch to <strong>Expert</strong> mode in the top-right) →{' '}
                  <strong>DNS</strong>, and enable <code>dns.EDNS0ECS</code>. This lets Pi-hole show each device
                  separately.
                </li>
                <li>
                  <strong>Create an App Password:</strong> In Pi-hole, go to{' '}
                  <strong>Settings → Web interface / API</strong> (Expert mode), click{' '}
                  <strong>Configure app password</strong>, copy the password, and make sure{' '}
                  <code>webserver.api.app_sudo</code> is enabled so SecureDNS can register device names.
                </li>
                <li>
                  <strong>Allow queries from SecureDNS:</strong> In Pi-hole{' '}
                  <strong>Settings → DNS → Interface settings</strong>, choose <strong>Permit all origins</strong> if
                  SecureDNS runs on a different device, subnet, or container network than Pi-hole.
                </li>
              </ol>
            </div>

            {/* Address examples callout */}
            <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 text-xs dark:border-white/[0.07] dark:bg-white/[0.025]">
              <p className="font-semibold text-slate-900 dark:text-white">Which address should I enter?</p>
              <ul className="mt-1.5 space-y-1 leading-relaxed text-slate-600 dark:text-slate-300">
                <li>
                  <strong>Separate device (e.g., Raspberry Pi or server):</strong> Use its LAN IP, such as{' '}
                  <code>192.168.1.10:53</code> and <code>http://192.168.1.10</code> (include <code>:port</code> if
                  Pi-hole&apos;s web UI uses a custom port).
                </li>
                <li>
                  <strong>Same machine / Docker host:</strong> Use your server&apos;s LAN IP (or{' '}
                  <code>host.docker.internal</code> if Docker host networking is enabled).
                </li>
                <li>
                  <strong>Same Docker network:</strong> Use the Pi-hole container name, e.g.,{' '}
                  <code>pihole:53</code> and <code>http://pihole</code>.
                </li>
              </ul>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="w-ph-dns" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Pi-hole DNS Address
                </label>
                <input
                  id="w-ph-dns"
                  type="text"
                  value={piholeDnsAddr}
                  onChange={(e) => setPiholeDnsAddr(e.target.value)}
                  placeholder="192.168.1.10:53"
                  className={`${inputCls} font-mono`}
                />
                <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  IP or hostname of your Pi-hole server with port 53.
                </p>
              </div>
              <div>
                <label htmlFor="w-ph-api" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Pi-hole Web / API URL
                </label>
                <input
                  id="w-ph-api"
                  type="url"
                  value={piholeApiUrl}
                  onChange={(e) => setPiholeApiUrl(e.target.value)}
                  placeholder="http://192.168.1.10"
                  className={`${inputCls} font-mono`}
                />
                <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  Same address you open in your browser for Pi-hole (without <code>/admin</code>).
                </p>
              </div>
              <div>
                <div className="mb-1.5 flex items-center justify-between gap-2">
                  <label htmlFor="w-ph-pw" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Pi-hole App Password
                  </label>
                  {data?.settings.piholeApiPasswordSet && <StatusPill status="active" label="Saved" />}
                </div>
                <input
                  id="w-ph-pw"
                  type="password"
                  value={piholeApiPassword}
                  onChange={(e) => setPiholeApiPassword(e.target.value)}
                  placeholder={data?.settings.piholeApiPasswordSet ? 'Leave blank to keep saved password' : 'Paste Pi-hole app password'}
                  className={`${inputCls} font-mono`}
                />
              </div>
              <div>
                <label htmlFor="w-subnet" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Private Device IP Range (Virtual Subnet)
                </label>
                <input
                  id="w-subnet"
                  type="text"
                  value={deviceSubnetPrefix}
                  onChange={(e) => setDeviceSubnetPrefix(e.target.value)}
                  placeholder="198.18.200.0/24"
                  className={`${inputCls} font-mono`}
                />
                <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  Each device gets a virtual IP from this range so Pi-hole tracks it individually. The default works
                  for most homes; use <code>198.18.200.0/24</code> if you run Tailscale.
                </p>
              </div>
              <div className="sm:col-span-2">
                <label htmlFor="w-fallback" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Public Fallback DNS (Optional)
                </label>
                <input
                  id="w-fallback"
                  type="text"
                  value={upstreamFallbackDns}
                  onChange={(e) => setUpstreamFallbackDns(e.target.value)}
                  placeholder="1.1.1.1:53"
                  className={`${inputCls} font-mono`}
                />
                <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  Optional public DNS used when a device is away from home and needs the public IP of a domain you also
                  host locally.
                </p>
              </div>
            </div>

            {/* Live Connection Test */}
            <div className="space-y-3 rounded-xl border border-slate-200/80 bg-slate-50/70 p-4 dark:border-white/[0.07] dark:bg-white/[0.025]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Verify Pi-hole Connectivity Before Saving
                </span>
                <button
                  type="button"
                  disabled={testingPihole}
                  onClick={handleTestPihole}
                  className="inline-flex min-h-[34px] items-center gap-1.5 rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-1 text-xs font-semibold text-sky-700 hover:bg-sky-500/20 disabled:opacity-50 dark:text-cyan-300"
                >
                  {testingPihole ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <TestTube2 className="h-3.5 w-3.5" />}
                  Test Connection
                </button>
              </div>
              {piholeTest && (
                <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-3">
                  <div className="flex items-center gap-2 rounded-lg bg-white/80 px-3 py-2 dark:bg-[#060d18]/70">
                    {piholeTest.dnsReachable ? (
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />
                    ) : (
                      <XCircle className="h-4 w-4 shrink-0 text-rose-500" />
                    )}
                    <span className="truncate">
                      DNS: {piholeTest.dnsReachable ? `OK (${piholeTest.dnsLatencyMs}ms)` : piholeTest.dnsError || 'Failed'}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 rounded-lg bg-white/80 px-3 py-2 dark:bg-[#060d18]/70">
                    {piholeTest.apiConnected ? (
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />
                    ) : (
                      <XCircle className="h-4 w-4 shrink-0 text-rose-500" />
                    )}
                    <span className="truncate">
                      API: {piholeTest.apiConnected ? 'Authenticated' : piholeTest.apiError || 'Failed'}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 rounded-lg bg-white/80 px-3 py-2 dark:bg-[#060d18]/70">
                    {piholeTest.edns0ECSEnabled ? (
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />
                    ) : (
                      <AlertTriangle className="h-4 w-4 shrink-0 text-amber-500" />
                    )}
                    <span className="truncate">
                      EDNS0 ECS: {piholeTest.edns0ECSEnabled === true ? 'Enabled' : piholeTest.edns0ECSEnabled === false ? 'Disabled' : 'Unknown'}
                    </span>
                  </div>
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/80 pt-4 dark:border-white/[0.07]">
              <button
                type="button"
                onClick={() => goToStep(2)}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                Back
              </button>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => markSkipped('pihole')}
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300"
                >
                  <SkipForward className="h-3.5 w-3.5" />
                  Skip for now
                </button>
                <button
                  type="button"
                  disabled={saving}
                  onClick={savePiholeStep}
                  className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-xs font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
                >
                  {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : <Check className="h-4 w-4" />}
                  Save &amp; Continue
                </button>
              </div>
            </div>
          </div>
        )}

        {/* STEP 5: LOCAL DNS SHIELD & PROBE RETENTION */}
        {currentStep.id === 'shield' && (
          <div className="space-y-6">
            <div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                Step 4: Local DNS Shield &amp; Probe Retention
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                Local DNS Shield blocks remote devices from discovering or resolving your internal LAN hostnames
                and private IPs (while preserving <code>0.0.0.0</code> / <code>::</code> for Pi-hole ad-blocking).
                The defaults are already secure—tweak only if needed.
              </p>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Trusted LAN CIDRs (for per-device &ldquo;LAN Only&rdquo; mode)
              </label>
              <div className="mb-2 flex flex-wrap gap-1.5">
                {trustedLanCidrs.map((cidr) => (
                  <span
                    key={cidr}
                    className="inline-flex items-center gap-1 rounded-lg border border-sky-500/25 bg-sky-500/10 px-2.5 py-1 font-mono text-xs text-sky-800 dark:border-cyan-400/25 dark:text-cyan-200"
                  >
                    {cidr}
                    <button
                      type="button"
                      onClick={() => setTrustedLanCidrs((prev) => prev.filter((c) => c !== cidr))}
                      className="rounded p-0.5 hover:bg-sky-500/20"
                      aria-label={`Remove ${cidr}`}
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </span>
                ))}
              </div>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={trustedCidrInput}
                  onChange={(e) => setTrustedCidrInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault()
                      addTrustedCidr()
                    }
                  }}
                  placeholder="Add CIDR (e.g. 10.1.1.0/24)"
                  className={`${inputCls} font-mono`}
                />
                <button
                  type="button"
                  onClick={addTrustedCidr}
                  className="inline-flex shrink-0 items-center gap-1 rounded-xl border border-slate-200 bg-white px-3.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add
                </button>
              </div>
            </div>

            <div>
              <label htmlFor="w-suffixes" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Blocked Local Domain Suffixes (comma-separated)
              </label>
              <input
                id="w-suffixes"
                type="text"
                value={localBlockedSuffixes}
                onChange={(e) => setLocalBlockedSuffixes(e.target.value)}
                placeholder=".local, .lan, .home, .home.arpa, .internal, .localdomain, .dnsrelay"
                className={`${inputCls} font-mono`}
              />
            </div>

            <div>
              <label htmlFor="w-retention" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Blocked Probe Log Retention (Days)
              </label>
              <div className="flex items-center gap-2.5">
                <input
                  id="w-retention"
                  type="number"
                  min={1}
                  max={365}
                  value={probeRetentionDays}
                  onChange={(e) => setProbeRetentionDays(e.target.value)}
                  className={`${inputCls} max-w-[140px] font-mono`}
                />
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  days (persists Stealth &amp; Probes history across reboots)
                </span>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/80 pt-4 dark:border-white/[0.07]">
              <button
                type="button"
                onClick={() => goToStep(3)}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                Back
              </button>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => markSkipped('shield')}
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300"
                >
                  <SkipForward className="h-3.5 w-3.5" />
                  Keep Defaults &amp; Skip
                </button>
                <button
                  type="button"
                  disabled={saving}
                  onClick={saveShieldStep}
                  className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-xs font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
                >
                  {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : <Check className="h-4 w-4" />}
                  Save &amp; Continue
                </button>
              </div>
            </div>
          </div>
        )}

        {/* STEP 6: GOOGLE SIGN-IN (OPTIONAL) */}
        {currentStep.id === 'google' && (
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                  Step 5: Google Sign-In (Optional)
                </h2>
                <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                  Allow friends &amp; family to sign in with Google and request devices (requiring your approval).
                  Skip this step if only you will use the portal with your local admin account.
                </p>
              </div>
              <StatusPill status="info" label="Optional" />
            </div>

            <div className="space-y-2.5 rounded-2xl border border-sky-500/20 bg-sky-500/[0.05] p-4 text-xs dark:border-cyan-400/20 dark:bg-cyan-500/[0.05]">
              <p className="font-semibold text-sky-900 dark:text-cyan-200">
                How to create Google OAuth 2.0 credentials:
              </p>
              <ol className="list-decimal space-y-1.5 pl-4 leading-relaxed text-slate-600 dark:text-slate-300">
                <li>
                  Open <strong>Google Cloud Console → APIs &amp; Services → OAuth consent screen</strong> and configure
                  your app name (External or Internal) and authorized domain.
                </li>
                <li>
                  Go to <strong>Credentials → Create Credentials → OAuth client ID → Web application</strong>.
                </li>
                <li>
                  Under <strong>Authorized redirect URIs</strong>, add this exact URL:
                  <div className="mt-1.5 flex flex-wrap items-center gap-2 rounded-lg border border-slate-200/80 bg-white px-2.5 py-1.5 dark:border-white/10 dark:bg-[#060d18]">
                    <code className="break-all font-mono text-[11px] text-slate-900 dark:text-cyan-300">
                      {redirectUri}
                    </code>
                    <CopyButton value={redirectUri} size="xs" />
                  </div>
                </li>
                <li>Copy the generated <strong>Client ID</strong> and <strong>Client Secret</strong> below.</li>
              </ol>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="w-gid" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Google Client ID
                </label>
                <input
                  id="w-gid"
                  type="text"
                  value={googleClientId}
                  onChange={(e) => setGoogleClientId(e.target.value)}
                  placeholder="1234567890-xxxx.apps.googleusercontent.com"
                  className={`${inputCls} font-mono`}
                />
              </div>
              <div>
                <div className="mb-1.5 flex items-center justify-between gap-2">
                  <label htmlFor="w-gsec" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Google Client Secret
                  </label>
                  {data?.settings.googleClientSecretSet && <StatusPill status="active" label="Saved" />}
                </div>
                <input
                  id="w-gsec"
                  type="password"
                  value={googleClientSecret}
                  onChange={(e) => setGoogleClientSecret(e.target.value)}
                  placeholder={data?.settings.googleClientSecretSet ? 'Leave blank to keep saved secret' : 'GOCSPX-...'}
                  className={`${inputCls} font-mono`}
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/80 pt-4 dark:border-white/[0.07]">
              <button
                type="button"
                onClick={() => goToStep(4)}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                Back
              </button>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => markSkipped('google')}
                  className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300"
                >
                  <SkipForward className="h-3.5 w-3.5" />
                  Skip for now
                </button>
                <button
                  type="button"
                  disabled={saving}
                  onClick={saveGoogleStep}
                  className="inline-flex min-h-[40px] items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2 text-xs font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
                >
                  {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : <Check className="h-4 w-4" />}
                  Save &amp; Continue
                </button>
              </div>
            </div>
          </div>
        )}

        {/* STEP 7: DISCORD & FINISH */}
        {currentStep.id === 'discord' && (
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                  Step 6: Discord Approvals (Optional) &amp; Finish
                </h2>
                <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                  Receive instant Discord embeds with 1-click Approve / Deny buttons whenever a new user or device
                  requests access. Skip this if you prefer approving directly inside the web Admin Console.
                </p>
              </div>
              <StatusPill status="info" label="Optional" />
            </div>

            <div className="space-y-2 rounded-2xl border border-sky-500/20 bg-sky-500/[0.05] p-4 text-xs dark:border-cyan-400/20 dark:bg-cyan-500/[0.05]">
              <p className="font-semibold text-sky-900 dark:text-cyan-200">
                How to set up a Discord Bot for 1-click approvals:
              </p>
              <ol className="list-decimal space-y-1.5 pl-4 leading-relaxed text-slate-600 dark:text-slate-300">
                <li>
                  Open <strong>discord.com/developers/applications → New Application</strong> (give it its own dedicated
                  bot—do not reuse another bot&apos;s token).
                </li>
                <li>
                  Go to the <strong>Bot</strong> tab → click <strong>Reset Token</strong> and copy the Bot Token.
                </li>
                <li>
                  Under <strong>OAuth2 → URL Generator</strong>, check scope <code>bot</code> and permissions{' '}
                  <strong>Send Messages</strong>, <strong>Embed Links</strong>, and{' '}
                  <strong>Read Message History</strong>, then open the generated URL to invite the bot to your server.
                </li>
                <li>
                  In Discord, enable <strong>Settings → Advanced → Developer Mode</strong>, then right-click your
                  approvals channel → <strong>Copy Channel ID</strong>, and right-click your username →{' '}
                  <strong>Copy User ID</strong>.
                </li>
                <li>
                  <em>Prefer alerts only?</em> Leave Bot Token empty and paste a channel{' '}
                  <strong>Webhook URL</strong> instead.
                </li>
              </ol>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <div className="mb-1.5 flex items-center justify-between gap-2">
                  <label htmlFor="w-dbot" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Discord Bot Token
                  </label>
                  {data?.settings.discordBotTokenSet && <StatusPill status="active" label="Saved" />}
                </div>
                <input
                  id="w-dbot"
                  type="password"
                  value={discordBotToken}
                  onChange={(e) => setDiscordBotToken(e.target.value)}
                  placeholder={data?.settings.discordBotTokenSet ? 'Leave blank to keep saved token' : 'Paste bot token'}
                  className={`${inputCls} font-mono`}
                />
              </div>
              <div>
                <label htmlFor="w-dchan" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Approvals Channel ID
                </label>
                <input
                  id="w-dchan"
                  type="text"
                  value={discordChannelId}
                  onChange={(e) => setDiscordChannelId(e.target.value)}
                  placeholder="123456789012345678"
                  className={`${inputCls} font-mono`}
                />
              </div>
              <div>
                <label htmlFor="w-dusers" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Allowed Admin Discord User IDs (comma-separated)
                </label>
                <input
                  id="w-dusers"
                  type="text"
                  value={discordAllowedUserIds}
                  onChange={(e) => setDiscordAllowedUserIds(e.target.value)}
                  placeholder="123456789012345678"
                  className={`${inputCls} font-mono`}
                />
              </div>
              <div>
                <div className="mb-1.5 flex items-center justify-between gap-2">
                  <label htmlFor="w-dhook" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Webhook URL (Optional Fallback)
                  </label>
                  {data?.settings.discordWebhookUrlSet && <StatusPill status="active" label="Saved" />}
                </div>
                <input
                  id="w-dhook"
                  type="password"
                  value={discordWebhookUrl}
                  onChange={(e) => setDiscordWebhookUrl(e.target.value)}
                  placeholder={data?.settings.discordWebhookUrlSet ? 'Leave blank to keep saved webhook' : 'https://discord.com/api/webhooks/...'}
                  className={`${inputCls} font-mono`}
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={saving || testingDiscord}
                onClick={() => saveDiscordStep(false)}
                className="inline-flex min-h-[36px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
              >
                {saving && !testingDiscord ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Check className="h-3.5 w-3.5" />}
                Save Discord Settings
              </button>
              <button
                type="button"
                disabled={saving || testingDiscord}
                onClick={() => saveDiscordStep(true)}
                className="inline-flex min-h-[36px] items-center gap-1.5 rounded-xl border border-sky-500/30 bg-sky-500/10 px-3.5 py-1.5 text-xs font-semibold text-sky-700 hover:bg-sky-500/20 disabled:opacity-50 dark:text-cyan-300"
              >
                {testingDiscord ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />}
                Save &amp; Send Test Message
              </button>
            </div>

            {/* Setup Summary Checklist */}
            <div className="rounded-2xl border border-slate-200/80 bg-slate-50/70 p-4 dark:border-white/[0.07] dark:bg-white/[0.025]">
              <div className="mb-3 flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-white">
                <ShieldCheck className="h-4 w-4 text-emerald-500" />
                Setup Summary (You can change any item later under Admin → Settings)
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {[
                  { idx: 1, label: 'Portal URL & DNS Domain', ok: stepCompleteMap.domain, optional: false },
                  { idx: 2, label: 'Trusted Wildcard TLS Certificate', ok: stepCompleteMap.tls, optional: false },
                  { idx: 3, label: 'Pi-hole v6 API Connected', ok: stepCompleteMap.pihole, optional: false },
                  { idx: 4, label: 'Local DNS Shield & Retention', ok: true, optional: false },
                  { idx: 5, label: 'Google Sign-In', ok: stepCompleteMap.google, optional: true },
                  { idx: 6, label: 'Discord Approvals', ok: stepCompleteMap.discord, optional: true },
                ].map((row) => (
                  <div
                    key={row.label}
                    className="flex items-center justify-between gap-2 rounded-xl border border-slate-200/70 bg-white/85 px-3 py-2 text-xs dark:border-white/[0.07] dark:bg-[#060d18]/65"
                  >
                    <span className="flex items-center gap-2 text-slate-800 dark:text-slate-200">
                      {row.ok ? (
                        <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />
                      ) : (
                        <AlertTriangle className="h-4 w-4 shrink-0 text-amber-500" />
                      )}
                      <span>
                        {row.label}{' '}
                        {row.optional && !row.ok && (
                          <span className="text-[10px] text-slate-400">(optional)</span>
                        )}
                      </span>
                    </span>
                    {!row.ok && (
                      <button
                        type="button"
                        onClick={() => goToStep(row.idx)}
                        className="text-[11px] font-semibold text-sky-600 hover:underline dark:text-cyan-300"
                      >
                        Configure
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/80 pt-4 dark:border-white/[0.07]">
              <button
                type="button"
                onClick={() => goToStep(5)}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                Back
              </button>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={finishing}
                  onClick={() => handleFinishWizard('/')}
                  className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-60 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-200"
                >
                  Finish &amp; Register My First Device
                </button>
                <button
                  type="button"
                  disabled={finishing}
                  onClick={() => handleFinishWizard('/admin')}
                  className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 px-5 py-2 text-sm font-semibold text-white shadow-sm shadow-sky-500/25 transition hover:from-cyan-400 hover:to-blue-500 disabled:opacity-60"
                >
                  {finishing ? <Loader2 className="h-4 w-4 animate-spin" /> : <Rocket className="h-4 w-4" />}
                  Finish Setup &amp; Open Admin
                </button>
              </div>
            </div>
          </div>
        )}
      </Card>
    </div>
  )
}

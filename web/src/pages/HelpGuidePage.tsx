import { useEffect, useMemo, useState, type ReactNode } from 'react'
import {
  Archive,
  BookOpen,
  Container,
  Globe,
  HelpCircle,
  KeyRound,
  Lock,
  MessageSquare,
  Radio,
  Search,
  Server,
  Shield,
  Smartphone,
  Sparkles,
  Users,
} from 'lucide-react'
import { api } from '../api'
import { Card, CopyButton } from '../components/UI'
import type { AdminSettingsResponse, AuthStatus } from '../types'

interface GuideSection {
  id: string
  title: string
  audience: 'all' | 'admin'
  icon: typeof BookOpen
  keywords: string
  summary: string
  content: ReactNode
}

function extractPort(listenAddr: string | undefined, fallback: string): string {
  if (!listenAddr) return fallback
  const trimmed = listenAddr.trim()
  const idx = trimmed.lastIndexOf(':')
  if (idx === -1 || idx === trimmed.length - 1) return fallback
  const port = trimmed.slice(idx + 1).trim()
  return /^\d+$/.test(port) ? port : fallback
}

function extractHost(urlStr: string, fallback: string): string {
  if (!urlStr) return fallback
  try {
    const parsed = new URL(urlStr)
    return parsed.host || fallback
  } catch {
    return fallback
  }
}

function LiveConfigRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
      <span className="text-slate-500 dark:text-slate-400">{label}</span>
      <code className="break-all font-mono text-sky-700 dark:text-cyan-300">{value}</code>
    </div>
  )
}

function CodeCard({ label, code }: { label: string; code: string }) {
  return (
    <div className="rounded-xl border border-slate-200/80 bg-slate-50 p-3 dark:border-sky-400/15 dark:bg-[#060d18]">
      <div className="mb-2 flex items-center justify-between gap-2">
        <span className="text-[11px] font-semibold text-slate-600 dark:text-slate-300">{label}</span>
        <CopyButton value={code} label="Copy" size="xs" />
      </div>
      <pre className="overflow-x-auto font-mono text-[11px] leading-relaxed text-sky-800 dark:text-cyan-300">
        {code}
      </pre>
    </div>
  )
}

export function HelpGuidePage({
  authStatus,
  onNavigateAdminSettings,
  onLaunchWizard,
}: {
  authStatus: AuthStatus
  onNavigateAdminSettings?: (section?: string) => void
  onLaunchWizard?: () => void
}) {
  const isAdmin = authStatus.user?.role === 'admin'
  const [search, setSearch] = useState('')
  const [adminSettings, setAdminSettings] = useState<AdminSettingsResponse | null>(null)

  useEffect(() => {
    if (!isAdmin) return
    let cancelled = false
    api
      .getAdminSettings()
      .then((res) => {
        if (!cancelled) setAdminSettings(res)
      })
      .catch(() => {
        // Leave fallback placeholders if settings cannot be fetched.
      })
    return () => {
      cancelled = true
    }
  }, [isAdmin])

  const portalUrl = (adminSettings?.settings.portalUrl || authStatus.portalUrl || window.location.origin).replace(/\/+$/, '')
  const portalHost = extractHost(portalUrl, 'securedns.yourdomain.com')
  const baseDomain = adminSettings?.settings.dnsBaseDomain || authStatus.dnsBaseDomain || 'dns.yourdomain.com'
  const googleRedirect = adminSettings?.settings.googleRedirectUri || `${portalUrl}/api/auth/google/callback`

  const dataDir = adminSettings?.containerInfo.dataDir || '/data'
  const dotPort = extractPort(adminSettings?.containerInfo.dotListen, '853')
  const httpPort = extractPort(adminSettings?.containerInfo.httpListen, '8080')
  const tz = adminSettings?.containerInfo.tz || ''
  const masterKeySource = adminSettings?.containerInfo.masterKeySource || 'file'
  const requireMasterKey = Boolean(adminSettings?.containerInfo.requireMasterKey)

  const piholeDnsAddr = adminSettings?.settings.piholeDnsAddr || '127.0.0.1:53'
  const piholeApiUrl = adminSettings?.settings.piholeApiUrl || ''
  const deviceSubnetPrefix = adminSettings?.settings.deviceSubnetPrefix || '198.18.200.0/24'
  const edns0EcsEnabled = adminSettings?.piholeHealth?.edns0ECSEnabled

  const tlsMode = adminSettings?.settings.tlsMode || 'selfsigned'
  const acmeDnsProvider = adminSettings?.settings.acmeDnsProvider || 'cloudflare'
  const acmeDisableCname = adminSettings?.settings.acmeDisableCname ?? true
  const acmePropagationResolvers = adminSettings?.settings.acmePropagationResolvers || '1.1.1.1:53, 8.8.8.8:53'
  const tlsNpmDir = adminSettings?.settings.tlsNpmLetsEncryptDir || '/etc/letsencrypt'
  const mobileconfigSignMode = adminSettings?.settings.mobileconfigSignMode || 'auto'
  const mobileconfigSignActive = Boolean(adminSettings?.settings.mobileconfigSignActive)
  const mobileconfigSignActiveSigner = adminSettings?.settings.mobileconfigSignActiveSigner || ''

  const googleConfigured = adminSettings?.checklist.googleConfigured
  const googleEnabled = authStatus.googleEnabled

  const discordStatus = adminSettings?.discordStatus
  const discordChannelId = adminSettings?.settings.discordChannelId || ''
  const discordConfigured = adminSettings?.checklist.discordConfigured

  const trustProxy = adminSettings?.settings.trustProxy
  const localBlockedSuffixes = adminSettings?.settings.localBlockedSuffixes || ''
  const trustedLanCidrs = adminSettings?.settings.trustedLanCidrs || ''
  const upstreamFallbackDns = adminSettings?.settings.upstreamFallbackDns || ''
  const probeRetentionDays = adminSettings?.settings.probeRetentionDays ?? 30

  const dockerRunSnippet = [
    'docker run -d --name securedns \\',
    '  --restart unless-stopped \\',
    `  -p ${dotPort}:${dotPort} \\`,
    `  -p ${httpPort}:${httpPort} \\`,
    `  -v /path/to/securedns-data:${dataDir} \\`,
    ...(tz ? [`  -e TZ=${tz} \\`] : []),
    '  --add-host=host.docker.internal:host-gateway \\',
    '  ghcr.io/pressstartnz/securedns:latest',
  ].join('\n')

  const subnetOverlapsTailscale = deviceSubnetPrefix.startsWith('100.64.')

  const discordSummaryText = !adminSettings
    ? ''
    : discordStatus?.botConnected
      ? 'Connected (Bot)'
      : discordStatus?.botConfigured
        ? 'Bot configured'
        : discordStatus?.webhookConfigured
          ? 'Webhook fallback configured'
          : discordConfigured
            ? 'Configured'
            : 'Not configured'

  const ednsStatusText =
    edns0EcsEnabled === true ? 'Enabled' : edns0EcsEnabled === false ? 'Disabled' : 'Unknown'

  const sections: GuideSection[] = useMemo(
    () => [
      {
        id: 'getting-started',
        title: 'Getting Started (Users)',
        audience: 'all',
        icon: BookOpen,
        keywords: 'start welcome pending approval register device',
        summary: 'How SecureDNS works from sign-in to encrypted ad-blocking on your devices.',
        content: (
          <ol className="list-decimal space-y-2 pl-5 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            <li>
              {googleEnabled
                ? 'Sign in using your Google account (or email/password if provided) and wait for administrator approval if this is your first visit.'
                : 'Sign in using your email and password provided by the administrator.'}
            </li>
            <li>Set up multi-factor authentication (Passkey/biometrics or an Authenticator app) and save your single-use recovery codes.</li>
            <li>Open <strong>My Devices → Register Device</strong>, name your phone or laptop, and wait for approval.</li>
            <li>Once active, copy your DoT hostname or DoH URL directly from the device card (toggle between <strong>DoT</strong> and <strong>DoH</strong> as needed), or open the device&apos;s <strong>Setup Guide</strong> for step-by-step instructions and Apple <code>.mobileconfig</code> downloads.</li>
          </ol>
        ),
      },
      {
        id: 'what-is-dot-doh',
        title: 'What are DoT and DoH?',
        audience: 'all',
        icon: Radio,
        keywords: 'dot doh dns over tls dns over https encrypted dns port 853 443 isp privacy difference comparison',
        summary: 'Plain-English guide to encrypted DNS and when to use DoT vs DoH.',
        content: (
          <div className="space-y-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            <p>
              Traditional DNS sends every website lookup in plain text over UDP port <code>53</code>, which allows ISPs, public Wi-Fi operators, and mobile carriers to see or tamper with the domains you visit. SecureDNS encrypts every lookup between your device and your Pi-hole using either <strong>DoT</strong> or <strong>DoH</strong>.
            </p>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 text-xs leading-relaxed text-slate-600 dark:border-white/[0.07] dark:bg-white/[0.025] dark:text-slate-300">
                <p className="mb-1.5 font-semibold text-slate-900 dark:text-white">
                  DoT — DNS-over-TLS (<code className="font-mono text-sky-700 dark:text-cyan-300">TCP {dotPort}</code>)
                </p>
                <p>
                  Wraps DNS queries in a dedicated TLS tunnel on port <code>{dotPort}</code>. Used natively by <strong>Android Private DNS</strong> (<code>&lt;token&gt;.{baseDomain}</code>) and <strong>Apple <code>.mobileconfig</code> (DoT)</strong> profiles. It has low overhead and protects all apps system-wide, though strict hotel or corporate Wi-Fi networks sometimes block port <code>{dotPort}</code>.
                </p>
              </div>
              <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 text-xs leading-relaxed text-slate-600 dark:border-white/[0.07] dark:bg-white/[0.025] dark:text-slate-300">
                <p className="mb-1.5 font-semibold text-slate-900 dark:text-white">
                  DoH — DNS-over-HTTPS (<code className="font-mono text-sky-700 dark:text-cyan-300">TCP 443</code>)
                </p>
                <p>
                  Sends DNS queries inside standard HTTPS web requests (<code>{portalUrl}/dns-query/&lt;token&gt;</code>). Used by <strong>Chrome, Edge, Firefox, Windows</strong>, and <strong>Apple <code>.mobileconfig</code> (DoH)</strong> profiles. Because it blends in with normal web traffic on port <code>443</code>, it works reliably even on restrictive Wi-Fi networks that block port <code>{dotPort}</code>.
                </p>
              </div>
            </div>
            <div className="rounded-xl border border-sky-500/25 bg-sky-500/5 p-3 text-xs leading-relaxed text-slate-700 dark:border-cyan-400/20 dark:bg-cyan-400/5 dark:text-slate-200">
              <strong>Which should I pick?</strong> Use <strong>DoT</strong> for Android Private DNS (system-wide) and Apple devices on normal networks. Use <strong>DoH</strong> for browsers, Windows desktops, or Apple devices on restrictive hotel/corporate Wi-Fi that blocks port <code>{dotPort}</code>.
            </div>
          </div>
        ),
      },
      {
        id: 'device-setup',
        title: 'Setting Up Your Devices (Android, iOS, macOS, Windows)',
        audience: 'all',
        icon: Smartphone,
        keywords: 'android ios iphone ipad macos windows chrome edge firefox mobileconfig dot doh private dns',
        summary: 'Step-by-step instructions for every platform.',
        content: (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 text-xs leading-relaxed text-slate-600 dark:border-white/[0.07] dark:bg-white/[0.025] dark:text-slate-300">
              <p className="mb-1 font-semibold text-slate-900 dark:text-white">Android (9+)</p>
              Settings → Network &amp; internet → <strong>Private DNS</strong> → Private DNS provider hostname → paste your exact hostname (format: <code>&lt;token&gt;.{baseDomain}</code>, no <code>https://</code> prefix) and tap Save.
            </div>
            <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 text-xs leading-relaxed text-slate-600 dark:border-white/[0.07] dark:bg-white/[0.025] dark:text-slate-300">
              <p className="mb-1 font-semibold text-slate-900 dark:text-white">iOS / iPadOS / macOS</p>
              Tap <strong>Download .mobileconfig</strong> in the Setup Guide (works in Safari and Chrome on iOS) — choose either <strong>DoT</strong> or <strong>DoH</strong> if you roam onto restrictive Wi-Fi. Then open Settings → Profile Downloaded → Install.
            </div>
            <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 text-xs leading-relaxed text-slate-600 dark:border-white/[0.07] dark:bg-white/[0.025] dark:text-slate-300">
              <p className="mb-1 font-semibold text-slate-900 dark:text-white">Windows &amp; Browsers (Chrome, Edge, Firefox)</p>
              Enable <strong>Secure DNS / DNS over HTTPS</strong> → Custom → paste your unique DoH URL from the device card or Setup Guide (format: <code>{portalUrl}/dns-query/&lt;token&gt;</code>). On Windows, browser Secure DNS is the easiest option since it natively supports tokenized DoH paths.
            </div>
            <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3.5 text-xs leading-relaxed text-slate-600 dark:border-white/[0.07] dark:bg-white/[0.025] dark:text-slate-300">
              <p className="mb-1 font-semibold text-slate-900 dark:text-white">Pending Devices Are Hidden</p>
              Hostnames and download profiles stay hidden until an administrator approves the device so your phone won&apos;t connect early and get auto-banned.
            </div>
            <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs leading-relaxed text-amber-900 md:col-span-2 dark:border-amber-400/25 dark:text-amber-100">
              <p className="mb-1 font-semibold text-amber-950 dark:text-amber-200">Do Not Share or Reuse Private DNS Hostnames</p>
              Each Private DNS hostname, DoH URL, and <code>.mobileconfig</code> profile is issued for <strong>one device only</strong> and acts like a password. Do not share it with anyone or install it on multiple devices—register each device separately, otherwise it may be disabled.
            </div>
          </div>
        ),
      },
      {
        id: 'mfa-help',
        title: 'MFA, Passkeys & Recovery Codes',
        audience: 'all',
        icon: KeyRound,
        keywords: 'mfa passkey webauthn totp authenticator recovery codes 2fa',
        summary: 'Keep your account locked down with phishing-resistant sign-in.',
        content: (
          <div className="space-y-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            <p><strong>Passkeys (Recommended):</strong> Use Face ID, Touch ID, Windows Hello, or a hardware security key. Passkeys are phishing-resistant and work across synced devices.</p>
            <p><strong>Authenticator App (TOTP):</strong> Works with Bitwarden, 1Password, Google Authenticator, or Authy.</p>
            <p><strong>Recovery Codes:</strong> Each code works once if you ever lose your phone. Store them in your password manager. You can regenerate new codes anytime under <strong>Security &amp; MFA</strong>.</p>
            <p><strong>Google Account Linking (Admins):</strong> Administrators can also link or unlink their Google account under <strong>Security &amp; MFA</strong> for one-click sign-in alongside their local account.</p>
          </div>
        ),
      },
      {
        id: 'standalone-docker',
        title: 'Standalone Docker Quick Start (Admin)',
        audience: 'admin',
        icon: Container,
        keywords: 'docker run compose install zero env portainer standalone selfhost master key',
        summary: 'Spin up SecureDNS v2 with zero required environment variables — configure everything in the UI.',
        content: (
          <div className="space-y-3">
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              SecureDNS v2 boots cleanly out of the box with no <code>.env</code> file or extra environment variables required. Mount <code>{dataDir}</code>, expose ports <code>{dotPort}</code> (DoT) and <code>{httpPort}</code> (Portal/DoH), then complete setup in the <strong>Guided Setup Wizard</strong> (which launches automatically on first run) or under <strong>Admin Portal → Settings</strong>.
            </p>
            <CodeCard
              label="docker run matching current container ports & data path"
              code={dockerRunSnippet}
            />
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {masterKeySource === 'env' ? (
                <>
                  This instance is currently loading its encryption key from the <code>MASTER_KEY</code> environment variable
                  {requireMasterKey ? ' (REQUIRE_MASTER_KEY is ON).' : '.'} Keep a secure backup of it — losing it prevents decrypting stored secrets and device tokens.
                </>
              ) : (
                <>
                  On first run, SecureDNS automatically generates a 32-byte encryption key at <code>{dataDir}/master.key</code> (back this file up!) and a temporary self-signed cert so you can immediately open the Admin Portal and configure real TLS &amp; Pi-hole settings.
                </>
              )}
            </p>
          </div>
        ),
      },
      {
        id: 'setup-wizard',
        title: 'Guided Setup Wizard (Admin)',
        audience: 'admin',
        icon: Sparkles,
        keywords: 'wizard first run setup onboarding walkthrough steps skip resume /setup',
        summary: 'Step-by-step walkthrough for configuring a brand-new SecureDNS install — or revisiting settings later.',
        content: (
          <div className="space-y-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            <p>
              On a brand-new install, after creating your initial admin account and completing MFA, SecureDNS automatically launches the <strong>Guided Setup Wizard</strong> (<code>/setup</code>). Already-configured instances are never interrupted.
            </p>
            <ol className="list-decimal space-y-1.5 pl-5">
              <li><strong>Domains &amp; DNS Records:</strong> Set your Portal URL and Private DNS base domain with live copyable DNS records and router port-forwarding instructions.</li>
              <li><strong>Wildcard TLS Certificate:</strong> Pick built-in <strong>ACME DNS-01</strong> (9 providers with step-by-step API credential guides), <strong>Nginx Proxy Manager</strong>, or stay on self-signed while testing.</li>
              <li><strong>Pi-hole v6 Connection:</strong> Enter your Pi-hole DNS address, API URL, App Password, and Virtual Device Subnet, with a live <strong>Test Connection</strong> button.</li>
              <li><strong>Google Sign-In (Optional):</strong> Set up Google OAuth so friends and family can request access, or skip for later.</li>
              <li><strong>Discord Bot &amp; Approvals (Optional):</strong> Connect a dedicated Discord bot for 1-click user/device approvals and IP auto-ban alerts, or skip for later.</li>
              <li><strong>Review &amp; Complete:</strong> Verify live health checks across all components and jump straight into the Admin Portal.</li>
            </ol>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Every optional step includes a <strong>Skip for now</strong> button. Changes save straight to the database and take effect immediately — and you can re-open the wizard anytime from <strong>Admin Portal → Overview</strong> or the button below.
            </p>
            {onLaunchWizard && (
              <button
                type="button"
                onClick={onLaunchWizard}
                className="text-xs font-semibold text-sky-600 hover:underline dark:text-cyan-300"
              >
                Launch Setup Wizard →
              </button>
            )}
          </div>
        ),
      },
      {
        id: 'dns-and-ports',
        title: 'DNS Records & Router Port Forwarding (Admin)',
        audience: 'admin',
        icon: Globe,
        keywords: 'dns a record cname wildcard router port forward 853 443 53 shieldsup unproxied proxy',
        summary: `Only forward TCP ${dotPort} and TCP 443 — keep Pi-hole port 53 and admin ports stealth.`,
        content: (
          <div className="space-y-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            <ul className="list-disc space-y-1.5 pl-5">
              <li><strong>Wildcard Private DNS record:</strong> Create <code>*.{baseDomain}</code> as an <strong>A record</strong> pointing to your public IP (<strong>unproxied / DNS only</strong> — do not enable an HTTP proxy). Do <em>not</em> use a CNAME here — Let&apos;s Encrypt DNS-01 validation can follow CNAMEs out of your DNS zone and fail.</li>
              <li><strong>Apex record:</strong> Leave <code>{baseDomain}</code> unconfigured for stealth.</li>
              <li><strong>Portal / DoH record:</strong> Point <code>{portalHost}</code> to your reverse proxy (an HTTP/CDN proxy with WAF and bot protection is supported and recommended for the portal and DoH endpoint).</li>
              <li><strong>Router port forwards:</strong> Forward <strong>only <code>{dotPort}/tcp</code></strong> to SecureDNS (and <code>443/tcp</code> to your reverse proxy targeting internal port <code>{httpPort}</code>). Never forward <code>53</code>, <code>22</code>, <code>{httpPort}</code>, <code>8085</code>, or <code>9443</code>.</li>
            </ul>
            {onNavigateAdminSettings && (
              <button type="button" onClick={() => onNavigateAdminSettings('general')} className="text-xs font-semibold text-sky-600 hover:underline dark:text-cyan-300">
                Open General &amp; Network Settings →
              </button>
            )}
          </div>
        ),
      },
      {
        id: 'pihole-setup',
        title: 'Pi-hole v6 Integration & Per-Device Attribution (Admin)',
        audience: 'admin',
        icon: Server,
        keywords: 'pihole v6 edns0 ecs virtual ip tailscale 198.18 app password',
        summary: 'See individual phones and laptops in Pi-hole instead of one relay IP.',
        content: (
          <div className="space-y-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            {adminSettings && (
              <div className="space-y-1.5 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-sky-400/15 dark:bg-[#060d18]">
                <p className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  Active Configuration
                </p>
                <LiveConfigRow label="Pi-hole DNS Address" value={piholeDnsAddr} />
                <LiveConfigRow label="Pi-hole API URL" value={piholeApiUrl || 'Not configured'} />
                <LiveConfigRow label="Virtual Device Subnet" value={deviceSubnetPrefix} />
                <LiveConfigRow label="EDNS0 ECS Status" value={ednsStatusText} />
              </div>
            )}
            <ol className="list-decimal space-y-1.5 pl-5">
              <li>In the Pi-hole Web UI, open <strong>Settings → All Settings</strong> (enable <strong>Expert</strong> mode) and turn on <code>dns.EDNS0ECS</code> (for per-device client attribution) and <code>webserver.api.app_sudo</code> (if needed for API writes). Under <strong>Settings → DNS</strong>, enable <strong>Permit all origins</strong> if SecureDNS runs on a different IP or subnet than Pi-hole.</li>
              <li>Create an App Password in Pi-hole → <strong>Settings → Web Interface / API</strong> (Configure app password).</li>
              <li>In <strong>Admin Portal → Settings → Pi-hole &amp; DNS</strong>, enter your Pi-hole DNS address (e.g. <code>&lt;pihole-LAN-IP&gt;:53</code>), API URL (e.g. <code>http://&lt;pihole-LAN-IP&gt;:8085</code> or <code>:80</code>), and App Password, then click <strong>Test Connection (API + DNS)</strong>.</li>
              <li>
                {subnetOverlapsTailscale ? (
                  <>
                    <strong>Tailscale Overlap Warning:</strong> Your current subnet (<code>{deviceSubnetPrefix}</code>) overlaps with <strong>Tailscale</strong> (<code>100.64.0.0/10</code>). If you use Tailscale, change Virtual Device Subnet to <code>198.18.200.0/24</code> (RFC 2544).
                  </>
                ) : (
                  <>
                    <strong>Virtual Device Subnet:</strong> Currently set to <code>{deviceSubnetPrefix}</code>, which avoids overlap with Tailscale&apos;s <code>100.64.0.0/10</code> range.
                  </>
                )}
              </li>
            </ol>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              <strong>Docker / LAN hostname tip:</strong> If your Pi-hole host&apos;s own local hostname resolves to a Docker bridge IP (such as <code>172.17.0.1</code>) over Private DNS, set <code>dns.reply.host.force4 = true</code> and <code>dns.reply.host.IPv4 = &lt;pihole-LAN-IP&gt;</code> under Pi-hole <strong>Settings → All Settings</strong> (Expert mode).
            </p>
            {onNavigateAdminSettings && (
              <button type="button" onClick={() => onNavigateAdminSettings('pihole')} className="text-xs font-semibold text-sky-600 hover:underline dark:text-cyan-300">
                Open Pi-hole &amp; DNS Settings →
              </button>
            )}
          </div>
        ),
      },
      {
        id: 'wildcard-tls',
        title: 'Wildcard TLS Certificates (Admin)',
        audience: 'admin',
        icon: Lock,
        keywords: 'tls acme letsencrypt cloudflare duckdns porkbun npm wildcard certificate dns-01',
        summary: 'Automatically obtain and renew wildcard certs inside SecureDNS or reuse Nginx Proxy Manager.',
        content: (
          <div className="space-y-2.5 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            {adminSettings && (
              <div className="space-y-1.5 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-sky-400/15 dark:bg-[#060d18]">
                <p className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  Active TLS Configuration
                </p>
                <LiveConfigRow label="TLS Mode" value={tlsMode} />
                <LiveConfigRow label="Wildcard Target" value={`*.${baseDomain}`} />
                <LiveConfigRow
                  label="Apple .mobileconfig Signing"
                  value={
                    mobileconfigSignActive
                      ? `${mobileconfigSignMode} (Signed by ${mobileconfigSignActiveSigner || 'active cert'})`
                      : `${mobileconfigSignMode} (Unsigned)`
                  }
                />
                {tlsMode === 'acme' && (
                  <>
                    <LiveConfigRow label="ACME DNS Provider" value={acmeDnsProvider} />
                    <LiveConfigRow label="Disable CNAME Support" value={acmeDisableCname ? 'ON' : 'OFF'} />
                    <LiveConfigRow label="Propagation Resolvers" value={acmePropagationResolvers} />
                  </>
                )}
                {tlsMode === 'npm' && (
                  <LiveConfigRow label="NPM Let's Encrypt Dir" value={tlsNpmDir} />
                )}
              </div>
            )}
            <p>
              <strong>ACME DNS-01 (Recommended):</strong> Choose from 9 built-in DNS providers (Cloudflare, DuckDNS, Porkbun, deSEC, Namecheap, Hetzner, DigitalOcean, GoDaddy, RFC 2136). For Cloudflare, create a scoped API token with <code>Zone → DNS → Edit</code> and <code>Zone → Zone → Read</code>. Keep <strong>Disable CNAME Support</strong> ON (currently <strong>{acmeDisableCname ? 'ON' : 'OFF'}</strong>) and propagation resolvers set to <code>{acmePropagationResolvers}</code>.
            </p>
            <p><strong>NPM Mode:</strong> Mount Nginx Proxy Manager&apos;s <code>{tlsNpmDir}</code> volume read-only into SecureDNS and select <code>npm</code> mode — SecureDNS auto-discovers and hot-reloads renewed wildcard certs every 5 minutes.</p>
            <p><strong>Apple <code>.mobileconfig</code> Signing:</strong> By default (<code>auto</code>), SecureDNS signs downloaded Apple DNS profiles on the fly with a SHA-256 PKCS#7/CMS signature using your active trusted wildcard certificate chain (or skips signing while self-signed). If you want a dedicated Apple Developer or commercial S/MIME signing cert, switch to <code>custom</code> mode under <strong>Settings → TLS &amp; Certificates</strong> (private keys are encrypted at rest with AES-256-GCM).</p>
            {onNavigateAdminSettings && (
              <button type="button" onClick={() => onNavigateAdminSettings('tls')} className="text-xs font-semibold text-sky-600 hover:underline dark:text-cyan-300">
                Open TLS &amp; Certificate Settings →
              </button>
            )}
          </div>
        ),
      },
      {
        id: 'google-oauth',
        title: 'Google Sign-In Setup (Admin)',
        audience: 'admin',
        icon: KeyRound,
        keywords: 'google oauth oidc client id secret redirect uri login',
        summary: 'Let friends & family request access using their Google account.',
        content: (
          <div className="space-y-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            {adminSettings && (
              <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-sky-400/15 dark:bg-[#060d18]">
                <LiveConfigRow
                  label="Google Sign-In Status"
                  value={googleConfigured ? 'Configured' : 'Not configured'}
                />
              </div>
            )}
            <ol className="list-decimal space-y-1.5 pl-5">
              <li>Open Google Cloud Console → APIs &amp; Services → Credentials → Create OAuth 2.0 Client ID (<strong>Web application</strong>).</li>
              <li>Paste the exact Authorized Redirect URI below into your client.</li>
              <li>Copy the Client ID and Client Secret into <strong>Admin Portal → Settings → Google Sign-In</strong> and click <strong>Save &amp; Apply</strong>.</li>
            </ol>
            <CodeCard label="Authorized Redirect URI" code={googleRedirect} />
            {onNavigateAdminSettings && (
              <button type="button" onClick={() => onNavigateAdminSettings('google')} className="text-xs font-semibold text-sky-600 hover:underline dark:text-cyan-300">
                Open Google Sign-In Settings →
              </button>
            )}
          </div>
        ),
      },
      {
        id: 'discord-setup',
        title: 'Discord Bot & Approvals Setup (Admin)',
        audience: 'admin',
        icon: MessageSquare,
        keywords: 'discord bot token webhook channel id developer mode approve deny unban ip ban alert whois',
        summary: 'Approve or deny new users and devices, and receive IP auto-ban alerts with 1-click Unban straight in Discord.',
        content: (
          <div className="space-y-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            {adminSettings && (
              <div className="space-y-1.5 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-sky-400/15 dark:bg-[#060d18]">
                <LiveConfigRow label="Discord Status" value={discordSummaryText} />
                {discordChannelId && <LiveConfigRow label="Channel ID" value={discordChannelId} />}
              </div>
            )}
            <ul className="list-disc space-y-1.5 pl-5">
              <li>Always create a <strong>dedicated</strong> Discord bot for SecureDNS (never reuse another running bot&apos;s token).</li>
              <li>Invite the bot to your server with permission to send messages and embed links in your chosen channel.</li>
              <li>Enable <strong>Developer Mode</strong> in Discord (Settings → Advanced) to copy your <strong>Channel ID</strong> and your own <strong>User ID</strong> for <strong>Allowed User IDs</strong>.</li>
              <li><strong>IP Auto-Ban Alerts &amp; 1-Click Unban:</strong> When the stealth DoT listener auto-bans an IP, SecureDNS posts a Discord embed with the IP, origin country/LAN tag, ASN/organization/network WHOIS details, and an <strong>Unban IP</strong> button (restricted to <strong>Allowed User IDs</strong>; webhook fallback sends alert-only embeds).</li>
              <li>Optionally add a Webhook URL as a fallback when the bot is offline.</li>
            </ul>
            {onNavigateAdminSettings && (
              <button type="button" onClick={() => onNavigateAdminSettings('discord')} className="text-xs font-semibold text-sky-600 hover:underline dark:text-cyan-300">
                Open Discord Settings →
              </button>
            )}
          </div>
        ),
      },
      {
        id: 'users-and-tokens',
        title: 'Users, Devices & Compromised Tokens (Admin)',
        audience: 'admin',
        icon: Users,
        keywords: 'users devices rotate token pause revoke leaked shared hostname merge google link role admin',
        summary: 'Handle lost devices or shared DNS hostnames, link Google accounts, and manage user roles.',
        content: (
          <div className="space-y-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            <ul className="list-disc space-y-1.5 pl-5">
              <li><strong>If a DNS hostname is shared or a device is lost:</strong> Every device URL contains a unique secret token. Under <strong>Admin Portal → Devices</strong>, click <strong>Rotate Token</strong> to instantly invalidate the old hostname/DoH URL and issue a fresh one, <strong>Pause</strong> to temporarily drop traffic without deleting history, or <strong>Revoke</strong> to permanently disable the device.</li>
              <li><strong>Google Account Linking &amp; User Merge:</strong> Admins can link their local admin account to Google under <strong>Security &amp; MFA</strong> for one-click sign-in, or merge duplicate local and Google accounts transactionally under <strong>Admin Portal → Users</strong>.</li>
              <li><strong>Role &amp; Access Controls:</strong> Promote or demote users between <code>user</code> and <code>admin</code> under <strong>Admin Portal → Users</strong> (protected by last-admin and self-demote/deny safeguards).</li>
            </ul>
          </div>
        ),
      },
      {
        id: 'security-and-stealth',
        title: 'Security, Stealth & Troubleshooting (Admin)',
        audience: 'admin',
        icon: Shield,
        keywords: 'stealth no sni non-tls ban scanner local dns shield 0.0.0.0 wifi hairpinning whois rdap asn country origin retention history sqlite unban discord',
        summary: 'Understand persistent probe logs, WHOIS origin lookups, auto-bans, Local DNS Shield, and home Wi-Fi quirks.',
        content: (
          <div className="space-y-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            {adminSettings && (
              <div className="space-y-1.5 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 dark:border-sky-400/15 dark:bg-[#060d18]">
                <LiveConfigRow label="DoT Listener Port" value={dotPort} />
                <LiveConfigRow label="Trust Proxy Headers" value={trustProxy ? 'ON' : 'OFF'} />
                <LiveConfigRow label="Probe Log Retention" value={`${probeRetentionDays} days`} />
                <LiveConfigRow label="Trusted LAN CIDRs" value={trustedLanCidrs || 'None'} />
                <LiveConfigRow label="External Fallback DNS" value={upstreamFallbackDns || 'Not configured'} />
                {localBlockedSuffixes && (
                  <LiveConfigRow label="Extra Blocked Local Suffixes" value={localBlockedSuffixes} />
                )}
              </div>
            )}
            <p><strong>No SNI / Non-TLS probes:</strong> Internet scanners constantly sweep port <code>{dotPort}</code>. SecureDNS checks raw TLS ClientHello SNI before handshaking and drops unauthorized connections with <strong>0 bytes sent</strong> (no certificate leaked, zero amplification).</p>
            <p><strong>Persistent Probe History &amp; Retention:</strong> Blocked probes are persisted in SQLite so history survives container restarts and rebuilds, shown with exact local date/time, and pruned automatically after the configured retention window (default <code>30</code> days, configurable <code>1–365</code> days under <strong>Settings → General &amp; Network</strong>).</p>
            <p><strong>Origin Badges &amp; Live WHOIS Lookup:</strong> Every probe and active ban displays an origin badge (<strong>LAN</strong> for private/internal IPs or the originating country for external IPs). Click any external IP in <strong>Stealth &amp; Probes</strong> to run a live server-side WHOIS lookup (authoritative RIR RDAP, BGP/ASN, reverse DNS PTR, plus quick links to AbuseIPDB, BGP.he.net, and Shodan).</p>
            <p><strong>Auto-Ban &amp; Discord Unban:</strong> After 10 invalid probes/min, an IP is auto-banned for 15 minutes, triggering an optional Discord alert with WHOIS context and a 1-click <strong>Unban IP</strong> button (and you can also unban directly under <strong>Stealth &amp; Probes</strong>).</p>
            <p><strong>Local DNS Shield:</strong> Blocks single-label names, local suffixes, non-IN classes (<code>CH</code>), and private IPs across all DNS record sections — while strictly preserving <code>0.0.0.0</code> and <code>::</code> so Pi-hole NULL ad-blocking keeps working. Admins can set per-device modes under <strong>Admin Portal → Devices</strong>: <strong>Shielded</strong> (default), <strong>LAN Only</strong> (allows local DNS on Trusted LAN CIDRs such as home Wi-Fi or Tailscale, and automatically falls back to External Fallback DNS for split-horizon public domains when remote), or <strong>Always</strong>.</p>
            <p><strong>Home Wi-Fi notes:</strong> Phones on home Wi-Fi may send occasional harmless opportunistic DoT checks to your server&apos;s LAN IP on port <code>{dotPort}</code> (well under the ban threshold). If Private DNS fails only on home Wi-Fi due to router NAT hairpinning, add <code>address=/{baseDomain}/&lt;server-LAN-IP&gt;</code> in Pi-hole.</p>
            {onNavigateAdminSettings && (
              <div className="flex flex-wrap gap-x-4 gap-y-1">
                <button type="button" onClick={() => onNavigateAdminSettings('shield')} className="text-xs font-semibold text-sky-600 hover:underline dark:text-cyan-300">
                  Open Security &amp; Local Shield Settings →
                </button>
                <button type="button" onClick={() => onNavigateAdminSettings('general')} className="text-xs font-semibold text-sky-600 hover:underline dark:text-cyan-300">
                  Configure Probe Log Retention →
                </button>
              </div>
            )}
          </div>
        ),
      },
      {
        id: 'backup-and-restore',
        title: 'Backup & Disaster Recovery',
        audience: 'admin',
        icon: Archive,
        keywords: 'backup restore master key encrypted bak disaster recovery migrate fresh install config configdata off-site',
        summary: 'Export AES-256-GCM encrypted off-site backups and restore a complete working copy onto a fresh install.',
        content: (
          <div className="space-y-3 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
            <p>
              SecureDNS creates encrypted, tamper-proof <code>.bak</code> archives sealed with <strong>HKDF-SHA256 + AES-256-GCM</strong> derived from your active <strong>Master Key</strong> (with a fresh random 256-bit salt per backup and full header authentication).
            </p>
            <ul className="list-disc space-y-1.5 pl-5">
              <li>
                <strong>Config Only</strong> (<code>securedns_backup_config_YYYYMMDD_HHMM.bak</code>): exports all effective runtime settings (including encrypted secrets and env-sourced values), custom Local DNS Shield filter rules, and ACME TLS certificate files.
              </li>
              <li>
                <strong>Config &amp; Data</strong> (<code>securedns_backup_configdata_YYYYMMDD_HHMM.bak</code>): exports everything in Config Only plus all users, password hashes, TOTP/Passkey MFA credentials, recovery codes, devices &amp; tokens, audit logs, and blocked probe logs. Active browser sessions are excluded for security.
              </li>
            </ul>
            <p>
              <strong>Keep your Master Key separate:</strong> store your <code>MASTER_KEY</code> (or <code>{dataDir}/master.key</code>) in a password manager separately from your off-site <code>.bak</code> files. Without the Master Key that created a backup, it cannot be decrypted or restored.
            </p>
            <p>
              <strong>Restoring onto a fresh install:</strong> deploy a new SecureDNS container, open the portal, and select the <strong>Restore from Backup</strong> tab on the initial setup (<code>/bootstrap</code>) screen. Upload your <code>.bak</code> file and enter the previous Master Key to validate and preview the archive. Full backups restore directly to <code>/login</code> with all devices working immediately; Config Only backups restore settings and prompt you to create a new admin account. Every restored secret is automatically re-encrypted under the new instance&apos;s active Master Key.
            </p>
            {onNavigateAdminSettings && (
              <button
                type="button"
                onClick={() => onNavigateAdminSettings('backup')}
                className="text-xs font-semibold text-sky-600 hover:underline dark:text-cyan-300"
              >
                Open Backup &amp; Restore Settings →
              </button>
            )}
          </div>
        ),
      },
    ],
    [
      acmeDisableCname,
      acmeDnsProvider,
      acmePropagationResolvers,
      adminSettings,
      baseDomain,
      deviceSubnetPrefix,
      discordChannelId,
      discordConfigured,
      discordSummaryText,
      dockerRunSnippet,
      dotPort,
      ednsStatusText,
      googleConfigured,
      googleEnabled,
      googleRedirect,
      httpPort,
      localBlockedSuffixes,
      masterKeySource,
      mobileconfigSignActive,
      mobileconfigSignActiveSigner,
      mobileconfigSignMode,
      onLaunchWizard,
      onNavigateAdminSettings,
      piholeApiUrl,
      piholeDnsAddr,
      portalHost,
      portalUrl,
      probeRetentionDays,
      requireMasterKey,
      subnetOverlapsTailscale,
      tlsMode,
      tlsNpmDir,
      trustProxy,
      trustedLanCidrs,
      upstreamFallbackDns,
      dataDir,
    ],
  )

  const visibleSections = useMemo(() => {
    const q = search.trim().toLowerCase()
    return sections.filter((sec) => {
      if (sec.audience === 'admin' && !isAdmin) return false
      if (!q) return true
      return (
        sec.title.toLowerCase().includes(q) ||
        sec.summary.toLowerCase().includes(q) ||
        sec.keywords.toLowerCase().includes(q)
      )
    })
  }, [sections, isAdmin, search])

  useEffect(() => {
    const hash = window.location.hash.replace(/^#/, '')
    if (!hash) return
    const el = document.getElementById(decodeURIComponent(hash))
    if (el) {
      window.setTimeout(() => el.scrollIntoView({ behavior: 'smooth', block: 'start' }), 80)
    }
  }, [])

  return (
    <div className="min-w-0 space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0">
          <h1 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            <HelpCircle className="h-6 w-6 text-sky-500 dark:text-cyan-400" />
            Help &amp; Setup Guide
          </h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            {isAdmin
              ? 'Complete self-hosting guide, Pi-hole v6 setup, TLS configuration, and user onboarding instructions.'
              : 'Quick guides for connecting your phone, tablet, laptop, or browser to SecureDNS.'}
          </p>
        </div>
        <div className="relative w-full sm:w-72">
          <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search help topics..."
            className="w-full rounded-xl border border-slate-200 bg-white py-2.5 pr-3 pl-9 text-base text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:outline-none sm:text-sm dark:border-sky-400/[0.14] dark:bg-[#0a1526] dark:text-white"
          />
        </div>
      </div>

      {/* Topic jump pills */}
      <div className="flex w-full max-w-full gap-1.5 overflow-x-auto pb-1">
        {visibleSections.map((sec) => (
          <a
            key={sec.id}
            href={`#${sec.id}`}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-xl border border-slate-200/80 bg-white px-3 py-1.5 text-xs font-medium text-slate-600 transition hover:border-sky-400/50 hover:text-sky-700 dark:border-sky-400/[0.10] dark:bg-white/[0.03] dark:text-slate-300 dark:hover:text-cyan-300"
          >
            {sec.title}
          </a>
        ))}
      </div>

      {visibleSections.length === 0 ? (
        <Card className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
          No help topics matched &ldquo;{search}&rdquo;.
        </Card>
      ) : (
        <div className="space-y-4">
          {visibleSections.map((sec) => {
            const Icon = sec.icon
            return (
              <section key={sec.id} id={sec.id} className="scroll-mt-24">
                <Card className="p-4 sm:p-6">
                  <div className="mb-3 flex items-start gap-3">
                    <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-sky-500/10 text-sky-600 ring-1 ring-sky-500/20 dark:bg-cyan-400/10 dark:text-cyan-300 dark:ring-cyan-400/20">
                      <Icon className="h-5 w-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                          {sec.title}
                        </h2>
                        {sec.audience === 'admin' && (
                          <span className="rounded-md bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-sky-700 dark:text-cyan-300">
                            Admin
                          </span>
                        )}
                      </div>
                      <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                        {sec.summary}
                      </p>
                    </div>
                  </div>
                  {sec.content}
                </Card>
              </section>
            )
          })}
        </div>
      )}
    </div>
  )
}

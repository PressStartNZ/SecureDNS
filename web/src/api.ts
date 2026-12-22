import type {
  AdminOverview,
  AdminProbesResponse,
  AdminSettingsResponse,
  AdminSettingsUpdatePayload,
  AdminStats,
  AuditLogEntry,
  AuthStatus,
  BackupRestoreResponse,
  BackupStatusResponse,
  BackupSummary,
  BackupType,
  BannedIPEntry,
  BlockedProbeEvent,
  CertStatus,
  Device,
  DeviceLocalDNSMode,
  FilterRule,
  FilterRuleType,
  IPWhoisResponse,
  PasskeyCredential,
  PiholeTestResult,
  RecoveryCodesResponse,
  TotpSetupResponse,
  UpdateStatus,
  UserRole,
  UserSummary,
} from './types'

export class ApiError extends Error {
  status: number
  code?: string
  data?: unknown

  constructor(message: string, status: number, code?: string, data?: unknown) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.data = data
  }
}

let csrfToken = ''

export function setCsrfToken(token: string | undefined | null) {
  if (typeof token === 'string' && token.length > 0) {
    csrfToken = token
  }
}

export function getCsrfToken(): string {
  return csrfToken
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || 'GET').toUpperCase()
  const headers = new Headers(init.headers || {})

  if (init.body !== undefined && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
    headers.set('X-CSRF-Token', csrfToken)
  }

  const res = await fetch(path, {
    ...init,
    method,
    headers,
    credentials: 'include',
  })

  const headerCsrf = res.headers.get('X-CSRF-Token')
  if (headerCsrf) {
    setCsrfToken(headerCsrf)
  }

  const contentType = res.headers.get('content-type') || ''
  let body: unknown = null
  if (res.status !== 204) {
    if (contentType.includes('application/json')) {
      try {
        body = await res.json()
      } catch {
        body = null
      }
    } else {
      const text = await res.text()
      body = text || null
    }
  }

  if (!res.ok) {
    const obj = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>
    const msg =
      (typeof obj.error === 'string' && obj.error) ||
      (typeof obj.message === 'string' && obj.message) ||
      (typeof body === 'string' && body.length < 200 ? body : '') ||
      `Request failed (${res.status})`
    const code = typeof obj.code === 'string' ? obj.code : undefined
    throw new ApiError(msg, res.status, code, body)
  }

  if (body && typeof body === 'object' && !Array.isArray(body)) {
    const obj = body as Record<string, unknown>
    if (typeof obj.csrfToken === 'string' && obj.csrfToken.length > 0) {
      setCsrfToken(obj.csrfToken)
    }
  }

  return body as T
}

function asArray<T>(data: unknown, keys: string[]): T[] {
  if (Array.isArray(data)) return data as T[]
  if (data && typeof data === 'object') {
    const obj = data as Record<string, unknown>
    for (const key of keys) {
      if (Array.isArray(obj[key])) {
        return obj[key] as T[]
      }
    }
  }
  return []
}

function asNumber(v: unknown, fallback = 0): number {
  return typeof v === 'number' && Number.isFinite(v) ? v : fallback
}

function normalizeUser(raw: Record<string, unknown>): UserSummary {
  return {
    id: String(raw.id ?? ''),
    email: String(raw.email ?? ''),
    displayName: String(raw.displayName ?? raw.display_name ?? raw.name ?? raw.email ?? ''),
    role: raw.role === 'admin' ? 'admin' : 'user',
    status: String(raw.status ?? 'pending'),
    totpEnabled: Boolean(raw.totpEnabled ?? raw.totp_enabled ?? false),
    passkeyCount: asNumber(raw.passkeyCount ?? raw.passkey_count, 0),
    googleLinked: raw.googleLinked !== undefined ? Boolean(raw.googleLinked) : undefined,
    googleEmail: typeof raw.googleEmail === 'string' && raw.googleEmail ? raw.googleEmail : undefined,
    hasPassword: raw.hasPassword !== undefined ? Boolean(raw.hasPassword) : undefined,
    createdAt: typeof (raw.createdAt ?? raw.created_at) === 'string' ? String(raw.createdAt ?? raw.created_at) : undefined,
    lastLoginAt: typeof (raw.lastLoginAt ?? raw.last_login_at) === 'string' ? String(raw.lastLoginAt ?? raw.last_login_at) : undefined,
  }
}

function normalizeDevice(raw: Record<string, unknown>): Device {
  const virtualIp = (raw.virtualIp ?? raw.virtual_ip) as string | undefined
  const token = (raw.token ?? raw.deviceToken ?? raw.device_token) as string | undefined
  return {
    id: String(raw.id ?? ''),
    userId: typeof (raw.userId ?? raw.user_id) === 'string' ? String(raw.userId ?? raw.user_id) : undefined,
    userEmail: typeof (raw.ownerEmail ?? raw.owner_email ?? raw.userEmail ?? raw.user_email) === 'string'
      ? String(raw.ownerEmail ?? raw.owner_email ?? raw.userEmail ?? raw.user_email)
      : undefined,
    userDisplayName: typeof (raw.ownerName ?? raw.owner_name ?? raw.userDisplayName ?? raw.user_display_name) === 'string'
      ? String(raw.ownerName ?? raw.owner_name ?? raw.userDisplayName ?? raw.user_display_name)
      : undefined,
    ownerEmail: typeof (raw.ownerEmail ?? raw.owner_email) === 'string'
      ? String(raw.ownerEmail ?? raw.owner_email)
      : undefined,
    ownerName: typeof (raw.ownerName ?? raw.owner_name) === 'string'
      ? String(raw.ownerName ?? raw.owner_name)
      : undefined,
    name: String(raw.name ?? 'Unnamed Device'),
    platform: String(raw.platform ?? 'other').toLowerCase(),
    status: String(raw.status ?? 'pending').toLowerCase(),
    allowLocalDns: Boolean(raw.allowLocalDns ?? raw.allow_local_dns),
    localDnsMode: (() => {
      const m = String(raw.localDnsMode ?? raw.local_dns_mode ?? '').toLowerCase()
      if (m === 'off' || m === 'lan' || m === 'always') return m as DeviceLocalDNSMode
      return Boolean(raw.allowLocalDns ?? raw.allow_local_dns) ? 'always' : 'off'
    })(),
    token: token ? String(token) : undefined,
    hostname: typeof (raw.hostname ?? raw.dnsHostname ?? raw.dns_hostname) === 'string'
      ? String(raw.hostname ?? raw.dnsHostname ?? raw.dns_hostname)
      : undefined,
    dotHostname: typeof (raw.dotHostname ?? raw.dot_hostname) === 'string'
      ? String(raw.dotHostname ?? raw.dot_hostname)
      : undefined,
    dohUrl: typeof (raw.dohUrl ?? raw.doh_url) === 'string'
      ? String(raw.dohUrl ?? raw.doh_url)
      : undefined,
    virtualIp: virtualIp ? String(virtualIp) : undefined,
    piholeHostname: typeof (raw.piholeHostname ?? raw.pihole_hostname) === 'string'
      ? String(raw.piholeHostname ?? raw.pihole_hostname)
      : undefined,
    queryCount: asNumber(raw.queryCount ?? raw.query_count, 0),
    lastSeenAt: typeof (raw.lastSeenAt ?? raw.last_seen_at ?? raw.lastSeen) === 'string'
      ? String(raw.lastSeenAt ?? raw.last_seen_at ?? raw.lastSeen)
      : undefined,
    createdAt: typeof (raw.createdAt ?? raw.created_at) === 'string' ? String(raw.createdAt ?? raw.created_at) : undefined,
    updatedAt: typeof (raw.updatedAt ?? raw.updated_at) === 'string' ? String(raw.updatedAt ?? raw.updated_at) : undefined,
  }
}

function normalizeFilter(raw: Record<string, unknown>): FilterRule {
  return {
    id: String(raw.id ?? ''),
    ruleType: String(raw.ruleType ?? raw.rule_type ?? 'block_suffix') as FilterRuleType,
    value: String(raw.value ?? ''),
    comment: typeof raw.comment === 'string' ? raw.comment : undefined,
    enabled: raw.enabled === undefined ? true : Boolean(raw.enabled),
    createdAt: typeof (raw.createdAt ?? raw.created_at) === 'string' ? String(raw.createdAt ?? raw.created_at) : undefined,
  }
}

export const api = {
  async getAuthStatus(): Promise<AuthStatus> {
    const raw = await request<Record<string, unknown>>('/api/auth/status')
    const token = typeof raw.csrfToken === 'string' ? raw.csrfToken : ''
    if (token) setCsrfToken(token)
    const userRaw = raw.user && typeof raw.user === 'object' ? (raw.user as Record<string, unknown>) : null
    return {
      needsBootstrap: Boolean(raw.needsBootstrap),
      googleEnabled: Boolean(raw.googleEnabled),
      passkeyEnabled: Boolean(raw.passkeyEnabled),
      authenticated: Boolean(raw.authenticated),
      mfaPending: Boolean(raw.mfaPending),
      mfaEnrolled: Boolean(raw.mfaEnrolled),
      user: userRaw ? normalizeUser(userRaw) : null,
      csrfToken: token,
      dnsBaseDomain: typeof raw.dnsBaseDomain === 'string' ? raw.dnsBaseDomain : '',
      portalUrl: typeof raw.portalUrl === 'string' ? raw.portalUrl : '',
      version: typeof raw.version === 'string' ? raw.version : '',
    }
  },

  bootstrap(payload: { email: string; displayName: string; password: string }) {
    return request<unknown>('/api/auth/bootstrap', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },

  login(payload: { email: string; password: string }) {
    return request<unknown>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },

  logout() {
    return request<unknown>('/api/auth/logout', { method: 'POST' })
  },

  unlinkGoogle() {
    return request<unknown>('/api/auth/google/link', { method: 'DELETE' })
  },

  totpSetup() {
    return request<TotpSetupResponse>('/api/auth/totp/setup', { method: 'POST' })
  },

  totpConfirm(code: string) {
    return request<RecoveryCodesResponse>('/api/auth/totp/confirm', {
      method: 'POST',
      body: JSON.stringify({ code }),
    })
  },

  totpVerify(code: string) {
    return request<unknown>('/api/auth/totp/verify', {
      method: 'POST',
      body: JSON.stringify({ code }),
    })
  },

  totpDisable() {
    return request<unknown>('/api/auth/totp', { method: 'DELETE' })
  },

  recoveryVerify(code: string) {
    return request<unknown>('/api/auth/recovery/verify', {
      method: 'POST',
      body: JSON.stringify({ code }),
    })
  },

  recoveryRegenerate() {
    return request<RecoveryCodesResponse>('/api/auth/recovery/regenerate', {
      method: 'POST',
    })
  },

  webauthnRegisterBegin() {
    return request<unknown>('/api/auth/webauthn/register/begin', { method: 'POST' })
  },

  webauthnRegisterFinish(name: string, attestation: unknown) {
    const qs = new URLSearchParams({ name: name.trim() || 'Passkey' })
    return request<{ recoveryCodes?: string[]; verified?: boolean; csrfToken?: string }>(
      `/api/auth/webauthn/register/finish?${qs.toString()}`,
      {
        method: 'POST',
        body: JSON.stringify(attestation),
      },
    )
  },

  webauthnLoginBegin() {
    return request<unknown>('/api/auth/webauthn/login/begin', { method: 'POST' })
  },

  webauthnLoginFinish(assertion: unknown) {
    return request<unknown>('/api/auth/webauthn/login/finish', {
      method: 'POST',
      body: JSON.stringify(assertion),
    })
  },

  async listPasskeys(): Promise<PasskeyCredential[]> {
    const raw = await request<unknown>('/api/auth/webauthn/credentials')
    const arr = asArray<Record<string, unknown>>(raw, ['credentials', 'passkeys', 'items'])
    return arr.map((c) => ({
      id: String(c.id ?? ''),
      name: String(c.name ?? 'Passkey'),
      createdAt: typeof (c.createdAt ?? c.created_at) === 'string' ? String(c.createdAt ?? c.created_at) : undefined,
      lastUsedAt: typeof (c.lastUsedAt ?? c.last_used_at) === 'string' ? String(c.lastUsedAt ?? c.last_used_at) : undefined,
    }))
  },

  deletePasskey(id: string) {
    return request<unknown>(`/api/auth/webauthn/credentials/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    })
  },

  async listMyDevices(): Promise<Device[]> {
    const raw = await request<unknown>('/api/me/devices')
    return asArray<Record<string, unknown>>(raw, ['devices', 'items']).map(normalizeDevice)
  },

  async createMyDevice(payload: { name: string; platform: string }): Promise<Device | null> {
    const raw = await request<unknown>('/api/me/devices', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
    if (raw && typeof raw === 'object') {
      const obj = raw as Record<string, unknown>
      const d = obj.device && typeof obj.device === 'object' ? (obj.device as Record<string, unknown>) : obj
      return normalizeDevice(d)
    }
    return null
  },

  deleteMyDevice(id: string) {
    return request<unknown>(`/api/me/devices/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    })
  },

  createMobileConfigTicket(id: string, protocol: 'dot' | 'doh') {
    return request<{ url: string; expiresInSeconds: number }>(
      `/api/me/devices/${encodeURIComponent(id)}/mobileconfig-ticket?protocol=${encodeURIComponent(protocol)}`,
      { method: 'POST' },
    )
  },

  async getAdminOverview(): Promise<AdminOverview> {
    const raw = await request<Record<string, unknown>>('/api/admin/overview')
    const s = (raw.stats && typeof raw.stats === 'object' ? raw.stats : raw) as Record<string, unknown>
    const stats: AdminStats = {
      totalQueries: asNumber(s.totalQueries ?? s.total_queries),
      activeDevices: asNumber(s.activeDevices ?? s.active_devices),
      pendingUsers: asNumber(s.pendingUsers ?? s.pending_users),
      pendingDevices: asNumber(s.pendingDevices ?? s.pending_devices),
      blockedProbes: asNumber(s.blockedProbes ?? s.blocked_probes),
      blockedLocalQueries: asNumber(s.blockedLocalQueries ?? s.blocked_local_queries),
      bannedIPs: asNumber(s.bannedIPs ?? s.banned_ips),
    }
    return {
      stats,
      piholeHealth: (raw.piholeHealth ?? raw.pihole_health ?? null) as AdminOverview['piholeHealth'],
      certStatus: (raw.certStatus ?? raw.cert_status ?? null) as AdminOverview['certStatus'],
      discordStatus: (raw.discordStatus ?? raw.discord_status ?? null) as AdminOverview['discordStatus'],
    }
  },

  async listAdminUsers(): Promise<UserSummary[]> {
    const raw = await request<unknown>('/api/admin/users')
    return asArray<Record<string, unknown>>(raw, ['users', 'items']).map(normalizeUser)
  },

  adminUserAction(id: string, action: 'approve' | 'deny' | 'suspend') {
    return request<unknown>(`/api/admin/users/${encodeURIComponent(id)}/${action}`, {
      method: 'POST',
    })
  },

  deleteAdminUser(id: string) {
    return request<unknown>(`/api/admin/users/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    })
  },

  adminMergeUsers(targetUserId: string, sourceUserId: string) {
    return request<unknown>('/api/admin/users/merge', {
      method: 'POST',
      body: JSON.stringify({ targetUserId, sourceUserId }),
    })
  },

  adminSetUserRole(id: string, role: UserRole) {
    return request<unknown>(`/api/admin/users/${encodeURIComponent(id)}/role`, {
      method: 'POST',
      body: JSON.stringify({ role }),
    })
  },

  async listAdminProbes(limit = 100, offset = 0, hideLan = true): Promise<AdminProbesResponse> {
    const params = new URLSearchParams({
      limit: String(limit),
      offset: String(offset),
    })
    if (hideLan) params.set('hide_lan', 'true')
    const raw = await request<Record<string, unknown>>(`/api/admin/probes?${params.toString()}`)
    const probes = asArray<BlockedProbeEvent>(raw, ['probes', 'items'])
    const bannedIPs = asArray<BannedIPEntry>(raw, ['bannedIPs', 'banned_ips', 'bans'])
    const total = typeof raw?.total === 'number' ? raw.total : probes.length
    const hiddenLanCount = typeof raw?.hiddenLanCount === 'number' ? raw.hiddenLanCount : 0
    const respHideLan = typeof raw?.hideLan === 'boolean' ? raw.hideLan : hideLan
    const retentionDays = typeof raw?.retentionDays === 'number' ? raw.retentionDays : undefined
    return { probes, bannedIPs, total, hiddenLanCount, hideLan: respHideLan, limit, offset, retentionDays }
  },

  adminUnbanIP(ip: string) {
    return request<{ unbanned?: boolean }>(`/api/admin/bans/${encodeURIComponent(ip)}`, {
      method: 'DELETE',
    })
  },

  adminLookupIPWhois(ip: string) {
    return request<IPWhoisResponse>(`/api/admin/ip/${encodeURIComponent(ip)}/whois`)
  },

  async listAdminDevices(): Promise<Device[]> {
    const raw = await request<unknown>('/api/admin/devices')
    return asArray<Record<string, unknown>>(raw, ['devices', 'items']).map(normalizeDevice)
  },

  adminDeviceAction(id: string, action: 'approve' | 'deny' | 'pause' | 'resume' | 'revoke' | 'rotate') {
    return request<unknown>(`/api/admin/devices/${encodeURIComponent(id)}/${action}`, {
      method: 'POST',
    })
  },

  setAdminDeviceLocalDns(id: string, mode: DeviceLocalDNSMode) {
    return request<{ device?: Device }>(`/api/admin/devices/${encodeURIComponent(id)}/local-dns`, {
      method: 'POST',
      body: JSON.stringify({ mode }),
    })
  },

  deleteAdminDevice(id: string) {
    return request<unknown>(`/api/admin/devices/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    })
  },

  async listAdminFilters(): Promise<FilterRule[]> {
    const raw = await request<unknown>('/api/admin/filters')
    return asArray<Record<string, unknown>>(raw, ['filters', 'rules', 'items']).map(normalizeFilter)
  },

  createAdminFilter(payload: { ruleType: FilterRuleType; value: string; comment: string; enabled: boolean }) {
    return request<unknown>('/api/admin/filters', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },

  deleteAdminFilter(id: string) {
    return request<unknown>(`/api/admin/filters/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    })
  },

  async listAdminAudit(limit = 50, offset = 0): Promise<{ logs: AuditLogEntry[]; total?: number }> {
    const raw = await request<unknown>(`/api/admin/audit?limit=${limit}&offset=${offset}`)
    const logs = asArray<AuditLogEntry>(raw, ['logs', 'entries', 'events', 'items'])
    let total: number | undefined
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      const obj = raw as Record<string, unknown>
      if (typeof obj.total === 'number') total = obj.total
    }
    return { logs, total }
  },

  testDiscord() {
    return request<unknown>('/api/admin/system/test-discord', { method: 'POST' })
  },

  reconnectDiscord() {
    return request<{ ok: boolean; error?: string; discordStatus?: AdminOverview['discordStatus'] }>(
      '/api/admin/system/reconnect-discord',
      { method: 'POST' },
    )
  },

  syncPihole() {
    return request<unknown>('/api/admin/system/sync-pihole', { method: 'POST' })
  },

  getAdminSettings() {
    return request<AdminSettingsResponse>('/api/admin/settings')
  },

  updateAdminSettings(payload: AdminSettingsUpdatePayload) {
    return request<AdminSettingsResponse>('/api/admin/settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    })
  },

  testPiholeSettings(payload?: { piholeApiUrl?: string; piholeApiPassword?: string; piholeDnsAddr?: string }) {
    return request<PiholeTestResult>('/api/admin/settings/test-pihole', {
      method: 'POST',
      body: JSON.stringify(payload ?? {}),
    })
  },

  reloadTlsSettings() {
    return request<{ ok: boolean; error?: string; certStatus?: CertStatus }>('/api/admin/settings/reload-tls', {
      method: 'POST',
    })
  },

  getAdminBackupStatus() {
    return request<BackupStatusResponse>('/api/admin/backup/status')
  },

  async exportAdminBackup(type: BackupType): Promise<{
    blob: Blob
    filename: string
    createdAt: string
    type: BackupType
  }> {
    const headers = new Headers({ 'Content-Type': 'application/json' })
    if (csrfToken) headers.set('X-CSRF-Token', csrfToken)
    const res = await fetch('/api/admin/backup/export', {
      method: 'POST',
      headers,
      credentials: 'include',
      body: JSON.stringify({ type }),
    })
    if (!res.ok) {
      let msg = `Backup export failed (${res.status})`
      try {
        const data = (await res.json()) as Record<string, unknown>
        if (typeof data.error === 'string' && data.error) msg = data.error
      } catch {
        // ignore JSON parse errors
      }
      throw new ApiError(msg, res.status)
    }
    const headerName = res.headers.get('X-Backup-Filename') || ''
    let filename = headerName
    if (!filename) {
      const disp = res.headers.get('Content-Disposition') || ''
      const m = disp.match(/filename="?([^";]+)"?/i)
      if (m && m[1]) filename = m[1]
    }
    if (!filename) {
      filename = `securedns_backup_${type}.bak`
    }
    const createdAt = res.headers.get('X-Backup-Created-At') || new Date().toISOString()
    const blob = await res.blob()
    return { blob, filename, createdAt, type }
  },

  inspectAdminBackup(file: File, masterKey: string) {
    const fd = new FormData()
    fd.append('file', file)
    fd.append('masterKey', masterKey.trim())
    return request<{ summary: BackupSummary }>('/api/admin/backup/inspect', {
      method: 'POST',
      body: fd,
    })
  },

  restoreAdminBackup(file: File, masterKey: string) {
    const fd = new FormData()
    fd.append('file', file)
    fd.append('masterKey', masterKey.trim())
    return request<BackupRestoreResponse>('/api/admin/backup/restore', {
      method: 'POST',
      body: fd,
    })
  },

  inspectBootstrapBackup(file: File, masterKey: string) {
    const fd = new FormData()
    fd.append('file', file)
    fd.append('masterKey', masterKey.trim())
    return request<{ summary: BackupSummary }>('/api/auth/bootstrap/inspect', {
      method: 'POST',
      body: fd,
    })
  },

  restoreBootstrapBackup(file: File, masterKey: string) {
    const fd = new FormData()
    fd.append('file', file)
    fd.append('masterKey', masterKey.trim())
    return request<BackupRestoreResponse>('/api/auth/bootstrap/restore', {
      method: 'POST',
      body: fd,
    })
  },

  getAdminUpdateStatus() {
    return request<UpdateStatus>('/api/admin/update-status')
  },

  checkAdminUpdate() {
    return request<UpdateStatus>('/api/admin/update-check', {
      method: 'POST',
    })
  },
}

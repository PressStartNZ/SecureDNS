export type UserRole = 'admin' | 'user'
export type UserStatus = 'pending' | 'approved' | 'denied' | 'suspended' | string
export type DeviceStatus = 'pending' | 'active' | 'paused' | 'revoked' | 'denied' | string
export type DeviceLocalDNSMode = 'off' | 'lan' | 'always'
export type DevicePlatform = 'android' | 'ios' | 'macos' | 'windows' | 'other' | string
export type FilterRuleType = 'block_suffix' | 'block_cidr' | 'split_horizon_domain'

export interface UserSummary {
  id: string
  email: string
  displayName: string
  role: UserRole
  status: UserStatus
  totpEnabled: boolean
  passkeyCount: number
  googleLinked?: boolean
  googleEmail?: string
  hasPassword?: boolean
  createdAt?: string
  lastLoginAt?: string
}

export interface BlockedProbeEvent {
  timestamp: string
  ip: string
  protocol: string
  sni: string
  reason: string
  isLocal?: boolean
  countryCode?: string
  countryName?: string
}

export interface BannedIPEntry {
  ip: string
  strikes: number
  bannedAt: string
  expiresAt: string
  isLocal?: boolean
  countryCode?: string
  countryName?: string
}

export interface AdminProbesResponse {
  probes: BlockedProbeEvent[]
  bannedIPs: BannedIPEntry[]
  total?: number
  hiddenLanCount?: number
  hideLan?: boolean
  limit?: number
  offset?: number
  retentionDays?: number
}

export interface IPWhoisEntity {
  handle?: string
  name?: string
  roles?: string[]
  email?: string
  phone?: string
  address?: string
}

export interface IPWhoisResponse {
  ip: string
  countryCode?: string
  countryName?: string
  ptr?: string[]
  asn?: string
  asName?: string
  bgpPrefix?: string
  rir?: string
  allocatedDate?: string
  networkName?: string
  handle?: string
  networkType?: string
  startAddress?: string
  endAddress?: string
  cidrs?: string[]
  status?: string[]
  registeredAt?: string
  lastChangedAt?: string
  organization?: string
  abuseEmails?: string[]
  entities?: IPWhoisEntity[]
  remarks?: string[]
  rdapUrl?: string
  rdapError?: string
  cached?: boolean
  fetchedAt?: string
}

export interface AuthStatus {
  needsBootstrap: boolean
  needsSetupWizard?: boolean
  googleEnabled: boolean
  passkeyEnabled: boolean
  authenticated: boolean
  mfaPending: boolean
  mfaEnrolled: boolean
  user: UserSummary | null
  csrfToken: string
  dnsBaseDomain: string
  portalUrl: string
  version?: string
}

export interface PasskeyCredential {
  id: string
  name: string
  createdAt?: string
  lastUsedAt?: string
}

export interface Device {
  id: string
  userId?: string
  userEmail?: string
  userDisplayName?: string
  ownerEmail?: string
  ownerName?: string
  name: string
  platform: DevicePlatform
  status: DeviceStatus
  allowLocalDns?: boolean
  localDnsMode?: DeviceLocalDNSMode
  token?: string
  hostname?: string
  dotHostname?: string
  dohUrl?: string
  virtualIp?: string
  piholeHostname?: string
  queryCount?: number
  lastSeenAt?: string
  createdAt?: string
  updatedAt?: string
}

export interface AdminStats {
  totalQueries: number
  activeDevices: number
  pendingUsers: number
  pendingDevices: number
  blockedProbes: number
  blockedLocalQueries: number
  bannedIPs: number
}

export interface PiholeHealth {
  configured?: boolean
  connected?: boolean
  ok?: boolean
  healthy?: boolean
  status?: string
  url?: string
  version?: string
  edns0ECSEnabled?: boolean | null
  error?: string
  lastError?: string
  lastSyncAt?: string
  syncedDevices?: number
  message?: string
  [key: string]: unknown
}

export interface CertStatus {
  mode?: string
  selfSigned?: boolean
  isSelfSigned?: boolean
  issuer?: string
  subject?: string
  sans?: string[]
  dnsNames?: string[]
  sourcePath?: string
  notBefore?: string
  notAfter?: string
  expiresAt?: string
  daysLeft?: number
  daysRemaining?: number
  daysUntilExpiry?: number
  healthy?: boolean
  ok?: boolean
  error?: string
  lastError?: string
  warning?: string
  [key: string]: unknown
}

export interface DiscordStatus {
  botConfigured?: boolean
  botEnabled?: boolean
  botConnected?: boolean
  webhookConfigured?: boolean
  webhookEnabled?: boolean
  configured?: boolean
  channelId?: string
  allowedUsersCount?: number
  status?: string
  error?: string
  lastError?: string
  lastEventAt?: string
  [key: string]: unknown
}

export interface AdminOverview {
  stats: AdminStats
  piholeHealth?: PiholeHealth | null
  certStatus?: CertStatus | null
  discordStatus?: DiscordStatus | null
  runtime?: {
    portalUrl?: string
    dnsBaseDomain?: string
    piholeDnsAddr?: string
    piholeApiUrl?: string
    deviceSubnetPrefix?: string
    upstreamFallbackDns?: string
    tlsMode?: string
    acmeDnsProvider?: string
    localBlockedSuffixes?: string[]
    trustedLanCidrs?: string[]
    probeRetentionDays?: number
    dotListen?: string
    httpListen?: string
  }
}

export interface FilterRule {
  id: string
  ruleType: FilterRuleType
  value: string
  comment?: string
  enabled: boolean
  createdAt?: string
}

export interface AuditLogEntry {
  id: string | number
  timestamp?: string
  createdAt?: string
  actor?: string
  actorEmail?: string
  actorId?: string
  action?: string
  event?: string
  target?: string
  targetType?: string
  targetId?: string
  ip?: string
  clientIp?: string
  ipAddress?: string
  details?: string | Record<string, unknown>
  metadata?: string | Record<string, unknown>
  severity?: string
  level?: string
  [key: string]: unknown
}

export interface TotpSetupResponse {
  secret: string
  otpauthUrl: string
}

export interface RecoveryCodesResponse {
  recoveryCodes: string[]
}

export type SettingSource = 'db' | 'env' | 'default'

export interface ACMEProviderFieldMeta {
  key: string
  label: string
  secret: boolean
  placeholder?: string
  help?: string
}

export interface ACMEProviderMeta {
  id: string
  label: string
  help: string
  fields: ACMEProviderFieldMeta[]
}

export interface SetupChecklist {
  portalConfigured: boolean
  domainConfigured: boolean
  tlsTrusted: boolean
  piholeConfigured: boolean
  googleConfigured: boolean
  discordConfigured: boolean
}

export interface AdminSettingsValues {
  portalUrl: string
  dnsBaseDomain: string
  trustProxy: boolean
  piholeDnsAddr: string
  piholeApiUrl: string
  piholeApiPasswordSet: boolean
  deviceSubnetPrefix: string
  upstreamFallbackDns: string
  tlsMode: 'acme' | 'npm' | 'selfsigned' | string
  tlsNpmLetsEncryptDir: string
  tlsCertFile: string
  tlsKeyFile: string
  mobileconfigSignMode: 'auto' | 'custom' | 'off' | string
  mobileconfigSignCertSet: boolean
  mobileconfigSignKeySet: boolean
  mobileconfigSignCertSubject: string
  mobileconfigSignCertIssuer: string
  mobileconfigSignCertExpiresAt: string
  mobileconfigSignActive: boolean
  mobileconfigSignActiveSigner: string
  acmeEmail: string
  acmeDnsProvider: string
  acmeStaging: boolean
  acmeDisableCname: boolean
  acmePropagationResolvers: string
  acmeDnsCreds: Record<string, string>
  acmeDnsCredsSet: Record<string, boolean>
  googleClientId: string
  googleClientSecretSet: boolean
  googleRedirectUri: string
  discordBotTokenSet: boolean
  discordChannelId: string
  discordAllowedUserIds: string
  discordWebhookUrlSet: boolean
  localBlockedSuffixes: string
  localBlockedCidrs: string
  trustedLanCidrs: string
  probeRetentionDays: number
  setupWizardCompleted?: boolean
}

export interface ContainerInfo {
  httpListen: string
  dotListen: string
  dataDir: string
  tz: string
  masterKeySource: 'env' | 'file' | string
  requireMasterKey: boolean
}

export interface AdminSettingsResponse {
  settings: AdminSettingsValues
  sources: Record<string, SettingSource>
  containerInfo: ContainerInfo
  acmeProviders: ACMEProviderMeta[]
  checklist: SetupChecklist
  certStatus?: CertStatus | null
  piholeHealth?: PiholeHealth | null
  discordStatus?: DiscordStatus | null
  warnings?: string[]
  updatedKeys?: string[]
}

export interface AdminSettingsUpdatePayload {
  portalUrl?: string
  dnsBaseDomain?: string
  trustProxy?: boolean
  piholeDnsAddr?: string
  piholeApiUrl?: string
  piholeApiPassword?: string
  deviceSubnetPrefix?: string
  upstreamFallbackDns?: string
  tlsMode?: string
  tlsNpmLetsEncryptDir?: string
  tlsCertFile?: string
  tlsKeyFile?: string
  mobileconfigSignMode?: string
  mobileconfigSignCertPem?: string
  mobileconfigSignKeyPem?: string
  acmeEmail?: string
  acmeDnsProvider?: string
  acmeStaging?: boolean
  acmeDisableCname?: boolean
  acmePropagationResolvers?: string
  acmeDnsCreds?: Record<string, string>
  googleClientId?: string
  googleClientSecret?: string
  discordBotToken?: string
  discordChannelId?: string
  discordAllowedUserIds?: string
  discordWebhookUrl?: string
  localBlockedSuffixes?: string
  localBlockedCidrs?: string
  trustedLanCidrs?: string
  probeRetentionDays?: number
  setupWizardCompleted?: boolean
  clearSecrets?: string[]
  resetKeys?: string[]
}

export interface PiholeTestResult {
  apiConnected: boolean
  apiUrl?: string
  edns0ECSEnabled?: boolean | null
  apiError?: string
  dnsReachable: boolean
  dnsAddr?: string
  dnsLatencyMs: number
  dnsError?: string
  message?: string
}

export type BackupType = 'config' | 'configdata'

export interface BackupStatusCounts {
  settings: number
  filterRules: number
  certFiles: number
  users: number
  passkeys: number
  devices: number
  auditLogs: number
  blockedProbes: number
}

export interface BackupStatusResponse {
  lastBackupAt: string
  lastBackupType: BackupType | ''
  lastBackupBy: string
  lastBackupFilename: string
  lastConfigBackupAt: string
  lastConfigDataBackupAt: string
  lastRestoredAt: string
  lastRestoredType: BackupType | ''
  masterKeySource: 'env' | 'file' | string
  dataDir: string
  tz: string
  counts: BackupStatusCounts
}

export interface BackupSummary {
  formatVersion: number
  type: BackupType
  appVersion: string
  createdAt: string
  portalUrl?: string
  dnsBaseDomain?: string
  settingsCount: number
  filterRulesCount: number
  certFilesCount: number
  certFileNames?: string[]
  usersCount: number
  adminUsersCount: number
  passkeysCount: number
  devicesCount: number
  activeDevicesCount: number
  auditLogsCount: number
  blockedProbesCount: number
}

export interface BackupRestoreResponse {
  ok: boolean
  type: BackupType
  summary: BackupSummary
  requiresRelogin: boolean
  needsBootstrap: boolean
  warnings?: string[]
}

export interface UpdateStatus {
  enabled: boolean
  currentVersion: string
  latestVersion?: string
  updateAvailable: boolean
  releaseUrl?: string
  releaseName?: string
  publishedAt?: string
  checkedAt?: string
  error?: string
}

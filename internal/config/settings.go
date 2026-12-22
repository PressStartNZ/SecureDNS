package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Setting keys persisted in SQLite `app_settings`.
const (
	KeyPortalURL                = "portal_url"
	KeyDNSBaseDomain            = "dns_base_domain"
	KeyTrustProxy               = "trust_proxy"
	KeyPiholeDNSAddr            = "pihole_dns_addr"
	KeyPiholeAPIURL             = "pihole_api_url"
	KeyPiholeAPIPassword        = "pihole_api_password"
	KeyDeviceSubnetPrefix       = "device_subnet_prefix"
	KeyUpstreamFallbackDNS      = "upstream_fallback_dns"
	KeyTLSMode                  = "tls_mode"
	KeyTLSNPMLetsEncryptDir     = "tls_npm_letsencrypt_dir"
	KeyTLSCertFile              = "tls_cert_file"
	KeyTLSKeyFile               = "tls_key_file"
	KeyMobileConfigSignMode     = "mobileconfig_sign_mode"
	KeyMobileConfigSignCertPEM  = "mobileconfig_sign_cert_pem"
	KeyMobileConfigSignKeyPEM   = "mobileconfig_sign_key_pem"
	KeyACMEEmail                = "acme_email"
	KeyACMEDNSProvider          = "acme_dns_provider"
	KeyACMEStaging              = "acme_staging"
	KeyACMEDisableCNAME         = "acme_disable_cname"
	KeyACMEPropagationResolvers = "acme_propagation_resolvers"
	KeyACMEDNSCredPrefix        = "acme_dns_cred."
	KeyGoogleClientID           = "google_client_id"
	KeyGoogleClientSecret       = "google_client_secret"
	KeyDiscordBotToken          = "discord_bot_token"
	KeyDiscordChannelID         = "discord_channel_id"
	KeyDiscordAllowedUsers      = "discord_allowed_user_ids"
	KeyDiscordWebhookURL        = "discord_webhook_url"
	KeyLocalBlockedSuffixes     = "local_blocked_suffixes"
	KeyLocalBlockedCIDRs        = "local_blocked_cidrs"
	KeyTrustedLANCIDRs          = "trusted_lan_cidrs"
	KeyProbeRetentionDays       = "probe_retention_days"
	KeySetupWizardCompleted     = "setup_wizard_completed"

	// Internal backup tracking metadata persisted in app_settings.
	KeyBackupLastAt           = "backup_last_at"
	KeyBackupLastType         = "backup_last_type"
	KeyBackupLastBy           = "backup_last_by"
	KeyBackupLastFilename     = "backup_last_filename"
	KeyBackupLastConfigAt     = "backup_last_config_at"
	KeyBackupLastConfigDataAt = "backup_last_configdata_at"
	KeyBackupLastRestoredAt   = "backup_last_restored_at"
	KeyBackupLastRestoredType = "backup_last_restored_type"
)

// IsInternalMetaKey reports whether key stores internal system metadata (e.g., backup timestamps)
// that should not be reset by generic Admin Settings updates.
func IsInternalMetaKey(key string) bool {
	switch key {
	case KeyBackupLastAt,
		KeyBackupLastType,
		KeyBackupLastBy,
		KeyBackupLastFilename,
		KeyBackupLastConfigAt,
		KeyBackupLastConfigDataAt,
		KeyBackupLastRestoredAt,
		KeyBackupLastRestoredType:
		return true
	default:
		return false
	}
}

// DefaultProbeRetentionDays is the default number of days blocked probe logs are retained in SQLite.
const (
	DefaultProbeRetentionDays = 30
	MinProbeRetentionDays     = 1
	MaxProbeRetentionDays     = 365
)

// DefaultACMEPropagationResolvers are used by lego DNS-01 propagation checks by default.
var DefaultACMEPropagationResolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}

// KnownACMECredEnvVars lists every supported lego DNS provider credential env var.
var KnownACMECredEnvVars = []string{
	"CF_DNS_API_TOKEN",
	"CF_ZONE_API_TOKEN",
	"DUCKDNS_TOKEN",
	"PORKBUN_API_KEY",
	"PORKBUN_SECRET_API_KEY",
	"DESEC_TOKEN",
	"NAMECHEAP_API_USER",
	"NAMECHEAP_API_KEY",
	"NAMECHEAP_CLIENT_IP",
	"HETZNER_API_TOKEN",
	"HETZNER_API_KEY",
	"DO_AUTH_TOKEN",
	"GODADDY_API_KEY",
	"GODADDY_API_SECRET",
	"RFC2136_NAMESERVER",
	"RFC2136_TSIG_KEY",
	"RFC2136_TSIG_SECRET",
	"RFC2136_TSIG_ALGORITHM",
}

// SecretACMECredEnvVars reports which ACME DNS provider credential keys hold secrets.
var SecretACMECredEnvVars = map[string]bool{
	"CF_DNS_API_TOKEN":       true,
	"CF_ZONE_API_TOKEN":      true,
	"DUCKDNS_TOKEN":          true,
	"PORKBUN_API_KEY":        true,
	"PORKBUN_SECRET_API_KEY": true,
	"DESEC_TOKEN":            true,
	"NAMECHEAP_API_KEY":      true,
	"HETZNER_API_TOKEN":      true,
	"HETZNER_API_KEY":        true,
	"DO_AUTH_TOKEN":          true,
	"GODADDY_API_KEY":        true,
	"GODADDY_API_SECRET":     true,
	"RFC2136_TSIG_SECRET":    true,
}

// IsSecretKey reports whether a setting key contains sensitive material and must be encrypted at rest.
func IsSecretKey(key string) bool {
	switch key {
	case KeyPiholeAPIPassword, KeyGoogleClientSecret, KeyDiscordBotToken, KeyDiscordWebhookURL, KeyMobileConfigSignKeyPEM:
		return true
	}
	if strings.HasPrefix(key, KeyACMEDNSCredPrefix) {
		envName := strings.TrimPrefix(key, KeyACMEDNSCredPrefix)
		return SecretACMECredEnvVars[envName]
	}
	return false
}

// EnvDefaults records which runtime settings were explicitly supplied via environment variables
// at container startup so DB > Env > Default precedence and source badges work accurately.
type EnvDefaults struct {
	PortalURL                string
	DNSBaseDomain            string
	TrustProxy               *bool
	PiholeDNSAddr            string
	PiholeAPIURL             string
	PiholeAPIPassword        string
	DeviceSubnetPrefix       string
	UpstreamFallbackDNS      string
	TLSMode                  string
	TLSNPMLetsEncrypt        string
	TLSCertFile              string
	TLSKeyFile               string
	MobileConfigSignMode     string
	MobileConfigSignCertPEM  string
	MobileConfigSignKeyPEM   string
	ACMEEmail                string
	ACMEDNSProvider          string
	ACMEStaging              *bool
	ACMEDisableCNAME         *bool
	ACMEPropagationResolvers string
	ACMEDNSCredentials       map[string]string
	GoogleClientID           string
	GoogleClientSecret       string
	DiscordBotToken          string
	DiscordChannelID         string
	DiscordAllowedUsers      string
	DiscordWebhookURL        string
	LocalBlockedSuffix       string
	LocalBlockedCIDRs        string
	TrustedLANCIDRs          string
	ProbeRetentionDays       string
	MasterKeyFromEnv         bool

	Set map[string]bool
}

// RuntimeConfig is a race-free value snapshot of all mutable runtime configuration.
type RuntimeConfig struct {
	PortalURL                string
	DNSBaseDomain            string
	TrustProxy               bool
	PiholeDNSAddr            string
	PiholeAPIURL             string
	PiholeAPIPassword        string
	DeviceSubnetPrefix       netip.Prefix
	UpstreamFallbackDNS      string
	TLSMode                  string
	TLSNPMLetsEncrypt        string
	TLSCertFile              string
	TLSKeyFile               string
	MobileConfigSignMode     string
	MobileConfigSignCertPEM  string
	MobileConfigSignKeyPEM   string
	ACMEEmail                string
	ACMEDNSProvider          string
	ACMEStaging              bool
	ACMEDisableCNAME         bool
	ACMEPropagationResolvers []string
	ACMEDNSCredentials       map[string]string
	GoogleClientID           string
	GoogleClientSecret       string
	DiscordBotToken          string
	DiscordChannelID         string
	DiscordAllowedUsers      []string
	DiscordWebhookURL        string
	LocalBlockedSuffix       []string
	LocalBlockedCIDRs        []netip.Prefix
	TrustedLANCIDRs          []netip.Prefix
	ProbeRetentionDays       int
	SetupWizardCompleted     bool
}

// RuntimeSnapshot returns a thread-safe deep copy of all mutable runtime configuration fields.
func (c *Config) RuntimeSnapshot() RuntimeConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	creds := make(map[string]string, len(c.ACMEDNSCredentials))
	for k, v := range c.ACMEDNSCredentials {
		creds[k] = v
	}
	return RuntimeConfig{
		PortalURL:                c.PortalURL,
		DNSBaseDomain:            c.DNSBaseDomain,
		TrustProxy:               c.TrustProxy,
		PiholeDNSAddr:            c.PiholeDNSAddr,
		PiholeAPIURL:             c.PiholeAPIURL,
		PiholeAPIPassword:        c.PiholeAPIPassword,
		DeviceSubnetPrefix:       c.DeviceSubnetPrefix,
		UpstreamFallbackDNS:      c.UpstreamFallbackDNS,
		TLSMode:                  c.TLSMode,
		TLSNPMLetsEncrypt:        c.TLSNPMLetsEncrypt,
		TLSCertFile:              c.TLSCertFile,
		TLSKeyFile:               c.TLSKeyFile,
		MobileConfigSignMode:     c.MobileConfigSignMode,
		MobileConfigSignCertPEM:  c.MobileConfigSignCertPEM,
		MobileConfigSignKeyPEM:   c.MobileConfigSignKeyPEM,
		ACMEEmail:                c.ACMEEmail,
		ACMEDNSProvider:          c.ACMEDNSProvider,
		ACMEStaging:              c.ACMEStaging,
		ACMEDisableCNAME:         c.ACMEDisableCNAME,
		ACMEPropagationResolvers: append([]string(nil), c.ACMEPropagationResolvers...),
		ACMEDNSCredentials:       creds,
		GoogleClientID:           c.GoogleClientID,
		GoogleClientSecret:       c.GoogleClientSecret,
		DiscordBotToken:          c.DiscordBotToken,
		DiscordChannelID:         c.DiscordChannelID,
		DiscordAllowedUsers:      append([]string(nil), c.DiscordAllowedUsers...),
		DiscordWebhookURL:        c.DiscordWebhookURL,
		LocalBlockedSuffix:       append([]string(nil), c.LocalBlockedSuffix...),
		LocalBlockedCIDRs:        append([]netip.Prefix(nil), c.LocalBlockedCIDRs...),
		TrustedLANCIDRs:          append([]netip.Prefix(nil), c.TrustedLANCIDRs...),
		ProbeRetentionDays:       c.ProbeRetentionDays,
		SetupWizardCompleted:     c.SetupWizardCompleted,
	}
}

// IsHTTPS reports whether the active PortalURL uses HTTPS.
func (r RuntimeConfig) IsHTTPS() bool {
	return strings.HasPrefix(strings.ToLower(r.PortalURL), "https://")
}

// DiscordAllowedSet returns a map for O(1) authorization lookups.
func (r RuntimeConfig) DiscordAllowedSet() map[string]struct{} {
	m := make(map[string]struct{}, len(r.DiscordAllowedUsers))
	for _, id := range r.DiscordAllowedUsers {
		if id != "" {
			m[id] = struct{}{}
		}
	}
	return m
}

// FieldSource returns "db", "env", or "default" indicating where a setting's effective value originates.
func (c *Config) FieldSource(key string, db map[string]string) string {
	if _, ok := db[key]; ok {
		return "db"
	}
	c.mu.RLock()
	hasEnv := c.envDefaults.Set != nil && c.envDefaults.Set[key]
	c.mu.RUnlock()
	if hasEnv {
		return "env"
	}
	return "default"
}

// ApplyDBSettings recomputes all mutable runtime fields using strict precedence:
// DB setting (if key exists in db) > Env default (if set at startup) > Safe default.
func (c *Config) ApplyDBSettings(db map[string]string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	env := c.envDefaults
	resolve := func(key, envVal, defVal string) string {
		if v, ok := db[key]; ok {
			return v
		}
		if env.Set != nil && env.Set[key] {
			return envVal
		}
		return defVal
	}
	resolveBool := func(key string, envVal *bool, defVal bool) bool {
		if v, ok := db[key]; ok {
			if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
				return b
			}
		}
		if envVal != nil {
			return *envVal
		}
		return defVal
	}

	portalURL := strings.TrimRight(strings.TrimSpace(resolve(KeyPortalURL, env.PortalURL, "http://localhost:8080")), "/")
	if portalURL == "" {
		portalURL = "http://localhost:8080"
	}
	baseDomain := strings.Trim(strings.ToLower(strings.TrimSpace(resolve(KeyDNSBaseDomain, env.DNSBaseDomain, "dns.example.com"))), ".")
	if baseDomain == "" {
		baseDomain = "dns.example.com"
	}
	tlsMode := strings.ToLower(strings.TrimSpace(resolve(KeyTLSMode, env.TLSMode, "selfsigned")))
	if tlsMode == "" {
		tlsMode = "selfsigned"
	}
	if tlsMode != "npm" && tlsMode != "acme" && tlsMode != "selfsigned" {
		return fmt.Errorf("invalid TLS mode %q: must be npm, acme, or selfsigned", tlsMode)
	}

	mcSignMode := strings.ToLower(strings.TrimSpace(resolve(KeyMobileConfigSignMode, env.MobileConfigSignMode, "auto")))
	if mcSignMode == "" {
		mcSignMode = "auto"
	}
	if mcSignMode != "auto" && mcSignMode != "custom" && mcSignMode != "off" {
		return fmt.Errorf("invalid mobileconfig sign mode %q: must be auto, custom, or off", mcSignMode)
	}

	subnetStr := strings.TrimSpace(resolve(KeyDeviceSubnetPrefix, env.DeviceSubnetPrefix, "100.64.200.0/16"))
	if subnetStr == "" {
		subnetStr = "100.64.200.0/16"
	}
	prefix, err := netip.ParsePrefix(subnetStr)
	if err != nil {
		return fmt.Errorf("invalid device subnet prefix %q: %w", subnetStr, err)
	}
	if !prefix.Addr().Is4() {
		return fmt.Errorf("device subnet prefix %q must be an IPv4 CIDR", subnetStr)
	}

	suffixRaw := resolve(KeyLocalBlockedSuffixes, env.LocalBlockedSuffix, "")
	var suffixes []string
	if strings.TrimSpace(suffixRaw) != "" {
		for _, s := range splitCSV(suffixRaw) {
			s = strings.ToLower(strings.TrimSpace(s))
			if s == "" {
				continue
			}
			if !strings.HasPrefix(s, ".") {
				s = "." + s
			}
			suffixes = append(suffixes, s)
		}
	} else {
		_, fromDB := db[KeyLocalBlockedSuffixes]
		if !fromDB && (env.Set == nil || !env.Set[KeyLocalBlockedSuffixes]) {
			suffixes = append([]string(nil), DefaultLocalBlockedSuffixes...)
		}
	}

	cidrsRaw := resolve(KeyLocalBlockedCIDRs, env.LocalBlockedCIDRs, "")
	var cidrs []netip.Prefix
	if strings.TrimSpace(cidrsRaw) != "" {
		for _, cs := range splitCSV(cidrsRaw) {
			p, err := netip.ParsePrefix(cs)
			if err != nil {
				return fmt.Errorf("invalid local blocked CIDR %q: %w", cs, err)
			}
			cidrs = append(cidrs, p.Masked())
		}
	}

	trustedRaw := resolve(KeyTrustedLANCIDRs, env.TrustedLANCIDRs, "")
	var trustedCIDRs []netip.Prefix
	if strings.TrimSpace(trustedRaw) != "" {
		parts := SplitCIDRList(trustedRaw)
		for _, cs := range parts {
			p, err := netip.ParsePrefix(cs)
			if err != nil {
				return fmt.Errorf("invalid trusted LAN CIDR %q: %w", cs, err)
			}
			trustedCIDRs = append(trustedCIDRs, p.Masked())
		}
	} else {
		_, fromDB := db[KeyTrustedLANCIDRs]
		if !fromDB && (env.Set == nil || !env.Set[KeyTrustedLANCIDRs]) {
			trustedCIDRs = append([]netip.Prefix(nil), DefaultTrustedLANCIDRs...)
		}
	}

	propRaw := resolve(KeyACMEPropagationResolvers, env.ACMEPropagationResolvers, strings.Join(DefaultACMEPropagationResolvers, ","))
	var propResolvers []string
	for _, r := range splitCSV(propRaw) {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if !strings.Contains(r, ":") {
			r += ":53"
		}
		propResolvers = append(propResolvers, r)
	}
	if len(propResolvers) == 0 {
		propResolvers = append([]string(nil), DefaultACMEPropagationResolvers...)
	}

	creds := make(map[string]string, len(KnownACMECredEnvVars))
	for _, envName := range KnownACMECredEnvVars {
		k := KeyACMEDNSCredPrefix + envName
		envVal := ""
		if env.ACMEDNSCredentials != nil {
			envVal = env.ACMEDNSCredentials[envName]
		}
		val := resolve(k, envVal, "")
		if val != "" {
			creds[envName] = val
		}
	}

	probeRetentionDays := DefaultProbeRetentionDays
	if raw := strings.TrimSpace(resolve(KeyProbeRetentionDays, env.ProbeRetentionDays, "")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < MinProbeRetentionDays || n > MaxProbeRetentionDays {
			return fmt.Errorf("invalid probe retention days %q: must be between %d and %d", raw, MinProbeRetentionDays, MaxProbeRetentionDays)
		}
		probeRetentionDays = n
	}

	c.PortalURL = portalURL
	c.DNSBaseDomain = baseDomain
	c.TrustProxy = resolveBool(KeyTrustProxy, env.TrustProxy, true)
	c.PiholeDNSAddr = strings.TrimSpace(resolve(KeyPiholeDNSAddr, env.PiholeDNSAddr, "host.docker.internal:53"))
	c.PiholeAPIURL = strings.TrimRight(strings.TrimSpace(resolve(KeyPiholeAPIURL, env.PiholeAPIURL, "http://host.docker.internal:8085")), "/")
	c.PiholeAPIPassword = resolve(KeyPiholeAPIPassword, env.PiholeAPIPassword, "")
	c.DeviceSubnetPrefix = prefix
	c.UpstreamFallbackDNS = strings.TrimSpace(resolve(KeyUpstreamFallbackDNS, env.UpstreamFallbackDNS, ""))
	c.TLSMode = tlsMode
	c.TLSNPMLetsEncrypt = strings.TrimSpace(resolve(KeyTLSNPMLetsEncryptDir, env.TLSNPMLetsEncrypt, "/etc/letsencrypt"))
	c.TLSCertFile = strings.TrimSpace(resolve(KeyTLSCertFile, env.TLSCertFile, ""))
	c.TLSKeyFile = strings.TrimSpace(resolve(KeyTLSKeyFile, env.TLSKeyFile, ""))
	c.MobileConfigSignMode = mcSignMode
	c.MobileConfigSignCertPEM = strings.TrimSpace(resolve(KeyMobileConfigSignCertPEM, env.MobileConfigSignCertPEM, ""))
	c.MobileConfigSignKeyPEM = strings.TrimSpace(resolve(KeyMobileConfigSignKeyPEM, env.MobileConfigSignKeyPEM, ""))
	c.ACMEEmail = strings.TrimSpace(resolve(KeyACMEEmail, env.ACMEEmail, ""))
	c.ACMEDNSProvider = strings.ToLower(strings.TrimSpace(resolve(KeyACMEDNSProvider, env.ACMEDNSProvider, "")))
	c.ACMEStaging = resolveBool(KeyACMEStaging, env.ACMEStaging, false)
	c.ACMEDisableCNAME = resolveBool(KeyACMEDisableCNAME, env.ACMEDisableCNAME, true)
	c.ACMEPropagationResolvers = propResolvers
	c.ACMEDNSCredentials = creds
	c.GoogleClientID = strings.TrimSpace(resolve(KeyGoogleClientID, env.GoogleClientID, ""))
	c.GoogleClientSecret = resolve(KeyGoogleClientSecret, env.GoogleClientSecret, "")
	c.DiscordBotToken = resolve(KeyDiscordBotToken, env.DiscordBotToken, "")
	c.DiscordChannelID = strings.TrimSpace(resolve(KeyDiscordChannelID, env.DiscordChannelID, ""))
	c.DiscordAllowedUsers = splitCSV(resolve(KeyDiscordAllowedUsers, env.DiscordAllowedUsers, ""))
	c.DiscordWebhookURL = resolve(KeyDiscordWebhookURL, env.DiscordWebhookURL, "")
	c.LocalBlockedSuffix = suffixes
	c.LocalBlockedCIDRs = cidrs
	c.TrustedLANCIDRs = trustedCIDRs
	c.ProbeRetentionDays = probeRetentionDays
	c.SetupWizardCompleted = resolveBool(KeySetupWizardCompleted, nil, false)
	return nil
}

// ValidateDBSettings validates a candidate app_settings map against this Config's envDefaults
// without mutating the live Config.
func (c *Config) ValidateDBSettings(db map[string]string) error {
	c.mu.RLock()
	tmp := &Config{
		envDefaults: c.envDefaults,
	}
	c.mu.RUnlock()
	return tmp.ApplyDBSettings(db)
}

// EffectiveSettingsEntries returns the active effective runtime configuration values mapped to
// their app_settings keys. Backups merge these entries so env-sourced settings are preserved when
// restoring into a fresh zero-env installation.
func (c *Config) EffectiveSettingsEntries() map[string]string {
	snap := c.RuntimeSnapshot()

	cidrStrs := make([]string, 0, len(snap.LocalBlockedCIDRs))
	for _, p := range snap.LocalBlockedCIDRs {
		cidrStrs = append(cidrStrs, p.String())
	}
	trustedStrs := make([]string, 0, len(snap.TrustedLANCIDRs))
	for _, p := range snap.TrustedLANCIDRs {
		trustedStrs = append(trustedStrs, p.String())
	}

	out := map[string]string{
		KeyPortalURL:                snap.PortalURL,
		KeyDNSBaseDomain:            snap.DNSBaseDomain,
		KeyTrustProxy:               strconv.FormatBool(snap.TrustProxy),
		KeyPiholeDNSAddr:            snap.PiholeDNSAddr,
		KeyPiholeAPIURL:             snap.PiholeAPIURL,
		KeyPiholeAPIPassword:        snap.PiholeAPIPassword,
		KeyDeviceSubnetPrefix:       snap.DeviceSubnetPrefix.String(),
		KeyUpstreamFallbackDNS:      snap.UpstreamFallbackDNS,
		KeyTLSMode:                  snap.TLSMode,
		KeyTLSNPMLetsEncryptDir:     snap.TLSNPMLetsEncrypt,
		KeyTLSCertFile:              snap.TLSCertFile,
		KeyTLSKeyFile:               snap.TLSKeyFile,
		KeyMobileConfigSignMode:     snap.MobileConfigSignMode,
		KeyMobileConfigSignCertPEM:  snap.MobileConfigSignCertPEM,
		KeyMobileConfigSignKeyPEM:   snap.MobileConfigSignKeyPEM,
		KeyACMEEmail:                snap.ACMEEmail,
		KeyACMEDNSProvider:          snap.ACMEDNSProvider,
		KeyACMEStaging:              strconv.FormatBool(snap.ACMEStaging),
		KeyACMEDisableCNAME:         strconv.FormatBool(snap.ACMEDisableCNAME),
		KeyACMEPropagationResolvers: strings.Join(snap.ACMEPropagationResolvers, ", "),
		KeyGoogleClientID:           snap.GoogleClientID,
		KeyGoogleClientSecret:       snap.GoogleClientSecret,
		KeyDiscordBotToken:          snap.DiscordBotToken,
		KeyDiscordChannelID:         snap.DiscordChannelID,
		KeyDiscordAllowedUsers:      strings.Join(snap.DiscordAllowedUsers, ", "),
		KeyDiscordWebhookURL:        snap.DiscordWebhookURL,
		KeyLocalBlockedSuffixes:     strings.Join(snap.LocalBlockedSuffix, ", "),
		KeyLocalBlockedCIDRs:        strings.Join(cidrStrs, ", "),
		KeyTrustedLANCIDRs:          strings.Join(trustedStrs, ", "),
		KeyProbeRetentionDays:       strconv.Itoa(snap.ProbeRetentionDays),
		KeySetupWizardCompleted:     strconv.FormatBool(snap.SetupWizardCompleted),
	}

	for _, envName := range KnownACMECredEnvVars {
		if val := snap.ACMEDNSCredentials[envName]; val != "" {
			out[KeyACMEDNSCredPrefix+envName] = val
		}
	}
	return out
}

// MasterKeyFromEnv reports whether MASTER_KEY was explicitly supplied via environment variable.
func (c *Config) MasterKeyFromEnv() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.envDefaults.MasterKeyFromEnv
}

// ParseBoolStrict parses a bool string, returning defaultVal if empty.
func ParseBoolStrict(s string, defaultVal bool) (bool, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return defaultVal, nil
	}
	return strconv.ParseBool(s)
}

// SplitCIDRList splits a list of CIDRs separated by commas, semicolons, newlines, or whitespace.
func SplitCIDRList(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

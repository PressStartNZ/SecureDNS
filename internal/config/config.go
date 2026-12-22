package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// DefaultLocalBlockedSuffixes are blocked by default to prevent leaking LAN/mDNS names.
var DefaultLocalBlockedSuffixes = []string{
	".local",
	".lan",
	".home",
	".home.arpa",
	".internal",
	".localdomain",
	".dnsrelay",
}

// DefaultTrustedLANCIDRs defines which client source IPs are considered on-LAN for "lan" Local DNS mode.
var DefaultTrustedLANCIDRs = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// Config holds container-level and active runtime configuration.
// Runtime fields can be overridden live via SQLite app_settings (DB > Env > Default).
type Config struct {
	mu          sync.RWMutex
	envDefaults EnvDefaults

	PortalURL                string
	DNSBaseDomain            string
	HTTPListen               string
	DoTListen                string
	DataDir                  string
	MasterKey                []byte
	RequireMasterKey         bool
	TrustProxy               bool
	PiholeDNSAddr            string
	PiholeAPIURL             string
	PiholeAPIPassword        string
	DeviceSubnetPrefix       netip.Prefix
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
	UpstreamFallbackDNS      string
	ProbeRetentionDays       int
	SetupWizardCompleted     bool
	TZ                       string
	UpdateCheckEnabled       bool
	UpdateCheckRepo          string
}

// Load reads environment variables into a validated Config.
func Load() (*Config, error) {
	return LoadWithLookup(os.Getenv)
}

// LoadWithLookup reads configuration using the provided env lookup function.
// This is useful for unit testing without mutating global environment state.
func LoadWithLookup(getenv func(string) string) (*Config, error) {
	get := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}

	getBool := func(key string, def bool) bool {
		v := strings.TrimSpace(getenv(key))
		if v == "" {
			return def
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return def
		}
		return b
	}

	envSet := make(map[string]bool)
	recordEnv := func(settingKey, envName string) string {
		raw := getenv(envName)
		if strings.TrimSpace(raw) != "" {
			envSet[settingKey] = true
		}
		return strings.TrimSpace(raw)
	}
	recordEnvRaw := func(settingKey, envName string) string {
		raw := getenv(envName)
		if raw != "" {
			envSet[settingKey] = true
		}
		return raw
	}
	recordEnvBool := func(settingKey, envName string) *bool {
		raw := strings.TrimSpace(getenv(envName))
		if raw == "" {
			return nil
		}
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return nil
		}
		envSet[settingKey] = true
		return &b
	}

	acmeCreds := make(map[string]string)
	for _, envName := range KnownACMECredEnvVars {
		if raw := getenv(envName); raw != "" {
			acmeCreds[envName] = raw
			envSet[KeyACMEDNSCredPrefix+envName] = true
		}
	}

	envDefaults := EnvDefaults{
		PortalURL:                recordEnv(KeyPortalURL, "PORTAL_URL"),
		DNSBaseDomain:            recordEnv(KeyDNSBaseDomain, "DNS_BASE_DOMAIN"),
		TrustProxy:               recordEnvBool(KeyTrustProxy, "TRUST_PROXY"),
		PiholeDNSAddr:            recordEnv(KeyPiholeDNSAddr, "PIHOLE_DNS_ADDR"),
		PiholeAPIURL:             recordEnv(KeyPiholeAPIURL, "PIHOLE_API_URL"),
		PiholeAPIPassword:        recordEnvRaw(KeyPiholeAPIPassword, "PIHOLE_API_PASSWORD"),
		DeviceSubnetPrefix:       recordEnv(KeyDeviceSubnetPrefix, "DEVICE_SUBNET_PREFIX"),
		UpstreamFallbackDNS:      recordEnv(KeyUpstreamFallbackDNS, "UPSTREAM_FALLBACK_DNS"),
		TLSMode:                  recordEnv(KeyTLSMode, "TLS_MODE"),
		TLSNPMLetsEncrypt:        recordEnv(KeyTLSNPMLetsEncryptDir, "TLS_NPM_LETSENCRYPT_DIR"),
		TLSCertFile:              recordEnv(KeyTLSCertFile, "TLS_CERT_FILE"),
		TLSKeyFile:               recordEnv(KeyTLSKeyFile, "TLS_KEY_FILE"),
		MobileConfigSignMode:     recordEnv(KeyMobileConfigSignMode, "MOBILECONFIG_SIGN_MODE"),
		MobileConfigSignCertPEM:  recordEnvRaw(KeyMobileConfigSignCertPEM, "MOBILECONFIG_SIGN_CERT_PEM"),
		MobileConfigSignKeyPEM:   recordEnvRaw(KeyMobileConfigSignKeyPEM, "MOBILECONFIG_SIGN_KEY_PEM"),
		ACMEEmail:                recordEnv(KeyACMEEmail, "ACME_EMAIL"),
		ACMEDNSProvider:          recordEnv(KeyACMEDNSProvider, "ACME_DNS_PROVIDER"),
		ACMEStaging:              recordEnvBool(KeyACMEStaging, "ACME_STAGING"),
		ACMEDisableCNAME:         recordEnvBool(KeyACMEDisableCNAME, "LEGO_DISABLE_CNAME_SUPPORT"),
		ACMEPropagationResolvers: recordEnv(KeyACMEPropagationResolvers, "ACME_PROPAGATION_RESOLVERS"),
		ACMEDNSCredentials:       acmeCreds,
		GoogleClientID:           recordEnv(KeyGoogleClientID, "GOOGLE_CLIENT_ID"),
		GoogleClientSecret:       recordEnvRaw(KeyGoogleClientSecret, "GOOGLE_CLIENT_SECRET"),
		DiscordBotToken:          recordEnvRaw(KeyDiscordBotToken, "DISCORD_BOT_TOKEN"),
		DiscordChannelID:         recordEnv(KeyDiscordChannelID, "DISCORD_CHANNEL_ID"),
		DiscordAllowedUsers:      recordEnv(KeyDiscordAllowedUsers, "DISCORD_ALLOWED_USER_IDS"),
		DiscordWebhookURL:        recordEnvRaw(KeyDiscordWebhookURL, "DISCORD_WEBHOOK_URL"),
		LocalBlockedSuffix:       recordEnv(KeyLocalBlockedSuffixes, "LOCAL_BLOCKED_SUFFIXES"),
		LocalBlockedCIDRs:        recordEnv(KeyLocalBlockedCIDRs, "LOCAL_BLOCKED_CIDRS"),
		TrustedLANCIDRs:          recordEnv(KeyTrustedLANCIDRs, "TRUSTED_LAN_CIDRS"),
		ProbeRetentionDays:       recordEnv(KeyProbeRetentionDays, "PROBE_RETENTION_DAYS"),
		MasterKeyFromEnv:         strings.TrimSpace(getenv("MASTER_KEY")) != "",
		Set:                      envSet,
	}

	cfg := &Config{
		envDefaults:      envDefaults,
		HTTPListen:       get("HTTP_LISTEN", ":8080"),
		DoTListen:        get("DOT_LISTEN", ":853"),
		DataDir:          get("DATA_DIR", "/data"),
		RequireMasterKey:   getBool("REQUIRE_MASTER_KEY", false),
		TZ:                 get("TZ", "UTC"),
		UpdateCheckEnabled: getBool("UPDATE_CHECK_ENABLED", true),
		UpdateCheckRepo:    get("UPDATE_CHECK_REPO", "PressStartNZ/SecureDNS"),
	}

	if err := cfg.ApplyDBSettings(nil); err != nil {
		return nil, err
	}

	masterKeyRaw := strings.TrimSpace(getenv("MASTER_KEY"))
	key, err := resolveMasterKey(masterKeyRaw, cfg.DataDir, cfg.RequireMasterKey)
	if err != nil {
		return nil, err
	}
	cfg.MasterKey = key

	return cfg, nil
}

// IsHTTPS reports whether PortalURL uses the https scheme.
func (c *Config) IsHTTPS() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return strings.HasPrefix(strings.ToLower(c.PortalURL), "https://")
}

// GoogleEnabled reports whether Google OIDC is configured.
func (c *Config) GoogleEnabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.GoogleClientID != "" && c.GoogleClientSecret != ""
}

// DiscordAllowedSet returns a map for O(1) authorization lookups.
func (c *Config) DiscordAllowedSet() map[string]struct{} {
	c.mu.RLock()
	defer c.mu.RUnlock()
	m := make(map[string]struct{}, len(c.DiscordAllowedUsers))
	for _, id := range c.DiscordAllowedUsers {
		if id != "" {
			m[id] = struct{}{}
		}
	}
	return m
}

func resolveMasterKey(raw, dataDir string, require bool) ([]byte, error) {
	if raw != "" {
		return DecodeMasterKey(raw)
	}
	if require {
		return nil, fmt.Errorf("MASTER_KEY is required when REQUIRE_MASTER_KEY=true")
	}

	keyPath := filepath.Join(dataDir, "master.key")
	if b, err := os.ReadFile(keyPath); err == nil {
		k, err := DecodeMasterKey(strings.TrimSpace(string(b)))
		if err != nil {
			return nil, fmt.Errorf("invalid persisted master key at %s: %w", keyPath, err)
		}
		slog.Warn("MASTER_KEY not set; using persisted auto-generated key", "path", keyPath)
		return k, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("reading persisted master key %s: %w", keyPath, err)
	}

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("creating DATA_DIR %s: %w", dataDir, err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generating master key: %w", err)
	}
	encoded := hex.EncodeToString(key) + "\n"
	if err := os.WriteFile(keyPath, []byte(encoded), 0o600); err != nil {
		return nil, fmt.Errorf("persisting master key to %s: %w", keyPath, err)
	}
	slog.Warn("=================================================================")
	slog.Warn("SECURITY WARNING: MASTER_KEY was not set in environment.")
	slog.Warn("Generated and persisted a new 32-byte key to disk (mode 0600).", "path", keyPath)
	slog.Warn("Back up this file or set MASTER_KEY explicitly in production.")
	slog.Warn("=================================================================")
	return key, nil
}

// DecodeMasterKey decodes a 32-byte master key from 64 hex chars or standard/URL base64.
func DecodeMasterKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) == 64 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, fmt.Errorf("MASTER_KEY must decode to exactly 32 bytes (64 hex chars or base64)")
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

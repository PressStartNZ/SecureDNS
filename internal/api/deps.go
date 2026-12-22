package api

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/netip"
	"time"

	"securedns/internal/config"
	"securedns/internal/notify"
	"securedns/internal/store"
)

// RelayMetrics contains runtime counters exported by the DNS relay engine.
type RelayMetrics struct {
	TotalQueries        int64 `json:"totalQueries"`
	ActiveDevices       int   `json:"activeDevices"`
	BlockedProbes       int64 `json:"blockedProbes"`
	BlockedLocalQueries int64 `json:"blockedLocalQueries"`
	BannedIPs           int   `json:"bannedIPs"`
}

// BlockedProbeEvent describes a rejected DoT/DoH probe attempt.
type BlockedProbeEvent struct {
	Timestamp   time.Time `json:"timestamp"`
	IP          string    `json:"ip"`
	Protocol    string    `json:"protocol"`
	SNI         string    `json:"sni"`
	Reason      string    `json:"reason"`
	IsLocal     bool      `json:"isLocal,omitempty"`
	CountryCode string    `json:"countryCode,omitempty"`
	CountryName string    `json:"countryName,omitempty"`
}

// BannedIPEntry describes a temporarily banned scanner IP.
type BannedIPEntry struct {
	IP          string    `json:"ip"`
	Strikes     int       `json:"strikes"`
	BannedAt    time.Time `json:"bannedAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
	IsLocal     bool      `json:"isLocal,omitempty"`
	CountryCode string    `json:"countryCode,omitempty"`
	CountryName string    `json:"countryName,omitempty"`
}

// DeviceLiveStat captures unflushed in-memory query stats for a device token.
type DeviceLiveStat struct {
	PendingDelta int64
	LastSeen     time.Time
}

// DNSRelayController manages active device tokens, filter rules, metrics, and DoH HTTP handling.
type DNSRelayController interface {
	SyncDevice(dev *store.Device)
	RemoveDevice(token string)
	ReplaceDevices(devices []store.Device)
	ReloadFilterRules(rules []store.FilterRule)
	Reconfigure(baseDomain string, trustProxy bool, piholeAddr, fallbackAddr string, defaultSuffixes []string, defaultCIDRs, trustedLANCIDRs []netip.Prefix, rules []store.FilterRule)
	Metrics() RelayMetrics
	ServeDoH(w http.ResponseWriter, r *http.Request)
	RecentProbes(limit int) []BlockedProbeEvent
	FlushStats(ctx context.Context) error
	FlushProbes(ctx context.Context) error
	BannedIPs() []BannedIPEntry
	UnbanIP(ip string) bool
	LiveDeviceStats() map[string]DeviceLiveStat
}

// CertStatus describes the current TLS certificate state for the admin overview.
type CertStatus struct {
	Mode       string    `json:"mode"`
	Subject    string    `json:"subject,omitempty"`
	SANs       []string  `json:"sans,omitempty"`
	Issuer     string    `json:"issuer,omitempty"`
	ExpiresAt  time.Time `json:"expiresAt,omitempty"`
	DaysLeft   int       `json:"daysLeft"`
	SourcePath string    `json:"sourcePath,omitempty"`
	LastError  string    `json:"lastError,omitempty"`
	SelfSigned bool      `json:"selfSigned,omitempty"`
}

// CertStatusProvider supplies current TLS certificate status and supports live reload/reconfigure.
type CertStatusProvider interface {
	Status() CertStatus
	CurrentCertificate() (*tls.Certificate, bool)
	Reconfigure(ctx context.Context, cfg config.RuntimeConfig) error
	Reload(ctx context.Context) error
}

// PiholeHealth describes Pi-hole v6 API connectivity and ECS readiness.
type PiholeHealth struct {
	Configured      bool   `json:"configured"`
	Connected       bool   `json:"connected"`
	URL             string `json:"url,omitempty"`
	EDNS0ECSEnabled *bool  `json:"edns0ECSEnabled,omitempty"`
	Message         string `json:"message,omitempty"`
	LastError       string `json:"lastError,omitempty"`
}

// PiholeTestResult reports the result of testing both Pi-hole v6 API and DNS forwarding.
type PiholeTestResult struct {
	APIConnected    bool   `json:"apiConnected"`
	APIURL          string `json:"apiUrl,omitempty"`
	EDNS0ECSEnabled *bool  `json:"edns0ECSEnabled,omitempty"`
	APIError        string `json:"apiError,omitempty"`
	DNSReachable    bool   `json:"dnsReachable"`
	DNSAddr         string `json:"dnsAddr,omitempty"`
	DNSLatencyMs    int64  `json:"dnsLatencyMs"`
	DNSError        string `json:"dnsError,omitempty"`
	Message         string `json:"message,omitempty"`
}

// PiholeSyncer synchronizes SecureDNS devices with Pi-hole v6.
type PiholeSyncer interface {
	SyncDevice(ctx context.Context, dev *store.Device) error
	RemoveDevice(ctx context.Context, dev *store.Device) error
	SyncAll(ctx context.Context, devices []store.Device) error
	HealthCheck(ctx context.Context) PiholeHealth
	Reconfigure(baseURL, password string)
	TestConnection(ctx context.Context, overrideURL, overridePassword, dnsAddr string) PiholeTestResult
}

// DiscordStatus describes Discord bot/webhook notification state.
type DiscordStatus = notify.DiscordStatus

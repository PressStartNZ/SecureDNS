package api

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"securedns/internal/auth"
	"securedns/internal/config"
	"securedns/internal/mobileconfig"
	"securedns/internal/notify"
	"securedns/internal/store"
)

// ACMEProviderFieldMeta describes a single credential field for an ACME DNS provider.
type ACMEProviderFieldMeta struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Secret      bool   `json:"secret"`
	Placeholder string `json:"placeholder,omitempty"`
	Help        string `json:"help,omitempty"`
}

// ACMEProviderMeta describes a supported built-in lego DNS-01 provider.
type ACMEProviderMeta struct {
	ID     string                  `json:"id"`
	Label  string                  `json:"label"`
	Help   string                  `json:"help"`
	Fields []ACMEProviderFieldMeta `json:"fields"`
}

var supportedACMEProviders = []ACMEProviderMeta{
	{
		ID:    "cloudflare",
		Label: "Cloudflare",
		Help:  "Create a scoped API Token with Zone:DNS:Edit (and Zone:Zone:Read) for your domain.",
		Fields: []ACMEProviderFieldMeta{
			{Key: "CF_DNS_API_TOKEN", Label: "DNS API Token", Secret: true, Placeholder: "Scoped Cloudflare API token", Help: "Requires Zone → DNS → Edit permission."},
			{Key: "CF_ZONE_API_TOKEN", Label: "Zone API Token (optional)", Secret: true, Placeholder: "Only if separate from DNS token", Help: "Optional separate token with Zone → Zone → Read permission."},
		},
	},
	{
		ID:    "duckdns",
		Label: "DuckDNS",
		Help:  "Uses your DuckDNS account token to create TXT validation records.",
		Fields: []ACMEProviderFieldMeta{
			{Key: "DUCKDNS_TOKEN", Label: "DuckDNS Token", Secret: true, Placeholder: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"},
		},
	},
	{
		ID:    "porkbun",
		Label: "Porkbun",
		Help:  "Enable API access on your domain in Porkbun Domain Management.",
		Fields: []ACMEProviderFieldMeta{
			{Key: "PORKBUN_API_KEY", Label: "API Key", Secret: true, Placeholder: "pk1_..."},
			{Key: "PORKBUN_SECRET_API_KEY", Label: "Secret API Key", Secret: true, Placeholder: "sk1_..."},
		},
	},
	{
		ID:    "desec",
		Label: "deSEC",
		Help:  "Generate a token in deSEC with permission to manage records for your zone.",
		Fields: []ACMEProviderFieldMeta{
			{Key: "DESEC_TOKEN", Label: "API Token", Secret: true},
		},
	},
	{
		ID:    "namecheap",
		Label: "Namecheap",
		Help:  "Requires Namecheap API access enabled and your public IP whitelisted.",
		Fields: []ACMEProviderFieldMeta{
			{Key: "NAMECHEAP_API_USER", Label: "API User", Secret: false},
			{Key: "NAMECHEAP_API_KEY", Label: "API Key", Secret: true},
			{Key: "NAMECHEAP_CLIENT_IP", Label: "Client IP (optional)", Secret: false, Placeholder: "Auto-detected if blank"},
		},
	},
	{
		ID:    "hetzner",
		Label: "Hetzner DNS",
		Help:  "Create a Hetzner DNS API token for your managed zone.",
		Fields: []ACMEProviderFieldMeta{
			{Key: "HETZNER_API_TOKEN", Label: "API Token", Secret: true},
		},
	},
	{
		ID:    "digitalocean",
		Label: "DigitalOcean",
		Help:  "Create a DigitalOcean personal access token with write scope.",
		Fields: []ACMEProviderFieldMeta{
			{Key: "DO_AUTH_TOKEN", Label: "Auth Token", Secret: true, Placeholder: "dop_v1_..."},
		},
	},
	{
		ID:    "godaddy",
		Label: "GoDaddy",
		Help:  "Use a GoDaddy Production API key & secret.",
		Fields: []ACMEProviderFieldMeta{
			{Key: "GODADDY_API_KEY", Label: "API Key", Secret: true},
			{Key: "GODADDY_API_SECRET", Label: "API Secret", Secret: true},
		},
	},
	{
		ID:    "rfc2136",
		Label: "RFC 2136 (Dynamic DNS / BIND)",
		Help:  "For self-hosted authoritative DNS servers supporting TSIG dynamic updates.",
		Fields: []ACMEProviderFieldMeta{
			{Key: "RFC2136_NAMESERVER", Label: "Nameserver (host:port)", Secret: false, Placeholder: "ns1.example.com:53"},
			{Key: "RFC2136_TSIG_KEY", Label: "TSIG Key Name", Secret: false},
			{Key: "RFC2136_TSIG_SECRET", Label: "TSIG Secret (base64)", Secret: true},
			{Key: "RFC2136_TSIG_ALGORITHM", Label: "TSIG Algorithm (optional)", Secret: false, Placeholder: "hmac-sha256."},
		},
	},
}

func isSupportedACMEProvider(id string) bool {
	if id == "" {
		return true
	}
	for _, p := range supportedACMEProviders {
		if p.ID == id {
			return true
		}
	}
	return false
}

// SettingsPayload is the request payload for PUT /api/admin/settings.
// Pointer fields allow partial updates; empty secret strings preserve the existing secret unless listed in ClearSecrets or ResetKeys.
type SettingsPayload struct {
	PortalURL                *string           `json:"portalUrl,omitempty"`
	DNSBaseDomain            *string           `json:"dnsBaseDomain,omitempty"`
	TrustProxy               *bool             `json:"trustProxy,omitempty"`
	PiholeDNSAddr            *string           `json:"piholeDnsAddr,omitempty"`
	PiholeAPIURL             *string           `json:"piholeApiUrl,omitempty"`
	PiholeAPIPassword        *string           `json:"piholeApiPassword,omitempty"`
	DeviceSubnetPrefix       *string           `json:"deviceSubnetPrefix,omitempty"`
	UpstreamFallbackDNS      *string           `json:"upstreamFallbackDns,omitempty"`
	TLSMode                  *string           `json:"tlsMode,omitempty"`
	TLSNPMLetsEncryptDir     *string           `json:"tlsNpmLetsEncryptDir,omitempty"`
	TLSCertFile              *string           `json:"tlsCertFile,omitempty"`
	TLSKeyFile               *string           `json:"tlsKeyFile,omitempty"`
	MobileConfigSignMode     *string           `json:"mobileconfigSignMode,omitempty"`
	MobileConfigSignCertPEM  *string           `json:"mobileconfigSignCertPem,omitempty"`
	MobileConfigSignKeyPEM   *string           `json:"mobileconfigSignKeyPem,omitempty"`
	ACMEEmail                *string           `json:"acmeEmail,omitempty"`
	ACMEDNSProvider          *string           `json:"acmeDnsProvider,omitempty"`
	ACMEStaging              *bool             `json:"acmeStaging,omitempty"`
	ACMEDisableCNAME         *bool             `json:"acmeDisableCname,omitempty"`
	ACMEPropagationResolvers *string           `json:"acmePropagationResolvers,omitempty"`
	ACMEDNSCreds             map[string]string `json:"acmeDnsCreds,omitempty"`
	GoogleClientID           *string           `json:"googleClientId,omitempty"`
	GoogleClientSecret       *string           `json:"googleClientSecret,omitempty"`
	DiscordBotToken          *string           `json:"discordBotToken,omitempty"`
	DiscordChannelID         *string           `json:"discordChannelId,omitempty"`
	DiscordAllowedUserIDs    *string           `json:"discordAllowedUserIds,omitempty"`
	DiscordWebhookURL        *string           `json:"discordWebhookUrl,omitempty"`
	LocalBlockedSuffixes     *string           `json:"localBlockedSuffixes,omitempty"`
	LocalBlockedCIDRs        *string           `json:"localBlockedCidrs,omitempty"`
	TrustedLANCIDRs          *string           `json:"trustedLanCidrs,omitempty"`
	ProbeRetentionDays       *int              `json:"probeRetentionDays,omitempty"`
	SetupWizardCompleted     *bool             `json:"setupWizardCompleted,omitempty"`
	ClearSecrets             []string          `json:"clearSecrets,omitempty"`
	ResetKeys                []string          `json:"resetKeys,omitempty"`
}

func (s *Server) loadDBSettingsMap(ctx context.Context) (map[string]string, error) {
	entries, err := s.store.GetAllSettings(ctx)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(entries))
	for k, e := range entries {
		m[k] = e.Value
	}
	return m, nil
}

func (s *Server) buildSettingsResponse(ctx context.Context, dbMap map[string]string) map[string]any {
	snap := s.cfg.RuntimeSnapshot()

	credValues := make(map[string]string)
	credSet := make(map[string]bool)
	sources := make(map[string]string)

	allKeys := []string{
		config.KeyPortalURL,
		config.KeyDNSBaseDomain,
		config.KeyTrustProxy,
		config.KeyPiholeDNSAddr,
		config.KeyPiholeAPIURL,
		config.KeyPiholeAPIPassword,
		config.KeyDeviceSubnetPrefix,
		config.KeyUpstreamFallbackDNS,
		config.KeyTLSMode,
		config.KeyTLSNPMLetsEncryptDir,
		config.KeyTLSCertFile,
		config.KeyTLSKeyFile,
		config.KeyMobileConfigSignMode,
		config.KeyMobileConfigSignCertPEM,
		config.KeyMobileConfigSignKeyPEM,
		config.KeyACMEEmail,
		config.KeyACMEDNSProvider,
		config.KeyACMEStaging,
		config.KeyACMEDisableCNAME,
		config.KeyACMEPropagationResolvers,
		config.KeyGoogleClientID,
		config.KeyGoogleClientSecret,
		config.KeyDiscordBotToken,
		config.KeyDiscordChannelID,
		config.KeyDiscordAllowedUsers,
		config.KeyDiscordWebhookURL,
		config.KeyLocalBlockedSuffixes,
		config.KeyLocalBlockedCIDRs,
		config.KeyTrustedLANCIDRs,
		config.KeyProbeRetentionDays,
		config.KeySetupWizardCompleted,
	}
	for _, k := range allKeys {
		sources[k] = s.cfg.FieldSource(k, dbMap)
	}
	for _, envName := range config.KnownACMECredEnvVars {
		k := config.KeyACMEDNSCredPrefix + envName
		sources[k] = s.cfg.FieldSource(k, dbMap)
		v := snap.ACMEDNSCredentials[envName]
		if config.SecretACMECredEnvVars[envName] {
			credSet[envName] = v != ""
		} else {
			credValues[envName] = v
		}
	}

	cidrStrs := make([]string, 0, len(snap.LocalBlockedCIDRs))
	for _, p := range snap.LocalBlockedCIDRs {
		cidrStrs = append(cidrStrs, p.String())
	}
	trustedCIDRStrs := make([]string, 0, len(snap.TrustedLANCIDRs))
	for _, p := range snap.TrustedLANCIDRs {
		trustedCIDRStrs = append(trustedCIDRStrs, p.String())
	}

	var certStatus CertStatus
	if s.certs != nil {
		certStatus = s.certs.Status()
	}
	var piholeHealth PiholeHealth
	if s.pihole != nil {
		hCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		piholeHealth = s.pihole.HealthCheck(hCtx)
		cancel()
		piholeExplicit := sources[config.KeyPiholeAPIURL] != "default" ||
			sources[config.KeyPiholeAPIPassword] != "default"
		if piholeHealth.Connected || piholeExplicit {
			piholeHealth.Configured = true
		} else {
			piholeHealth.Configured = false
			piholeHealth.LastError = ""
			piholeHealth.Message = ""
		}
	}
	var discordStatus DiscordStatus
	if s.notifier != nil {
		discordStatus = s.notifier.Status()
	}

	portalConfigured := snap.PortalURL != "" &&
		!strings.HasPrefix(snap.PortalURL, "http://localhost") &&
		!strings.HasPrefix(snap.PortalURL, "http://127.0.0.1")
	domainConfigured := snap.DNSBaseDomain != "" && snap.DNSBaseDomain != "dns.example.com"
	tlsTrusted := certStatus.Mode != "selfsigned" && !certStatus.SelfSigned && certStatus.LastError == "" && !certStatus.ExpiresAt.IsZero()
	googleConfigured := snap.GoogleClientID != "" && snap.GoogleClientSecret != ""
	discordConfigured := (snap.DiscordBotToken != "" && snap.DiscordChannelID != "") || snap.DiscordWebhookURL != ""

	masterKeySource := "file"
	if s.cfg.MasterKeyFromEnv() {
		masterKeySource = "env"
	}

	var mcCertSubject, mcCertIssuer, mcCertExpiresAt string
	if strings.TrimSpace(snap.MobileConfigSignCertPEM) != "" {
		if subj, iss, exp, _, err := mobileconfig.InspectCertPEM(snap.MobileConfigSignCertPEM); err == nil {
			mcCertSubject = subj
			mcCertIssuer = iss
			if !exp.IsZero() {
				mcCertExpiresAt = exp.Format(time.RFC3339)
			}
		}
	}
	mcSignActive := false
	mcSignActiveSigner := ""
	switch snap.MobileConfigSignMode {
	case "custom":
		if snap.MobileConfigSignCertPEM != "" && snap.MobileConfigSignKeyPEM != "" {
			if _, leaf, err := mobileconfig.ParseSigningKeyPair(snap.MobileConfigSignCertPEM, snap.MobileConfigSignKeyPEM); err == nil && leaf != nil {
				mcSignActive = true
				if leaf.Subject.CommonName != "" {
					mcSignActiveSigner = leaf.Subject.CommonName
				} else {
					mcSignActiveSigner = leaf.Subject.String()
				}
			}
		}
	case "off":
		mcSignActive = false
	default: // "auto"
		if s.certs != nil {
			if cert, trusted := s.certs.CurrentCertificate(); trusted && cert != nil {
				mcSignActive = true
				mcSignActiveSigner = certStatus.Subject
				if mcSignActiveSigner == "" && cert.Leaf != nil {
					if cert.Leaf.Subject.CommonName != "" {
						mcSignActiveSigner = cert.Leaf.Subject.CommonName
					} else {
						mcSignActiveSigner = cert.Leaf.Subject.String()
					}
				}
			}
		}
	}

	return map[string]any{
		"settings": map[string]any{
			"portalUrl":                     snap.PortalURL,
			"dnsBaseDomain":                 snap.DNSBaseDomain,
			"trustProxy":                    snap.TrustProxy,
			"piholeDnsAddr":                 snap.PiholeDNSAddr,
			"piholeApiUrl":                  snap.PiholeAPIURL,
			"piholeApiPasswordSet":          snap.PiholeAPIPassword != "",
			"deviceSubnetPrefix":            snap.DeviceSubnetPrefix.String(),
			"upstreamFallbackDns":           snap.UpstreamFallbackDNS,
			"tlsMode":                       snap.TLSMode,
			"tlsNpmLetsEncryptDir":          snap.TLSNPMLetsEncrypt,
			"tlsCertFile":                   snap.TLSCertFile,
			"tlsKeyFile":                    snap.TLSKeyFile,
			"mobileconfigSignMode":          snap.MobileConfigSignMode,
			"mobileconfigSignCertSet":       strings.TrimSpace(snap.MobileConfigSignCertPEM) != "",
			"mobileconfigSignKeySet":        strings.TrimSpace(snap.MobileConfigSignKeyPEM) != "",
			"mobileconfigSignCertSubject":   mcCertSubject,
			"mobileconfigSignCertIssuer":    mcCertIssuer,
			"mobileconfigSignCertExpiresAt": mcCertExpiresAt,
			"mobileconfigSignActive":        mcSignActive,
			"mobileconfigSignActiveSigner":  mcSignActiveSigner,
			"acmeEmail":                     snap.ACMEEmail,
			"acmeDnsProvider":          snap.ACMEDNSProvider,
			"acmeStaging":              snap.ACMEStaging,
			"acmeDisableCname":         snap.ACMEDisableCNAME,
			"acmePropagationResolvers": strings.Join(snap.ACMEPropagationResolvers, ", "),
			"acmeDnsCreds":             credValues,
			"acmeDnsCredsSet":          credSet,
			"googleClientId":           snap.GoogleClientID,
			"googleClientSecretSet":    snap.GoogleClientSecret != "",
			"googleRedirectUri":        snap.PortalURL + "/api/auth/google/callback",
			"discordBotTokenSet":       snap.DiscordBotToken != "",
			"discordChannelId":         snap.DiscordChannelID,
			"discordAllowedUserIds":    strings.Join(snap.DiscordAllowedUsers, ", "),
			"discordWebhookUrlSet":     snap.DiscordWebhookURL != "",
			"localBlockedSuffixes":     strings.Join(snap.LocalBlockedSuffix, ", "),
			"localBlockedCidrs":        strings.Join(cidrStrs, ", "),
			"trustedLanCidrs":          strings.Join(trustedCIDRStrs, ", "),
			"probeRetentionDays":       snap.ProbeRetentionDays,
			"setupWizardCompleted":     snap.SetupWizardCompleted,
		},
		"sources": sources,
		"containerInfo": map[string]any{
			"httpListen":       s.cfg.HTTPListen,
			"dotListen":        s.cfg.DoTListen,
			"dataDir":          s.cfg.DataDir,
			"tz":               s.cfg.TZ,
			"masterKeySource":  masterKeySource,
			"requireMasterKey": s.cfg.RequireMasterKey,
		},
		"acmeProviders": supportedACMEProviders,
		"checklist": map[string]any{
			"portalConfigured":  portalConfigured,
			"domainConfigured":  domainConfigured,
			"tlsTrusted":        tlsTrusted,
			"piholeConfigured":  piholeHealth.Connected,
			"googleConfigured":  googleConfigured,
			"discordConfigured": discordConfigured,
		},
		"certStatus":    certStatus,
		"piholeHealth":  piholeHealth,
		"discordStatus": discordStatus,
	}
}

func (s *Server) handleAdminGetSettings(w http.ResponseWriter, r *http.Request) {
	dbMap, err := s.loadDBSettingsMap(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load settings")
		return
	}
	writeJSON(w, http.StatusOK, s.buildSettingsResponse(r.Context(), dbMap))
}

func (s *Server) handleAdminUpdateSettings(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	var body SettingsPayload
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	existingDB, err := s.loadDBSettingsMap(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load existing settings")
		return
	}

	updates := make(map[string]store.SettingUpdate)
	changedKeys := make([]string, 0)
	recordChange := func(key string, upd store.SettingUpdate) {
		updates[key] = upd
		changedKeys = append(changedKeys, key)
	}

	setStr := func(key string, ptr *string, validate func(string) (string, error)) error {
		if ptr == nil {
			return nil
		}
		v := strings.TrimSpace(*ptr)
		if validate != nil {
			var err error
			v, err = validate(v)
			if err != nil {
				return err
			}
		}
		recordChange(key, store.SettingUpdate{Value: v, Encrypted: false})
		return nil
	}

	setSecret := func(key string, ptr *string) {
		if ptr == nil {
			return
		}
		if *ptr == "" {
			return // blank preserves existing saved secret
		}
		recordChange(key, store.SettingUpdate{Value: *ptr, Encrypted: true})
	}

	setBool := func(key string, ptr *bool) {
		if ptr == nil {
			return
		}
		recordChange(key, store.SettingUpdate{Value: strconv.FormatBool(*ptr), Encrypted: false})
	}

	if err := setStr(config.KeyPortalURL, body.PortalURL, func(v string) (string, error) {
		if v == "" {
			return "", fmt.Errorf("Portal URL cannot be empty")
		}
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", fmt.Errorf("Portal URL must start with http:// or https:// and include a valid host")
		}
		return strings.TrimRight(v, "/"), nil
	}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := setStr(config.KeyDNSBaseDomain, body.DNSBaseDomain, func(v string) (string, error) {
		v = strings.Trim(strings.ToLower(v), ".")
		if v == "" || strings.ContainsAny(v, " /:@") || !strings.Contains(v, ".") {
			return "", fmt.Errorf("DNS Base Domain must be a valid domain name (e.g. dns.example.com)")
		}
		return v, nil
	}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	setBool(config.KeyTrustProxy, body.TrustProxy)

	if err := setStr(config.KeyPiholeDNSAddr, body.PiholeDNSAddr, func(v string) (string, error) {
		if v == "" {
			return "", nil
		}
		if !strings.Contains(v, ":") {
			v += ":53"
		}
		if strings.ContainsAny(v, " /") {
			return "", fmt.Errorf("Pi-hole DNS Address must be host:port (e.g. host.docker.internal:53)")
		}
		return v, nil
	}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := setStr(config.KeyPiholeAPIURL, body.PiholeAPIURL, func(v string) (string, error) {
		if v == "" {
			return "", nil
		}
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", fmt.Errorf("Pi-hole API URL must start with http:// or https://")
		}
		return strings.TrimRight(v, "/"), nil
	}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	setSecret(config.KeyPiholeAPIPassword, body.PiholeAPIPassword)

	if err := setStr(config.KeyDeviceSubnetPrefix, body.DeviceSubnetPrefix, func(v string) (string, error) {
		if v == "" {
			return "", fmt.Errorf("Virtual Device Subnet cannot be empty")
		}
		p, err := netip.ParsePrefix(v)
		if err != nil || !p.Addr().Is4() {
			return "", fmt.Errorf("Virtual Device Subnet must be a valid IPv4 CIDR (e.g. 198.18.200.0/24)")
		}
		if p.Bits() > 30 {
			return "", fmt.Errorf("Virtual Device Subnet must be /30 or larger")
		}
		return v, nil
	}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := setStr(config.KeyUpstreamFallbackDNS, body.UpstreamFallbackDNS, func(v string) (string, error) {
		if v == "" {
			return "", nil
		}
		if !strings.Contains(v, ":") {
			v += ":53"
		}
		if strings.ContainsAny(v, " /") {
			return "", fmt.Errorf("Split-Horizon Fallback DNS must be host:port (e.g. 1.1.1.1:53)")
		}
		return v, nil
	}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := setStr(config.KeyTLSMode, body.TLSMode, func(v string) (string, error) {
		v = strings.ToLower(v)
		if v != "acme" && v != "npm" && v != "selfsigned" {
			return "", fmt.Errorf("TLS Mode must be acme, npm, or selfsigned")
		}
		return v, nil
	}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	_ = setStr(config.KeyTLSNPMLetsEncryptDir, body.TLSNPMLetsEncryptDir, nil)
	_ = setStr(config.KeyTLSCertFile, body.TLSCertFile, nil)
	_ = setStr(config.KeyTLSKeyFile, body.TLSKeyFile, nil)

	if err := setStr(config.KeyMobileConfigSignMode, body.MobileConfigSignMode, func(v string) (string, error) {
		v = strings.ToLower(v)
		if v != "auto" && v != "custom" && v != "off" {
			return "", fmt.Errorf("mobileconfig signing mode must be auto, custom, or off")
		}
		return v, nil
	}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.MobileConfigSignCertPEM != nil && strings.TrimSpace(*body.MobileConfigSignCertPEM) != "" {
		certPEM := strings.TrimSpace(*body.MobileConfigSignCertPEM)
		if _, _, _, _, err := mobileconfig.InspectCertPEM(certPEM); err != nil {
			writeError(w, http.StatusBadRequest, "invalid signing certificate PEM: "+err.Error())
			return
		}
		recordChange(config.KeyMobileConfigSignCertPEM, store.SettingUpdate{Value: certPEM, Encrypted: false})
	}
	setSecret(config.KeyMobileConfigSignKeyPEM, body.MobileConfigSignKeyPEM)

	_ = setStr(config.KeyACMEEmail, body.ACMEEmail, nil)

	if err := setStr(config.KeyACMEDNSProvider, body.ACMEDNSProvider, func(v string) (string, error) {
		v = strings.ToLower(v)
		if !isSupportedACMEProvider(v) {
			return "", fmt.Errorf("unsupported ACME DNS provider %q", v)
		}
		return v, nil
	}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	setBool(config.KeyACMEStaging, body.ACMEStaging)
	setBool(config.KeyACMEDisableCNAME, body.ACMEDisableCNAME)
	_ = setStr(config.KeyACMEPropagationResolvers, body.ACMEPropagationResolvers, nil)

	allowedCreds := make(map[string]bool, len(config.KnownACMECredEnvVars))
	for _, name := range config.KnownACMECredEnvVars {
		allowedCreds[name] = true
	}
	for envName, rawVal := range body.ACMEDNSCreds {
		if !allowedCreds[envName] {
			continue
		}
		key := config.KeyACMEDNSCredPrefix + envName
		if config.SecretACMECredEnvVars[envName] {
			if rawVal != "" {
				recordChange(key, store.SettingUpdate{Value: rawVal, Encrypted: true})
			}
		} else {
			recordChange(key, store.SettingUpdate{Value: strings.TrimSpace(rawVal), Encrypted: false})
		}
	}

	_ = setStr(config.KeyGoogleClientID, body.GoogleClientID, nil)
	setSecret(config.KeyGoogleClientSecret, body.GoogleClientSecret)

	setSecret(config.KeyDiscordBotToken, body.DiscordBotToken)
	_ = setStr(config.KeyDiscordChannelID, body.DiscordChannelID, nil)
	_ = setStr(config.KeyDiscordAllowedUsers, body.DiscordAllowedUserIDs, nil)
	if err := setStr(config.KeyDiscordWebhookURL, body.DiscordWebhookURL, nil); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Encrypt Discord webhook URL explicitly when non-empty.
	if body.DiscordWebhookURL != nil {
		if *body.DiscordWebhookURL == "" {
			delete(updates, config.KeyDiscordWebhookURL)
			// Remove from changedKeys if blank
			filtered := changedKeys[:0]
			for _, k := range changedKeys {
				if k != config.KeyDiscordWebhookURL {
					filtered = append(filtered, k)
				}
			}
			changedKeys = filtered
		} else {
			u, err := url.Parse(strings.TrimSpace(*body.DiscordWebhookURL))
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				writeError(w, http.StatusBadRequest, "Discord Webhook URL must be a valid https:// URL")
				return
			}
			updates[config.KeyDiscordWebhookURL] = store.SettingUpdate{Value: strings.TrimSpace(*body.DiscordWebhookURL), Encrypted: true}
		}
	}

	_ = setStr(config.KeyLocalBlockedSuffixes, body.LocalBlockedSuffixes, nil)
	if err := setStr(config.KeyLocalBlockedCIDRs, body.LocalBlockedCIDRs, func(v string) (string, error) {
		if v == "" {
			return "", nil
		}
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if _, err := netip.ParsePrefix(part); err != nil {
				return "", fmt.Errorf("invalid Local DNS Shield CIDR %q", part)
			}
		}
		return v, nil
	}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := setStr(config.KeyTrustedLANCIDRs, body.TrustedLANCIDRs, func(v string) (string, error) {
		if strings.TrimSpace(v) == "" {
			return "", nil
		}
		parts := config.SplitCIDRList(v)
		normalized := make([]string, 0, len(parts))
		for _, part := range parts {
			p, err := netip.ParsePrefix(part)
			if err != nil {
				return "", fmt.Errorf("invalid Trusted LAN CIDR %q", part)
			}
			normalized = append(normalized, p.Masked().String())
		}
		return strings.Join(normalized, ", "), nil
	}); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if body.ProbeRetentionDays != nil {
		days := *body.ProbeRetentionDays
		if days < config.MinProbeRetentionDays || days > config.MaxProbeRetentionDays {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("Probe retention days must be between %d and %d", config.MinProbeRetentionDays, config.MaxProbeRetentionDays))
			return
		}
		recordChange(config.KeyProbeRetentionDays, store.SettingUpdate{Value: strconv.Itoa(days), Encrypted: false})
	}
	setBool(config.KeySetupWizardCompleted, body.SetupWizardCompleted)

	for _, k := range body.ClearSecrets {
		if config.IsSecretKey(k) {
			recordChange(k, store.SettingUpdate{Value: "", Encrypted: true})
		} else if k == config.KeyMobileConfigSignCertPEM {
			recordChange(k, store.SettingUpdate{Value: "", Encrypted: false})
		}
	}

	for _, k := range body.ResetKeys {
		if k != "" && !config.IsInternalMetaKey(k) {
			recordChange(k, store.SettingUpdate{Delete: true})
		}
	}

	// Build candidate DB map to validate the resulting combined config before persisting.
	nextDB := make(map[string]string, len(existingDB))
	for k, v := range existingDB {
		nextDB[k] = v
	}
	for k, upd := range updates {
		if upd.Delete {
			delete(nextDB, k)
		} else {
			nextDB[k] = upd.Value
		}
	}

	// Validate custom .mobileconfig signing cert/key pair before persisting when both are present.
	curSnap := s.cfg.RuntimeSnapshot()
	candCert := curSnap.MobileConfigSignCertPEM
	if upd, ok := updates[config.KeyMobileConfigSignCertPEM]; ok {
		if upd.Delete {
			candCert = ""
		} else {
			candCert = upd.Value
		}
	}
	candKey := curSnap.MobileConfigSignKeyPEM
	if upd, ok := updates[config.KeyMobileConfigSignKeyPEM]; ok {
		if upd.Delete {
			candKey = ""
		} else {
			candKey = upd.Value
		}
	}
	_, certChanged := updates[config.KeyMobileConfigSignCertPEM]
	_, keyChanged := updates[config.KeyMobileConfigSignKeyPEM]
	if (certChanged || keyChanged) && strings.TrimSpace(candCert) != "" && strings.TrimSpace(candKey) != "" {
		if _, _, err := mobileconfig.ParseSigningKeyPair(candCert, candKey); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	if err := s.store.SetSettings(r.Context(), updates, admin.Email); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save settings")
		return
	}
	if err := s.cfg.ApplyDBSettings(nextDB); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	snap := s.cfg.RuntimeSnapshot()
	warnings := make([]string, 0)

	// Determine which subsystems need live reload.
	hasPrefix := func(prefixes ...string) bool {
		for _, k := range changedKeys {
			for _, p := range prefixes {
				if k == p || strings.HasPrefix(k, p) {
					return true
				}
			}
		}
		return false
	}

	if hasPrefix(config.KeyDeviceSubnetPrefix) {
		if err := s.store.SetSubnetPrefix(snap.DeviceSubnetPrefix); err != nil {
			warnings = append(warnings, "Subnet update warning: "+err.Error())
		}
	}

	if hasPrefix(config.KeyProbeRetentionDays) && s.store != nil {
		if _, err := s.store.CleanupBlockedProbes(r.Context(), snap.ProbeRetentionDays); err != nil {
			warnings = append(warnings, "Probe log cleanup warning: "+err.Error())
		}
	}

	if hasPrefix(config.KeyPiholeAPIURL, config.KeyPiholeAPIPassword) && s.pihole != nil {
		s.pihole.Reconfigure(snap.PiholeAPIURL, snap.PiholeAPIPassword)
	}

	if hasPrefix(config.KeyDNSBaseDomain, config.KeyTrustProxy, config.KeyPiholeDNSAddr, config.KeyUpstreamFallbackDNS, config.KeyLocalBlockedSuffixes, config.KeyLocalBlockedCIDRs, config.KeyTrustedLANCIDRs) && s.relay != nil {
		rules, err := s.store.ListFilterRules(r.Context())
		if err != nil {
			warnings = append(warnings, "Relay filter reload warning: "+err.Error())
		} else {
			s.relay.Reconfigure(snap.DNSBaseDomain, snap.TrustProxy, snap.PiholeDNSAddr, snap.UpstreamFallbackDNS, snap.LocalBlockedSuffix, snap.LocalBlockedCIDRs, snap.TrustedLANCIDRs, rules)
		}
	}

	if hasPrefix(config.KeyPortalURL, config.KeyTrustProxy, config.KeyGoogleClientID, config.KeyGoogleClientSecret) && s.auth != nil {
		if err := s.auth.Reconfigure(r.Context(), snap.PortalURL, snap.TrustProxy, snap.GoogleClientID, snap.GoogleClientSecret); err != nil {
			warnings = append(warnings, "Google OAuth warning: "+err.Error())
		}
	}

	if hasPrefix(config.KeyPortalURL, config.KeyDiscordBotToken, config.KeyDiscordChannelID, config.KeyDiscordAllowedUsers, config.KeyDiscordWebhookURL) && s.notifier != nil {
		if err := s.notifier.Reconfigure(r.Context(), notify.DiscordConfig{
			BotToken:     snap.DiscordBotToken,
			ChannelID:    snap.DiscordChannelID,
			AllowedUsers: snap.DiscordAllowedSet(),
			WebhookURL:   snap.DiscordWebhookURL,
			PortalURL:    snap.PortalURL,
		}); err != nil {
			warnings = append(warnings, "Discord gateway warning: "+err.Error())
		}
	}

	if hasPrefix(
		config.KeyTLSMode, config.KeyDNSBaseDomain, config.KeyTLSNPMLetsEncryptDir,
		config.KeyTLSCertFile, config.KeyTLSKeyFile, config.KeyACMEEmail,
		config.KeyACMEDNSProvider, config.KeyACMEStaging, config.KeyACMEDisableCNAME,
		config.KeyACMEPropagationResolvers, config.KeyACMEDNSCredPrefix,
	) && s.certs != nil {
		certCtx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
		if err := s.certs.Reconfigure(certCtx, snap); err != nil {
			warnings = append(warnings, "TLS certificate warning: "+err.Error())
		}
		cancel()
	}

	// Deduplicate & sort changed key names for audit log (NEVER log secret values!).
	keySet := make(map[string]struct{}, len(changedKeys))
	for _, k := range changedKeys {
		keySet[k] = struct{}{}
	}
	uniqueKeys := make([]string, 0, len(keySet))
	for k := range keySet {
		uniqueKeys = append(uniqueKeys, k)
	}
	sort.Strings(uniqueKeys)

	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		Action:     "settings.updated",
		TargetType: "settings",
		TargetID:   "app_settings",
		IPAddress:  s.auth.ClientIP(r),
		Details:    strings.Join(uniqueKeys, ", "),
	})

	resp := s.buildSettingsResponse(r.Context(), nextDB)
	resp["warnings"] = warnings
	resp["updatedKeys"] = uniqueKeys
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAdminTestPihole(w http.ResponseWriter, r *http.Request) {
	if s.pihole == nil {
		writeError(w, http.StatusServiceUnavailable, "Pi-hole client is not initialized")
		return
	}
	var body struct {
		PiholeAPIURL      string `json:"piholeApiUrl"`
		PiholeAPIPassword string `json:"piholeApiPassword"`
		PiholeDNSAddr     string `json:"piholeDnsAddr"`
	}
	_ = readJSON(r, &body)

	snap := s.cfg.RuntimeSnapshot()
	apiURL := strings.TrimSpace(body.PiholeAPIURL)
	if apiURL == "" {
		apiURL = snap.PiholeAPIURL
	}
	dnsAddr := strings.TrimSpace(body.PiholeDNSAddr)
	if dnsAddr == "" {
		dnsAddr = snap.PiholeDNSAddr
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res := s.pihole.TestConnection(ctx, apiURL, body.PiholeAPIPassword, dnsAddr)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAdminReloadTLS(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	if s.certs == nil {
		writeError(w, http.StatusServiceUnavailable, "certificate manager is not initialized")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	err := s.certs.Reload(ctx)
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		Action:     "tls.reloaded",
		TargetType: "certificate",
		TargetID:   s.certs.Status().Mode,
		IPAddress:  s.auth.ClientIP(r),
		Details: func() string {
			if err != nil {
				return "failed: " + err.Error()
			}
			return "ok"
		}(),
	})
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         false,
			"error":      err.Error(),
			"certStatus": s.certs.Status(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"certStatus": s.certs.Status(),
	})
}

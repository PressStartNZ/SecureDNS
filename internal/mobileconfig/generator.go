package mobileconfig

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"net/url"
	"strings"

	"github.com/google/uuid"
)

// Options defines parameters for generating an Apple .mobileconfig DNS profile.
type Options struct {
	DeviceName    string
	Token         string
	DNSBaseDomain string
	PortalURL     string
	Protocol      string // "dot" or "doh"
}

// Generate builds a valid Apple Configuration Profile XML (com.apple.dnsSettings.managed)
// configuring either DNS-over-TLS or DNS-over-HTTPS for the device.
func Generate(opts Options) ([]byte, string, error) {
	proto := strings.ToLower(strings.TrimSpace(opts.Protocol))
	if proto == "" {
		proto = "dot"
	}
	if proto != "dot" && proto != "doh" {
		return nil, "", fmt.Errorf("unsupported protocol %q: must be dot or doh", opts.Protocol)
	}
	if opts.Token == "" {
		return nil, "", fmt.Errorf("device token is required")
	}
	baseDomain := strings.Trim(strings.ToLower(opts.DNSBaseDomain), ".")
	if baseDomain == "" {
		return nil, "", fmt.Errorf("DNS base domain is required")
	}

	deviceName := strings.TrimSpace(opts.DeviceName)
	if deviceName == "" {
		deviceName = "Device"
	}

	dnsHost := fmt.Sprintf("%s.%s", strings.ToLower(opts.Token), baseDomain)
	payloadUUID := strings.ToUpper(uuid.NewString())
	profileUUID := strings.ToUpper(uuid.NewString())
	identifierBase := fmt.Sprintf("com.securedns.%s", sanitizeIdentifier(opts.Token))

	var dnsSettingsXML string
	var displayProto string
	if proto == "dot" {
		displayProto = "DoT"
		dnsSettingsXML = fmt.Sprintf(`				<key>DNSProtocol</key>
				<string>TLS</string>
				<key>ServerName</key>
				<string>%s</string>`, escapeXML(dnsHost))
	} else {
		displayProto = "DoH"
		portalHost := extractHost(opts.PortalURL, baseDomain)
		serverURL := fmt.Sprintf("https://%s/dns-query/%s", portalHost, strings.ToLower(opts.Token))
		dnsSettingsXML = fmt.Sprintf(`				<key>DNSProtocol</key>
				<string>HTTPS</string>
				<key>ServerURL</key>
				<string>%s</string>`, escapeXML(serverURL))
	}

	xmlContent := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>DNSSettings</key>
			<dict>
%s
			</dict>
			<key>PayloadDescription</key>
			<string>Configures encrypted SecureDNS (%s) for %s</string>
			<key>PayloadDisplayName</key>
			<string>SecureDNS (%s)</string>
			<key>PayloadIdentifier</key>
			<string>%s.dns</string>
			<key>PayloadType</key>
			<string>com.apple.dnsSettings.managed</string>
			<key>PayloadUUID</key>
			<string>%s</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>Routes DNS queries securely through your private SecureDNS relay (%s).</string>
	<key>PayloadDisplayName</key>
	<string>SecureDNS - %s (%s)</string>
	<key>PayloadIdentifier</key>
	<string>%s</string>
	<key>PayloadOrganization</key>
	<string>SecureDNS</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>%s</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`, dnsSettingsXML, displayProto, escapeXML(deviceName), displayProto,
		escapeXML(identifierBase), payloadUUID,
		escapeXML(dnsHost), escapeXML(deviceName), displayProto,
		escapeXML(identifierBase), profileUUID)

	filename := fmt.Sprintf("securedns-%s-%s.mobileconfig", sanitizeFilename(deviceName), proto)
	return []byte(xmlContent), filename, nil
}

func escapeXML(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func extractHost(portalURL, fallback string) string {
	if portalURL != "" {
		if u, err := url.Parse(portalURL); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return fallback
}

func sanitizeIdentifier(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "device"
	}
	return b.String()
}

func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' {
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" {
		return "device"
	}
	return out
}

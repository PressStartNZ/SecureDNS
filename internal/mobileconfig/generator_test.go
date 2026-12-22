package mobileconfig

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestGenerateDoTAndDoH(t *testing.T) {
	dotXML, dotFile, err := Generate(Options{
		DeviceName:    "Alice's iPhone & iPad",
		Token:         "abcdefghijklmnop2345",
		DNSBaseDomain: "dns.example.com",
		PortalURL:     "https://portal.example.com",
		Protocol:      "dot",
	})
	if err != nil {
		t.Fatalf("Generate DoT failed: %v", err)
	}
	if !strings.HasSuffix(dotFile, "-dot.mobileconfig") {
		t.Fatalf("unexpected filename: %s", dotFile)
	}
	dotStr := string(dotXML)
	if !strings.Contains(dotStr, "<string>TLS</string>") {
		t.Fatal("expected TLS protocol in DoT mobileconfig")
	}
	if !strings.Contains(dotStr, "<string>abcdefghijklmnop2345.dns.example.com</string>") {
		t.Fatal("expected device DoT hostname in mobileconfig")
	}
	if !strings.Contains(dotStr, "com.apple.dnsSettings.managed") {
		t.Fatal("expected com.apple.dnsSettings.managed payload type")
	}
	if err := xml.Unmarshal(dotXML, new(any)); err != nil {
		t.Fatalf("generated DoT mobileconfig is not valid XML: %v", err)
	}

	dohXML, dohFile, err := Generate(Options{
		DeviceName:    "Work MacBook",
		Token:         "abcdefghijklmnop2345",
		DNSBaseDomain: "dns.example.com",
		PortalURL:     "https://portal.example.com",
		Protocol:      "doh",
	})
	if err != nil {
		t.Fatalf("Generate DoH failed: %v", err)
	}
	if !strings.HasSuffix(dohFile, "-doh.mobileconfig") {
		t.Fatalf("unexpected filename: %s", dohFile)
	}
	dohStr := string(dohXML)
	if !strings.Contains(dohStr, "<string>HTTPS</string>") {
		t.Fatal("expected HTTPS protocol in DoH mobileconfig")
	}
	if !strings.Contains(dohStr, "<string>https://portal.example.com/dns-query/abcdefghijklmnop2345</string>") {
		t.Fatal("expected device DoH URL in mobileconfig")
	}
	if err := xml.Unmarshal(dohXML, new(any)); err != nil {
		t.Fatalf("generated DoH mobileconfig is not valid XML: %v", err)
	}
}

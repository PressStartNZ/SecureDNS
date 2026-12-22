package config

import (
	"testing"
)

func TestZeroEnvDefaultsAndPrecedence(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{
		"DATA_DIR": dir,
	}
	cfg, err := LoadWithLookup(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("LoadWithLookup zero-env failed: %v", err)
	}
	if cfg.TLSMode != "selfsigned" {
		t.Fatalf("expected default TLS_MODE=selfsigned for zero-env startup, got %q", cfg.TLSMode)
	}
	if cfg.MasterKeyFromEnv() {
		t.Fatal("expected MasterKeyFromEnv=false when MASTER_KEY unset")
	}

	// Env var overrides default.
	env["DNS_BASE_DOMAIN"] = "dns.fromenv.nz"
	env["PIHOLE_API_URL"] = "http://env-pihole:8085"
	env["CF_DNS_API_TOKEN"] = "env-cf-token"
	cfg2, err := LoadWithLookup(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("LoadWithLookup with env failed: %v", err)
	}
	if cfg2.DNSBaseDomain != "dns.fromenv.nz" {
		t.Fatalf("expected env DNSBaseDomain, got %q", cfg2.DNSBaseDomain)
	}
	if got := cfg2.FieldSource(KeyDNSBaseDomain, nil); got != "env" {
		t.Fatalf("expected source 'env', got %q", got)
	}

	// DB overrides Env.
	db := map[string]string{
		KeyDNSBaseDomain:                 "dns.fromdb.nz",
		KeyACMEDNSCredPrefix + "CF_DNS_API_TOKEN": "db-cf-token",
	}
	if err := cfg2.ApplyDBSettings(db); err != nil {
		t.Fatalf("ApplyDBSettings failed: %v", err)
	}
	snap := cfg2.RuntimeSnapshot()
	if snap.DNSBaseDomain != "dns.fromdb.nz" {
		t.Fatalf("expected DB override DNSBaseDomain, got %q", snap.DNSBaseDomain)
	}
	if snap.ACMEDNSCredentials["CF_DNS_API_TOKEN"] != "db-cf-token" {
		t.Fatalf("expected DB override CF token, got %q", snap.ACMEDNSCredentials["CF_DNS_API_TOKEN"])
	}
	if got := cfg2.FieldSource(KeyDNSBaseDomain, db); got != "db" {
		t.Fatalf("expected source 'db', got %q", got)
	}

	// Deleting DB key reverts cleanly to Env.
	delete(db, KeyDNSBaseDomain)
	if err := cfg2.ApplyDBSettings(db); err != nil {
		t.Fatalf("ApplyDBSettings revert failed: %v", err)
	}
	if cfg2.RuntimeSnapshot().DNSBaseDomain != "dns.fromenv.nz" {
		t.Fatalf("expected revert to env DNSBaseDomain, got %q", cfg2.RuntimeSnapshot().DNSBaseDomain)
	}

	// Default TrustedLANCIDRs includes RFC1918 + IPv6 ULA.
	if len(cfg.TrustedLANCIDRs) != 4 {
		t.Fatalf("expected 4 default TrustedLANCIDRs, got %v", cfg.TrustedLANCIDRs)
	}

	// Multiple CIDRs via env & DB (commas/newlines/whitespace + Tailscale).
	env["TRUSTED_LAN_CIDRS"] = "10.1.1.0/24, 100.64.0.0/10"
	cfg3, err := LoadWithLookup(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("LoadWithLookup trusted cidrs env failed: %v", err)
	}
	if len(cfg3.TrustedLANCIDRs) != 2 || cfg3.TrustedLANCIDRs[1].String() != "100.64.0.0/10" {
		t.Fatalf("unexpected env TrustedLANCIDRs: %v", cfg3.TrustedLANCIDRs)
	}
	db3 := map[string]string{
		KeyTrustedLANCIDRs: "192.168.10.0/24\n100.64.0.0/10; fd00::/8",
	}
	if err := cfg3.ApplyDBSettings(db3); err != nil {
		t.Fatalf("ApplyDBSettings trusted cidrs failed: %v", err)
	}
	if got := cfg3.RuntimeSnapshot().TrustedLANCIDRs; len(got) != 3 || got[2].String() != "fd00::/8" {
		t.Fatalf("unexpected DB TrustedLANCIDRs: %v", got)
	}
	if err := cfg3.ApplyDBSettings(map[string]string{KeyTrustedLANCIDRs: "not-a-cidr"}); err == nil {
		t.Fatal("expected error for invalid trusted LAN CIDR")
	}
}

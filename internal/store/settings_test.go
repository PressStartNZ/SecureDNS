package store

import (
	"context"
	"crypto/rand"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"securedns/internal/crypto"
)

func TestAppSettingsEncryptionAndSubnetUpdate(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	c, err := crypto.NewCipher(key, "settings-test")
	if err != nil {
		t.Fatal(err)
	}
	st, err := Open(filepath.Join(t.TempDir(), "settings.db"), c, netip.MustParsePrefix("100.64.200.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const secretVal = "ultra-secret-bot-token-12345"
	if err := st.SetSettings(ctx, map[string]SettingUpdate{
		"dns_base_domain":   {Value: "dns.test.nz", Encrypted: false},
		"discord_bot_token": {Value: secretVal, Encrypted: true},
	}, "admin@test.nz"); err != nil {
		t.Fatalf("SetSettings failed: %v", err)
	}

	// Verify secret is encrypted at rest in raw SQLite row.
	var rawVal string
	var encFlag int
	if err := st.db.QueryRowContext(ctx, `SELECT value, encrypted FROM app_settings WHERE key = ?`, "discord_bot_token").Scan(&rawVal, &encFlag); err != nil {
		t.Fatal(err)
	}
	if encFlag != 1 || strings.Contains(rawVal, secretVal) {
		t.Fatalf("expected encrypted value at rest, got flag=%d val=%q", encFlag, rawVal)
	}

	// Verify GetAllSettings decrypts correctly.
	all, err := st.GetAllSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if all["discord_bot_token"].Value != secretVal || all["dns_base_domain"].Value != "dns.test.nz" {
		t.Fatalf("unexpected decrypted settings: %+v", all)
	}

	// Verify Delete removes row.
	if err := st.SetSettings(ctx, map[string]SettingUpdate{
		"discord_bot_token": {Delete: true},
	}, "admin@test.nz"); err != nil {
		t.Fatal(err)
	}
	all, err = st.GetAllSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := all["discord_bot_token"]; exists {
		t.Fatal("expected deleted setting to be absent")
	}

	// Verify live subnet update changes future allocations.
	if err := st.SetSubnetPrefix(netip.MustParsePrefix("198.18.200.0/24")); err != nil {
		t.Fatal(err)
	}
	if got := st.GetSubnetPrefix().String(); got != "198.18.200.0/24" {
		t.Fatalf("expected updated subnet 198.18.200.0/24, got %s", got)
	}
}

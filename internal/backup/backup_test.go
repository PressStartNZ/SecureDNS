package backup

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"securedns/internal/store"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func samplePayload(kind BackupType) *Payload {
	now := time.Date(2026, 12, 22, 11, 35, 0, 0, time.UTC)
	p := &Payload{
		FormatVersion: FormatVersion,
		Type:          kind,
		AppVersion:    "v2.1.0",
		CreatedAt:     now,
		Timezone:      "UTC",
		PortalURL:     "https://securedns.example.nz",
		DNSBaseDomain: "dns.example.nz",
		Data: store.BackupData{
			Settings: []store.BackupSetting{
				{Key: "portal_url", Value: "https://securedns.example.nz", Encrypted: false, UpdatedAt: now},
				{Key: "pihole_api_password", Value: "super-secret-pihole-pw", Encrypted: true, UpdatedAt: now},
				{Key: "discord_bot_token", Value: "super-secret-discord-token", Encrypted: true, UpdatedAt: now},
			},
			FilterRules: []store.FilterRule{
				{ID: "r1", RuleType: store.RuleBlockSuffix, Value: ".secret.lan", Enabled: true, CreatedAt: now, UpdatedAt: now},
			},
		},
		CertFiles: map[string][]byte{
			"fullchain.pem": []byte("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n"),
			"privkey.pem":   []byte("-----BEGIN PRIVATE KEY-----\nSUPERSECRETKEY\n-----END PRIVATE KEY-----\n"),
		},
	}
	if kind == TypeConfigData {
		p.Data.Users = []store.BackupUser{
			{
				ID:          "u1",
				Email:       "admin@example.nz",
				DisplayName: "Admin",
				Role:        store.RoleAdmin,
				Status:      store.UserStatusApproved,
				TOTPSecret:  "JBSWY3DPEHPK3PXP",
				TOTPEnabled: true,
				CreatedAt:   now,
				UpdatedAt:   now,
			},
		}
		p.Data.Devices = []store.BackupDevice{
			{
				ID:             "d1",
				UserID:         "u1",
				Name:           "Phone",
				Platform:       "ios",
				Token:          "deadbeef01234567",
				VirtualIP:      "198.18.200.2",
				PiholeHostname: "admin-phone.dnsrelay",
				Status:         store.DeviceStatusActive,
				LocalDNSMode:   store.LocalDNSLAN,
				QueryCount:     42,
				CreatedAt:      now,
				UpdatedAt:      now,
			},
		}
		p.Data.WebAuthnCredentials = []store.BackupWebAuthnCredential{
			{ID: "w1", UserID: "u1", Name: "YubiKey", CredentialID: "cred-1", RawJSON: []byte(`{"id":"cred-1"}`), CreatedAt: now},
		}
		p.Data.RecoveryCodes = []store.BackupRecoveryCode{
			{ID: "rc1", UserID: "u1", CodeHash: "hash1", CreatedAt: now},
		}
	}
	return p
}

func TestSealOpenRoundTripAndZeroPlaintextLeak(t *testing.T) {
	key := testKey(t)
	for _, kind := range []BackupType{TypeConfig, TypeConfigData} {
		orig := samplePayload(kind)
		blob, err := Seal(orig, key)
		if err != nil {
			t.Fatalf("Seal(%s) failed: %v", kind, err)
		}

		// Ensure no sensitive plaintext leaks into the encrypted archive.
		leaks := []string{
			"super-secret-pihole-pw",
			"super-secret-discord-token",
			"SUPERSECRETKEY",
			"dns.example.nz",
			"securedns.example.nz",
			"admin@example.nz",
			"JBSWY3DPEHPK3PXP",
			"deadbeef01234567",
		}
		for _, needle := range leaks {
			if bytes.Contains(blob, []byte(needle)) {
				t.Fatalf("encrypted %s backup leaked plaintext %q", kind, needle)
			}
		}

		got, err := Open(blob, key)
		if err != nil {
			t.Fatalf("Open(%s) failed: %v", kind, err)
		}
		if got.Type != kind || got.DNSBaseDomain != orig.DNSBaseDomain {
			t.Fatalf("round-trip mismatch for %s: got %+v", kind, got)
		}
		if len(got.Data.Settings) != len(orig.Data.Settings) || len(got.CertFiles) != 2 {
			t.Fatalf("round-trip count mismatch: settings=%d certs=%d", len(got.Data.Settings), len(got.CertFiles))
		}
		if kind == TypeConfigData {
			if len(got.Data.Users) != 1 || got.Data.Users[0].TOTPSecret != "JBSWY3DPEHPK3PXP" {
				t.Fatalf("user/TOTP round-trip mismatch: %+v", got.Data.Users)
			}
			if len(got.Data.Devices) != 1 || got.Data.Devices[0].Token != "deadbeef01234567" {
				t.Fatalf("device round-trip mismatch: %+v", got.Data.Devices)
			}
		}
	}
}

func TestWrongKeyAndTamperRejected(t *testing.T) {
	key := testKey(t)
	wrongKey := testKey(t)
	blob, err := Seal(samplePayload(TypeConfigData), key)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Open(blob, wrongKey); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for wrong key, got %v", err)
	}

	// Flip 1 bit in magic, suite, salt, nonce, ciphertext, and auth tag.
	positions := []int{0, len(Magic), len(Magic) + 1, len(Magic) + 1 + SaltSize, HeaderSize, len(blob) - 1}
	for _, pos := range positions {
		mut := append([]byte(nil), blob...)
		mut[pos] ^= 0x01
		if _, err := Open(mut, key); err == nil {
			t.Fatalf("tampered backup at byte %d should have been rejected", pos)
		}
	}

	// Truncated / garbage inputs.
	for _, bad := range [][]byte{nil, {}, []byte("not a backup"), blob[:HeaderSize+5]} {
		if _, err := Open(bad, key); err == nil {
			t.Fatalf("expected error for invalid input of length %d", len(bad))
		}
	}
}

func TestDecompressedSizeLimit(t *testing.T) {
	key := testKey(t)
	var compressed bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&compressed, gzip.BestCompression)
	chunk := bytes.Repeat([]byte("A"), 1<<20)
	for i := 0; i < 66; i++ { // 66 MiB > 64 MiB limit
		if _, err := gz.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	salt := make([]byte, SaltSize)
	nonce := make([]byte, NonceSize)
	_, _ = rand.Read(salt)
	_, _ = rand.Read(nonce)
	header := make([]byte, 0, HeaderSize)
	header = append(header, Magic...)
	header = append(header, CipherSuiteAES256GCM)
	header = append(header, salt...)
	header = append(header, nonce...)
	subkey, err := deriveBackupKey(key, salt)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(subkey)
	aead, _ := cipher.NewGCM(block)
	blob := aead.Seal(header, nonce, compressed.Bytes(), header)

	if _, err := Open(blob, key); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("expected ErrInvalidFormat for oversized gzip bomb, got %v", err)
	}
}

func TestValidationRejectsBadCertAndMissingAdmin(t *testing.T) {
	p := samplePayload(TypeConfig)
	p.CertFiles["../evil.pem"] = []byte("nope")
	if err := p.Validate(); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("expected ErrInvalidFormat for path traversal cert name, got %v", err)
	}

	p2 := samplePayload(TypeConfigData)
	p2.Data.Users[0].Status = store.UserStatusPending
	if err := p2.Validate(); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("expected ErrInvalidFormat when no approved admin exists, got %v", err)
	}
}

func TestBuildFilename(t *testing.T) {
	ts := time.Date(2026, 12, 22, 11, 35, 42, 0, time.UTC)
	if got := BuildFilename(TypeConfig, ts, "UTC"); got != "securedns_backup_config_20261222_1135.bak" {
		t.Fatalf("got %q", got)
	}
	if got := BuildFilename(TypeConfigData, ts, "UTC"); got != "securedns_backup_configdata_20261222_1135.bak" {
		t.Fatalf("got %q", got)
	}
	// Invalid timezone falls back gracefully to UTC.
	if got := BuildFilename(TypeConfig, ts, "Not/A_Zone"); got != "securedns_backup_config_20261222_1135.bak" {
		t.Fatalf("fallback got %q", got)
	}
}

func TestCertFileReadWrite(t *testing.T) {
	dir := t.TempDir()
	files := map[string][]byte{
		"fullchain.pem": []byte("cert-data"),
		"privkey.pem":   []byte("key-data"),
		"account.key":   []byte("acct-key"),
		"account.json":  []byte(`{"email":"a@b.c"}`),
	}
	if err := WriteCertFiles(dir, files); err != nil {
		t.Fatal(err)
	}
	if CountCertFiles(dir) != 4 {
		t.Fatalf("expected 4 cert files, got %d", CountCertFiles(dir))
	}
	readBack, err := ReadCertFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range files {
		if !bytes.Equal(readBack[k], want) {
			t.Fatalf("file %s mismatch: got %q want %q", k, readBack[k], want)
		}
	}
	if err := WriteCertFiles(dir, map[string][]byte{"../../bad": []byte("x")}); err == nil {
		t.Fatal("expected error for disallowed cert filename")
	}
	if _, err := os.Stat(filepath.Join(dir, "certs", "privkey.pem")); err != nil {
		t.Fatal(err)
	}
}

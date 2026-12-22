package backup

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/hkdf"

	"securedns/internal/store"
)

// BackupType identifies whether a backup contains configuration only or configuration + all data.
type BackupType string

const (
	TypeConfig     BackupType = "config"
	TypeConfigData BackupType = "configdata"

	FormatVersion        = 1
	CipherSuiteAES256GCM = byte(0x01)
	SaltSize             = 32
	NonceSize            = 12
	Magic                = "SDNSBAK\x01"
	HeaderSize           = len(Magic) + 1 + SaltSize + NonceSize // 53 bytes
	hkdfInfo             = "securedns-backup-encryption-v1"

	MaxBackupFileBytes   = 32 << 20 // 32 MiB max encrypted upload
	MaxDecompressedBytes = 64 << 20 // 64 MiB zip-bomb safety cap
)

// AllowedCertFiles lists the only ACME certificate/account files permitted inside backups,
// mapped to the file permissions enforced when writing them back to <DATA_DIR>/certs/.
var AllowedCertFiles = map[string]os.FileMode{
	"fullchain.pem": 0o644,
	"privkey.pem":   0o600,
	"account.key":   0o600,
	"account.json":  0o600,
}

var (
	// ErrInvalidFormat is returned when a backup file has an invalid header or unsupported version.
	ErrInvalidFormat = errors.New("invalid backup file format")
	// ErrDecryptFailed is returned when the Master Key is wrong or ciphertext/header authentication fails.
	ErrDecryptFailed = errors.New("backup decryption failed")
)

// Payload is the decrypted, versioned structure inside every SecureDNS .bak archive.
type Payload struct {
	FormatVersion int               `json:"formatVersion"`
	Type          BackupType        `json:"type"`
	AppVersion    string            `json:"appVersion"`
	CreatedAt     time.Time         `json:"createdAt"`
	Timezone      string            `json:"timezone,omitempty"`
	PortalURL     string            `json:"portalUrl,omitempty"`
	DNSBaseDomain string            `json:"dnsBaseDomain,omitempty"`
	Data          store.BackupData  `json:"data"`
	CertFiles     map[string][]byte `json:"certFiles,omitempty"`
}

// Summary contains non-sensitive metadata describing a validated backup file.
type Summary struct {
	FormatVersion      int        `json:"formatVersion"`
	Type               BackupType `json:"type"`
	AppVersion         string     `json:"appVersion"`
	CreatedAt          time.Time  `json:"createdAt"`
	PortalURL          string     `json:"portalUrl,omitempty"`
	DNSBaseDomain      string     `json:"dnsBaseDomain,omitempty"`
	SettingsCount      int        `json:"settingsCount"`
	FilterRulesCount   int        `json:"filterRulesCount"`
	CertFilesCount     int        `json:"certFilesCount"`
	CertFileNames      []string   `json:"certFileNames,omitempty"`
	UsersCount         int        `json:"usersCount"`
	AdminUsersCount    int        `json:"adminUsersCount"`
	PasskeysCount      int        `json:"passkeysCount"`
	DevicesCount       int        `json:"devicesCount"`
	ActiveDevicesCount int        `json:"activeDevicesCount"`
	AuditLogsCount     int        `json:"auditLogsCount"`
	BlockedProbesCount int        `json:"blockedProbesCount"`
}

// ParseType normalizes and validates a backup type string.
func ParseType(raw string) (BackupType, bool) {
	switch BackupType(strings.ToLower(strings.TrimSpace(raw))) {
	case TypeConfig:
		return TypeConfig, true
	case TypeConfigData:
		return TypeConfigData, true
	default:
		return "", false
	}
}

// BuildFilename generates the canonical backup filename, e.g.:
// securedns_backup_config_20261222_1135.bak
// securedns_backup_configdata_20261222_1135.bak
func BuildFilename(kind BackupType, createdAt time.Time, tzName string) string {
	loc := time.UTC
	if tzName = strings.TrimSpace(tzName); tzName != "" {
		if loaded, err := time.LoadLocation(tzName); err == nil {
			loc = loaded
		}
	}
	stamp := createdAt.In(loc).Format("20060102_1504")
	return fmt.Sprintf("securedns_backup_%s_%s.bak", kind, stamp)
}

// Validate checks internal structural and referential invariants of a decrypted backup payload.
func (p *Payload) Validate() error {
	if p == nil {
		return fmt.Errorf("%w: empty payload", ErrInvalidFormat)
	}
	if p.FormatVersion != FormatVersion {
		return fmt.Errorf("%w: unsupported format version %d", ErrInvalidFormat, p.FormatVersion)
	}
	if p.Type != TypeConfig && p.Type != TypeConfigData {
		return fmt.Errorf("%w: unknown backup type %q", ErrInvalidFormat, p.Type)
	}

	for name := range p.CertFiles {
		if _, ok := AllowedCertFiles[name]; !ok {
			return fmt.Errorf("%w: disallowed cert filename %q", ErrInvalidFormat, name)
		}
	}

	for _, r := range p.Data.FilterRules {
		switch r.RuleType {
		case store.RuleBlockSuffix, store.RuleBlockCIDR, store.RuleSplitHorizonDomain:
		default:
			return fmt.Errorf("%w: invalid filter rule type %q", ErrInvalidFormat, r.RuleType)
		}
		if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Value) == "" {
			return fmt.Errorf("%w: filter rule missing id or value", ErrInvalidFormat)
		}
	}

	if p.Type == TypeConfigData {
		userIDs := make(map[string]struct{}, len(p.Data.Users))
		approvedAdmins := 0
		for _, u := range p.Data.Users {
			if strings.TrimSpace(u.ID) == "" || strings.TrimSpace(u.Email) == "" {
				return fmt.Errorf("%w: user entry missing id or email", ErrInvalidFormat)
			}
			userIDs[u.ID] = struct{}{}
			if u.Role == store.RoleAdmin && u.Status == store.UserStatusApproved {
				approvedAdmins++
			}
		}
		if approvedAdmins == 0 {
			return fmt.Errorf("%w: full backup must include at least one approved admin user", ErrInvalidFormat)
		}
		for _, wc := range p.Data.WebAuthnCredentials {
			if _, ok := userIDs[wc.UserID]; !ok {
				return fmt.Errorf("%w: webauthn credential references unknown user %q", ErrInvalidFormat, wc.UserID)
			}
		}
		for _, rc := range p.Data.RecoveryCodes {
			if _, ok := userIDs[rc.UserID]; !ok {
				return fmt.Errorf("%w: recovery code references unknown user %q", ErrInvalidFormat, rc.UserID)
			}
		}
		for _, d := range p.Data.Devices {
			if _, ok := userIDs[d.UserID]; !ok {
				return fmt.Errorf("%w: device %q references unknown user %q", ErrInvalidFormat, d.ID, d.UserID)
			}
			if strings.TrimSpace(d.ID) == "" || strings.TrimSpace(d.Token) == "" || strings.TrimSpace(d.VirtualIP) == "" {
				return fmt.Errorf("%w: device entry missing id, token, or virtualIp", ErrInvalidFormat)
			}
		}
	}

	return nil
}

// Summarize produces a secret-free summary of a validated backup payload.
func (p *Payload) Summarize() Summary {
	settingsCount := 0
	for _, s := range p.Data.Settings {
		if !strings.HasPrefix(s.Key, "backup_last_") {
			settingsCount++
		}
	}
	certNames := make([]string, 0, len(p.CertFiles))
	for name := range p.CertFiles {
		certNames = append(certNames, name)
	}
	sort.Strings(certNames)

	admins := 0
	for _, u := range p.Data.Users {
		if u.Role == store.RoleAdmin {
			admins++
		}
	}
	activeDevices := 0
	for _, d := range p.Data.Devices {
		if d.Status == store.DeviceStatusActive {
			activeDevices++
		}
	}

	return Summary{
		FormatVersion:      p.FormatVersion,
		Type:               p.Type,
		AppVersion:         p.AppVersion,
		CreatedAt:          p.CreatedAt,
		PortalURL:          p.PortalURL,
		DNSBaseDomain:      p.DNSBaseDomain,
		SettingsCount:      settingsCount,
		FilterRulesCount:   len(p.Data.FilterRules),
		CertFilesCount:     len(certNames),
		CertFileNames:      certNames,
		UsersCount:         len(p.Data.Users),
		AdminUsersCount:    admins,
		PasskeysCount:      len(p.Data.WebAuthnCredentials),
		DevicesCount:       len(p.Data.Devices),
		ActiveDevicesCount: activeDevices,
		AuditLogsCount:     len(p.Data.AuditLogs),
		BlockedProbesCount: len(p.Data.BlockedProbes),
	}
}

func deriveBackupKey(masterKey, salt []byte) ([]byte, error) {
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("master key must be exactly 32 bytes")
	}
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("salt must be exactly %d bytes", SaltSize)
	}
	r := hkdf.New(sha256.New, masterKey, salt, []byte(hkdfInfo))
	subkey := make([]byte, 32)
	if _, err := io.ReadFull(r, subkey); err != nil {
		return nil, fmt.Errorf("deriving backup encryption key: %w", err)
	}
	return subkey, nil
}

// Seal compresses, authenticates, and encrypts payload with HKDF-SHA256 + AES-256-GCM.
// Envelope layout:
//
//	[0:8]   Magic ("SDNSBAK\x01")
//	[8]     Cipher suite (0x01 = HKDF-SHA256 + AES-256-GCM + gzip)
//	[9:41]  Random 32-byte HKDF salt
//	[41:53] Random 12-byte GCM nonce
//	[53:]   AES-256-GCM ciphertext + 16-byte tag (AAD = bytes [0:53])
func Seal(payload *Payload, masterKey []byte) ([]byte, error) {
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("master key must be exactly 32 bytes")
	}
	if err := payload.Validate(); err != nil {
		return nil, err
	}

	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshaling backup payload: %w", err)
	}

	var compressed bytes.Buffer
	gz, err := gzip.NewWriterLevel(&compressed, gzip.BestCompression)
	if err != nil {
		return nil, fmt.Errorf("initializing gzip compressor: %w", err)
	}
	if _, err := gz.Write(rawJSON); err != nil {
		_ = gz.Close()
		return nil, fmt.Errorf("compressing backup payload: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("finalizing gzip stream: %w", err)
	}

	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generating salt: %w", err)
	}
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generating nonce: %w", err)
	}

	header := make([]byte, 0, HeaderSize)
	header = append(header, Magic...)
	header = append(header, CipherSuiteAES256GCM)
	header = append(header, salt...)
	header = append(header, nonce...)

	subkey, err := deriveBackupKey(masterKey, salt)
	if err != nil {
		return nil, err
	}
	defer clear(subkey)

	block, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, fmt.Errorf("creating AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("creating GCM AEAD: %w", err)
	}

	sealed := aead.Seal(header, nonce, compressed.Bytes(), header)
	return sealed, nil
}

// Open verifies the header, decrypts, decompresses, and validates an encrypted .bak file.
func Open(blob []byte, masterKey []byte) (*Payload, error) {
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("master key must be exactly 32 bytes")
	}
	if len(blob) < HeaderSize+16 {
		return nil, fmt.Errorf("%w: file is truncated or corrupted", ErrInvalidFormat)
	}
	if !bytes.Equal(blob[:len(Magic)], []byte(Magic)) {
		return nil, fmt.Errorf("%w: unrecognized file header", ErrInvalidFormat)
	}
	if blob[len(Magic)] != CipherSuiteAES256GCM {
		return nil, fmt.Errorf("%w: unsupported cipher suite %d", ErrInvalidFormat, blob[len(Magic)])
	}

	header := blob[:HeaderSize]
	salt := blob[len(Magic)+1 : len(Magic)+1+SaltSize]
	nonce := blob[len(Magic)+1+SaltSize : HeaderSize]
	ciphertext := blob[HeaderSize:]

	subkey, err := deriveBackupKey(masterKey, salt)
	if err != nil {
		return nil, err
	}
	defer clear(subkey)

	block, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, fmt.Errorf("creating AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("creating GCM AEAD: %w", err)
	}

	compressed, err := aead.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return nil, ErrDecryptFailed
	}

	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid compressed payload", ErrInvalidFormat)
	}
	defer func() { _ = gz.Close() }()

	rawJSON, err := io.ReadAll(io.LimitReader(gz, MaxDecompressedBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: reading compressed payload: %w", ErrInvalidFormat, err)
	}
	if len(rawJSON) > MaxDecompressedBytes {
		return nil, fmt.Errorf("%w: decompressed backup exceeds %d byte limit", ErrInvalidFormat, MaxDecompressedBytes)
	}

	var payload Payload
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		return nil, fmt.Errorf("%w: invalid backup JSON", ErrInvalidFormat)
	}
	if err := payload.Validate(); err != nil {
		return nil, err
	}
	return &payload, nil
}

// ReadCertFiles reads all existing whitelisted ACME cert/account files from <dataDir>/certs/.
func ReadCertFiles(dataDir string) (map[string][]byte, error) {
	certDir := filepath.Join(dataDir, "certs")
	out := make(map[string][]byte)
	for name := range AllowedCertFiles {
		b, err := os.ReadFile(filepath.Join(certDir, name))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("reading cert file %s: %w", name, err)
		}
		if len(b) > 0 {
			out[name] = b
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// WriteCertFiles atomically writes whitelisted ACME cert/account files into <dataDir>/certs/.
func WriteCertFiles(dataDir string, files map[string][]byte) error {
	if len(files) == 0 {
		return nil
	}
	for name := range files {
		if _, ok := AllowedCertFiles[name]; !ok {
			return fmt.Errorf("%w: disallowed cert filename %q", ErrInvalidFormat, name)
		}
	}
	certDir := filepath.Join(dataDir, "certs")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		return fmt.Errorf("creating certs directory: %w", err)
	}
	for name, content := range files {
		perm := AllowedCertFiles[name]
		dst := filepath.Join(certDir, name)
		tmp := dst + ".tmp"
		if err := os.WriteFile(tmp, content, perm); err != nil {
			return fmt.Errorf("writing temp cert file %s: %w", name, err)
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("committing cert file %s: %w", name, err)
		}
	}
	return nil
}

// CountCertFiles returns how many whitelisted ACME cert/account files exist in <dataDir>/certs/.
func CountCertFiles(dataDir string) int {
	certDir := filepath.Join(dataDir, "certs")
	n := 0
	for name := range AllowedCertFiles {
		if info, err := os.Stat(filepath.Join(certDir, name)); err == nil && !info.IsDir() {
			n++
		}
	}
	return n
}

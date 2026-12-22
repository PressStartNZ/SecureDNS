package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
)

const (
	// DeviceTokenLength is 20 lowercase base32 characters ([a-z2-7]) = 100 bits of entropy.
	DeviceTokenLength = 20
	// RecoveryCodeCount is the number of single-use recovery codes issued.
	RecoveryCodeCount = 10
	recoveryAlphabet  = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

var lowerBase32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// GenerateDeviceToken returns a 20-character lowercase base32 DNS device token (100 bits entropy).
func GenerateDeviceToken() (string, error) {
	// 13 bytes = 104 bits -> 21 base32 chars; take first 20 chars = 100 bits.
	b := make([]byte, 13)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating device token: %w", err)
	}
	return lowerBase32.EncodeToString(b)[:DeviceTokenLength], nil
}

// GenerateSessionToken returns a 32-byte random base64url session token and its SHA-256 hex hash.
func GenerateSessionToken() (token string, tokenHash string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", fmt.Errorf("generating session token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	tokenHash = HashToken(token)
	return token, tokenHash, nil
}

// GenerateCSRFToken returns a 32-byte random base64url CSRF token.
func GenerateCSRFToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating CSRF token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// GenerateRandomBase64URL returns n cryptographically random bytes encoded as base64url.
func GenerateRandomBase64URL(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// HashToken computes the lowercase hex SHA-256 digest of a token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ConstantTimeEqual compares two strings in constant time.
func ConstantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// GenerateRecoveryCodes returns 10 single-use recovery codes formatted as XXXX-XXXX-XXXX.
func GenerateRecoveryCodes() ([]string, error) {
	codes := make([]string, RecoveryCodeCount)
	max := big.NewInt(int64(len(recoveryAlphabet)))
	for i := 0; i < RecoveryCodeCount; i++ {
		chars := make([]byte, 12)
		for j := 0; j < 12; j++ {
			n, err := rand.Int(rand.Reader, max)
			if err != nil {
				return nil, fmt.Errorf("generating recovery code: %w", err)
			}
			chars[j] = recoveryAlphabet[n.Int64()]
		}
		codes[i] = fmt.Sprintf("%s-%s-%s", string(chars[0:4]), string(chars[4:8]), string(chars[8:12]))
	}
	return codes, nil
}

// NormalizeRecoveryCode uppercases and strips hyphens/spaces for comparison before hashing.
func NormalizeRecoveryCode(code string) string {
	s := strings.ToUpper(strings.TrimSpace(code))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// HashRecoveryCode hashes a normalized recovery code with SHA-256.
func HashRecoveryCode(code string) string {
	return HashToken("recovery:" + NormalizeRecoveryCode(code))
}

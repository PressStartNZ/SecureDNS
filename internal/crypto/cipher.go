package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/hkdf"
)

const cipherPrefixV1 = "v1:"

// Cipher encrypts and decrypts sensitive values using AES-256-GCM with HKDF-SHA256 subkey derivation.
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher derives a purpose-scoped 32-byte subkey from masterKey via HKDF-SHA256.
func NewCipher(masterKey []byte, purpose string) (*Cipher, error) {
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("master key must be exactly 32 bytes, got %d", len(masterKey))
	}
	if purpose == "" {
		purpose = "securedns-field-encryption"
	}
	reader := hkdf.New(sha256.New, masterKey, []byte("securedns-hkdf-v1"), []byte(purpose))
	subkey := make([]byte, 32)
	if _, err := io.ReadFull(reader, subkey); err != nil {
		return nil, fmt.Errorf("deriving subkey: %w", err)
	}
	block, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, fmt.Errorf("creating AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("creating GCM AEAD: %w", err)
	}
	return &Cipher{aead: aead}, nil
}

// Encrypt encodes plaintext into "v1:<base64(nonce||ciphertext)>" using a random 12-byte nonce.
func (c *Cipher) Encrypt(plaintext []byte) (string, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generating nonce: %w", err)
	}
	sealed := c.aead.Seal(nonce, nonce, plaintext, nil)
	return cipherPrefixV1 + base64.StdEncoding.EncodeToString(sealed), nil
}

// EncryptString encrypts a UTF-8 string.
func (c *Cipher) EncryptString(plaintext string) (string, error) {
	return c.Encrypt([]byte(plaintext))
}

// Decrypt decodes and verifies a "v1:<base64(nonce||ciphertext)>" string.
func (c *Cipher) Decrypt(encoded string) ([]byte, error) {
	if !strings.HasPrefix(encoded, cipherPrefixV1) {
		return nil, errors.New("unsupported ciphertext version prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, cipherPrefixV1))
	if err != nil {
		return nil, fmt.Errorf("decoding ciphertext: %w", err)
	}
	nonceSize := c.aead.NonceSize()
	if len(raw) < nonceSize+c.aead.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ct := raw[:nonceSize], raw[nonceSize:]
	plaintext, err := c.aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypting ciphertext: %w", err)
	}
	return plaintext, nil
}

// DecryptString decrypts to a UTF-8 string.
func (c *Cipher) DecryptString(encoded string) (string, error) {
	b, err := c.Decrypt(encoded)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

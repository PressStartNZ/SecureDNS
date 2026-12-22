package crypto

import (
	"crypto/rand"
	"regexp"
	"strings"
	"testing"
)

func TestCipherRoundTripAndVersion(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	c1, err := NewCipher(key, "totp-secrets")
	if err != nil {
		t.Fatalf("NewCipher failed: %v", err)
	}
	c2, err := NewCipher(key, "webauthn-creds")
	if err != nil {
		t.Fatalf("NewCipher failed: %v", err)
	}

	ct, err := c1.EncryptString("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("EncryptString failed: %v", err)
	}
	if !strings.HasPrefix(ct, "v1:") {
		t.Fatalf("expected v1: prefix, got %q", ct)
	}
	pt, err := c1.DecryptString(ct)
	if err != nil {
		t.Fatalf("DecryptString failed: %v", err)
	}
	if pt != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("unexpected plaintext: %q", pt)
	}

	// Subkey isolation: decrypting with different purpose MUST fail.
	if _, err := c2.DecryptString(ct); err == nil {
		t.Fatal("expected cross-purpose decryption to fail")
	}

	// Random nonce: encrypting same plaintext twice yields different ciphertexts.
	ct2, err := c1.EncryptString("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("second EncryptString failed: %v", err)
	}
	if ct == ct2 {
		t.Fatal("expected unique random nonce per encryption")
	}
}

func TestPasswordArgon2id(t *testing.T) {
	hash, err := HashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected hash params: %s", hash)
	}
	ok, err := VerifyPassword("correct-horse-battery-staple", hash)
	if err != nil || !ok {
		t.Fatalf("expected password verification to pass, ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("wrong-password", hash)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail, ok=%v err=%v", ok, err)
	}
}

func TestTokensAndRecoveryCodes(t *testing.T) {
	reTok := regexp.MustCompile(`^[a-z2-7]{20}$`)
	seen := make(map[string]struct{})
	for i := 0; i < 50; i++ {
		tok, err := GenerateDeviceToken()
		if err != nil {
			t.Fatalf("GenerateDeviceToken failed: %v", err)
		}
		if !reTok.MatchString(tok) {
			t.Fatalf("device token %q does not match [a-z2-7]{20}", tok)
		}
		if _, dup := seen[tok]; dup {
			t.Fatalf("duplicate device token generated: %s", tok)
		}
		seen[tok] = struct{}{}
	}

	sessTok, sessHash, err := GenerateSessionToken()
	if err != nil || sessTok == "" || len(sessHash) != 64 {
		t.Fatalf("unexpected session token result: len=%d hashLen=%d err=%v", len(sessTok), len(sessHash), err)
	}
	if HashToken(sessTok) != sessHash {
		t.Fatal("session token hash mismatch")
	}

	codes, err := GenerateRecoveryCodes()
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes failed: %v", err)
	}
	if len(codes) != RecoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got %d", RecoveryCodeCount, len(codes))
	}
	reCode := regexp.MustCompile(`^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$`)
	for _, c := range codes {
		if !reCode.MatchString(c) {
			t.Fatalf("recovery code %q does not match XXXX-XXXX-XXXX", c)
		}
	}
	if HashRecoveryCode(strings.ToLower(strings.ReplaceAll(codes[0], "-", " "))) != HashRecoveryCode(codes[0]) {
		t.Fatal("recovery code normalization mismatch")
	}
}

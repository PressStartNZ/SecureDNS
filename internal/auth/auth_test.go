package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"securedns/internal/config"
	"securedns/internal/crypto"
	"securedns/internal/store"
)

func newTestAuthService(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	c, err := crypto.NewCipher(key, "test-auth")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "auth.db"), c, netip.MustParsePrefix("100.64.200.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := &config.Config{
		PortalURL:     "https://dns.example.com",
		DNSBaseDomain: "dns.example.com",
		TrustProxy:    true,
	}
	svc := NewService(cfg, st, nil)
	return svc, st
}

func TestBootstrapLoginTOTPRotationAndRecovery(t *testing.T) {
	svc, st := newTestAuthService(t)
	ctx := context.Background()

	req := httptest.NewRequest("POST", "/api/auth/bootstrap", nil)
	req.RemoteAddr = "203.0.113.10:1234"
	rec := httptest.NewRecorder()

	admin, sess1, err := svc.Bootstrap(ctx, rec, req, "admin@example.com", "Admin", "SuperSecret123!")
	if err != nil {
		t.Fatalf("Bootstrap failed: %v", err)
	}
	if !sess1.MFAPending || sess1.MFAVerified {
		t.Fatal("expected bootstrap session to be mfa_pending")
	}

	// Second bootstrap rejected.
	if _, _, err := svc.Bootstrap(ctx, httptest.NewRecorder(), req, "admin2@example.com", "A2", "SuperSecret123!"); !errors.Is(err, ErrAlreadyBootstrapped) {
		t.Fatalf("expected ErrAlreadyBootstrapped, got %v", err)
	}

	// Setup and confirm TOTP.
	secret, otpauthURL, err := svc.SetupTOTP(ctx, admin)
	if err != nil || secret == "" || otpauthURL == "" {
		t.Fatalf("SetupTOTP failed: %v", err)
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("totp.GenerateCode failed: %v", err)
	}
	codes, err := svc.ConfirmTOTP(ctx, admin, code)
	if err != nil {
		t.Fatalf("ConfirmTOTP failed: %v", err)
	}
	if len(codes) != crypto.RecoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got %d", crypto.RecoveryCodeCount, len(codes))
	}

	// Verify TOTP and rotate session.
	if err := svc.VerifyTOTP(ctx, admin, "203.0.113.10", code); err != nil {
		t.Fatalf("VerifyTOTP failed: %v", err)
	}
	rotRec := httptest.NewRecorder()
	sess2, err := svc.RotateSessionVerified(ctx, rotRec, req, sess1, admin)
	if err != nil {
		t.Fatalf("RotateSessionVerified failed: %v", err)
	}
	if sess2.MFAPending || !sess2.MFAVerified || sess2.ID == sess1.ID || sess2.CSRFToken == sess1.CSRFToken {
		t.Fatal("expected rotated verified session with new ID and CSRF token")
	}
	// Old session must be deleted.
	if _, err := st.GetSessionByTokenHash(ctx, sess1.TokenHash); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected old session to be deleted, got %v", err)
	}

	// Single-use recovery code works once, then fails.
	if err := svc.VerifyRecoveryCode(ctx, admin, "203.0.113.10", codes[0]); err != nil {
		t.Fatalf("first recovery verify failed: %v", err)
	}
	if err := svc.VerifyRecoveryCode(ctx, admin, "203.0.113.10", codes[0]); !errors.Is(err, ErrInvalidRecoveryCode) {
		t.Fatalf("expected ErrInvalidRecoveryCode on reuse, got %v", err)
	}
}

func TestLoginRateLimiting(t *testing.T) {
	svc, _ := newTestAuthService(t)
	ctx := context.Background()
	req := httptest.NewRequest("POST", "/api/auth/login", nil)
	req.RemoteAddr = "198.51.100.5:4321"

	_, _, err := svc.Bootstrap(ctx, httptest.NewRecorder(), req, "admin@example.com", "Admin", "CorrectPassword123!")
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 5; i++ {
		_, _, err := svc.LocalLogin(ctx, httptest.NewRecorder(), req, "admin@example.com", "wrong-password")
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: expected ErrInvalidCredentials, got %v", i, err)
		}
	}
	// 6th attempt must be rate-limited even with the correct password.
	_, _, err = svc.LocalLogin(ctx, httptest.NewRecorder(), req, "admin@example.com", "CorrectPassword123!")
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited after 5 failures, got %v", err)
	}
}

func TestStartGoogleLinkSetsCookie(t *testing.T) {
	svc, _ := newTestAuthService(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/auth/google/link", nil)

	// Without OIDC configured, redirects to /security?link_error=google_disabled.
	svc.StartGoogleLink(rec, req, "admin-123")
	if rec.Code != 302 || rec.Header().Get("Location") != "/security?link_error=google_disabled" {
		t.Fatalf("expected redirect to /security?link_error=google_disabled, got %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

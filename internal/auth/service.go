package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp/totp"
	"golang.org/x/oauth2"

	"securedns/internal/config"
	"securedns/internal/crypto"
	"securedns/internal/notify"
	"securedns/internal/store"
)

const (
	SessionCookieName     = "sdns_session"
	OIDCStateCookieName   = "sdns_oidc_state"
	OIDCNonceCookieName   = "sdns_oidc_nonce"
	OIDCPKCECookieName    = "sdns_oidc_pkce"
	OIDCLinkCookieName    = "sdns_oidc_link"
	WARegCookieName       = "sdns_wa_reg"
	WALoginCookieName     = "sdns_wa_login"
	sessionDuration       = 7 * 24 * time.Hour
	mfaPendingDuration    = 15 * time.Minute
	oidcCookieDuration    = 10 * time.Minute
	webauthnCookieMaxAge  = 5 * time.Minute
)

var (
	ErrAlreadyBootstrapped = errors.New("admin account has already been bootstrapped")
	ErrInvalidCredentials  = errors.New("invalid email or password")
	ErrRateLimited         = errors.New("too many failed attempts; please try again later")
	ErrAccountNotApproved  = errors.New("account is not approved")
	ErrInvalidTOTP         = errors.New("invalid authenticator code")
	ErrInvalidRecoveryCode = errors.New("invalid or already used recovery code")
	ErrInvalidChallenge    = errors.New("invalid or expired WebAuthn challenge")
	ErrMFARequired         = errors.New("MFA verification required")
)

type ctxKey int

const (
	ctxSessionKey ctxKey = iota + 1
	ctxUserKey
)

// Service handles authentication, OIDC, MFA (TOTP + recovery + WebAuthn), sessions, and CSRF.
type Service struct {
	cfg      *config.Config
	store    *store.Store
	notifier notify.Notifier

	mu           sync.RWMutex
	portalURL    string
	trustProxy   bool
	oidcVerifier *oidc.IDTokenVerifier
	oauthCfg     *oauth2.Config
	webauthn     *webauthn.WebAuthn

	ipLimiter      *RateLimiter
	accountLimiter *RateLimiter
	waLimiter      *RateLimiter
	restoreLimiter *RateLimiter

	waRegChallenges   *challengeStore
	waLoginChallenges *challengeStore
}

// NewService constructs an auth Service. Google OIDC discovery runs with a short timeout
// if GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are configured.
func NewService(cfg *config.Config, st *store.Store, notifier notify.Notifier) *Service {
	snap := cfg.RuntimeSnapshot()
	svc := &Service{
		cfg:               cfg,
		store:             st,
		notifier:          notifier,
		portalURL:         snap.PortalURL,
		trustProxy:        snap.TrustProxy,
		ipLimiter:         NewRateLimiter(10, 5*time.Minute, 15*time.Minute),
		accountLimiter:    NewRateLimiter(5, 5*time.Minute, 15*time.Minute),
		waLimiter:         NewRateLimiter(20, time.Minute, 5*time.Minute),
		restoreLimiter:    NewRateLimiter(5, 5*time.Minute, 15*time.Minute),
		waRegChallenges:   newChallengeStore(),
		waLoginChallenges: newChallengeStore(),
	}

	if wa, err := initWebAuthn(snap.PortalURL); err != nil {
		slog.Warn("WebAuthn initialization failed; passkeys disabled", "err", err)
	} else {
		svc.webauthn = wa
	}

	if snap.GoogleClientID != "" && snap.GoogleClientSecret != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		provider, err := oidc.NewProvider(ctx, "https://accounts.google.com")
		if err != nil {
			slog.Warn("Google OIDC provider discovery failed; Google sign-in temporarily disabled", "err", err)
		} else {
			svc.oidcVerifier = provider.Verifier(&oidc.Config{ClientID: snap.GoogleClientID})
			svc.oauthCfg = &oauth2.Config{
				ClientID:     snap.GoogleClientID,
				ClientSecret: snap.GoogleClientSecret,
				Endpoint:     provider.Endpoint(),
				RedirectURL:  snap.PortalURL + "/api/auth/google/callback",
				Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
			}
		}
	}
	return svc
}

// Reconfigure hot-reloads PortalURL, TrustProxy, WebAuthn RP, and Google OIDC settings.
func (s *Service) Reconfigure(ctx context.Context, portalURL string, trustProxy bool, googleClientID, googleClientSecret string) error {
	portalURL = strings.TrimRight(strings.TrimSpace(portalURL), "/")
	if portalURL == "" {
		portalURL = "http://localhost:8080"
	}

	wa, waErr := initWebAuthn(portalURL)
	if waErr != nil {
		slog.Warn("WebAuthn re-initialization failed; passkeys disabled for current portal URL", "portalUrl", portalURL, "err", waErr)
		wa = nil
	}

	var (
		newOAuth    *oauth2.Config
		newVerifier *oidc.IDTokenVerifier
		oidcErr     error
	)
	if strings.TrimSpace(googleClientID) != "" && googleClientSecret != "" {
		discCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		provider, err := oidc.NewProvider(discCtx, "https://accounts.google.com")
		if err != nil {
			oidcErr = fmt.Errorf("Google OIDC discovery failed: %w", err)
		} else {
			newVerifier = provider.Verifier(&oidc.Config{ClientID: strings.TrimSpace(googleClientID)})
			newOAuth = &oauth2.Config{
				ClientID:     strings.TrimSpace(googleClientID),
				ClientSecret: googleClientSecret,
				Endpoint:     provider.Endpoint(),
				RedirectURL:  portalURL + "/api/auth/google/callback",
				Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
			}
		}
	}

	s.mu.Lock()
	s.portalURL = portalURL
	s.trustProxy = trustProxy
	s.webauthn = wa
	if oidcErr == nil {
		s.oauthCfg = newOAuth
		s.oidcVerifier = newVerifier
	}
	s.mu.Unlock()

	return oidcErr
}

// SetOIDCForTest injects a mock OIDC provider/verifier for unit testing.
func (s *Service) SetOIDCForTest(oauthCfg *oauth2.Config, verifier *oidc.IDTokenVerifier) {
	s.mu.Lock()
	s.oauthCfg = oauthCfg
	s.oidcVerifier = verifier
	s.mu.Unlock()
}

func (s *Service) getOIDC() (*oauth2.Config, *oidc.IDTokenVerifier) {
	s.mu.RLock()
	oa, ver := s.oauthCfg, s.oidcVerifier
	s.mu.RUnlock()
	return oa, ver
}

func (s *Service) getWebAuthn() *webauthn.WebAuthn {
	s.mu.RLock()
	wa := s.webauthn
	s.mu.RUnlock()
	return wa
}

func (s *Service) isHTTPS() bool {
	s.mu.RLock()
	u := s.portalURL
	s.mu.RUnlock()
	return strings.HasPrefix(strings.ToLower(u), "https://")
}

// GoogleEnabled reports whether Google OIDC sign-in is active.
func (s *Service) GoogleEnabled() bool {
	oa, ver := s.getOIDC()
	return oa != nil && ver != nil
}

// PasskeyEnabled reports whether WebAuthn passkeys are initialized.
func (s *Service) PasskeyEnabled() bool {
	return s.getWebAuthn() != nil
}

// AllowWebAuthnRequest enforces per-IP throttling (20 req/min -> 5 min block) on public WebAuthn login endpoints.
func (s *Service) AllowWebAuthnRequest(ip string) bool {
	return s.waLimiter.AllowHit("wa-ip:" + ip)
}

// AllowRestoreAttempt reports whether ip is permitted to attempt backup decryption/restore.
func (s *Service) AllowRestoreAttempt(ip string) bool {
	return s.restoreLimiter.Allow("restore-ip:" + ip)
}

// RecordRestoreFailure records a failed Master Key validation attempt for ip.
func (s *Service) RecordRestoreFailure(ip string) {
	s.restoreLimiter.RecordFailure("restore-ip:" + ip)
}

// ResetRestoreFailures clears failed backup restore attempts for ip after a successful validation.
func (s *Service) ResetRestoreFailures(ip string) {
	s.restoreLimiter.Reset("restore-ip:" + ip)
}

// ClearSessionCookie clears the browser session cookie.
func (s *Service) ClearSessionCookie(w http.ResponseWriter) {
	s.clearCookie(w, SessionCookieName)
}

// ClientIP returns the client IP honoring TRUST_PROXY (checking CF-Connecting-IP first, then X-Forwarded-For / X-Real-IP).
func (s *Service) ClientIP(r *http.Request) string {
	s.mu.RLock()
	trustProxy := s.trustProxy
	s.mu.RUnlock()
	if trustProxy {
		if cfip := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfip != "" {
			return cfip
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := strings.TrimSpace(parts[0]); ip != "" {
				return ip
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

// SecurityHeaders adds strict security headers to all HTTP responses.
func (s *Service) SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https://accounts.google.com")
		if s.isHTTPS() {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// LoadSession loads an active session (if present) into the request context.
func (s *Service) LoadSession(r *http.Request) (*store.Session, *store.User) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || c.Value == "" {
		return nil, nil
	}
	tokenHash := crypto.HashToken(c.Value)
	sess, err := s.store.GetSessionByTokenHash(r.Context(), tokenHash)
	if err != nil {
		return nil, nil
	}
	user, err := s.store.GetUserByID(r.Context(), sess.UserID)
	if err != nil {
		return nil, nil
	}
	return sess, user
}

// WithSession attaches session and user to the context.
func WithSession(r *http.Request, sess *store.Session, user *store.User) *http.Request {
	ctx := context.WithValue(r.Context(), ctxSessionKey, sess)
	ctx = context.WithValue(ctx, ctxUserKey, user)
	return r.WithContext(ctx)
}

// SessionFromContext extracts the current session from context.
func SessionFromContext(ctx context.Context) *store.Session {
	v, _ := ctx.Value(ctxSessionKey).(*store.Session)
	return v
}

// UserFromContext extracts the current user from context.
func UserFromContext(ctx context.Context) *store.User {
	v, _ := ctx.Value(ctxUserKey).(*store.User)
	return v
}

// UserHasMFA reports whether the user has at least one MFA factor enrolled (TOTP or passkey).
func UserHasMFA(u *store.User) bool {
	if u == nil {
		return false
	}
	return u.TOTPEnabled || u.PasskeyCount > 0
}

// ValidateCSRF verifies the X-CSRF-Token header matches the session CSRF token.
func ValidateCSRF(sess *store.Session, r *http.Request) bool {
	if sess == nil {
		return false
	}
	provided := r.Header.Get("X-CSRF-Token")
	if provided == "" {
		return false
	}
	return crypto.ConstantTimeEqual(sess.CSRFToken, provided)
}

func (s *Service) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.isHTTPS(),
		MaxAge:   maxAge,
	})
}

func (s *Service) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.isHTTPS(),
		MaxAge:   -1,
	})
}

// SetChallengeCookie stores an opaque WebAuthn challenge ID in an HttpOnly cookie.
func (s *Service) SetChallengeCookie(w http.ResponseWriter, name, value string) {
	s.setCookie(w, name, value, int(webauthnCookieMaxAge.Seconds()))
}

// TakeChallengeCookie reads and clears a WebAuthn challenge cookie.
func (s *Service) TakeChallengeCookie(w http.ResponseWriter, r *http.Request, name string) string {
	c, err := r.Cookie(name)
	s.clearCookie(w, name)
	if err != nil {
		return ""
	}
	return c.Value
}

// CreateSession issues a new browser session (mfaPending=true until MFA is completed).
func (s *Service) CreateSession(ctx context.Context, w http.ResponseWriter, r *http.Request, user *store.User, mfaPending bool) (*store.Session, error) {
	rawToken, tokenHash, err := crypto.GenerateSessionToken()
	if err != nil {
		return nil, err
	}
	csrfToken, err := crypto.GenerateCSRFToken()
	if err != nil {
		return nil, err
	}
	ttl := sessionDuration
	if mfaPending {
		ttl = mfaPendingDuration
	}
	sess := &store.Session{
		UserID:      user.ID,
		TokenHash:   tokenHash,
		CSRFToken:   csrfToken,
		MFAPending:  mfaPending,
		MFAVerified: !mfaPending,
		IPAddress:   s.ClientIP(r),
		UserAgent:   r.UserAgent(),
		CreatedAt:   time.Now().UTC(),
		ExpiresAt:   time.Now().UTC().Add(ttl),
	}
	if err := s.store.CreateSession(ctx, sess); err != nil {
		return nil, err
	}
	s.setCookie(w, SessionCookieName, rawToken, int(ttl.Seconds()))
	return sess, nil
}

// RotateSessionVerified deletes the old session and issues a fresh fully-verified session.
// Always call this when transitioning from mfa_pending to full authentication.
func (s *Service) RotateSessionVerified(ctx context.Context, w http.ResponseWriter, r *http.Request, old *store.Session, user *store.User) (*store.Session, error) {
	if old != nil {
		_ = s.store.DeleteSessionByID(ctx, old.ID)
	}
	_ = s.store.UpdateUserLastLogin(ctx, user.ID)
	return s.CreateSession(ctx, w, r, user, false)
}

// DestroySession revokes the current session and clears the cookie.
func (s *Service) DestroySession(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		_ = s.store.DeleteSessionByTokenHash(ctx, crypto.HashToken(c.Value))
	}
	s.clearCookie(w, SessionCookieName)
}

// Bootstrap creates the initial admin user (only allowed when COUNT(admin)==0) and starts an mfa_pending session.
func (s *Service) Bootstrap(ctx context.Context, w http.ResponseWriter, r *http.Request, email, displayName, password string) (*store.User, *store.Session, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	displayName = strings.TrimSpace(displayName)
	if email == "" || !strings.Contains(email, "@") {
		return nil, nil, errors.New("valid email is required")
	}
	if len(password) < 10 {
		return nil, nil, errors.New("password must be at least 10 characters")
	}
	if displayName == "" {
		displayName = "Admin"
	}

	pwHash, err := crypto.HashPassword(password)
	if err != nil {
		return nil, nil, err
	}
	u := &store.User{
		Email:        email,
		DisplayName:  displayName,
		PasswordHash: pwHash,
	}
	if err := s.store.BootstrapAdmin(ctx, u); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, nil, ErrAlreadyBootstrapped
		}
		return nil, nil, err
	}
	sess, err := s.CreateSession(ctx, w, r, u, true)
	if err != nil {
		return nil, nil, err
	}
	_ = s.store.AppendAuditLog(ctx, store.AuditLog{
		ActorID:    u.ID,
		ActorEmail: u.Email,
		Action:     "auth.bootstrap_admin",
		TargetType: "user",
		TargetID:   u.ID,
		IPAddress:  s.ClientIP(r),
	})
	return u, sess, nil
}

// LocalLogin verifies email/password with per-IP and per-account rate limiting and starts an mfa_pending session.
func (s *Service) LocalLogin(ctx context.Context, w http.ResponseWriter, r *http.Request, email, password string) (*store.User, *store.Session, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	ip := s.ClientIP(r)
	ipKey := "ip:" + ip
	acctKey := "acct:" + email

	if !s.ipLimiter.Allow(ipKey) || !s.accountLimiter.Allow(acctKey) {
		return nil, nil, ErrRateLimited
	}

	u, err := s.store.GetUserByEmail(ctx, email)
	if err != nil || u.PasswordHash == "" {
		s.ipLimiter.RecordFailure(ipKey)
		s.accountLimiter.RecordFailure(acctKey)
		return nil, nil, ErrInvalidCredentials
	}
	ok, err := crypto.VerifyPassword(password, u.PasswordHash)
	if err != nil || !ok {
		s.ipLimiter.RecordFailure(ipKey)
		s.accountLimiter.RecordFailure(acctKey)
		_ = s.store.AppendAuditLog(ctx, store.AuditLog{
			ActorEmail: email,
			Action:     "auth.login_failed",
			IPAddress:  ip,
			Details:    "invalid password",
		})
		return nil, nil, ErrInvalidCredentials
	}
	if u.Status != store.UserStatusApproved {
		return nil, nil, ErrAccountNotApproved
	}

	s.ipLimiter.Reset(ipKey)
	s.accountLimiter.Reset(acctKey)

	sess, err := s.CreateSession(ctx, w, r, u, true)
	if err != nil {
		return nil, nil, err
	}
	_ = s.store.AppendAuditLog(ctx, store.AuditLog{
		ActorID:    u.ID,
		ActorEmail: u.Email,
		Action:     "auth.login_password_ok",
		TargetType: "user",
		TargetID:   u.ID,
		IPAddress:  ip,
	})
	return u, sess, nil
}

// StartGoogleOIDC initiates the Authorization Code flow with PKCE S256, state, and nonce in HttpOnly cookies.
func (s *Service) StartGoogleOIDC(w http.ResponseWriter, r *http.Request) {
	s.clearCookie(w, OIDCLinkCookieName)
	s.redirectToGoogleOIDC(w, r)
}

// StartGoogleLink initiates an admin-only Google OIDC account-linking flow using the existing callback URI.
func (s *Service) StartGoogleLink(w http.ResponseWriter, r *http.Request, userID string) {
	if !s.GoogleEnabled() {
		http.Redirect(w, r, "/security?link_error=google_disabled", http.StatusFound)
		return
	}
	s.setCookie(w, OIDCLinkCookieName, userID, int(oidcCookieDuration.Seconds()))
	s.redirectToGoogleOIDC(w, r)
}

func (s *Service) redirectToGoogleOIDC(w http.ResponseWriter, r *http.Request) {
	if !s.GoogleEnabled() {
		http.Error(w, "Google sign-in is not configured", http.StatusNotImplemented)
		return
	}
	state, err := crypto.GenerateRandomBase64URL(24)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := crypto.GenerateRandomBase64URL(24)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	codeVerifier, err := crypto.GenerateRandomBase64URL(32)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(sum[:])

	s.setCookie(w, OIDCStateCookieName, state, int(oidcCookieDuration.Seconds()))
	s.setCookie(w, OIDCNonceCookieName, nonce, int(oidcCookieDuration.Seconds()))
	s.setCookie(w, OIDCPKCECookieName, codeVerifier, int(oidcCookieDuration.Seconds()))

	oauthCfg, _ := s.getOIDC()
	if oauthCfg == nil {
		http.Error(w, "Google sign-in is not configured", http.StatusNotImplemented)
		return
	}
	authURL := oauthCfg.AuthCodeURL(
		state,
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		oauth2.SetAuthURLParam("prompt", "select_account"),
	)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// HandleGoogleCallback completes the Google OIDC flow for both normal sign-in and admin account linking.
func (s *Service) HandleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	stateCookie := s.TakeChallengeCookie(w, r, OIDCStateCookieName)
	nonceCookie := s.TakeChallengeCookie(w, r, OIDCNonceCookieName)
	pkceCookie := s.TakeChallengeCookie(w, r, OIDCPKCECookieName)
	linkUID := s.TakeChallengeCookie(w, r, OIDCLinkCookieName)

	failRedirect := func(code string) {
		if linkUID != "" {
			http.Redirect(w, r, "/security?link_error="+code, http.StatusFound)
			return
		}
		http.Redirect(w, r, "/login?error="+code, http.StatusFound)
	}

	if !s.GoogleEnabled() {
		failRedirect("google_disabled")
		return
	}

	if r.URL.Query().Get("error") != "" {
		failRedirect("google_denied")
		return
	}
	state := r.URL.Query().Get("state")
	if state == "" || stateCookie == "" || !crypto.ConstantTimeEqual(state, stateCookie) {
		failRedirect("invalid_state")
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" || pkceCookie == "" {
		failRedirect("missing_code")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	oauthCfg, oidcVerifier := s.getOIDC()
	if oauthCfg == nil || oidcVerifier == nil {
		failRedirect("google_disabled")
		return
	}

	token, err := oauthCfg.Exchange(ctx, code, oauth2.SetAuthURLParam("code_verifier", pkceCookie))
	if err != nil {
		slog.Warn("Google OIDC token exchange failed", "err", err)
		failRedirect("token_exchange")
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		failRedirect("missing_id_token")
		return
	}
	idToken, err := oidcVerifier.Verify(ctx, rawIDToken)
	if err != nil {
		slog.Warn("Google ID token verification failed", "err", err)
		failRedirect("invalid_id_token")
		return
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}
	if err := idToken.Claims(&claims); err != nil {
		failRedirect("invalid_claims")
		return
	}
	if nonceCookie == "" || !crypto.ConstantTimeEqual(idToken.Nonce, nonceCookie) {
		failRedirect("invalid_nonce")
		return
	}
	if claims.Email == "" || !claims.EmailVerified {
		failRedirect("unverified_email")
		return
	}

	email := strings.ToLower(strings.TrimSpace(claims.Email))

	// Handle admin-only account linking flow if sdns_oidc_link cookie was set.
	if linkUID != "" {
		sess, sessUser := s.LoadSession(r)
		if sess == nil || sessUser == nil || sessUser.ID != linkUID ||
			!sess.MFAVerified || sess.MFAPending ||
			sessUser.Status != store.UserStatusApproved || sessUser.Role != store.RoleAdmin {
			http.Redirect(w, r, "/security?link_error=unauthorized", http.StatusFound)
			return
		}
		if err := s.store.LinkUserGoogle(ctx, sessUser.ID, idToken.Subject, email); err != nil {
			if errors.Is(err, store.ErrConflict) {
				http.Redirect(w, r, "/security?link_error=google_already_registered", http.StatusFound)
				return
			}
			slog.Error("Failed to link Google account", "err", err)
			http.Redirect(w, r, "/security?link_error=link_failed", http.StatusFound)
			return
		}
		_ = s.store.AppendAuditLog(ctx, store.AuditLog{
			ActorID:    sessUser.ID,
			ActorEmail: sessUser.Email,
			Action:     "user.google_linked",
			TargetType: "user",
			TargetID:   sessUser.ID,
			IPAddress:  s.ClientIP(r),
			Details:    email,
		})
		http.Redirect(w, r, "/security?linked=1", http.StatusFound)
		return
	}

	u, err := s.store.GetUserByGoogleSub(ctx, idToken.Subject)
	if errors.Is(err, store.ErrNotFound) {
		// Check if user exists with matching email (e.g. bootstrapped admin).
		byEmail, emailErr := s.store.GetUserByEmail(ctx, email)
		if emailErr == nil {
			if byEmail.GoogleSub == "" || (byEmail.GoogleSub == idToken.Subject && byEmail.GoogleEmail == "") {
				if linkErr := s.store.LinkUserGoogle(ctx, byEmail.ID, idToken.Subject, email); linkErr == nil {
					byEmail.GoogleSub = idToken.Subject
					byEmail.GoogleEmail = email
					byEmail.GoogleLinked = true
				}
			}
			u = byEmail
			err = nil
		}
	} else if err == nil && u.GoogleEmail == "" {
		if linkErr := s.store.LinkUserGoogle(ctx, u.ID, idToken.Subject, email); linkErr == nil {
			u.GoogleEmail = email
			u.GoogleLinked = true
		}
	}

	if errors.Is(err, store.ErrNotFound) {
		displayName := strings.TrimSpace(claims.Name)
		if displayName == "" {
			displayName = email
		}
		newUser := &store.User{
			Email:        email,
			DisplayName:  displayName,
			Role:         store.RoleUser,
			Status:       store.UserStatusPending,
			GoogleSub:    idToken.Subject,
			GoogleEmail:  email,
			GoogleLinked: true,
		}
		if createErr := s.store.CreateUser(ctx, newUser); createErr != nil {
			slog.Error("Failed to create pending Google user", "err", createErr)
			http.Redirect(w, r, "/login?error=create_failed", http.StatusFound)
			return
		}
		if _, sessErr := s.CreateSession(ctx, w, r, newUser, true); sessErr != nil {
			http.Redirect(w, r, "/login?error=session_error", http.StatusFound)
			return
		}
		_ = s.store.AppendAuditLog(ctx, store.AuditLog{
			ActorID:    newUser.ID,
			ActorEmail: newUser.Email,
			Action:     "user.google_requested",
			TargetType: "user",
			TargetID:   newUser.ID,
			IPAddress:  s.ClientIP(r),
		})
		if s.notifier != nil {
			go func(uCopy store.User) {
				nCtx, nCancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer nCancel()
				if nErr := s.notifier.NotifyUserRequest(nCtx, &uCopy); nErr != nil {
					slog.Warn("Discord user request notification failed", "err", nErr)
				}
			}(*newUser)
		}
		http.Redirect(w, r, "/pending", http.StatusFound)
		return
	} else if err != nil {
		slog.Error("Error looking up Google user", "err", err)
		http.Redirect(w, r, "/login?error=server_error", http.StatusFound)
		return
	}

	if u.Status != store.UserStatusApproved {
		if _, sessErr := s.CreateSession(ctx, w, r, u, true); sessErr != nil {
			http.Redirect(w, r, "/login?error=session_error", http.StatusFound)
			return
		}
		http.Redirect(w, r, "/pending", http.StatusFound)
		return
	}

	if _, err := s.CreateSession(ctx, w, r, u, true); err != nil {
		http.Redirect(w, r, "/login?error=session_error", http.StatusFound)
		return
	}
	_ = s.store.AppendAuditLog(ctx, store.AuditLog{
		ActorID:    u.ID,
		ActorEmail: u.Email,
		Action:     "auth.google_login_ok",
		TargetType: "user",
		TargetID:   u.ID,
		IPAddress:  s.ClientIP(r),
	})

	if UserHasMFA(u) {
		http.Redirect(w, r, "/mfa-verify", http.StatusFound)
	} else {
		http.Redirect(w, r, "/mfa-setup", http.StatusFound)
	}
}

// SetupTOTP generates a new TOTP secret, stores it encrypted (not yet enabled), and returns secret + otpauth URL.
func (s *Service) SetupTOTP(ctx context.Context, user *store.User) (secret, otpauthURL string, err error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "SecureDNS",
		AccountName: user.Email,
	})
	if err != nil {
		return "", "", err
	}
	if err := s.store.SetUserTOTPSecret(ctx, user.ID, key.Secret(), false); err != nil {
		return "", "", err
	}
	return key.Secret(), key.URL(), nil
}

// ConfirmTOTP validates the first 6-digit TOTP code, enables TOTP, and generates recovery codes if none exist.
func (s *Service) ConfirmTOTP(ctx context.Context, user *store.User, code string) ([]string, error) {
	secret, _, err := s.store.GetUserTOTPSecret(ctx, user.ID)
	if err != nil || secret == "" {
		return nil, errors.New("TOTP setup has not been started")
	}
	if !totp.Validate(strings.TrimSpace(code), secret) {
		return nil, ErrInvalidTOTP
	}
	if err := s.store.SetUserTOTPSecret(ctx, user.ID, secret, true); err != nil {
		return nil, err
	}
	codes, err := s.RegenerateRecoveryCodes(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// VerifyTOTP checks a 6-digit TOTP code with per-IP + per-account rate limiting.
func (s *Service) VerifyTOTP(ctx context.Context, user *store.User, ip, code string) error {
	ipKey := "mfa-ip:" + ip
	acctKey := "mfa-acct:" + user.ID
	if !s.ipLimiter.Allow(ipKey) || !s.accountLimiter.Allow(acctKey) {
		return ErrRateLimited
	}
	secret, enabled, err := s.store.GetUserTOTPSecret(ctx, user.ID)
	if err != nil || !enabled || secret == "" {
		return errors.New("TOTP is not enabled")
	}
	if !totp.Validate(strings.TrimSpace(code), secret) {
		s.ipLimiter.RecordFailure(ipKey)
		s.accountLimiter.RecordFailure(acctKey)
		return ErrInvalidTOTP
	}
	s.ipLimiter.Reset(ipKey)
	s.accountLimiter.Reset(acctKey)
	return nil
}

// VerifyRecoveryCode consumes a single-use recovery code with rate limiting.
func (s *Service) VerifyRecoveryCode(ctx context.Context, user *store.User, ip, code string) error {
	ipKey := "mfa-ip:" + ip
	acctKey := "mfa-acct:" + user.ID
	if !s.ipLimiter.Allow(ipKey) || !s.accountLimiter.Allow(acctKey) {
		return ErrRateLimited
	}
	hash := crypto.HashRecoveryCode(code)
	consumed, err := s.store.ConsumeRecoveryCode(ctx, user.ID, hash)
	if err != nil {
		return err
	}
	if !consumed {
		s.ipLimiter.RecordFailure(ipKey)
		s.accountLimiter.RecordFailure(acctKey)
		return ErrInvalidRecoveryCode
	}
	s.ipLimiter.Reset(ipKey)
	s.accountLimiter.Reset(acctKey)
	return nil
}

// RegenerateRecoveryCodes generates 10 fresh single-use recovery codes and stores only their hashes.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, userID string) ([]string, error) {
	codes, err := crypto.GenerateRecoveryCodes()
	if err != nil {
		return nil, err
	}
	hashes := make([]string, len(codes))
	for i, c := range codes {
		hashes[i] = crypto.HashRecoveryCode(c)
	}
	if err := s.store.ReplaceRecoveryCodes(ctx, userID, hashes); err != nil {
		return nil, err
	}
	return codes, nil
}

func randID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

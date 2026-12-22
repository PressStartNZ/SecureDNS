package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"securedns/internal/auth"
	"securedns/internal/config"
	"securedns/internal/crypto"
	"securedns/internal/ipinfo"
	"securedns/internal/mobileconfig"
	"securedns/internal/notify"
	"securedns/internal/store"
	"securedns/internal/updatecheck"
	"securedns/internal/version"
)

// ServerConfig supplies dependencies to construct the HTTP router.
type ServerConfig struct {
	Config   *config.Config
	Store    *store.Store
	Auth     *auth.Service
	Notifier notify.Notifier
	Relay    DNSRelayController
	Certs    CertStatusProvider
	Pihole   PiholeSyncer
	IPInfo        *ipinfo.Service
	UpdateChecker *updatecheck.Checker
	WebFS         fs.FS
}

// Server serves the REST API, DoH endpoints, and embedded SPA frontend.
type Server struct {
	cfg                 *config.Config
	store               *store.Store
	auth                *auth.Service
	notifier            notify.Notifier
	relay               DNSRelayController
	certs               CertStatusProvider
	pihole              PiholeSyncer
	ipInfo              *ipinfo.Service
	updateChecker       *updatecheck.Checker
	webFS               fs.FS
	mux                 *http.ServeMux
	mobileConfigTickets *mobileConfigTicketStore
}

// NewServer constructs and wires all HTTP routes.
func NewServer(sc ServerConfig) *Server {
	ipSvc := sc.IPInfo
	if ipSvc == nil {
		ipSvc = ipinfo.NewService()
	}
	s := &Server{
		cfg:                 sc.Config,
		store:               sc.Store,
		auth:                sc.Auth,
		notifier:            sc.Notifier,
		relay:               sc.Relay,
		certs:               sc.Certs,
		pihole:              sc.Pihole,
		ipInfo:              ipSvc,
		updateChecker:       sc.UpdateChecker,
		webFS:               sc.WebFS,
		mux:                 http.NewServeMux(),
		mobileConfigTickets: newMobileConfigTicketStore(),
	}
	s.routes()
	return s
}

// Handler returns the root http.Handler wrapped with security headers.
func (s *Server) Handler() http.Handler {
	return s.auth.SecurityHeaders(s.mux)
}

func (s *Server) routes() {
	// Health check (unauthenticated)
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)

	// DoH routes (token-authenticated; exempt from CSRF and session auth)
	s.mux.HandleFunc("/dns-query", s.handleDoH)
	s.mux.HandleFunc("/dns-query/{token}", s.handleDoH)

	// Auth status & entry endpoints
	s.mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	s.mux.HandleFunc("POST /api/auth/bootstrap", s.handleBootstrap)
	s.mux.HandleFunc("POST /api/auth/bootstrap/inspect", s.handleBootstrapBackupInspect)
	s.mux.HandleFunc("POST /api/auth/bootstrap/restore", s.handleBootstrapBackupRestore)
	s.mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	s.mux.HandleFunc("GET /api/auth/google/start", s.auth.StartGoogleOIDC)
	s.mux.HandleFunc("GET /api/auth/google/callback", s.auth.HandleGoogleCallback)
	s.mux.HandleFunc("POST /api/auth/logout", s.requireSessionAllowPending(s.handleLogout))

	// TOTP & recovery codes (accessible during MFA setup/verify AND after full login, approved users only)
	s.mux.HandleFunc("POST /api/auth/totp/setup", s.requireApprovedSessionAllowMFAPending(s.handleTOTPSetup))
	s.mux.HandleFunc("POST /api/auth/totp/confirm", s.requireApprovedSessionAllowMFAPending(s.handleTOTPConfirm))
	s.mux.HandleFunc("POST /api/auth/totp/verify", s.requireApprovedSessionAllowMFAPending(s.handleTOTPVerify))
	s.mux.HandleFunc("DELETE /api/auth/totp", s.requireVerifiedUser(s.handleTOTPDelete))
	s.mux.HandleFunc("POST /api/auth/recovery/verify", s.requireApprovedSessionAllowMFAPending(s.handleRecoveryVerify))
	s.mux.HandleFunc("POST /api/auth/recovery/regenerate", s.requireVerifiedUser(s.handleRecoveryRegenerate))

	// WebAuthn / Passkeys
	s.mux.HandleFunc("POST /api/auth/webauthn/register/begin", s.requireApprovedSessionAllowMFAPending(s.handleWARegisterBegin))
	s.mux.HandleFunc("POST /api/auth/webauthn/register/finish", s.requireApprovedSessionAllowMFAPending(s.handleWARegisterFinish))
	s.mux.HandleFunc("POST /api/auth/webauthn/login/begin", s.handleWALoginBegin)
	s.mux.HandleFunc("POST /api/auth/webauthn/login/finish", s.handleWALoginFinish)
	s.mux.HandleFunc("GET /api/auth/webauthn/credentials", s.requireVerifiedUser(s.handleListWACredentials))
	s.mux.HandleFunc("DELETE /api/auth/webauthn/credentials/{id}", s.requireVerifiedUser(s.handleDeleteWACredential))

	// Admin-only Google account linking
	s.mux.HandleFunc("GET /api/auth/google/link", s.requireAdmin(s.handleGoogleLinkStart))
	s.mux.HandleFunc("DELETE /api/auth/google/link", s.requireAdmin(s.handleGoogleLinkDelete))

	// User self-service device routes
	s.mux.HandleFunc("GET /api/me/devices", s.requireVerifiedUser(s.handleMyDevices))
	s.mux.HandleFunc("POST /api/me/devices", s.requireVerifiedUser(s.handleCreateMyDevice))
	s.mux.HandleFunc("DELETE /api/me/devices/{id}", s.requireVerifiedUser(s.handleDeleteMyDevice))
	s.mux.HandleFunc("GET /api/me/devices/{id}/mobileconfig", s.requireVerifiedUser(s.handleMobileConfig))
	s.mux.HandleFunc("POST /api/me/devices/{id}/mobileconfig-ticket", s.requireVerifiedUser(s.handleCreateMobileConfigTicket))
	s.mux.HandleFunc("GET /api/mobileconfig/{ticket}", s.handleMobileConfigTicket)

	// Admin routes
	s.mux.HandleFunc("GET /api/admin/overview", s.requireAdmin(s.handleAdminOverview))
	s.mux.HandleFunc("GET /api/admin/users", s.requireAdmin(s.handleAdminListUsers))
	s.mux.HandleFunc("POST /api/admin/users/merge", s.requireAdmin(s.handleAdminMergeUsers))
	s.mux.HandleFunc("POST /api/admin/users/{id}/role", s.requireAdmin(s.handleAdminSetUserRole))
	s.mux.HandleFunc("POST /api/admin/users/{id}/approve", s.requireAdmin(s.handleAdminUserAction("approve")))
	s.mux.HandleFunc("POST /api/admin/users/{id}/deny", s.requireAdmin(s.handleAdminUserAction("deny")))
	s.mux.HandleFunc("POST /api/admin/users/{id}/suspend", s.requireAdmin(s.handleAdminUserAction("suspend")))
	s.mux.HandleFunc("DELETE /api/admin/users/{id}", s.requireAdmin(s.handleAdminDeleteUser))

	s.mux.HandleFunc("GET /api/admin/devices", s.requireAdmin(s.handleAdminListDevices))
	s.mux.HandleFunc("POST /api/admin/devices/{id}/approve", s.requireAdmin(s.handleAdminDeviceAction("approve")))
	s.mux.HandleFunc("POST /api/admin/devices/{id}/deny", s.requireAdmin(s.handleAdminDeviceAction("deny")))
	s.mux.HandleFunc("POST /api/admin/devices/{id}/pause", s.requireAdmin(s.handleAdminDeviceAction("pause")))
	s.mux.HandleFunc("POST /api/admin/devices/{id}/resume", s.requireAdmin(s.handleAdminDeviceAction("resume")))
	s.mux.HandleFunc("POST /api/admin/devices/{id}/revoke", s.requireAdmin(s.handleAdminDeviceAction("revoke")))
	s.mux.HandleFunc("POST /api/admin/devices/{id}/local-dns", s.requireAdmin(s.handleAdminSetDeviceLocalDNS))
	s.mux.HandleFunc("POST /api/admin/devices/{id}/rotate", s.requireAdmin(s.handleAdminRotateDevice))
	s.mux.HandleFunc("DELETE /api/admin/devices/{id}", s.requireAdmin(s.handleAdminDeleteDevice))

	s.mux.HandleFunc("GET /api/admin/filters", s.requireAdmin(s.handleAdminListFilters))
	s.mux.HandleFunc("POST /api/admin/filters", s.requireAdmin(s.handleAdminCreateFilter))
	s.mux.HandleFunc("DELETE /api/admin/filters/{id}", s.requireAdmin(s.handleAdminDeleteFilter))

	s.mux.HandleFunc("GET /api/admin/audit", s.requireAdmin(s.handleAdminAudit))
	s.mux.HandleFunc("GET /api/admin/probes", s.requireAdmin(s.handleAdminProbes))
	s.mux.HandleFunc("GET /api/admin/ip/{ip}/whois", s.requireAdmin(s.handleAdminIPWhois))
	s.mux.HandleFunc("DELETE /api/admin/bans/{ip}", s.requireAdmin(s.handleAdminUnbanIP))
	s.mux.HandleFunc("GET /api/admin/settings", s.requireAdmin(s.handleAdminGetSettings))
	s.mux.HandleFunc("PUT /api/admin/settings", s.requireAdmin(s.handleAdminUpdateSettings))
	s.mux.HandleFunc("POST /api/admin/settings/test-pihole", s.requireAdmin(s.handleAdminTestPihole))
	s.mux.HandleFunc("POST /api/admin/settings/reload-tls", s.requireAdmin(s.handleAdminReloadTLS))
	s.mux.HandleFunc("GET /api/admin/backup/status", s.requireAdmin(s.handleAdminBackupStatus))
	s.mux.HandleFunc("POST /api/admin/backup/export", s.requireAdmin(s.handleAdminBackupExport))
	s.mux.HandleFunc("POST /api/admin/backup/inspect", s.requireAdmin(s.handleAdminBackupInspect))
	s.mux.HandleFunc("POST /api/admin/backup/restore", s.requireAdmin(s.handleAdminBackupRestore))
	s.mux.HandleFunc("POST /api/admin/system/test-discord", s.requireAdmin(s.handleAdminTestDiscord))
	s.mux.HandleFunc("POST /api/admin/system/reconnect-discord", s.requireAdmin(s.handleAdminReconnectDiscord))
	s.mux.HandleFunc("POST /api/admin/system/sync-pihole", s.requireAdmin(s.handleAdminSyncPihole))
	s.mux.HandleFunc("GET /api/admin/update-status", s.requireAdmin(s.handleAdminUpdateStatus))
	s.mux.HandleFunc("POST /api/admin/update-check", s.requireAdmin(s.handleAdminUpdateCheck))

	// Fallback: 404 for unknown /api/* paths, SPA fallback for everything else
	s.mux.HandleFunc("/", s.handleSPA)
}

// HandleDiscordDecision executes an authorized 1-click approval/denial from Discord.
func (s *Server) HandleDiscordDecision(ctx context.Context, act notify.DecisionAction) (string, error) {
	actor := fmt.Sprintf("discord:%s", act.DiscordUser)
	if act.Kind == "user" {
		u, err := s.store.GetUserByID(ctx, act.TargetID)
		if err != nil {
			return "", fmt.Errorf("user not found")
		}
		if act.Decision == "approve" {
			if err := s.store.UpdateUserStatus(ctx, u.ID, store.UserStatusApproved, actor); err != nil {
				return "", err
			}
			_ = s.store.AppendAuditLog(ctx, store.AuditLog{
				ActorID:    actor,
				ActorEmail: act.DiscordName,
				Action:     "user.approved_discord",
				TargetType: "user",
				TargetID:   u.ID,
				Details:    u.Email,
			})
			return fmt.Sprintf("User **%s** (`%s`) has been approved.", u.DisplayName, u.Email), nil
		}
		if err := s.store.UpdateUserStatus(ctx, u.ID, store.UserStatusDenied, actor); err != nil {
			return "", err
		}
		_ = s.store.DeleteUserSessions(ctx, u.ID)
		_ = s.store.AppendAuditLog(ctx, store.AuditLog{
			ActorID:    actor,
			ActorEmail: act.DiscordName,
			Action:     "user.denied_discord",
			TargetType: "user",
			TargetID:   u.ID,
			Details:    u.Email,
		})
		return fmt.Sprintf("User **%s** (`%s`) has been denied.", u.DisplayName, u.Email), nil
	}

	if act.Kind == "device" {
		d, err := s.store.GetDeviceByID(ctx, act.TargetID)
		if err != nil {
			return "", fmt.Errorf("device not found")
		}
		if act.Decision == "approve" {
			if err := s.store.UpdateDeviceStatus(ctx, d.ID, store.DeviceStatusActive, actor); err != nil {
				return "", err
			}
			d.Status = store.DeviceStatusActive
			s.activateDeviceSideEffects(ctx, d)
			_ = s.store.AppendAuditLog(ctx, store.AuditLog{
				ActorID:    actor,
				ActorEmail: act.DiscordName,
				Action:     "device.approved_discord",
				TargetType: "device",
				TargetID:   d.ID,
				Details:    fmt.Sprintf("%s (%s)", d.Name, d.VirtualIP),
			})
			return fmt.Sprintf("Device **%s** (`%s`) approved and activated.", d.Name, d.VirtualIP), nil
		}
		if err := s.store.UpdateDeviceStatus(ctx, d.ID, store.DeviceStatusDenied, actor); err != nil {
			return "", err
		}
		s.deactivateDeviceSideEffects(ctx, d)
		_ = s.store.AppendAuditLog(ctx, store.AuditLog{
			ActorID:    actor,
			ActorEmail: act.DiscordName,
			Action:     "device.denied_discord",
			TargetType: "device",
			TargetID:   d.ID,
			Details:    d.Name,
		})
		return fmt.Sprintf("Device **%s** has been denied.", d.Name), nil
	}

	if act.Kind == "ip" && act.Decision == "unban" {
		targetIP := strings.TrimSpace(act.TargetID)
		if _, err := netip.ParseAddr(targetIP); err != nil {
			return "", fmt.Errorf("invalid IP address")
		}
		if s.relay == nil {
			return "", fmt.Errorf("DNS relay unavailable")
		}
		if !s.relay.UnbanIP(targetIP) {
			return fmt.Sprintf("IP `%s` is no longer banned (already expired or unbanned).", targetIP), nil
		}
		_ = s.store.AppendAuditLog(ctx, store.AuditLog{
			ActorID:    actor,
			ActorEmail: act.DiscordName,
			Action:     "stealth.ip_unbanned_discord",
			TargetType: "ip",
			TargetID:   targetIP,
		})
		return fmt.Sprintf("IP `%s` has been unbanned and can reconnect immediately.", targetIP), nil
	}
	return "", fmt.Errorf("unsupported decision kind %q", act.Kind)
}

func (s *Server) activateDeviceSideEffects(ctx context.Context, d *store.Device) {
	if s.relay != nil {
		s.relay.SyncDevice(d)
	}
	if s.pihole != nil {
		if err := s.pihole.SyncDevice(ctx, d); err != nil {
			slog.Warn("Pi-hole SyncDevice failed", "deviceId", d.ID, "err", err)
		}
	}
}

func (s *Server) deactivateDeviceSideEffects(ctx context.Context, d *store.Device) {
	if s.relay != nil {
		s.relay.RemoveDevice(d.Token)
	}
	if s.pihole != nil {
		if err := s.pihole.RemoveDevice(ctx, d); err != nil {
			slog.Warn("Pi-hole RemoveDevice failed", "deviceId", d.ID, "err", err)
		}
	}
}

// ---- Middleware ----

func isStateChanging(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func (s *Server) requireSessionAllowPending(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, user := s.auth.LoadSession(r)
		if sess == nil || user == nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if isStateChanging(r.Method) && !auth.ValidateCSRF(sess, r) {
			writeError(w, http.StatusForbidden, "invalid or missing CSRF token")
			return
		}
		next(w, auth.WithSession(r, sess, user))
	}
}

func (s *Server) requireApprovedSessionAllowMFAPending(next http.HandlerFunc) http.HandlerFunc {
	return s.requireSessionAllowPending(func(w http.ResponseWriter, r *http.Request) {
		user := auth.UserFromContext(r.Context())
		if user.Status != store.UserStatusApproved {
			writeError(w, http.StatusForbidden, "account is not approved")
			return
		}
		next(w, r)
	})
}

func (s *Server) requireVerifiedUser(next http.HandlerFunc) http.HandlerFunc {
	return s.requireSessionAllowPending(func(w http.ResponseWriter, r *http.Request) {
		sess := auth.SessionFromContext(r.Context())
		user := auth.UserFromContext(r.Context())
		if !sess.MFAVerified || sess.MFAPending {
			writeError(w, http.StatusForbidden, "MFA verification required")
			return
		}
		if user.Status != store.UserStatusApproved {
			writeError(w, http.StatusForbidden, "account is not approved")
			return
		}
		next(w, r)
	})
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireVerifiedUser(func(w http.ResponseWriter, r *http.Request) {
		user := auth.UserFromContext(r.Context())
		if user.Role != store.RoleAdmin {
			writeError(w, http.StatusForbidden, "admin access required")
			return
		}
		next(w, r)
	})
}

// ---- Handlers ----

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"version": version.Display(),
	})
}

func (s *Server) handleDoH(w http.ResponseWriter, r *http.Request) {
	if s.relay == nil {
		http.NotFound(w, r)
		return
	}
	s.relay.ServeDoH(w, r)
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	adminCount, err := s.store.CountAdmins(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	sess, user := s.auth.LoadSession(r)
	snap := s.cfg.RuntimeSnapshot()
	resp := map[string]any{
		"needsBootstrap":   adminCount == 0,
		"needsSetupWizard": false,
		"googleEnabled":    s.auth.GoogleEnabled(),
		"passkeyEnabled": s.auth.PasskeyEnabled(),
		"authenticated":  false,
		"mfaPending":     false,
		"mfaEnrolled":    false,
		"user":           nil,
		"csrfToken":      "",
		"dnsBaseDomain":  "",
		"portalUrl":      snap.PortalURL,
		"version":        version.Display(),
	}
	if sess != nil && user != nil {
		if user.Status != store.UserStatusApproved {
			resp["authenticated"] = false
			resp["mfaPending"] = false
		} else {
			authenticated := sess.MFAVerified && !sess.MFAPending
			resp["authenticated"] = authenticated
			resp["mfaPending"] = sess.MFAPending
			if authenticated {
				resp["dnsBaseDomain"] = snap.DNSBaseDomain
				if user.Role == store.RoleAdmin {
					portalUnconfigured := snap.PortalURL == "" ||
						strings.HasPrefix(snap.PortalURL, "http://localhost") ||
						strings.HasPrefix(snap.PortalURL, "http://127.0.0.1")
					domainUnconfigured := snap.DNSBaseDomain == "" || snap.DNSBaseDomain == "dns.example.com"
					resp["needsSetupWizard"] = !snap.SetupWizardCompleted && (portalUnconfigured || domainUnconfigured)
				}
			}
		}
		resp["mfaEnrolled"] = auth.UserHasMFA(user)
		resp["csrfToken"] = sess.CSRFToken
		resp["user"] = map[string]any{
			"id":           user.ID,
			"email":        user.Email,
			"displayName":  user.DisplayName,
			"role":         user.Role,
			"status":       user.Status,
			"totpEnabled":  user.TOTPEnabled,
			"passkeyCount": user.PasskeyCount,
			"googleLinked": user.GoogleLinked,
			"googleEmail":  user.GoogleEmail,
			"hasPassword":  user.HasPassword,
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email       string `json:"email"`
		DisplayName string `json:"displayName"`
		Password    string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	u, sess, err := s.auth.Bootstrap(r.Context(), w, r, body.Email, body.DisplayName, body.Password)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, auth.ErrAlreadyBootstrapped) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"user":      u,
		"csrfToken": sess.CSRFToken,
		"mfaPending": true,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	u, sess, err := s.auth.LocalLogin(r.Context(), w, r, body.Email, body.Password)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			writeError(w, http.StatusTooManyRequests, err.Error())
		case errors.Is(err, auth.ErrAccountNotApproved):
			writeError(w, http.StatusForbidden, err.Error())
		default:
			writeError(w, http.StatusUnauthorized, auth.ErrInvalidCredentials.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":        u,
		"csrfToken":   sess.CSRFToken,
		"mfaPending":  true,
		"mfaEnrolled": auth.UserHasMFA(u),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.auth.DestroySession(r.Context(), w, r)
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	secret, otpauthURL, err := s.auth.SetupTOTP(r.Context(), user)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to initialize TOTP")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"secret":     secret,
		"otpauthUrl": otpauthURL,
	})
}

func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	sess := auth.SessionFromContext(r.Context())
	user := auth.UserFromContext(r.Context())
	codes, err := s.auth.ConfirmTOTP(r.Context(), user, body.Code)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Rotate session to fully verified after enrolling TOTP during mfa_pending.
	csrf := sess.CSRFToken
	if sess.MFAPending {
		if newSess, rotErr := s.auth.RotateSessionVerified(r.Context(), w, r, sess, user); rotErr == nil {
			csrf = newSess.CSRFToken
		}
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    user.ID,
		ActorEmail: user.Email,
		Action:     "auth.totp_enabled",
		TargetType: "user",
		TargetID:   user.ID,
		IPAddress:  s.auth.ClientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"recoveryCodes": codes,
		"csrfToken":     csrf,
		"verified":      true,
	})
}

func (s *Server) handleTOTPVerify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	sess := auth.SessionFromContext(r.Context())
	user := auth.UserFromContext(r.Context())
	ip := s.auth.ClientIP(r)
	if err := s.auth.VerifyTOTP(r.Context(), user, ip, body.Code); err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, auth.ErrRateLimited) {
			status = http.StatusTooManyRequests
		}
		writeError(w, status, err.Error())
		return
	}
	newSess, err := s.auth.RotateSessionVerified(r.Context(), w, r, sess, user)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to rotate session")
		return
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    user.ID,
		ActorEmail: user.Email,
		Action:     "auth.mfa_totp_verified",
		TargetType: "user",
		TargetID:   user.ID,
		IPAddress:  ip,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"verified":  true,
		"csrfToken": newSess.CSRFToken,
	})
}

func (s *Server) handleTOTPDelete(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	if user.PasskeyCount == 0 {
		writeError(w, http.StatusBadRequest, "add a passkey before disabling TOTP so MFA remains enabled")
		return
	}
	if err := s.store.DisableUserTOTP(r.Context(), user.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to disable TOTP")
		return
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    user.ID,
		ActorEmail: user.Email,
		Action:     "auth.totp_disabled",
		TargetType: "user",
		TargetID:   user.ID,
		IPAddress:  s.auth.ClientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "disabled"})
}

func (s *Server) handleRecoveryVerify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	sess := auth.SessionFromContext(r.Context())
	user := auth.UserFromContext(r.Context())
	ip := s.auth.ClientIP(r)
	if err := s.auth.VerifyRecoveryCode(r.Context(), user, ip, body.Code); err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, auth.ErrRateLimited) {
			status = http.StatusTooManyRequests
		}
		writeError(w, status, err.Error())
		return
	}
	newSess, err := s.auth.RotateSessionVerified(r.Context(), w, r, sess, user)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to rotate session")
		return
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    user.ID,
		ActorEmail: user.Email,
		Action:     "auth.mfa_recovery_used",
		TargetType: "user",
		TargetID:   user.ID,
		IPAddress:  ip,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"verified":  true,
		"csrfToken": newSess.CSRFToken,
	})
}

func (s *Server) handleRecoveryRegenerate(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	codes, err := s.auth.RegenerateRecoveryCodes(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to regenerate recovery codes")
		return
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    user.ID,
		ActorEmail: user.Email,
		Action:     "auth.recovery_regenerated",
		TargetType: "user",
		TargetID:   user.ID,
		IPAddress:  s.auth.ClientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"recoveryCodes": codes})
}

// ---- WebAuthn / Passkeys ----

func (s *Server) handleWARegisterBegin(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	opts, challengeID, err := s.auth.BeginWebAuthnRegister(r.Context(), user)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.auth.SetChallengeCookie(w, auth.WARegCookieName, challengeID)
	writeJSON(w, http.StatusOK, opts)
}

func (s *Server) handleWARegisterFinish(w http.ResponseWriter, r *http.Request) {
	sess := auth.SessionFromContext(r.Context())
	user := auth.UserFromContext(r.Context())
	challengeID := s.auth.TakeChallengeCookie(w, r, auth.WARegCookieName)
	if challengeID == "" {
		writeError(w, http.StatusBadRequest, "missing WebAuthn challenge cookie")
		return
	}
	name := r.URL.Query().Get("name")
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	meta, recoveryCodes, err := s.auth.FinishWebAuthnRegister(r.Context(), user, challengeID, name, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	csrf := sess.CSRFToken
	if sess.MFAPending {
		if newSess, rotErr := s.auth.RotateSessionVerified(r.Context(), w, r, sess, user); rotErr == nil {
			csrf = newSess.CSRFToken
		}
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    user.ID,
		ActorEmail: user.Email,
		Action:     "auth.passkey_registered",
		TargetType: "webauthn",
		TargetID:   meta.ID,
		IPAddress:  s.auth.ClientIP(r),
		Details:    meta.Name,
	})
	resp := map[string]any{
		"credential": meta,
		"verified":   true,
		"csrfToken":  csrf,
	}
	if len(recoveryCodes) > 0 {
		resp["recoveryCodes"] = recoveryCodes
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleWALoginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.auth.AllowWebAuthnRequest(s.auth.ClientIP(r)) {
		writeError(w, http.StatusTooManyRequests, "too many passkey requests; please try again later")
		return
	}
	_, user := s.auth.LoadSession(r)
	if user != nil && user.Status != store.UserStatusApproved {
		writeError(w, http.StatusForbidden, "account is not approved")
		return
	}
	opts, challengeID, err := s.auth.BeginWebAuthnLogin(r.Context(), user)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.auth.SetChallengeCookie(w, auth.WALoginCookieName, challengeID)
	writeJSON(w, http.StatusOK, opts)
}

func (s *Server) handleGoogleLinkStart(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	s.auth.StartGoogleLink(w, r, admin.ID)
}

func (s *Server) handleGoogleLinkDelete(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	if err := s.store.UnlinkUserGoogle(r.Context(), admin.ID); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		Action:     "user.google_unlinked",
		TargetType: "user",
		TargetID:   admin.ID,
		IPAddress:  s.auth.ClientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "unlinked"})
}

func (s *Server) handleWALoginFinish(w http.ResponseWriter, r *http.Request) {
	sess, sessionUser := s.auth.LoadSession(r)
	if sess != nil && !auth.ValidateCSRF(sess, r) {
		writeError(w, http.StatusForbidden, "invalid or missing CSRF token")
		return
	}
	if sessionUser != nil && sessionUser.Status != store.UserStatusApproved {
		writeError(w, http.StatusForbidden, "account is not approved")
		return
	}
	if !s.auth.AllowWebAuthnRequest(s.auth.ClientIP(r)) {
		writeError(w, http.StatusTooManyRequests, "too many passkey requests; please try again later")
		return
	}
	challengeID := s.auth.TakeChallengeCookie(w, r, auth.WALoginCookieName)
	if challengeID == "" {
		writeError(w, http.StatusBadRequest, "missing WebAuthn challenge cookie")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	user, err := s.auth.FinishWebAuthnLogin(r.Context(), sessionUser, challengeID, r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	newSess, err := s.auth.RotateSessionVerified(r.Context(), w, r, sess, user)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    user.ID,
		ActorEmail: user.Email,
		Action:     "auth.passkey_login_ok",
		TargetType: "user",
		TargetID:   user.ID,
		IPAddress:  s.auth.ClientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"verified":  true,
		"csrfToken": newSess.CSRFToken,
		"user":      user,
	})
}

func (s *Server) handleListWACredentials(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	recs, err := s.store.ListWebAuthnCredentials(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list passkeys")
		return
	}
	out := make([]store.WebAuthnCredential, 0, len(recs))
	for _, rec := range recs {
		out = append(out, rec.Meta)
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": out})
}

func (s *Server) handleDeleteWACredential(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	id := r.PathValue("id")
	if !user.TOTPEnabled && user.PasskeyCount <= 1 {
		writeError(w, http.StatusBadRequest, "enable TOTP or add another passkey before deleting your last MFA factor")
		return
	}
	if err := s.store.DeleteWebAuthnCredential(r.Context(), user.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "passkey not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete passkey")
		return
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    user.ID,
		ActorEmail: user.Email,
		Action:     "auth.passkey_deleted",
		TargetType: "webauthn",
		TargetID:   id,
		IPAddress:  s.auth.ClientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ---- User Devices ----

func (s *Server) overlayLiveDeviceStats(devices []store.Device) {
	if s.relay == nil || len(devices) == 0 {
		return
	}
	live := s.relay.LiveDeviceStats()
	if len(live) == 0 {
		return
	}
	for i := range devices {
		st, ok := live[devices[i].Token]
		if !ok {
			continue
		}
		devices[i].QueryCount += st.PendingDelta
		if !st.LastSeen.IsZero() && (devices[i].LastSeenAt == nil || st.LastSeen.After(*devices[i].LastSeenAt)) {
			ts := st.LastSeen
			devices[i].LastSeenAt = &ts
		}
	}
}

func redactUnapprovedDevice(d *store.Device) {
	if d.Status != store.DeviceStatusActive && d.Status != store.DeviceStatusPaused {
		d.Token = ""
	}
}

func (s *Server) handleMyDevices(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	devices, err := s.store.ListDevicesByUser(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load devices")
		return
	}
	if devices == nil {
		devices = []store.Device{}
	}
	s.overlayLiveDeviceStats(devices)
	for i := range devices {
		redactUnapprovedDevice(&devices[i])
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

func (s *Server) handleCreateMyDevice(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	var body struct {
		Name     string `json:"name"`
		Platform string `json:"platform"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" || len(name) > 80 {
		writeError(w, http.StatusBadRequest, "device name must be between 1 and 80 characters")
		return
	}
	platform := strings.ToLower(strings.TrimSpace(body.Platform))
	switch platform {
	case "android", "ios", "macos", "windows", "other":
	default:
		platform = "other"
	}

	if user.Role != store.RoleAdmin {
		existing, err := s.store.ListDevicesByUser(r.Context(), user.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to check device quota")
			return
		}
		if len(existing) >= 15 {
			writeError(w, http.StatusTooManyRequests, "maximum limit of 15 devices reached")
			return
		}
		pendingCount := 0
		for i := range existing {
			if existing[i].Status == store.DeviceStatusPending {
				pendingCount++
			}
		}
		if pendingCount >= 5 {
			writeError(w, http.StatusTooManyRequests, "maximum limit of 5 pending device requests reached")
			return
		}
	}

	dev := &store.Device{
		UserID:   user.ID,
		Name:     name,
		Platform: platform,
		Status:   store.DeviceStatusPending,
	}
	if err := s.store.CreateDevice(r.Context(), dev, user.DisplayName); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create device: "+err.Error())
		return
	}
	dev.OwnerEmail = user.Email
	dev.OwnerName = user.DisplayName

	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    user.ID,
		ActorEmail: user.Email,
		Action:     "device.requested",
		TargetType: "device",
		TargetID:   dev.ID,
		IPAddress:  s.auth.ClientIP(r),
		Details:    fmt.Sprintf("%s (%s)", dev.Name, dev.VirtualIP),
	})

	if s.notifier != nil {
		go func(dCopy store.Device, uCopy store.User) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := s.notifier.NotifyDeviceRequest(ctx, &dCopy, &uCopy); err != nil {
				slog.Warn("Discord device request notification failed", "err", err)
			}
		}(*dev, *user)
	}

	redactUnapprovedDevice(dev)
	writeJSON(w, http.StatusCreated, map[string]any{"device": dev})
}

func (s *Server) handleDeleteMyDevice(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	id := r.PathValue("id")
	d, err := s.store.GetDeviceByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	if d.UserID != user.ID && user.Role != store.RoleAdmin {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	if err := s.store.DeleteDevice(r.Context(), d.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete device")
		return
	}
	s.deactivateDeviceSideEffects(r.Context(), d)
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    user.ID,
		ActorEmail: user.Email,
		Action:     "device.deleted",
		TargetType: "device",
		TargetID:   d.ID,
		IPAddress:  s.auth.ClientIP(r),
		Details:    d.Name,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) maybeSignMobileConfig(xmlData []byte, snap config.RuntimeConfig) ([]byte, bool) {
	switch strings.ToLower(strings.TrimSpace(snap.MobileConfigSignMode)) {
	case "off":
		return xmlData, false
	case "custom":
		if strings.TrimSpace(snap.MobileConfigSignCertPEM) == "" || strings.TrimSpace(snap.MobileConfigSignKeyPEM) == "" {
			return xmlData, false
		}
		cert, _, err := mobileconfig.ParseSigningKeyPair(snap.MobileConfigSignCertPEM, snap.MobileConfigSignKeyPEM)
		if err != nil {
			slog.Warn("mobileconfig custom signing certificate invalid; serving unsigned profile", "err", err)
			return xmlData, false
		}
		signed, err := mobileconfig.Sign(xmlData, cert)
		if err != nil {
			slog.Warn("mobileconfig custom signing failed; serving unsigned profile", "err", err)
			return xmlData, false
		}
		return signed, true
	default: // "auto"
		if s.certs == nil {
			return xmlData, false
		}
		cert, trusted := s.certs.CurrentCertificate()
		if !trusted || cert == nil {
			return xmlData, false
		}
		signed, err := mobileconfig.Sign(xmlData, cert)
		if err != nil {
			slog.Warn("mobileconfig auto signing failed; serving unsigned profile", "err", err)
			return xmlData, false
		}
		return signed, true
	}
}

func (s *Server) serveMobileConfig(w http.ResponseWriter, r *http.Request, d *store.Device, proto string) {
	snap := s.cfg.RuntimeSnapshot()
	xmlData, filename, err := mobileconfig.Generate(mobileconfig.Options{
		DeviceName:    d.Name,
		Token:         d.Token,
		DNSBaseDomain: snap.DNSBaseDomain,
		PortalURL:     snap.PortalURL,
		Protocol:      proto,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	payload, signed := s.maybeSignMobileConfig(xmlData, snap)
	filename = sanitizeHeaderFilename(filename)
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.Header().Set("X-MobileConfig-Signed", strconv.FormatBool(signed))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(payload)
}

func (s *Server) handleMobileConfig(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	id := r.PathValue("id")
	d, err := s.store.GetDeviceByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	if d.UserID != user.ID && user.Role != store.RoleAdmin {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	if d.Status != store.DeviceStatusActive {
		writeError(w, http.StatusForbidden, "device must be approved and active before downloading a configuration profile")
		return
	}
	proto := r.URL.Query().Get("protocol")
	if proto == "" {
		proto = "dot"
	}
	s.serveMobileConfig(w, r, d, proto)
}

func (s *Server) handleCreateMobileConfigTicket(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	id := r.PathValue("id")
	d, err := s.store.GetDeviceByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	if d.UserID != user.ID && user.Role != store.RoleAdmin {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	if d.Status != store.DeviceStatusActive {
		writeError(w, http.StatusForbidden, "device must be approved and active before downloading a configuration profile")
		return
	}
	proto := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("protocol")))
	if proto == "" {
		proto = "dot"
	}
	if proto != "dot" && proto != "doh" {
		writeError(w, http.StatusBadRequest, "unsupported protocol: must be dot or doh")
		return
	}
	ticket, err := s.mobileConfigTickets.Issue(d.ID, user.ID, proto)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create download link")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"url":              "/api/mobileconfig/" + ticket,
		"expiresInSeconds": int(mobileConfigTicketTTL.Seconds()),
	})
}

func (s *Server) handleMobileConfigTicket(w http.ResponseWriter, r *http.Request) {
	consumeUse := r.Method != http.MethodHead
	ticket, ok := s.mobileConfigTickets.Consume(r.PathValue("ticket"), consumeUse)
	if !ok {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		writeError(w, http.StatusNotFound, "profile download link has expired or is invalid; please return to SecureDNS and tap Download again")
		return
	}
	d, err := s.store.GetDeviceByID(r.Context(), ticket.DeviceID)
	if err != nil || d.Status != store.DeviceStatusActive {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		writeError(w, http.StatusNotFound, "profile download link is no longer valid")
		return
	}
	s.serveMobileConfig(w, r, d, ticket.Protocol)
}

// ---- Admin Handlers ----

func (s *Server) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	pendingUsers, _ := s.store.CountPendingUsers(r.Context())
	pendingDevices, _ := s.store.CountPendingDevices(r.Context())

	var metrics RelayMetrics
	if s.relay != nil {
		metrics = s.relay.Metrics()
	}
	var piholeHealth PiholeHealth
	if s.pihole != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		piholeHealth = s.pihole.HealthCheck(ctx)
		cancel()
		dbMap, _ := s.loadDBSettingsMap(r.Context())
		piholeExplicit := s.cfg.FieldSource(config.KeyPiholeAPIURL, dbMap) != "default" ||
			s.cfg.FieldSource(config.KeyPiholeAPIPassword, dbMap) != "default"
		if piholeHealth.Connected || piholeExplicit {
			piholeHealth.Configured = true
		} else {
			piholeHealth.Configured = false
			piholeHealth.LastError = ""
			piholeHealth.Message = ""
		}
	}
	var certStatus CertStatus
	if s.certs != nil {
		certStatus = s.certs.Status()
	}
	var discordStatus DiscordStatus
	if s.notifier != nil {
		discordStatus = s.notifier.Status()
	}

	snap := s.cfg.RuntimeSnapshot()

	blockedProbes := metrics.BlockedProbes
	if s.store != nil {
		if dbCount, err := s.store.CountBlockedProbes(r.Context(), snap.ProbeRetentionDays); err == nil && dbCount > blockedProbes {
			blockedProbes = dbCount
		}
	}

	trustedLanStrs := make([]string, 0, len(snap.TrustedLANCIDRs))
	for _, p := range snap.TrustedLANCIDRs {
		trustedLanStrs = append(trustedLanStrs, p.String())
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"stats": map[string]any{
			"totalQueries":        metrics.TotalQueries,
			"activeDevices":       metrics.ActiveDevices,
			"pendingUsers":        pendingUsers,
			"pendingDevices":      pendingDevices,
			"blockedProbes":       blockedProbes,
			"blockedLocalQueries": metrics.BlockedLocalQueries,
			"bannedIPs":           metrics.BannedIPs,
		},
		"piholeHealth":  piholeHealth,
		"certStatus":    certStatus,
		"discordStatus": discordStatus,
		"runtime": map[string]any{
			"portalUrl":            snap.PortalURL,
			"dnsBaseDomain":        snap.DNSBaseDomain,
			"piholeDnsAddr":        snap.PiholeDNSAddr,
			"piholeApiUrl":         snap.PiholeAPIURL,
			"deviceSubnetPrefix":   snap.DeviceSubnetPrefix.String(),
			"upstreamFallbackDns":  snap.UpstreamFallbackDNS,
			"tlsMode":              snap.TLSMode,
			"acmeDnsProvider":      snap.ACMEDNSProvider,
			"localBlockedSuffixes": snap.LocalBlockedSuffix,
			"trustedLanCidrs":      trustedLanStrs,
			"probeRetentionDays":   snap.ProbeRetentionDays,
			"dotListen":            s.cfg.DoTListen,
			"httpListen":           s.cfg.HTTPListen,
		},
	})
}

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list users")
		return
	}
	if users == nil {
		users = []store.User{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleAdminUserAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := auth.UserFromContext(r.Context())
		id := r.PathValue("id")
		u, err := s.store.GetUserByID(r.Context(), id)
		if err != nil {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		if u.ID == admin.ID && action != "approve" {
			writeError(w, http.StatusBadRequest, "cannot suspend or deny your own account")
			return
		}
		var newStatus store.UserStatus
		switch action {
		case "approve":
			newStatus = store.UserStatusApproved
		case "deny":
			newStatus = store.UserStatusDenied
		case "suspend":
			newStatus = store.UserStatusSuspended
		default:
			writeError(w, http.StatusBadRequest, "invalid action")
			return
		}
		if err := s.store.UpdateUserStatus(r.Context(), u.ID, newStatus, admin.Email); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to update user")
			return
		}
		if newStatus != store.UserStatusApproved {
			_ = s.store.DeleteUserSessions(r.Context(), u.ID)
			// Remove suspended/denied user's devices from relay immediately.
			if devs, err := s.store.ListDevicesByUser(r.Context(), u.ID); err == nil {
				for i := range devs {
					if s.relay != nil {
						s.relay.RemoveDevice(devs[i].Token)
					}
				}
			}
		} else {
			if devs, err := s.store.ListDevicesByUser(r.Context(), u.ID); err == nil {
				for i := range devs {
					if devs[i].Status == store.DeviceStatusActive && s.relay != nil {
						s.relay.SyncDevice(&devs[i])
					}
				}
			}
		}
		if s.notifier != nil && u.DiscordMsgID != "" && (action == "approve" || action == "deny") {
			go func(uCopy store.User, actor string, approved bool) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = s.notifier.UpdateDecisionMessage(ctx, uCopy.DiscordChanID, uCopy.DiscordMsgID,
					"User Access Request",
					fmt.Sprintf("User **%s** (`%s`)", uCopy.DisplayName, uCopy.Email),
					approved, actor)
			}(*u, admin.Email, action == "approve")
		}
		_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
			ActorID:    admin.ID,
			ActorEmail: admin.Email,
			Action:     "user." + action,
			TargetType: "user",
			TargetID:   u.ID,
			IPAddress:  s.auth.ClientIP(r),
			Details:    u.Email,
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": string(newStatus)})
	}
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	id := r.PathValue("id")
	if id == admin.ID {
		writeError(w, http.StatusBadRequest, "cannot delete your own admin account")
		return
	}
	u, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	devs, _ := s.store.ListDevicesByUser(r.Context(), id)
	if err := s.store.DeleteUser(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete user")
		return
	}
	for i := range devs {
		s.deactivateDeviceSideEffects(r.Context(), &devs[i])
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		Action:     "user.deleted",
		TargetType: "user",
		TargetID:   u.ID,
		IPAddress:  s.auth.ClientIP(r),
		Details:    u.Email,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleAdminMergeUsers(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	var body struct {
		TargetUserID string `json:"targetUserId"`
		SourceUserID string `json:"sourceUserId"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	merged, err := s.store.MergeUsers(r.Context(), strings.TrimSpace(body.TargetUserID), strings.TrimSpace(body.SourceUserID))
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	// Sync merged user's devices to relay and Pi-hole so active tokens reflect merged owner/status.
	if devs, err := s.store.ListDevicesByUser(r.Context(), merged.ID); err == nil {
		for i := range devs {
			if devs[i].Status == store.DeviceStatusActive && merged.Status == store.UserStatusApproved {
				s.activateDeviceSideEffects(r.Context(), &devs[i])
			} else if s.relay != nil {
				s.relay.RemoveDevice(devs[i].Token)
			}
		}
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		Action:     "user.merged",
		TargetType: "user",
		TargetID:   merged.ID,
		IPAddress:  s.auth.ClientIP(r),
		Details:    fmt.Sprintf("merged %s into %s", body.SourceUserID, merged.ID),
	})
	writeJSON(w, http.StatusOK, map[string]any{"user": merged})
}

func (s *Server) handleAdminSetUserRole(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	id := r.PathValue("id")
	var body struct {
		Role string `json:"role"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	role := store.UserRole(strings.ToLower(strings.TrimSpace(body.Role)))
	if role != store.RoleAdmin && role != store.RoleUser {
		writeError(w, http.StatusBadRequest, "role must be admin or user")
		return
	}
	if err := s.store.UpdateUserRole(r.Context(), id, role); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		Action:     "user.role_updated",
		TargetType: "user",
		TargetID:   id,
		IPAddress:  s.auth.ClientIP(r),
		Details:    string(role),
	})
	writeJSON(w, http.StatusOK, map[string]string{"role": string(role)})
}

func (s *Server) handleAdminListDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := s.store.ListDevices(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list devices")
		return
	}
	if devices == nil {
		devices = []store.Device{}
	}
	s.overlayLiveDeviceStats(devices)
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

func (s *Server) handleAdminDeviceAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := auth.UserFromContext(r.Context())
		id := r.PathValue("id")
		d, err := s.store.GetDeviceByID(r.Context(), id)
		if err != nil {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		var newStatus store.DeviceStatus
		switch action {
		case "approve", "resume":
			newStatus = store.DeviceStatusActive
		case "deny":
			newStatus = store.DeviceStatusDenied
		case "pause":
			newStatus = store.DeviceStatusPaused
		case "revoke":
			newStatus = store.DeviceStatusRevoked
		default:
			writeError(w, http.StatusBadRequest, "invalid action")
			return
		}
		if err := s.store.UpdateDeviceStatus(r.Context(), d.ID, newStatus, admin.Email); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to update device")
			return
		}
		d.Status = newStatus
		if newStatus == store.DeviceStatusActive {
			s.activateDeviceSideEffects(r.Context(), d)
		} else {
			s.deactivateDeviceSideEffects(r.Context(), d)
		}
		if s.notifier != nil && d.DiscordMsgID != "" && (action == "approve" || action == "deny") {
			go func(dCopy store.Device, actor string, approved bool) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = s.notifier.UpdateDecisionMessage(ctx, dCopy.DiscordChanID, dCopy.DiscordMsgID,
					"Device Registration Request",
					fmt.Sprintf("Device **%s** (`%s`)", dCopy.Name, dCopy.VirtualIP),
					approved, actor)
			}(*d, admin.Email, action == "approve")
		}
		_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
			ActorID:    admin.ID,
			ActorEmail: admin.Email,
			Action:     "device." + action,
			TargetType: "device",
			TargetID:   d.ID,
			IPAddress:  s.auth.ClientIP(r),
			Details:    fmt.Sprintf("%s (%s)", d.Name, d.VirtualIP),
		})
		writeJSON(w, http.StatusOK, map[string]any{"status": string(newStatus), "device": d})
	}
}

func (s *Server) handleAdminSetDeviceLocalDNS(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	id := r.PathValue("id")
	var body struct {
		Mode          *string `json:"mode,omitempty"`
		AllowLocalDNS *bool   `json:"allowLocalDns,omitempty"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var mode store.DeviceLocalDNSMode
	if body.Mode != nil {
		parsed, ok := store.ParseDeviceLocalDNSMode(strings.ToLower(strings.TrimSpace(*body.Mode)))
		if !ok {
			writeError(w, http.StatusBadRequest, "mode must be off, lan, or always")
			return
		}
		mode = parsed
	} else if body.AllowLocalDNS != nil {
		if *body.AllowLocalDNS {
			mode = store.LocalDNSAlways
		} else {
			mode = store.LocalDNSOff
		}
	} else {
		writeError(w, http.StatusBadRequest, "mode (off, lan, or always) is required")
		return
	}
	d, err := s.store.GetDeviceByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	if err := s.store.UpdateDeviceLocalDNSMode(r.Context(), d.ID, mode); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update device")
		return
	}
	d.LocalDNSMode = mode
	d.AllowLocalDNS = mode != store.LocalDNSOff
	if s.relay != nil && d.Status == store.DeviceStatusActive {
		s.relay.SyncDevice(d)
	}
	action := "device.local_dns_disabled"
	if mode != store.LocalDNSOff {
		action = "device.local_dns_enabled"
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		Action:     action,
		TargetType: "device",
		TargetID:   d.ID,
		IPAddress:  s.auth.ClientIP(r),
		Details:    fmt.Sprintf("%s (%s) mode=%s", d.Name, d.VirtualIP, d.LocalDNSMode),
	})
	writeJSON(w, http.StatusOK, map[string]any{"device": d})
}

func (s *Server) handleAdminRotateDevice(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	id := r.PathValue("id")
	d, err := s.store.GetDeviceByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	newToken, err := crypto.GenerateDeviceToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}
	newHostname := store.BuildPiholeHostname(d.OwnerName, d.Name, newToken)
	oldToken, err := s.store.RotateDeviceToken(r.Context(), d.ID, newToken, newHostname)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to rotate token")
		return
	}
	if s.relay != nil {
		s.relay.RemoveDevice(oldToken)
	}
	if s.pihole != nil {
		_ = s.pihole.RemoveDevice(r.Context(), d)
	}
	d.Token = newToken
	d.PiholeHostname = newHostname
	if d.Status == store.DeviceStatusActive {
		s.activateDeviceSideEffects(r.Context(), d)
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		Action:     "device.rotated",
		TargetType: "device",
		TargetID:   d.ID,
		IPAddress:  s.auth.ClientIP(r),
		Details:    d.Name,
	})
	writeJSON(w, http.StatusOK, map[string]any{"device": d})
}

func (s *Server) handleAdminDeleteDevice(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	id := r.PathValue("id")
	d, err := s.store.GetDeviceByID(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	if err := s.store.DeleteDevice(r.Context(), d.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete device")
		return
	}
	s.deactivateDeviceSideEffects(r.Context(), d)
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		Action:     "device.deleted",
		TargetType: "device",
		TargetID:   d.ID,
		IPAddress:  s.auth.ClientIP(r),
		Details:    d.Name,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleAdminListFilters(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListFilterRules(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list filter rules")
		return
	}
	if rules == nil {
		rules = []store.FilterRule{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"filters": rules})
}

func (s *Server) handleAdminCreateFilter(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	var body struct {
		RuleType string `json:"ruleType"`
		Value    string `json:"value"`
		Comment  string `json:"comment"`
		Enabled  *bool  `json:"enabled"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	rt := store.FilterRuleType(strings.TrimSpace(body.RuleType))
	val := strings.ToLower(strings.TrimSpace(body.Value))
	if val == "" {
		writeError(w, http.StatusBadRequest, "value is required")
		return
	}
	switch rt {
	case store.RuleBlockSuffix:
		if !strings.HasPrefix(val, ".") {
			val = "." + val
		}
	case store.RuleBlockCIDR:
		p, err := netip.ParsePrefix(val)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid CIDR prefix")
			return
		}
		val = p.Masked().String()
	case store.RuleSplitHorizonDomain:
		val = strings.Trim(val, ".")
	default:
		writeError(w, http.StatusBadRequest, "ruleType must be block_suffix, block_cidr, or split_horizon_domain")
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	rule := &store.FilterRule{
		RuleType: rt,
		Value:    val,
		Comment:  strings.TrimSpace(body.Comment),
		Enabled:  enabled,
	}
	if err := s.store.CreateFilterRule(r.Context(), rule); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "filter rule already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create filter rule")
		return
	}
	s.reloadRelayFilters(r.Context())
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		Action:     "filter.created",
		TargetType: "filter",
		TargetID:   rule.ID,
		IPAddress:  s.auth.ClientIP(r),
		Details:    fmt.Sprintf("%s: %s", rule.RuleType, rule.Value),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"filter": rule})
}

func (s *Server) handleAdminDeleteFilter(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	id := r.PathValue("id")
	if err := s.store.DeleteFilterRule(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "filter rule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete filter rule")
		return
	}
	s.reloadRelayFilters(r.Context())
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		Action:     "filter.deleted",
		TargetType: "filter",
		TargetID:   id,
		IPAddress:  s.auth.ClientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) reloadRelayFilters(ctx context.Context) {
	if s.relay == nil {
		return
	}
	rules, err := s.store.ListFilterRules(ctx)
	if err != nil {
		return
	}
	s.relay.ReloadFilterRules(rules)
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if limit <= 0 {
		limit = 50
	} else if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	logs, total, err := s.store.ListAuditLogs(r.Context(), limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load audit logs")
		return
	}
	if logs == nil {
		logs = []store.AuditLog{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"logs":   logs,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

func (s *Server) handleAdminProbes(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}

	hideLanRaw := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("hide_lan")))
	hideLan := hideLanRaw == "true" || hideLanRaw == "1"

	retentionDays := config.DefaultProbeRetentionDays
	var trustedLAN []netip.Prefix
	if s.cfg != nil {
		snap := s.cfg.RuntimeSnapshot()
		if snap.ProbeRetentionDays > 0 {
			retentionDays = snap.ProbeRetentionDays
		}
		trustedLAN = snap.TrustedLANCIDRs
	}

	var keepIP func(string) bool
	if hideLan {
		keepIP = func(rawIP string) bool {
			addr, err := ipinfo.ParseIP(rawIP)
			if err != nil {
				return true // unparseable IPs are not marked IsLocal by ResolveOrigins
			}
			return !ipinfo.IsInternal(addr, trustedLAN)
		}
	}

	if s.relay != nil {
		if err := s.relay.FlushProbes(r.Context()); err != nil {
			slog.Warn("flushing pending blocked probes before admin read failed", "err", err)
		}
	}

	var probes []BlockedProbeEvent
	var total int
	hiddenLanCount := 0
	storeHasRows := false
	var bans []BannedIPEntry

	if s.store != nil {
		if recs, cnt, skipped, err := s.store.ListBlockedProbesFiltered(r.Context(), limit, offset, retentionDays, keepIP); err == nil {
			storeHasRows = (cnt + skipped) > 0
			total = cnt
			hiddenLanCount = skipped
			probes = make([]BlockedProbeEvent, len(recs))
			for i, rec := range recs {
				probes[i] = BlockedProbeEvent{
					Timestamp: rec.Timestamp,
					IP:        rec.IP,
					Protocol:  rec.Protocol,
					SNI:       rec.SNI,
					Reason:    rec.Reason,
				}
			}
		} else {
			slog.Warn("reading persisted blocked probes failed; falling back to in-memory buffer", "err", err)
		}
	}

	if s.relay != nil {
		if !storeHasRows {
			memProbes := s.relay.RecentProbes(0)
			if len(memProbes) > 0 {
				matched := 0
				skipped := 0
				filtered := make([]BlockedProbeEvent, 0, min(limit, len(memProbes)))
				for _, ev := range memProbes {
					if keepIP != nil && !keepIP(ev.IP) {
						skipped++
						continue
					}
					if matched >= offset && len(filtered) < limit {
						filtered = append(filtered, ev)
					}
					matched++
				}
				probes = filtered
				total = matched
				hiddenLanCount = skipped
			}
		}
		bans = s.relay.BannedIPs()
	}
	if probes == nil {
		probes = []BlockedProbeEvent{}
	}
	if bans == nil {
		bans = []BannedIPEntry{}
	}

	if s.ipInfo != nil && (len(probes) > 0 || len(bans) > 0) {
		ips := make([]string, 0, len(probes)+len(bans))
		for i := range probes {
			if probes[i].IP != "" {
				ips = append(ips, probes[i].IP)
			}
		}
		for i := range bans {
			if bans[i].IP != "" {
				ips = append(ips, bans[i].IP)
			}
		}
		origins := s.ipInfo.ResolveOrigins(r.Context(), ips, trustedLAN)
		for i := range probes {
			if o, ok := origins[probes[i].IP]; ok {
				probes[i].IsLocal = o.IsLocal
				probes[i].CountryCode = o.CountryCode
				probes[i].CountryName = o.CountryName
			}
		}
		for i := range bans {
			if o, ok := origins[bans[i].IP]; ok {
				bans[i].IsLocal = o.IsLocal
				bans[i].CountryCode = o.CountryCode
				bans[i].CountryName = o.CountryName
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"probes":         probes,
		"total":          total,
		"hiddenLanCount": hiddenLanCount,
		"hideLan":        hideLan,
		"limit":          limit,
		"offset":         offset,
		"retentionDays":  retentionDays,
		"bannedIPs":      bans,
	})
}

func (s *Server) handleAdminIPWhois(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.PathValue("ip"))
	if ip == "" {
		writeError(w, http.StatusBadRequest, "ip is required")
		return
	}
	if s.ipInfo == nil {
		writeError(w, http.StatusServiceUnavailable, "WHOIS lookup service unavailable")
		return
	}
	var trustedLAN []netip.Prefix
	if s.cfg != nil {
		trustedLAN = s.cfg.RuntimeSnapshot().TrustedLANCIDRs
	}
	res, err := s.ipInfo.LookupWHOIS(r.Context(), ip, trustedLAN)
	if err != nil {
		switch {
		case errors.Is(err, ipinfo.ErrInvalidIP), errors.Is(err, ipinfo.ErrInternalIP):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusBadGateway, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAdminUnbanIP(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	ip := strings.TrimSpace(r.PathValue("ip"))
	if ip == "" {
		writeError(w, http.StatusBadRequest, "ip is required")
		return
	}
	if s.relay == nil || !s.relay.UnbanIP(ip) {
		writeJSON(w, http.StatusNotFound, map[string]any{"unbanned": false, "error": "IP is not currently banned"})
		return
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		Action:     "stealth.ip_unbanned",
		TargetType: "ip",
		TargetID:   ip,
		IPAddress:  s.auth.ClientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"unbanned": true, "ip": ip})
}

func (s *Server) handleAdminTestDiscord(w http.ResponseWriter, r *http.Request) {
	if s.notifier == nil {
		writeError(w, http.StatusBadRequest, "Discord notifier is not configured")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := s.notifier.SendTest(ctx); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

func (s *Server) handleAdminReconnectDiscord(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	if s.notifier == nil {
		writeError(w, http.StatusBadRequest, "Discord notifier is not configured")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	err := s.notifier.Reconnect(ctx)
	details := "ok"
	errMsg := ""
	if err != nil {
		details = "failed: " + err.Error()
		errMsg = err.Error()
	}
	_ = s.store.AppendAuditLog(r.Context(), store.AuditLog{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		Action:     "discord.reconnected",
		TargetType: "discord",
		TargetID:   "bot",
		IPAddress:  s.auth.ClientIP(r),
		Details:    details,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            err == nil,
		"error":         errMsg,
		"discordStatus": s.notifier.Status(),
	})
}

func (s *Server) handleAdminSyncPihole(w http.ResponseWriter, r *http.Request) {
	if s.pihole == nil {
		writeError(w, http.StatusBadRequest, "Pi-hole sync is not configured")
		return
	}
	active, err := s.store.ListActiveDevices(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list active devices")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.pihole.SyncAll(ctx, active); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "synced", "count": len(active)})
}

// ---- Embedded SPA Fallback ----

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeError(w, http.StatusNotFound, "API endpoint not found")
		return
	}
	if s.webFS == nil {
		http.NotFound(w, r)
		return
	}
	cleanPath := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if cleanPath != "" {
		if info, err := fs.Stat(s.webFS, cleanPath); err == nil && !info.IsDir() {
			http.FileServer(http.FS(s.webFS)).ServeHTTP(w, r)
			return
		}
	}
	// SPA fallback to index.html
	indexBytes, err := fs.ReadFile(s.webFS, "index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(indexBytes)
}

func sanitizeHeaderFilename(name string) string {
	if name == "" {
		return "securedns.mobileconfig"
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-'
		if !ok {
			return "securedns.mobileconfig"
		}
	}
	return name
}

// ---- JSON Helpers ----

func readJSON(r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20) // 1 MiB limit
	dec := json.NewDecoder(r.Body)
	return dec.Decode(dst)
}

func (s *Server) handleAdminUpdateStatus(w http.ResponseWriter, _ *http.Request) {
	if s.updateChecker == nil {
		writeJSON(w, http.StatusOK, updatecheck.Status{
			Enabled:        false,
			CurrentVersion: version.Version,
		})
		return
	}
	writeJSON(w, http.StatusOK, s.updateChecker.Status())
}

func (s *Server) handleAdminUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if s.updateChecker == nil {
		writeJSON(w, http.StatusOK, updatecheck.Status{
			Enabled:        false,
			CurrentVersion: version.Version,
		})
		return
	}
	writeJSON(w, http.StatusOK, s.updateChecker.CheckNow(r.Context(), true))
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

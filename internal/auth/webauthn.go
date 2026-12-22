package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"securedns/internal/store"
)

const (
	webauthnChallengeTTL  = 5 * time.Minute
	maxWebAuthnChallenges = 4096
)

type webauthnUser struct {
	user  *store.User
	creds []webauthn.Credential
}

func (u *webauthnUser) WebAuthnID() []byte {
	return []byte(u.user.ID)
}

func (u *webauthnUser) WebAuthnName() string {
	return u.user.Email
}

func (u *webauthnUser) WebAuthnDisplayName() string {
	if u.user.DisplayName != "" {
		return u.user.DisplayName
	}
	return u.user.Email
}

func (u *webauthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.creds
}

type pendingChallenge struct {
	session   *webauthn.SessionData
	userID    string
	expiresAt time.Time
}

type challengeStore struct {
	mu      sync.Mutex
	entries map[string]pendingChallenge
}

func newChallengeStore() *challengeStore {
	return &challengeStore{entries: make(map[string]pendingChallenge)}
}

func (cs *challengeStore) put(id string, sd *webauthn.SessionData, userID string) {
	now := time.Now()
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for k, v := range cs.entries {
		if now.After(v.expiresAt) {
			delete(cs.entries, k)
		}
	}
	// If still at capacity after pruning expired entries, evict the oldest expiresAt entry.
	for len(cs.entries) >= maxWebAuthnChallenges {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, v := range cs.entries {
			if first || v.expiresAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.expiresAt
				first = false
			}
		}
		if oldestKey == "" {
			break
		}
		delete(cs.entries, oldestKey)
	}
	cs.entries[id] = pendingChallenge{
		session:   sd,
		userID:    userID,
		expiresAt: now.Add(webauthnChallengeTTL),
	}
}

func (cs *challengeStore) take(id string) (pendingChallenge, bool) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	c, ok := cs.entries[id]
	if !ok {
		return pendingChallenge{}, false
	}
	delete(cs.entries, id)
	if time.Now().After(c.expiresAt) {
		return pendingChallenge{}, false
	}
	return c, true
}

func initWebAuthn(portalURL string) (*webauthn.WebAuthn, error) {
	u, err := url.Parse(portalURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid PORTAL_URL for WebAuthn: %q", portalURL)
	}
	rpID := u.Hostname()
	origin := fmt.Sprintf("%s://%s", u.Scheme, u.Host)
	return webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: "SecureDNS",
		RPOrigins:     []string{origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		},
	})
}

func (s *Service) loadWebAuthnUser(ctx context.Context, user *store.User) (*webauthnUser, error) {
	recs, err := s.store.ListWebAuthnCredentials(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	creds := make([]webauthn.Credential, 0, len(recs))
	for _, r := range recs {
		var c webauthn.Credential
		if err := json.Unmarshal(r.RawJSON, &c); err != nil {
			return nil, fmt.Errorf("parsing webauthn credential %s: %w", r.Meta.ID, err)
		}
		creds = append(creds, c)
	}
	return &webauthnUser{user: user, creds: creds}, nil
}

// BeginWebAuthnRegister starts a passkey registration ceremony for an authenticated (or MFA-pending) user.
func (s *Service) BeginWebAuthnRegister(ctx context.Context, user *store.User) (*protocol.CredentialCreation, string, error) {
	wa := s.getWebAuthn()
	if wa == nil {
		return nil, "", errors.New("passkeys are not configured")
	}
	wu, err := s.loadWebAuthnUser(ctx, user)
	if err != nil {
		return nil, "", err
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(wu.creds))
	for _, c := range wu.creds {
		exclude = append(exclude, c.Descriptor())
	}
	opts, sd, err := wa.BeginRegistration(wu,
		webauthn.WithExclusions(exclude),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred),
	)
	if err != nil {
		return nil, "", err
	}
	challengeID := base64.RawURLEncoding.EncodeToString(sd.UserID) + ":" + randID()
	s.waRegChallenges.put(challengeID, sd, user.ID)
	return opts, challengeID, nil
}

// FinishWebAuthnRegister completes passkey registration, persists the encrypted credential,
// and ensures recovery codes exist.
func (s *Service) FinishWebAuthnRegister(ctx context.Context, user *store.User, challengeID, credName string, r *http.Request) (*store.WebAuthnCredential, []string, error) {
	wa := s.getWebAuthn()
	if wa == nil {
		return nil, nil, errors.New("passkeys are not configured")
	}
	pc, ok := s.waRegChallenges.take(challengeID)
	if !ok || pc.userID != user.ID {
		return nil, nil, ErrInvalidChallenge
	}
	wu, err := s.loadWebAuthnUser(ctx, user)
	if err != nil {
		return nil, nil, err
	}
	cred, err := wa.FinishRegistration(wu, *pc.session, r)
	if err != nil {
		return nil, nil, err
	}
	rawJSON, err := json.Marshal(cred)
	if err != nil {
		return nil, nil, err
	}
	name := strings.TrimSpace(credName)
	if name == "" {
		name = "Passkey"
	}
	meta := &store.WebAuthnCredential{
		UserID:       user.ID,
		Name:         name,
		CredentialID: base64.RawURLEncoding.EncodeToString(cred.ID),
	}
	if err := s.store.SaveWebAuthnCredential(ctx, meta, rawJSON); err != nil {
		return nil, nil, err
	}

	var recoveryCodes []string
	unused, _ := s.store.CountUnusedRecoveryCodes(ctx, user.ID)
	if unused == 0 {
		recoveryCodes, err = s.RegenerateRecoveryCodes(ctx, user.ID)
		if err != nil {
			return meta, nil, err
		}
	}
	return meta, recoveryCodes, nil
}

// BeginWebAuthnLogin starts either an MFA step-up assertion (when user != nil)
// or a direct discoverable passkey login (when user == nil).
func (s *Service) BeginWebAuthnLogin(ctx context.Context, user *store.User) (*protocol.CredentialAssertion, string, error) {
	wa := s.getWebAuthn()
	if wa == nil {
		return nil, "", errors.New("passkeys are not configured")
	}
	var opts *protocol.CredentialAssertion
	var sd *webauthn.SessionData
	var err error
	userID := ""
	if user != nil {
		wu, loadErr := s.loadWebAuthnUser(ctx, user)
		if loadErr != nil {
			return nil, "", loadErr
		}
		if len(wu.creds) == 0 {
			return nil, "", errors.New("no passkeys registered for this account")
		}
		opts, sd, err = wa.BeginLogin(wu)
		userID = user.ID
	} else {
		opts, sd, err = wa.BeginDiscoverableLogin()
	}
	if err != nil {
		return nil, "", err
	}
	challengeID := randID()
	s.waLoginChallenges.put(challengeID, sd, userID)
	return opts, challengeID, nil
}

// FinishWebAuthnLogin validates a WebAuthn assertion for MFA step-up or direct passkey sign-in.
func (s *Service) FinishWebAuthnLogin(ctx context.Context, sessionUser *store.User, challengeID string, r *http.Request) (*store.User, error) {
	wa := s.getWebAuthn()
	if wa == nil {
		return nil, errors.New("passkeys are not configured")
	}
	pc, ok := s.waLoginChallenges.take(challengeID)
	if !ok {
		return nil, ErrInvalidChallenge
	}

	if pc.userID != "" {
		// MFA step-up tied to a known user.
		if sessionUser == nil || sessionUser.ID != pc.userID {
			return nil, ErrInvalidChallenge
		}
		wu, err := s.loadWebAuthnUser(ctx, sessionUser)
		if err != nil {
			return nil, err
		}
		cred, err := wa.FinishLogin(wu, *pc.session, r)
		if err != nil {
			return nil, err
		}
		if raw, err := json.Marshal(cred); err == nil {
			_ = s.store.UpdateWebAuthnCredentialJSON(ctx, base64.RawURLEncoding.EncodeToString(cred.ID), raw)
		}
		return sessionUser, nil
	}

	// Discoverable passkey login.
	var resolved *store.User
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		u, err := s.store.GetUserByID(ctx, string(userHandle))
		if err != nil {
			return nil, err
		}
		if u.Status != store.UserStatusApproved {
			return nil, ErrAccountNotApproved
		}
		resolved = u
		return s.loadWebAuthnUser(ctx, u)
	}
	_, cred, err := wa.FinishPasskeyLogin(handler, *pc.session, r)
	if err != nil {
		return nil, err
	}
	if raw, err := json.Marshal(cred); err == nil {
		_ = s.store.UpdateWebAuthnCredentialJSON(ctx, base64.RawURLEncoding.EncodeToString(cred.ID), raw)
	}
	return resolved, nil
}

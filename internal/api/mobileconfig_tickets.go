package api

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

const (
	mobileConfigTicketTTL        = 2 * time.Minute
	mobileConfigTicketMaxUses    = 3
	mobileConfigTicketMaxEntries = 1024
)

type mobileConfigTicket struct {
	DeviceID  string
	UserID    string
	Protocol  string
	ExpiresAt time.Time
	UsesLeft  int
}

// mobileConfigTicketStore issues short-lived, bounded, cryptographically random
// download tickets so iOS browser/profile handoffs can fetch a .mobileconfig
// without relying on the session cookie being present in the receiving context.
type mobileConfigTicketStore struct {
	mu      sync.Mutex
	entries map[string]mobileConfigTicket
}

func newMobileConfigTicketStore() *mobileConfigTicketStore {
	return &mobileConfigTicketStore{
		entries: make(map[string]mobileConfigTicket),
	}
}

func (s *mobileConfigTicketStore) Issue(deviceID, userID, protocol string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	for k, v := range s.entries {
		if now.After(v.ExpiresAt) || v.UsesLeft <= 0 {
			delete(s.entries, k)
		}
	}
	if len(s.entries) >= mobileConfigTicketMaxEntries {
		var oldestKey string
		var oldestExp time.Time
		for k, v := range s.entries {
			if oldestKey == "" || v.ExpiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = v.ExpiresAt
			}
		}
		if oldestKey != "" {
			delete(s.entries, oldestKey)
		}
	}

	s.entries[token] = mobileConfigTicket{
		DeviceID:  deviceID,
		UserID:    userID,
		Protocol:  protocol,
		ExpiresAt: now.Add(mobileConfigTicketTTL),
		UsesLeft:  mobileConfigTicketMaxUses,
	}
	return token, nil
}

func (s *mobileConfigTicketStore) Consume(ticket string, consumeUse bool) (mobileConfigTicket, bool) {
	if ticket == "" {
		return mobileConfigTicket{}, false
	}
	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.entries[ticket]
	if !ok {
		return mobileConfigTicket{}, false
	}
	if now.After(entry.ExpiresAt) || entry.UsesLeft <= 0 {
		delete(s.entries, ticket)
		return mobileConfigTicket{}, false
	}
	if consumeUse {
		entry.UsesLeft--
		if entry.UsesLeft <= 0 {
			delete(s.entries, ticket)
		} else {
			s.entries[ticket] = entry
		}
	}
	return entry, true
}

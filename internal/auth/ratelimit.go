package auth

import (
	"sync"
	"time"
)

type attemptWindow struct {
	failures    []time.Time
	lockedUntil time.Time
}

// RateLimiter tracks failed login/MFA attempts per key (IP or account) with sliding window lockout.
type RateLimiter struct {
	mu          sync.Mutex
	maxAttempts int
	window      time.Duration
	lockout     time.Duration
	entries     map[string]*attemptWindow
}

// NewRateLimiter creates a RateLimiter allowing maxAttempts within window before locking for lockout.
func NewRateLimiter(maxAttempts int, window, lockout time.Duration) *RateLimiter {
	return &RateLimiter{
		maxAttempts: maxAttempts,
		window:      window,
		lockout:     lockout,
		entries:     make(map[string]*attemptWindow),
	}
}

// Allow reports whether key is currently permitted to attempt authentication.
func (rl *RateLimiter) Allow(key string) bool {
	if rl == nil || key == "" {
		return true
	}
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	e, ok := rl.entries[key]
	if !ok {
		return true
	}
	if now.Before(e.lockedUntil) {
		return false
	}
	rl.pruneLocked(e, now)
	if len(e.failures) == 0 && !now.Before(e.lockedUntil) {
		delete(rl.entries, key)
	}
	return true
}

// RecordFailure records a failed attempt for key and triggers lockout if threshold is reached.
func (rl *RateLimiter) RecordFailure(key string) {
	if rl == nil || key == "" {
		return
	}
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	e, ok := rl.entries[key]
	if !ok {
		e = &attemptWindow{}
		rl.entries[key] = e
	}
	rl.pruneLocked(e, now)
	e.failures = append(e.failures, now)
	if len(e.failures) >= rl.maxAttempts {
		e.lockedUntil = now.Add(rl.lockout)
		e.failures = nil
	}
}

// Reset clears failure state for key after a successful authentication.
func (rl *RateLimiter) Reset(key string) {
	if rl == nil || key == "" {
		return
	}
	rl.mu.Lock()
	delete(rl.entries, key)
	rl.mu.Unlock()
}

// AllowHit atomically checks whether key is allowed and counts the current request
// toward the sliding window limit (useful for per-IP endpoint throttling).
func (rl *RateLimiter) AllowHit(key string) bool {
	if rl == nil || key == "" {
		return true
	}
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	e, ok := rl.entries[key]
	if !ok {
		e = &attemptWindow{}
		rl.entries[key] = e
	}
	if now.Before(e.lockedUntil) {
		return false
	}
	rl.pruneLocked(e, now)
	if len(e.failures) >= rl.maxAttempts {
		e.lockedUntil = now.Add(rl.lockout)
		e.failures = nil
		return false
	}
	e.failures = append(e.failures, now)
	return true
}

func (rl *RateLimiter) pruneLocked(e *attemptWindow, now time.Time) {
	cutoff := now.Add(-rl.window)
	dst := e.failures[:0]
	for _, t := range e.failures {
		if t.After(cutoff) {
			dst = append(dst, t)
		}
	}
	e.failures = dst
}

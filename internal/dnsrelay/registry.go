package dnsrelay

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"securedns/internal/api"
	"securedns/internal/store"
)

// ActiveDevice holds the hot-path metadata for an approved, active DNS device.
type ActiveDevice struct {
	ID             string
	Token          string
	VirtualIP      netip.Addr
	PiholeHostname string
	Name           string
	AllowLocalDNS  bool
	LocalDNSMode   store.DeviceLocalDNSMode
}

type pendingDelta struct {
	count    int64
	lastSeen time.Time
}

// FlushFunc persists batched device query counts and last-seen timestamps.
type FlushFunc func(ctx context.Context, deltas []store.DeviceQueryDelta) error

// Registry maintains the concurrent token -> ActiveDevice lookup table and non-blocking metrics.
type Registry struct {
	mu      sync.RWMutex
	devices map[string]ActiveDevice

	deltaMu sync.Mutex
	pending map[string]*pendingDelta

	totalQueries        atomic.Int64
	blockedProbes       atomic.Int64
	blockedLocalQueries atomic.Int64

	flushFn FlushFunc
}

// NewRegistry creates a new Registry. flushFn may be nil in unit tests.
func NewRegistry(flushFn FlushFunc) *Registry {
	return &Registry{
		devices: make(map[string]ActiveDevice),
		pending: make(map[string]*pendingDelta),
		flushFn: flushFn,
	}
}

// SyncDevice adds/updates an active device, or removes it if its status is not active.
func (r *Registry) SyncDevice(dev *store.Device) {
	if dev == nil {
		return
	}
	token := strings.ToLower(strings.TrimSpace(dev.Token))
	if token == "" {
		return
	}
	if dev.Status != store.DeviceStatusActive {
		r.RemoveDevice(token)
		return
	}
	vip, err := netip.ParseAddr(strings.TrimSpace(dev.VirtualIP))
	if err != nil || !vip.Is4() {
		slog.Warn("skipping device with invalid virtual IP in dnsrelay registry",
			"device_id", dev.ID, "virtual_ip", dev.VirtualIP)
		return
	}

	mode := dev.EffectiveLocalDNSMode()
	ad := ActiveDevice{
		ID:             dev.ID,
		Token:          token,
		VirtualIP:      vip,
		PiholeHostname: dev.PiholeHostname,
		Name:           dev.Name,
		AllowLocalDNS:  mode != store.LocalDNSOff,
		LocalDNSMode:   mode,
	}

	r.mu.Lock()
	r.devices[token] = ad
	r.mu.Unlock()
}

// RemoveDevice immediately removes a device token from the active lookup table.
func (r *Registry) RemoveDevice(token string) {
	token = strings.ToLower(strings.TrimSpace(token))
	if token == "" {
		return
	}
	r.mu.Lock()
	delete(r.devices, token)
	r.mu.Unlock()
}

// ReplaceDevices atomically replaces the active device table and clears pending query deltas.
func (r *Registry) ReplaceDevices(devices []store.Device) {
	next := make(map[string]ActiveDevice, len(devices))
	for i := range devices {
		dev := &devices[i]
		if dev.Status != store.DeviceStatusActive {
			continue
		}
		token := strings.ToLower(strings.TrimSpace(dev.Token))
		if token == "" {
			continue
		}
		vip, err := netip.ParseAddr(strings.TrimSpace(dev.VirtualIP))
		if err != nil || !vip.Is4() {
			slog.Warn("skipping device with invalid virtual IP in dnsrelay ReplaceDevices",
				"device_id", dev.ID, "virtual_ip", dev.VirtualIP)
			continue
		}
		mode := dev.EffectiveLocalDNSMode()
		next[token] = ActiveDevice{
			ID:             dev.ID,
			Token:          token,
			VirtualIP:      vip,
			PiholeHostname: dev.PiholeHostname,
			Name:           dev.Name,
			AllowLocalDNS:  mode != store.LocalDNSOff,
			LocalDNSMode:   mode,
		}
	}
	r.mu.Lock()
	r.devices = next
	r.mu.Unlock()
	r.deltaMu.Lock()
	r.pending = make(map[string]*pendingDelta)
	r.deltaMu.Unlock()
}

// Lookup returns the active device for token if present.
func (r *Registry) Lookup(token string) (ActiveDevice, bool) {
	token = strings.ToLower(strings.TrimSpace(token))
	if token == "" {
		return ActiveDevice{}, false
	}
	r.mu.RLock()
	ad, ok := r.devices[token]
	r.mu.RUnlock()
	return ad, ok
}

// ActiveCount returns the number of currently active devices.
func (r *Registry) ActiveCount() int {
	r.mu.RLock()
	n := len(r.devices)
	r.mu.RUnlock()
	return n
}

// RecordQuery records a DNS query for token without blocking on database I/O.
func (r *Registry) RecordQuery(token string) {
	r.totalQueries.Add(1)
	token = strings.ToLower(strings.TrimSpace(token))
	if token == "" {
		return
	}
	now := time.Now().UTC()
	r.deltaMu.Lock()
	if d, ok := r.pending[token]; ok {
		d.count++
		d.lastSeen = now
	} else {
		r.pending[token] = &pendingDelta{
			count:    1,
			lastSeen: now,
		}
	}
	r.deltaMu.Unlock()
}

// RecordBlockedProbe increments the stealth probe drop counter.
func (r *Registry) RecordBlockedProbe() {
	r.blockedProbes.Add(1)
}

// RecordBlockedLocalQuery increments the local-DNS leak block counter.
func (r *Registry) RecordBlockedLocalQuery() {
	r.blockedLocalQueries.Add(1)
}

// PendingSnapshot returns a copy of currently unflushed per-token query stats.
func (r *Registry) PendingSnapshot() map[string]api.DeviceLiveStat {
	r.deltaMu.Lock()
	defer r.deltaMu.Unlock()
	out := make(map[string]api.DeviceLiveStat, len(r.pending))
	for tok, d := range r.pending {
		out[tok] = api.DeviceLiveStat{
			PendingDelta: d.count,
			LastSeen:     d.lastSeen,
		}
	}
	return out
}

// StartFlusher periodically flushes batched query deltas to persistent storage until ctx is cancelled.
func (r *Registry) StartFlusher(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := r.Flush(flushCtx); err != nil {
				slog.Warn("final DNS query stats flush failed", "err", err)
			}
			cancel()
			return
		case <-ticker.C:
			if err := r.Flush(ctx); err != nil {
				slog.Warn("periodic DNS query stats flush failed", "err", err)
			}
		}
	}
}

// Flush drains all pending query deltas and passes them to flushFn.
// If flushFn returns an error, deltas are merged back to avoid losing counts.
func (r *Registry) Flush(ctx context.Context) error {
	if r.flushFn == nil {
		return nil
	}

	r.deltaMu.Lock()
	if len(r.pending) == 0 {
		r.deltaMu.Unlock()
		return nil
	}
	snapshot := r.pending
	r.pending = make(map[string]*pendingDelta)
	r.deltaMu.Unlock()

	deltas := make([]store.DeviceQueryDelta, 0, len(snapshot))
	for tok, d := range snapshot {
		deltas = append(deltas, store.DeviceQueryDelta{
			Token:      tok,
			CountDelta: d.count,
			LastSeen:   d.lastSeen,
		})
	}

	if err := r.flushFn(ctx, deltas); err != nil {
		r.deltaMu.Lock()
		for tok, d := range snapshot {
			if cur, ok := r.pending[tok]; ok {
				cur.count += d.count
				if d.lastSeen.After(cur.lastSeen) {
					cur.lastSeen = d.lastSeen
				}
			} else {
				r.pending[tok] = d
			}
		}
		r.deltaMu.Unlock()
		return err
	}
	return nil
}

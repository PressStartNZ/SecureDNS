package dnsrelay

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"securedns/internal/api"
	"securedns/internal/config"
	"securedns/internal/store"
)

// ProbeFlushFunc persists batched blocked probe events to durable storage.
type ProbeFlushFunc func(ctx context.Context, probes []store.BlockedProbeRecord) error

// BanEvent describes a newly triggered IP auto-ban emitted asynchronously for alerting.
type BanEvent struct {
	IP        string
	Protocol  string
	SNI       string
	Reason    string
	Strikes   int
	BannedAt  time.Time
	ExpiresAt time.Time
}

// BanNotifyFunc handles a newly triggered IP auto-ban event without blocking DNS traffic.
type BanNotifyFunc func(ev BanEvent)

// CertProvider supplies the TLS certificate for incoming DoT handshakes.
type CertProvider interface {
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
}

// Relay coordinates stealth DoT, RFC 8484 DoH, device registry, local-DNS filter, and probe limiter.
type Relay struct {
	baseDomain atomic.Value // string
	dotListen  string
	certProv   CertProvider
	trustProxy atomic.Bool

	registry  *Registry
	filter    *Filter
	forwarder *Forwarder
	limiter   *ProbeLimiter
	probeLog  *ProbeLog
	conns     *connTracker

	flushInterval      time.Duration
	probeFlushInterval time.Duration
	idleTimeout        time.Duration

	probeFlushMu sync.RWMutex
	probeFlushFn ProbeFlushFunc

	banNotifyMu  sync.RWMutex
	banNotifyFn  BanNotifyFunc
	banNotifySem chan struct{}
}

// NewRelay constructs a DNS Relay implementing api.DNSRelayController.
func NewRelay(
	cfg *config.Config,
	certProv CertProvider,
	flushFn FlushFunc,
	initialRules []store.FilterRule,
) *Relay {
	filter := NewFilter(cfg.LocalBlockedSuffix, cfg.LocalBlockedCIDRs, initialRules)
	r := &Relay{
		dotListen:     cfg.DoTListen,
		certProv:      certProv,
		registry:      NewRegistry(flushFn),
		filter:        filter,
		forwarder:     NewForwarder(cfg.PiholeDNSAddr, cfg.UpstreamFallbackDNS, filter, cfg.TrustedLANCIDRs...),
		limiter:       NewProbeLimiter(10, time.Minute, 15*time.Minute),
		probeLog:      NewProbeLog(defaultProbeLogCapacity),
		conns:              newConnTracker(maxConcurrentDoTConns, maxConnsPerIP),
		flushInterval:      30 * time.Second,
		probeFlushInterval: 10 * time.Second,
		idleTimeout:        60 * time.Second,
		banNotifySem:       make(chan struct{}, 4),
	}
	r.baseDomain.Store(strings.Trim(strings.ToLower(cfg.DNSBaseDomain), "."))
	r.trustProxy.Store(cfg.TrustProxy)
	return r
}

// NewRelayWithDeps allows tests to customize addresses, limits, and intervals.
func NewRelayWithDeps(
	baseDomain string,
	dotListen string,
	certProv CertProvider,
	piholeAddr string,
	fallbackAddr string,
	defaultSuffixes []string,
	defaultCIDRs []netip.Prefix,
	initialRules []store.FilterRule,
	flushFn FlushFunc,
) *Relay {
	filter := NewFilter(defaultSuffixes, defaultCIDRs, initialRules)
	r := &Relay{
		dotListen:     dotListen,
		certProv:      certProv,
		registry:      NewRegistry(flushFn),
		filter:        filter,
		forwarder:     NewForwarder(piholeAddr, fallbackAddr, filter),
		limiter:       NewProbeLimiter(10, time.Minute, 15*time.Minute),
		probeLog:      NewProbeLog(defaultProbeLogCapacity),
		conns:              newConnTracker(maxConcurrentDoTConns, maxConnsPerIP),
		flushInterval:      30 * time.Second,
		probeFlushInterval: 10 * time.Second,
		idleTimeout:        60 * time.Second,
		banNotifySem:       make(chan struct{}, 4),
	}
	r.baseDomain.Store(strings.Trim(strings.ToLower(baseDomain), "."))
	r.trustProxy.Store(false)
	return r
}

func (r *Relay) getBaseDomain() string {
	v, _ := r.baseDomain.Load().(string)
	return v
}

// SetTrustProxy controls whether DoH trusts proxy forwarding headers for client IP resolution.
func (r *Relay) SetTrustProxy(trust bool) {
	r.trustProxy.Store(trust)
}

// Reconfigure atomically updates relay domain, proxy trust, upstream addresses, and local filter defaults.
func (r *Relay) Reconfigure(
	baseDomain string,
	trustProxy bool,
	piholeAddr, fallbackAddr string,
	defaultSuffixes []string,
	defaultCIDRs, trustedLANCIDRs []netip.Prefix,
	rules []store.FilterRule,
) {
	r.baseDomain.Store(strings.Trim(strings.ToLower(strings.TrimSpace(baseDomain)), "."))
	r.trustProxy.Store(trustProxy)
	r.forwarder.Reconfigure(piholeAddr, fallbackAddr, trustedLANCIDRs)
	r.filter.SetDefaultsAndReload(defaultSuffixes, defaultCIDRs, rules)
}

// SyncDevice implements api.DNSRelayController.
func (r *Relay) SyncDevice(dev *store.Device) {
	r.registry.SyncDevice(dev)
}

// RemoveDevice implements api.DNSRelayController.
func (r *Relay) RemoveDevice(token string) {
	r.registry.RemoveDevice(token)
}

// ReplaceDevices implements api.DNSRelayController.
func (r *Relay) ReplaceDevices(devices []store.Device) {
	r.registry.ReplaceDevices(devices)
}

// FlushStats implements api.DNSRelayController.
func (r *Relay) FlushStats(ctx context.Context) error {
	return r.registry.Flush(ctx)
}

// ReloadFilterRules implements api.DNSRelayController.
func (r *Relay) ReloadFilterRules(rules []store.FilterRule) {
	r.filter.Reload(rules)
}

// Metrics implements api.DNSRelayController.
func (r *Relay) Metrics() api.RelayMetrics {
	return api.RelayMetrics{
		TotalQueries:        r.registry.totalQueries.Load(),
		ActiveDevices:       r.registry.ActiveCount(),
		BlockedProbes:       r.registry.blockedProbes.Load(),
		BlockedLocalQueries: r.registry.blockedLocalQueries.Load(),
		BannedIPs:           r.limiter.BannedCount(),
	}
}

// RecentProbes implements api.DNSRelayController.
func (r *Relay) RecentProbes(limit int) []api.BlockedProbeEvent {
	return r.probeLog.Recent(limit)
}

// BannedIPs implements api.DNSRelayController.
func (r *Relay) BannedIPs() []api.BannedIPEntry {
	return r.limiter.ListBans()
}

// UnbanIP implements api.DNSRelayController.
func (r *Relay) UnbanIP(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	return r.limiter.Unban(addr)
}

// LiveDeviceStats implements api.DNSRelayController.
func (r *Relay) LiveDeviceStats() map[string]api.DeviceLiveStat {
	return r.registry.PendingSnapshot()
}

func (r *Relay) recordProbe(ip netip.Addr, protocol, sniOrHost, reason string) {
	r.registry.RecordBlockedProbe()
	ipStr := ""
	if ip.IsValid() {
		ipStr = ip.Unmap().String()
	}
	r.probeLog.Record(api.BlockedProbeEvent{
		Timestamp: time.Now().UTC(),
		IP:        ipStr,
		Protocol:  protocol,
		SNI:       sniOrHost,
		Reason:    reason,
	})
}

// SetBanNotifier registers an asynchronous callback invoked once when an IP transitions into an auto-ban.
func (r *Relay) SetBanNotifier(fn BanNotifyFunc) {
	r.banNotifyMu.Lock()
	r.banNotifyFn = fn
	r.banNotifyMu.Unlock()
}

func (r *Relay) recordInvalidProbe(ip netip.Addr, protocol, sniOrHost, reason string) {
	r.recordProbe(ip, protocol, sniOrHost, reason)
	newlyBanned, entry := r.limiter.RecordProbeWithEvent(ip)
	if !newlyBanned {
		return
	}
	r.banNotifyMu.RLock()
	fn := r.banNotifyFn
	r.banNotifyMu.RUnlock()
	if fn == nil {
		return
	}
	ev := BanEvent{
		IP:        entry.IP,
		Protocol:  protocol,
		SNI:       truncateSNI(sniOrHost, maxProbeSNILen),
		Reason:    reason,
		Strikes:   entry.Strikes,
		BannedAt:  entry.BannedAt,
		ExpiresAt: entry.ExpiresAt,
	}
	select {
	case r.banNotifySem <- struct{}{}:
		go func() {
			defer func() { <-r.banNotifySem }()
			fn(ev)
		}()
	default:
		// Bounded notification concurrency prevents unbounded goroutines during distributed scan floods.
	}
}

// SetProbeFlusher configures durable persistence for batched blocked probe events.
func (r *Relay) SetProbeFlusher(fn ProbeFlushFunc) {
	r.probeFlushMu.Lock()
	r.probeFlushFn = fn
	r.probeFlushMu.Unlock()
}

// FlushProbes persists all currently queued blocked probe events to durable storage.
func (r *Relay) FlushProbes(ctx context.Context) error {
	r.probeFlushMu.RLock()
	fn := r.probeFlushFn
	r.probeFlushMu.RUnlock()
	if fn == nil {
		return nil
	}
	events := r.probeLog.DrainPending()
	if len(events) == 0 {
		return nil
	}
	records := make([]store.BlockedProbeRecord, len(events))
	for i, ev := range events {
		records[i] = store.BlockedProbeRecord{
			Timestamp: ev.Timestamp,
			IP:        ev.IP,
			Protocol:  ev.Protocol,
			SNI:       ev.SNI,
			Reason:    ev.Reason,
		}
	}
	if err := fn(ctx, records); err != nil {
		r.probeLog.RequeuePending(events)
		return err
	}
	return nil
}

// StartFlusher starts the background batched stats and probe persistence flushers.
func (r *Relay) StartFlusher(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		r.registry.StartFlusher(ctx, r.flushInterval)
	}()
	go func() {
		defer wg.Done()
		interval := r.probeFlushInterval
		if interval <= 0 {
			interval = 10 * time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				if err := r.FlushProbes(flushCtx); err != nil {
					slog.Warn("final blocked probes flush failed", "err", err)
				}
				cancel()
				return
			case <-ticker.C:
				if err := r.FlushProbes(ctx); err != nil {
					slog.Warn("periodic blocked probes flush failed", "err", err)
				}
			}
		}
	}()
	wg.Wait()
}

// extractTokenFromSNI extracts a single-label <token> from <token>.<baseDomain> case-insensitively.
func extractTokenFromSNI(sni, baseDomain string) (string, bool) {
	sni = strings.Trim(strings.ToLower(strings.TrimSpace(sni)), ".")
	base := strings.Trim(strings.ToLower(strings.TrimSpace(baseDomain)), ".")
	if sni == "" || base == "" {
		return "", false
	}
	suffix := "." + base
	if !strings.HasSuffix(sni, suffix) {
		return "", false
	}
	label := strings.TrimSuffix(sni, suffix)
	if label == "" || strings.Contains(label, ".") {
		return "", false
	}
	return label, true
}

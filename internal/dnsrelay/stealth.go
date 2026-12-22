package dnsrelay

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"securedns/internal/api"
)

const (
	tlsContentTypeHandshake = 0x16
	tlsHandshakeClientHello = 0x01
	tlsExtServerName        = 0x0000
	tlsNameTypeHostName     = 0x00

	// Max single TLS record payload per RFC 8446 is 16384; allow a small margin for legacy implementations.
	maxTLSRecordLen    = 16384 + 2048
	maxClientHelloSize = 65536
)

var (
	errNotTLSClientHello = errors.New("not a TLS ClientHello")
	errNoSNI             = errors.New("no SNI extension present in ClientHello")
	errRecordTooLarge    = errors.New("TLS ClientHello record too large")
)

// peekClientHelloSNI reads a raw TLS ClientHello from conn without writing a single byte.
// It returns the lowercased SNI hostname, all raw bytes read (for replay via prefixConn), and any error.
func peekClientHelloSNI(conn net.Conn, timeout time.Duration) (string, []byte, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return "", nil, err
	}
	defer func() {
		_ = conn.SetReadDeadline(time.Time{})
	}()

	var raw []byte
	var handshakeBuf []byte
	expectedHandshakeLen := -1

	for {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return "", raw, err
		}
		raw = append(raw, hdr...)

		// Validate TLS record header: content_type=0x16 (Handshake), legacy_version 0x03 0x00..0x04.
		if hdr[0] != tlsContentTypeHandshake || hdr[1] != 0x03 || hdr[2] > 0x04 {
			return "", raw, errNotTLSClientHello
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen == 0 || recLen > maxTLSRecordLen {
			return "", raw, errRecordTooLarge
		}
		if len(raw)+recLen > maxClientHelloSize {
			return "", raw, errRecordTooLarge
		}

		payload := make([]byte, recLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return "", raw, err
		}
		raw = append(raw, payload...)
		handshakeBuf = append(handshakeBuf, payload...)

		if expectedHandshakeLen < 0 && len(handshakeBuf) >= 4 {
			if handshakeBuf[0] != tlsHandshakeClientHello {
				return "", raw, errNotTLSClientHello
			}
			msgLen := int(handshakeBuf[1])<<16 | int(handshakeBuf[2])<<8 | int(handshakeBuf[3])
			if msgLen <= 0 || msgLen+4 > maxClientHelloSize {
				return "", raw, errRecordTooLarge
			}
			expectedHandshakeLen = msgLen + 4
		}

		if expectedHandshakeLen >= 0 && len(handshakeBuf) >= expectedHandshakeLen {
			sni, err := parseClientHelloSNI(handshakeBuf[4:expectedHandshakeLen])
			return sni, raw, err
		}
	}
}

// parseClientHelloSNI parses the body of a TLS ClientHello handshake message (after the 4-byte header).
func parseClientHelloSNI(msg []byte) (string, error) {
	// legacy_version (2) + random (32) + session_id_len (1)
	if len(msg) < 35 {
		return "", errNotTLSClientHello
	}
	pos := 34

	sessionIDLen := int(msg[pos])
	pos++
	if pos+sessionIDLen+2 > len(msg) {
		return "", errNotTLSClientHello
	}
	pos += sessionIDLen

	cipherSuitesLen := int(binary.BigEndian.Uint16(msg[pos : pos+2]))
	pos += 2
	if cipherSuitesLen == 0 || pos+cipherSuitesLen+1 > len(msg) {
		return "", errNotTLSClientHello
	}
	pos += cipherSuitesLen

	compMethodsLen := int(msg[pos])
	pos++
	if pos+compMethodsLen > len(msg) {
		return "", errNotTLSClientHello
	}
	pos += compMethodsLen

	if pos == len(msg) {
		return "", errNoSNI
	}
	if pos+2 > len(msg) {
		return "", errNotTLSClientHello
	}
	extensionsLen := int(binary.BigEndian.Uint16(msg[pos : pos+2]))
	pos += 2
	if pos+extensionsLen > len(msg) {
		return "", errNotTLSClientHello
	}
	end := pos + extensionsLen

	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(msg[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(msg[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return "", errNotTLSClientHello
		}
		extData := msg[pos : pos+extLen]
		pos += extLen

		if extType != tlsExtServerName {
			continue
		}
		if len(extData) < 2 {
			return "", errNoSNI
		}
		listLen := int(binary.BigEndian.Uint16(extData[0:2]))
		if 2+listLen > len(extData) {
			return "", errNotTLSClientHello
		}
		lp := 2
		listEnd := 2 + listLen
		for lp+3 <= listEnd {
			nameType := extData[lp]
			nameLen := int(binary.BigEndian.Uint16(extData[lp+1 : lp+3]))
			lp += 3
			if lp+nameLen > listEnd {
				return "", errNotTLSClientHello
			}
			if nameType == tlsNameTypeHostName {
				if nameLen == 0 {
					return "", errNoSNI
				}
				return strings.ToLower(string(extData[lp : lp+nameLen])), nil
			}
			lp += nameLen
		}
		return "", errNoSNI
	}

	return "", errNoSNI
}

// prefixConn replays already-peeked bytes before delegating reads to the underlying net.Conn.
type prefixConn struct {
	net.Conn
	prefix []byte
}

func newPrefixConn(conn net.Conn, prefix []byte) net.Conn {
	return &prefixConn{
		Conn:   conn,
		prefix: prefix,
	}
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

type banRecord struct {
	strikes   int
	bannedAt  time.Time
	expiresAt time.Time
}

// ProbeLimiter tracks invalid SNI probes per client IP in a sliding window and temporarily bans abusers.
type ProbeLimiter struct {
	mu          sync.Mutex
	maxProbes   int
	window      time.Duration
	banDuration time.Duration
	probes      map[netip.Addr][]time.Time
	bans        map[netip.Addr]banRecord
	lastCleanup time.Time
}

// NewProbeLimiter creates a ProbeLimiter. Zero/negative parameters fall back to safe defaults
// (10 invalid SNIs per 1 minute => 15 minute ban).
func NewProbeLimiter(maxProbes int, window, banDuration time.Duration) *ProbeLimiter {
	if maxProbes <= 0 {
		maxProbes = 10
	}
	if window <= 0 {
		window = time.Minute
	}
	if banDuration <= 0 {
		banDuration = 15 * time.Minute
	}
	return &ProbeLimiter{
		maxProbes:   maxProbes,
		window:      window,
		banDuration: banDuration,
		probes:      make(map[netip.Addr][]time.Time),
		bans:        make(map[netip.Addr]banRecord),
		lastCleanup: time.Now(),
	}
}

// IsBanned reports whether ip is currently banned from completing TLS peeks.
func (p *ProbeLimiter) IsBanned(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	now := time.Now()

	p.mu.Lock()
	defer p.mu.Unlock()
	p.cleanupLocked(now)

	rec, ok := p.bans[ip]
	if !ok {
		return false
	}
	if now.After(rec.expiresAt) {
		delete(p.bans, ip)
		return false
	}
	return true
}

// RecordProbe records an invalid probe from ip. Returns true if the IP is now banned.
func (p *ProbeLimiter) RecordProbe(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	now := time.Now()
	cutoff := now.Add(-p.window)

	p.mu.Lock()
	defer p.mu.Unlock()
	p.cleanupLocked(now)

	if rec, ok := p.bans[ip]; ok {
		if now.Before(rec.expiresAt) {
			rec.strikes++
			p.bans[ip] = rec
			return true
		}
		delete(p.bans, ip)
	}

	hist := p.probes[ip]
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)

	if len(kept) >= p.maxProbes {
		strikes := len(kept)
		delete(p.probes, ip)
		p.bans[ip] = banRecord{
			strikes:   strikes,
			bannedAt:  now.UTC(),
			expiresAt: now.Add(p.banDuration).UTC(),
		}
		return true
	}

	p.probes[ip] = kept
	return false
}

// RecordProbeWithEvent records an invalid probe and returns newlyBanned=true along with the
// ban metadata ONLY on the exact transition into a new ban (never while already banned).
func (p *ProbeLimiter) RecordProbeWithEvent(ip netip.Addr) (newlyBanned bool, entry api.BannedIPEntry) {
	if !ip.IsValid() {
		return false, api.BannedIPEntry{}
	}
	ip = ip.Unmap()
	now := time.Now()
	cutoff := now.Add(-p.window)

	p.mu.Lock()
	defer p.mu.Unlock()
	p.cleanupLocked(now)

	if rec, ok := p.bans[ip]; ok {
		if now.Before(rec.expiresAt) {
			rec.strikes++
			p.bans[ip] = rec
			return false, api.BannedIPEntry{}
		}
		delete(p.bans, ip)
	}

	hist := p.probes[ip]
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)

	if len(kept) >= p.maxProbes {
		strikes := len(kept)
		bannedAt := now.UTC()
		expiresAt := now.Add(p.banDuration).UTC()
		delete(p.probes, ip)
		p.bans[ip] = banRecord{
			strikes:   strikes,
			bannedAt:  bannedAt,
			expiresAt: expiresAt,
		}
		return true, api.BannedIPEntry{
			IP:        ip.String(),
			Strikes:   strikes,
			BannedAt:  bannedAt,
			ExpiresAt: expiresAt,
		}
	}

	p.probes[ip] = kept
	return false, api.BannedIPEntry{}
}

// BannedCount returns the number of currently active IP bans.
func (p *ProbeLimiter) BannedCount() int {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	for ip, rec := range p.bans {
		if now.After(rec.expiresAt) {
			delete(p.bans, ip)
		}
	}
	return len(p.bans)
}

// ListBans returns all active bans sorted newest-first after pruning expired entries.
func (p *ProbeLimiter) ListBans() []api.BannedIPEntry {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]api.BannedIPEntry, 0, len(p.bans))
	for ip, rec := range p.bans {
		if now.After(rec.expiresAt) {
			delete(p.bans, ip)
			continue
		}
		out = append(out, api.BannedIPEntry{
			IP:        ip.String(),
			Strikes:   rec.strikes,
			BannedAt:  rec.bannedAt,
			ExpiresAt: rec.expiresAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].BannedAt.After(out[j].BannedAt)
	})
	return out
}

// Unban removes any active ban and strike history for ip.
// Returns true if an active (non-expired) ban was removed.
func (p *ProbeLimiter) Unban(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	now := time.Now()

	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.probes, ip)
	rec, ok := p.bans[ip]
	if !ok {
		return false
	}
	delete(p.bans, ip)
	return now.Before(rec.expiresAt)
}

func (p *ProbeLimiter) cleanupLocked(now time.Time) {
	if now.Sub(p.lastCleanup) < time.Minute && len(p.probes) < 4096 {
		return
	}
	p.lastCleanup = now
	cutoff := now.Add(-p.window)
	for ip, rec := range p.bans {
		if now.After(rec.expiresAt) {
			delete(p.bans, ip)
		}
	}
	for ip, hist := range p.probes {
		kept := hist[:0]
		for _, ts := range hist {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(p.probes, ip)
		} else {
			p.probes[ip] = kept
		}
	}
}

const (
	defaultProbeLogCapacity = 200
	maxProbeSNILen          = 128
	maxPendingProbes        = 4096
)

// ProbeLog is a fixed-capacity thread-safe ring buffer of recent blocked DoT/DoH probes,
// paired with a bounded pending queue for asynchronous batched SQLite persistence.
type ProbeLog struct {
	mu      sync.Mutex
	entries []api.BlockedProbeEvent
	cap     int
	next    int
	count   int
	pending []api.BlockedProbeEvent
}

// NewProbeLog creates a ProbeLog holding up to capacity events (default 200).
func NewProbeLog(capacity int) *ProbeLog {
	if capacity <= 0 {
		capacity = defaultProbeLogCapacity
	}
	return &ProbeLog{
		entries: make([]api.BlockedProbeEvent, capacity),
		cap:     capacity,
	}
}

// Record stores ev in the ring buffer and bounded pending persistence queue, truncating SNI to 128 characters.
func (l *ProbeLog) Record(ev api.BlockedProbeEvent) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	ev.SNI = truncateSNI(ev.SNI, maxProbeSNILen)

	l.mu.Lock()
	l.entries[l.next] = ev
	l.next = (l.next + 1) % l.cap
	if l.count < l.cap {
		l.count++
	}
	if len(l.pending) < maxPendingProbes {
		l.pending = append(l.pending, ev)
	}
	l.mu.Unlock()
}

// DrainPending atomically removes and returns all queued probe events awaiting SQLite persistence.
func (l *ProbeLog) DrainPending() []api.BlockedProbeEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.pending) == 0 {
		return nil
	}
	out := l.pending
	l.pending = nil
	return out
}

// RequeuePending restores events to the pending queue if a persistence flush fails, bounded to maxPendingProbes.
func (l *ProbeLog) RequeuePending(events []api.BlockedProbeEvent) {
	if len(events) == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	combined := make([]api.BlockedProbeEvent, 0, min(len(events)+len(l.pending), maxPendingProbes))
	combined = append(combined, events...)
	combined = append(combined, l.pending...)
	if len(combined) > maxPendingProbes {
		combined = combined[len(combined)-maxPendingProbes:]
	}
	l.pending = combined
}

// Recent returns up to limit most recent probe events ordered newest-first.
func (l *ProbeLog) Recent(limit int) []api.BlockedProbeEvent {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.count == 0 {
		return []api.BlockedProbeEvent{}
	}
	n := l.count
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]api.BlockedProbeEvent, 0, n)
	for i := 0; i < n; i++ {
		idx := (l.next - 1 - i + l.cap) % l.cap
		out = append(out, l.entries[idx])
	}
	return out
}

func truncateSNI(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= maxLen {
			break
		}
	}
	out := b.String()
	if len(out) > maxLen {
		return out[:maxLen]
	}
	return out
}

func extractRemoteIP(addr net.Addr) netip.Addr {
	if addr == nil {
		return netip.Addr{}
	}
	if ta, ok := addr.(*net.TCPAddr); ok {
		if ip, ok := netip.AddrFromSlice(ta.IP); ok {
			return ip.Unmap()
		}
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}

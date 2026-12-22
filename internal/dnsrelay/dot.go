package dnsrelay

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	maxConcurrentDoTQueries = 64
	maxConcurrentDoTConns   = 1024
	maxConnsPerIP           = 32
)

type connTracker struct {
	mu       sync.Mutex
	maxTotal int
	maxPerIP int
	total    int
	perIP    map[netip.Addr]int
}

func newConnTracker(maxTotal, maxPerIP int) *connTracker {
	if maxTotal <= 0 {
		maxTotal = maxConcurrentDoTConns
	}
	if maxPerIP <= 0 {
		maxPerIP = maxConnsPerIP
	}
	return &connTracker{
		maxTotal: maxTotal,
		maxPerIP: maxPerIP,
		perIP:    make(map[netip.Addr]int),
	}
}

func (t *connTracker) Acquire(ip netip.Addr) bool {
	if ip.IsValid() {
		ip = ip.Unmap()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.total >= t.maxTotal {
		return false
	}
	if ip.IsValid() && t.perIP[ip] >= t.maxPerIP {
		return false
	}
	t.total++
	if ip.IsValid() {
		t.perIP[ip]++
	}
	return true
}

func (t *connTracker) Release(ip netip.Addr) {
	if ip.IsValid() {
		ip = ip.Unmap()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.total > 0 {
		t.total--
	}
	if ip.IsValid() {
		if n := t.perIP[ip] - 1; n <= 0 {
			delete(t.perIP, ip)
		} else {
			t.perIP[ip] = n
		}
	}
}

// ListenAndServeDoT binds dotListen and serves stealth DNS-over-TLS until ctx is cancelled.
func (r *Relay) ListenAndServeDoT(ctx context.Context) error {
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", r.dotListen)
	if err != nil {
		return err
	}
	slog.Info("stealth DoT listener started", "addr", ln.Addr().String(), "base_domain", r.getBaseDomain())
	return r.ServeDoT(ctx, ln)
}

// ServeDoT accepts connections on ln until ctx is cancelled or ln is closed.
func (r *Relay) ServeDoT(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}

		clientIP := extractRemoteIP(conn.RemoteAddr())
		if !r.conns.Acquire(clientIP) {
			_ = conn.Close()
			continue
		}

		wg.Add(1)
		go func(c net.Conn, ip netip.Addr) {
			defer func() {
				r.conns.Release(ip)
				wg.Done()
			}()
			r.handleDoTConn(ctx, c, ip)
		}(conn, clientIP)
	}
}

func (r *Relay) handleDoTConn(ctx context.Context, rawConn net.Conn, clientIP netip.Addr) {

	// 1. Check per-IP stealth probe ban list -> drop immediately with ZERO bytes written.
	if r.limiter.IsBanned(clientIP) {
		r.recordProbe(clientIP, "DoT", "", "banned_ip")
		_ = rawConn.Close()
		return
	}

	// 2. Peek raw TLS ClientHello SNI without writing a single byte.
	sni, rawBytes, err := peekClientHelloSNI(rawConn, 5*time.Second)
	if err != nil {
		r.recordInvalidProbe(clientIP, "DoT", sni, "not_tls_or_no_sni")
		_ = rawConn.Close()
		return
	}

	// 3. Validate exact single-label <token>.<DNS_BASE_DOMAIN> match.
	token, ok := extractTokenFromSNI(sni, r.getBaseDomain())
	if !ok {
		r.recordInvalidProbe(clientIP, "DoT", sni, "invalid_domain")
		_ = rawConn.Close()
		return
	}

	// 4. Lookup active device in registry. Unknown/paused/revoked -> drop silently (0 bytes!).
	if _, ok := r.registry.Lookup(token); !ok {
		r.recordInvalidProbe(clientIP, "DoT", sni, "unknown_or_inactive_token")
		_ = rawConn.Close()
		return
	}

	// 5. Replay ClientHello bytes seamlessly into tls.Server.
	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: r.certProv.GetCertificate,
		NextProtos:     []string{"dot"},
	}
	tlsConn := tls.Server(newPrefixConn(rawConn, rawBytes), tlsCfg)
	defer tlsConn.Close()

	_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	idle := r.idleTimeout
	if idle <= 0 {
		idle = 60 * time.Second
	}

	// 6. RFC 7858 pipelined 2-byte length-prefixed DNS frames with bounded concurrency.
	var (
		writeMu sync.Mutex
		sem     = make(chan struct{}, maxConcurrentDoTQueries)
		wg      sync.WaitGroup
	)
	defer wg.Wait()

	lenBuf := make([]byte, 2)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = tlsConn.SetReadDeadline(time.Now().Add(idle))
		if _, err := io.ReadFull(tlsConn, lenBuf); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf))
		if msgLen < 12 || msgLen > 65535 {
			return
		}

		wire := make([]byte, msgLen)
		if _, err := io.ReadFull(tlsConn, wire); err != nil {
			return
		}

		// Re-check device status so pause/revoke cuts off open connections immediately.
		dev, active := r.registry.Lookup(token)
		if !active {
			return
		}

		sem <- struct{}{}
		wg.Add(1)
		go func(payload []byte, d ActiveDevice) {
			defer func() {
				<-sem
				wg.Done()
			}()

			req := new(dns.Msg)
			if err := req.Unpack(payload); err != nil {
				return
			}

			r.registry.RecordQuery(d.Token)
			qCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			resp, blockedLocal, err := r.forwarder.Forward(qCtx, req, d, clientIP)
			cancel()
			if blockedLocal {
				r.registry.RecordBlockedLocalQuery()
			}
			if err != nil {
				resp = new(dns.Msg)
				resp.SetRcode(req, dns.RcodeServerFailure)
			}

			out, err := resp.Pack()
			if err != nil || len(out) > 65535 {
				return
			}
			frame := make([]byte, 2+len(out))
			binary.BigEndian.PutUint16(frame[0:2], uint16(len(out)))
			copy(frame[2:], out)

			writeMu.Lock()
			_ = tlsConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			_, werr := tlsConn.Write(frame)
			writeMu.Unlock()
			if werr != nil {
				_ = tlsConn.Close()
			}
		}(wire, dev)
	}
}

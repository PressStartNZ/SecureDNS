package dnsrelay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"securedns/internal/api"
	"securedns/internal/store"
)

type staticCertProvider struct {
	cert *tls.Certificate
}

func (s *staticCertProvider) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.cert, nil
}

func makeTestCert(t *testing.T, baseDomain string) *tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "*." + baseDomain},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"*." + baseDomain, baseDomain},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

type mockDNSServer struct {
	addr     string
	udpSrv   *dns.Server
	tcpSrv   *dns.Server
	mu       sync.Mutex
	seenECS  []string
	seenQ    []string
	handler  func(w dns.ResponseWriter, r *dns.Msg)
	stopOnce sync.Once
}

func startMockDNS(t *testing.T, handler func(w dns.ResponseWriter, r *dns.Msg)) *mockDNSServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	addr := pc.LocalAddr().String()
	tcpLn, err := net.Listen("tcp", addr)
	if err != nil {
		_ = pc.Close()
		t.Fatalf("listen tcp: %v", err)
	}

	m := &mockDNSServer{addr: addr, handler: handler}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m.mu.Lock()
		if len(r.Question) > 0 {
			m.seenQ = append(m.seenQ, r.Question[0].Name)
		}
		if opt := r.IsEdns0(); opt != nil {
			for _, o := range opt.Option {
				if ecs, ok := o.(*dns.EDNS0_SUBNET); ok {
					m.seenECS = append(m.seenECS, ecs.Address.String())
				}
			}
		}
		m.mu.Unlock()
		m.handler(w, r)
	})

	m.udpSrv = &dns.Server{PacketConn: pc, Handler: mux}
	m.tcpSrv = &dns.Server{Listener: tcpLn, Handler: mux}

	go func() { _ = m.udpSrv.ActivateAndServe() }()
	go func() { _ = m.tcpSrv.ActivateAndServe() }()
	t.Cleanup(m.Close)
	return m
}

func (m *mockDNSServer) Close() {
	m.stopOnce.Do(func() {
		_ = m.udpSrv.Shutdown()
		_ = m.tcpSrv.Shutdown()
	})
}

func (m *mockDNSServer) lastECS() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.seenECS) == 0 {
		return ""
	}
	return m.seenECS[len(m.seenECS)-1]
}

func (m *mockDNSServer) queryCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.seenQ)
}

func assertStealthZeroBytes(t *testing.T, addr string, clientAction func(c net.Conn)) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()

	clientAction(conn)

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if n > 0 {
		t.Fatalf("STEALTH VIOLATION: received %d bytes on invalid probe: %x", n, buf[:n])
	}
	if err != io.EOF && !errors.Is(err, net.ErrClosed) {
		// On Windows, a closed peer socket may occasionally return EOF or connection reset.
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatalf("expected immediate silent close, got read timeout")
		}
	}
}

func sendDoTQuery(t *testing.T, conn *tls.Conn, qname string, qtype uint16) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(qname), qtype)
	// Include a spoofed client ECS to verify the relay strips & replaces it!
	opt := new(dns.OPT)
	opt.Hdr.Name = "."
	opt.Hdr.Rrtype = dns.TypeOPT
	opt.SetUDPSize(1232)
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		Address:       net.ParseIP("8.8.8.0").To4(),
	})
	q.Extra = append(q.Extra, opt)

	wire, err := q.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(wire)))
	copy(frame[2:], wire)
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write dot frame: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		t.Fatalf("read response len: %v", err)
	}
	rLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	respWire := make([]byte, rLen)
	if _, err := io.ReadFull(conn, respWire); err != nil {
		t.Fatalf("read response body: %v", err)
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(respWire); err != nil {
		t.Fatalf("unpack response: %v", err)
	}
	return resp
}

func TestDoTStealthAndEndToEnd(t *testing.T) {
	baseDomain := "dns.example.com"
	validToken := "abcd2345efgh6789ijkl"

	piholeMock := startMockDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		q := r.Question[0]

		switch q.Name {
		case "example.com.":
			if q.Qtype == dns.TypeA {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("93.184.216.34").To4(),
				})
			}
			// Echo back an ECS option so we verify relay strips ECS from responses too.
			opt := new(dns.OPT)
			opt.Hdr.Name = "."
			opt.Hdr.Rrtype = dns.TypeOPT
			opt.SetUDPSize(1232)
			opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
				Code:          dns.EDNS0SUBNET,
				Family:        1,
				SourceNetmask: 32,
				Address:       net.ParseIP("100.64.200.5").To4(),
			})
			resp.Extra = append(resp.Extra, opt)
		case "ads.tracker.com.":
			if q.Qtype == dns.TypeA {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("0.0.0.0").To4(),
				})
			} else if q.Qtype == dns.TypeAAAA {
				resp.Answer = append(resp.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
					AAAA: net.ParseIP("::"),
				})
			}
		case "leak.example.org.":
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.168.1.50").To4(),
			})
		case "split.mysite.org.":
			// Pi-hole returns local LAN IP for split-horizon domain.
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.168.1.10").To4(),
			})
		case "big.example.com.":
			if _, isUDP := w.RemoteAddr().(*net.UDPAddr); isUDP {
				resp.Truncated = true
				_ = w.WriteMsg(resp)
				return
			}
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("1.2.3.4").To4(),
			})
		}
		_ = w.WriteMsg(resp)
	})

	publicFallbackMock := startMockDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		q := r.Question[0]
		if q.Name == "split.mysite.org." {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("203.0.113.42").To4(),
			})
		}
		_ = w.WriteMsg(resp)
	})

	rules := []store.FilterRule{
		{ID: "r1", RuleType: store.RuleSplitHorizonDomain, Value: "mysite.org", Enabled: true},
		{ID: "r2", RuleType: store.RuleBlockSuffix, Value: ".corp", Enabled: true},
	}

	relay := NewRelayWithDeps(
		baseDomain,
		"127.0.0.1:0",
		&staticCertProvider{cert: makeTestCert(t, baseDomain)},
		piholeMock.addr,
		publicFallbackMock.addr,
		[]string{".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain", ".dnsrelay"},
		nil,
		rules,
		nil,
	)
	// Use high maxProbes so stealth assertions from 127.0.0.1 don't ban our valid test dial!
	relay.limiter = NewProbeLimiter(100, time.Minute, time.Minute)

	relay.SyncDevice(&store.Device{
		ID:             "dev-1",
		Token:          validToken,
		VirtualIP:      "100.64.200.5",
		PiholeHostname: "alice-phone.securedns",
		Status:         store.DeviceStatusActive,
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dot: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = relay.ServeDoT(ctx, ln) }()
	addr := ln.Addr().String()

	// 1. Stealth drop: plain HTTP/garbage bytes -> 0 bytes.
	assertStealthZeroBytes(t, addr, func(c net.Conn) {
		_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	})

	// 2. Stealth drop: TLS ClientHello with NO SNI -> 0 bytes.
	assertStealthZeroBytes(t, addr, func(c net.Conn) {
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
		_ = tc.Handshake()
	})

	// 3. Stealth drop: TLS ClientHello with unknown token SNI -> 0 bytes.
	assertStealthZeroBytes(t, addr, func(c net.Conn) {
		tc := tls.Client(c, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "unknown-token." + baseDomain,
		})
		_ = tc.Handshake()
	})

	// 4. Stealth drop: multi-label SNI -> 0 bytes.
	assertStealthZeroBytes(t, addr, func(c net.Conn) {
		tc := tls.Client(c, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "a." + validToken + "." + baseDomain,
		})
		_ = tc.Handshake()
	})

	// 5. Valid DoT handshake (case-insensitive SNI!).
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "ABCD2345EFGH6789IJKL.DNS.EXAMPLE.COM",
		NextProtos:         []string{"dot"},
	})
	if err != nil {
		t.Fatalf("valid DoT handshake failed: %v", err)
	}
	defer conn.Close()

	// Normal query forwards with ECS=100.64.200.5 and strips ECS from response.
	resp := sendDoTQuery(t, conn, "example.com", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("expected valid A answer, got rcode=%d answers=%v", resp.Rcode, resp.Answer)
	}
	if got := piholeMock.lastECS(); got != "100.64.200.5" {
		t.Fatalf("expected mock Pi-hole to receive ECS 100.64.200.5, got %q", got)
	}
	if opt := resp.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if _, ok := o.(*dns.EDNS0_SUBNET); ok {
				t.Fatal("expected ECS to be stripped from response returned to client")
			}
		}
	}

	// Ad-blocking preservation: 0.0.0.0 and :: MUST be allowed!
	adV4 := sendDoTQuery(t, conn, "ads.tracker.com", dns.TypeA)
	if adV4.Rcode != dns.RcodeSuccess || len(adV4.Answer) != 1 || adV4.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0 adblock answer preserved, got %+v", adV4)
	}
	adV6 := sendDoTQuery(t, conn, "ads.tracker.com", dns.TypeAAAA)
	if adV6.Rcode != dns.RcodeSuccess || len(adV6.Answer) != 1 || adV6.Answer[0].(*dns.AAAA).AAAA.String() != "::" {
		t.Fatalf("expected :: adblock answer preserved, got %+v", adV6)
	}

	// Pre-query blocking MUST never reach Pi-hole.
	beforeQ := piholeMock.queryCount()
	for _, blockedName := range []string{"nas", "myserver.local", "router.home.arpa", "box.corp", "50.1.168.192.in-addr.arpa"} {
		r := sendDoTQuery(t, conn, blockedName, dns.TypeA)
		if r.Rcode != dns.RcodeNameError {
			t.Fatalf("expected NXDOMAIN for %s, got rcode=%d", blockedName, r.Rcode)
		}
	}
	if afterQ := piholeMock.queryCount(); afterQ != beforeQ {
		t.Fatalf("pre-query blocked names leaked to Pi-hole: before=%d after=%d", beforeQ, afterQ)
	}

	// Post-query blocking: 192.168.1.50 -> NXDOMAIN.
	leakResp := sendDoTQuery(t, conn, "leak.example.org", dns.TypeA)
	if leakResp.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN for private IP response, got rcode=%d", leakResp.Rcode)
	}

	// Split-horizon domain fallback: re-queries public upstream and returns 203.0.113.42.
	splitResp := sendDoTQuery(t, conn, "split.mysite.org", dns.TypeA)
	if splitResp.Rcode != dns.RcodeSuccess || len(splitResp.Answer) != 1 || splitResp.Answer[0].(*dns.A).A.String() != "203.0.113.42" {
		t.Fatalf("expected split-horizon public IP 203.0.113.42, got %+v", splitResp)
	}

	// UDP truncation -> automatic TCP retry.
	bigResp := sendDoTQuery(t, conn, "big.example.com", dns.TypeA)
	if bigResp.Rcode != dns.RcodeSuccess || len(bigResp.Answer) != 1 || bigResp.Answer[0].(*dns.A).A.String() != "1.2.3.4" {
		t.Fatalf("expected TCP retry answer 1.2.3.4, got %+v", bigResp)
	}

	// Pausing/removing device immediately blocks new DoT handshakes with 0 bytes.
	relay.RemoveDevice(validToken)
	assertStealthZeroBytes(t, addr, func(c net.Conn) {
		tc := tls.Client(c, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         validToken + "." + baseDomain,
		})
		_ = tc.Handshake()
	})

	metrics := relay.Metrics()
	if metrics.BlockedProbes < 5 {
		t.Fatalf("expected >=5 blocked probes, got %d", metrics.BlockedProbes)
	}
	if metrics.BlockedLocalQueries < 6 {
		t.Fatalf("expected >=6 blocked local queries, got %d", metrics.BlockedLocalQueries)
	}
}

func TestDoHRFC8484(t *testing.T) {
	baseDomain := "dns.example.com"
	token := "doh12345token6789abc"

	piholeMock := startMockDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(r)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
			A:   net.ParseIP("93.184.216.34").To4(),
		})
		_ = w.WriteMsg(resp)
	})

	relay := NewRelayWithDeps(
		baseDomain, ":0", nil, piholeMock.addr, "",
		[]string{".local"}, nil, nil, nil,
	)
	relay.SyncDevice(&store.Device{
		ID:        "d1",
		Token:     token,
		VirtualIP: "100.64.200.9",
		Status:    store.DeviceStatusActive,
	})

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}

	// 1. Invalid token -> 404 empty body.
	req := httptest.NewRequest(http.MethodPost, "/dns-query/badtoken", bytes.NewReader(wire))
	req.Header.Set("Content-Type", dohMediaType)
	rec := httptest.NewRecorder()
	relay.ServeDoH(rec, req)
	if rec.Code != http.StatusNotFound || rec.Body.Len() != 0 {
		t.Fatalf("expected 404 empty body for invalid DoH token, got code=%d len=%d", rec.Code, rec.Body.Len())
	}

	// 2. Valid POST /dns-query/{token}.
	req = httptest.NewRequest(http.MethodPost, "/dns-query/"+token, bytes.NewReader(wire))
	req.Header.Set("Content-Type", dohMediaType)
	rec = httptest.NewRecorder()
	relay.ServeDoH(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != dohMediaType {
		t.Fatalf("expected 200 application/dns-message, got code=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var resp dns.Msg
	if err := resp.Unpack(rec.Body.Bytes()); err != nil {
		t.Fatalf("unpack DoH POST resp: %v", err)
	}
	if len(resp.Answer) != 1 || piholeMock.lastECS() != "100.64.200.9" {
		t.Fatalf("unexpected DoH POST answer=%v ecs=%s", resp.Answer, piholeMock.lastECS())
	}

	// 3. Valid GET /dns-query?dns=<base64url> with Host header token.
	b64 := base64.RawURLEncoding.EncodeToString(wire)
	req = httptest.NewRequest(http.MethodGet, "/dns-query?dns="+b64, nil)
	req.Host = token + "." + baseDomain
	rec = httptest.NewRecorder()
	relay.ServeDoH(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for Host-header DoH GET, got %d", rec.Code)
	}
}

func TestFilterPreAndPostRules(t *testing.T) {
	customCIDR := netip.MustParsePrefix("198.51.100.0/24")
	f := NewFilter(
		[]string{".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain", ".dnsrelay"},
		[]netip.Prefix{customCIDR},
		[]store.FilterRule{
			{RuleType: store.RuleBlockSuffix, Value: ".corp.example", Enabled: true},
		},
	)

	blockedQueries := []string{
		"router",
		"nas.",
		"printer.local",
		"host.lan",
		"tv.home",
		"gw.home.arpa",
		"api.internal",
		"box.localdomain",
		"dev.dnsrelay",
		"intranet.corp.example",
		"1.1.168.192.in-addr.arpa",
		"5.0.0.10.in-addr.arpa",
		"1.16.172.in-addr.arpa",
		"1.31.172.in-addr.arpa",
		"1.1.0.127.in-addr.arpa",
		"1.200.64.100.in-addr.arpa",
		"1.254.169.in-addr.arpa",
		"1.0.0.0.d.f.ip6.arpa",
		"1.0.0.0.c.f.ip6.arpa",
		"1.0.0.0.8.e.f.ip6.arpa",
		"1.0.0.0.b.e.f.ip6.arpa",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
	}
	for _, q := range blockedQueries {
		if blocked, _ := f.CheckQuery(q); !blocked {
			t.Errorf("expected query %q to be blocked", q)
		}
	}

	allowedQueries := []string{
		"example.com",
		"8.8.8.8.in-addr.arpa",
		"1.15.172.in-addr.arpa",  // outside 172.16/12
		"1.32.172.in-addr.arpa",  // outside 172.16/12
		"1.63.100.in-addr.arpa",  // outside 100.64/10
		"1.128.100.in-addr.arpa", // outside 100.64/10
	}
	for _, q := range allowedQueries {
		if blocked, reason := f.CheckQuery(q); blocked {
			t.Errorf("expected query %q to be allowed, blocked due to: %s", q, reason)
		}
	}

	// Post-query RR checks
	blockedMsgs := []*dns.Msg{
		{Answer: []dns.RR{&dns.A{A: net.ParseIP("10.0.0.1")}}},
		{Answer: []dns.RR{&dns.A{A: net.ParseIP("172.16.5.4")}}},
		{Answer: []dns.RR{&dns.A{A: net.ParseIP("192.168.1.1")}}},
		{Answer: []dns.RR{&dns.A{A: net.ParseIP("127.0.0.1")}}},
		{Answer: []dns.RR{&dns.A{A: net.ParseIP("100.64.200.1")}}},
		{Answer: []dns.RR{&dns.A{A: net.ParseIP("169.254.1.1")}}},
		{Answer: []dns.RR{&dns.A{A: net.ParseIP("224.0.0.251")}}},
		{Answer: []dns.RR{&dns.A{A: net.ParseIP("198.51.100.9")}}}, // custom CIDR
		{Answer: []dns.RR{&dns.AAAA{AAAA: net.ParseIP("fd00::1")}}},
		{Answer: []dns.RR{&dns.AAAA{AAAA: net.ParseIP("fe80::1")}}},
		{Answer: []dns.RR{&dns.AAAA{AAAA: net.ParseIP("::1")}}},
		{Answer: []dns.RR{&dns.CNAME{Target: "nas.local."}}},
		{Answer: []dns.RR{&dns.PTR{Ptr: "router.lan."}}},
		{Extra: []dns.RR{&dns.SRV{Target: "srv.internal."}}},
	}
	for i, msg := range blockedMsgs {
		if blocked, _ := f.CheckResponse(msg); !blocked {
			t.Errorf("case %d: expected response %+v to be blocked", i, msg)
		}
	}

	allowedMsgs := []*dns.Msg{
		{Answer: []dns.RR{&dns.A{A: net.ParseIP("0.0.0.0")}}}, // NULL ad-block
		{Answer: []dns.RR{&dns.AAAA{AAAA: net.ParseIP("::")}}}, // NULL ad-block
		{Answer: []dns.RR{&dns.A{A: net.ParseIP("93.184.216.34")}}},
		{Answer: []dns.RR{&dns.AAAA{AAAA: net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")}}},
		{Answer: []dns.RR{&dns.CNAME{Target: "cdn.example.com."}}},
		{Extra: []dns.RR{&dns.SRV{Target: "."}}},
	}
	for i, msg := range allowedMsgs {
		if blocked, reason := f.CheckResponse(msg); blocked {
			t.Errorf("case %d: expected response %+v to be allowed, blocked due to: %s", i, msg, reason)
		}
	}
}

func TestProbeLimiterAndRegistryFlush(t *testing.T) {
	pl := NewProbeLimiter(3, time.Minute, time.Minute)
	ip := netip.MustParseAddr("203.0.113.5")
	if pl.RecordProbe(ip) || pl.RecordProbe(ip) {
		t.Fatal("should not ban before 3rd probe")
	}
	if !pl.RecordProbe(ip) {
		t.Fatal("expected ban on 3rd probe")
	}
	if !pl.IsBanned(ip) || pl.BannedCount() != 1 {
		t.Fatalf("expected IP banned with count=1, got banned=%v count=%d", pl.IsBanned(ip), pl.BannedCount())
	}

	// Verify RecordProbeWithEvent fires newlyBanned=true EXACTLY ONCE on threshold crossing.
	ip2 := netip.MustParseAddr("203.0.113.6")
	if newly, _ := pl.RecordProbeWithEvent(ip2); newly {
		t.Fatal("probe 1 should not trigger ban")
	}
	if newly, _ := pl.RecordProbeWithEvent(ip2); newly {
		t.Fatal("probe 2 should not trigger ban")
	}
	newly, entry := pl.RecordProbeWithEvent(ip2)
	if !newly || entry.IP != "203.0.113.6" || entry.Strikes != 3 {
		t.Fatalf("expected newlyBanned=true on probe 3 with strikes=3, got newly=%v entry=%+v", newly, entry)
	}
	if newly4, _ := pl.RecordProbeWithEvent(ip2); newly4 {
		t.Fatal("subsequent probe while already banned must not re-fire newlyBanned")
	}

	var flushed []store.DeviceQueryDelta
	failOnce := true
	reg := NewRegistry(func(_ context.Context, deltas []store.DeviceQueryDelta) error {
		if failOnce {
			failOnce = false
			return errors.New("db busy")
		}
		flushed = append(flushed, deltas...)
		return nil
	})
	reg.RecordQuery("tok1")
	reg.RecordQuery("tok1")
	if err := reg.Flush(context.Background()); err == nil {
		t.Fatal("expected flush error")
	}
	reg.RecordQuery("tok1")
	if err := reg.Flush(context.Background()); err != nil {
		t.Fatalf("expected retry flush success: %v", err)
	}
	if len(flushed) != 1 || flushed[0].CountDelta != 3 {
		t.Fatalf("expected merged delta count=3, got %+v", flushed)
	}
}

func TestProbesBansUnbanAndLiveDeviceStats(t *testing.T) {
	relay := NewRelayWithDeps(
		"dns.example.com", ":0", nil, "127.0.0.1:53", "",
		[]string{".local"}, nil, nil, nil,
	)
	relay.limiter = NewProbeLimiter(3, time.Minute, 15*time.Minute)

	// 1. LiveDeviceStats captures unflushed pending query deltas.
	relay.registry.RecordQuery("tok-alpha")
	relay.registry.RecordQuery("tok-alpha")
	relay.registry.RecordQuery("tok-beta")
	stats := relay.LiveDeviceStats()
	if stats["tok-alpha"].PendingDelta != 2 || stats["tok-beta"].PendingDelta != 1 {
		t.Fatalf("unexpected LiveDeviceStats: %+v", stats)
	}
	if stats["tok-alpha"].LastSeen.IsZero() {
		t.Fatal("expected non-zero LastSeen in LiveDeviceStats")
	}

	// 2. Ban list tracks strikes, timestamps, supports UnbanIP, and clears strike history.
	badIP := netip.MustParseAddr("203.0.113.99")
	relay.limiter.RecordProbe(badIP)
	relay.limiter.RecordProbe(badIP)
	relay.limiter.RecordProbe(badIP)
	// Additional strike while banned increments strike counter.
	relay.limiter.RecordProbe(badIP)

	bans := relay.BannedIPs()
	if len(bans) != 1 {
		t.Fatalf("expected 1 banned IP, got %d", len(bans))
	}
	if bans[0].IP != "203.0.113.99" || bans[0].Strikes != 4 || bans[0].BannedAt.IsZero() || !bans[0].ExpiresAt.After(bans[0].BannedAt) {
		t.Fatalf("unexpected ban entry: %+v", bans[0])
	}
	if relay.UnbanIP("invalid-ip") {
		t.Fatal("expected UnbanIP to return false for invalid IP")
	}
	if !relay.UnbanIP("203.0.113.99") {
		t.Fatal("expected UnbanIP to return true for active ban")
	}
	if relay.UnbanIP("203.0.113.99") {
		t.Fatal("expected second UnbanIP to return false")
	}
	if len(relay.BannedIPs()) != 0 || relay.limiter.IsBanned(badIP) {
		t.Fatal("expected IP to be completely unbanned")
	}
	// Strike history cleared: 1 new probe must NOT immediately re-ban.
	if relay.limiter.RecordProbe(badIP) {
		t.Fatal("expected strike history cleared after UnbanIP")
	}

	// 3. ProbeLog ring buffer orders newest-first, truncates SNI to 128 chars, respects limit.
	longSNI := strings.Repeat("a", 200)
	relay.recordProbe(netip.MustParseAddr("198.51.100.1"), "DoT", longSNI, "invalid_domain")
	relay.recordProbe(netip.MustParseAddr("198.51.100.2"), "DoT", "bad.dns.example.com", "unknown_or_inactive_token")

	recent := relay.RecentProbes(10)
	if len(recent) != 2 {
		t.Fatalf("expected 2 recent probes, got %d", len(recent))
	}
	if recent[0].IP != "198.51.100.2" || recent[0].Reason != "unknown_or_inactive_token" || recent[0].Protocol != "DoT" {
		t.Fatalf("unexpected newest probe: %+v", recent[0])
	}
	if len(recent[1].SNI) != 128 {
		t.Fatalf("expected SNI truncated to 128 chars, got %d", len(recent[1].SNI))
	}
	if limited := relay.RecentProbes(1); len(limited) != 1 || limited[0].IP != "198.51.100.2" {
		t.Fatalf("expected limit=1 newest probe, got %+v", limited)
	}

	// 4. Ring buffer wraps cleanly at capacity 200.
	pl := NewProbeLog(200)
	for i := 0; i < 205; i++ {
		pl.Record(api.BlockedProbeEvent{
			IP:       "192.0.2.1",
			Protocol: "DoT",
			SNI:      "s",
			Reason:   "not_tls_or_no_sni",
		})
	}
	if all := pl.Recent(500); len(all) != 200 {
		t.Fatalf("expected capped ring buffer size 200, got %d", len(all))
	}

	// 5. DoH probe logging extracts X-Forwarded-For / X-Real-IP client IP when TrustProxy is enabled.
	relay.SetTrustProxy(true)
	req := httptest.NewRequest(http.MethodPost, "/dns-query/nope", bytes.NewReader([]byte("x")))
	req.Header.Set("X-Forwarded-For", "198.51.100.77, 10.0.0.1")
	rec := httptest.NewRecorder()
	relay.ServeDoH(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
	last := relay.RecentProbes(1)
	if len(last) != 1 || last[0].IP != "198.51.100.77" || last[0].Protocol != "DoH" || last[0].Reason != "doh_invalid_token" {
		t.Fatalf("unexpected DoH XFF probe event: %+v", last)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/dns-query", nil)
	req2.Header.Set("X-Real-IP", "198.51.100.88")
	rec2 := httptest.NewRecorder()
	relay.ServeDoH(rec2, req2)
	last2 := relay.RecentProbes(1)
	if len(last2) != 1 || last2[0].IP != "198.51.100.88" || last2[0].Protocol != "DoH" || last2[0].Reason != "doh_missing_token" {
		t.Fatalf("unexpected DoH X-Real-IP probe event: %+v", last2)
	}
}

func TestForwarderPerDeviceAllowLocalDNS(t *testing.T) {
	// Mock local Pi-hole UDP server returning private/local records and adblock NULL responses.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			if len(r.Question) > 0 {
				q := r.Question[0]
				name := strings.ToLower(q.Name)
				switch name {
				case "nas.", "nas.lan.":
					rr, _ := dns.NewRR(q.Name + " 60 IN A 10.1.1.50")
					m.Answer = append(m.Answer, rr)
				case "printer.local.":
					rr, _ := dns.NewRR(q.Name + " 60 IN A 192.168.1.10")
					m.Answer = append(m.Answer, rr)
				case "ads.example.com.":
					rr, _ := dns.NewRR(q.Name + " 60 IN A 0.0.0.0")
					m.Answer = append(m.Answer, rr)
				default:
					rr, _ := dns.NewRR(q.Name + " 60 IN A 10.1.1.99")
					m.Answer = append(m.Answer, rr)
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()

	filter := NewFilter([]string{".local", ".lan"}, nil, nil)
	fwd := NewForwarder(pc.LocalAddr().String(), "", filter)

	shieldedDev := ActiveDevice{ID: "d1", Token: "tok1", VirtualIP: netip.MustParseAddr("198.18.200.1"), AllowLocalDNS: false}
	trustedDev := ActiveDevice{ID: "d2", Token: "tok2", VirtualIP: netip.MustParseAddr("198.18.200.2"), AllowLocalDNS: true}

	makeQ := func(name string, qtype, qclass uint16) *dns.Msg {
		m := new(dns.Msg)
		m.Question = []dns.Question{{Name: dns.Fqdn(name), Qtype: qtype, Qclass: qclass}}
		return m
	}

	// Default (shielded) device: blocked for local suffixes, single-label, and private IP answers.
	remoteIP := netip.MustParseAddr("198.51.100.9")
	for _, name := range []string{"nas", "nas.lan", "printer.local", "internal.example.org"} {
		resp, blocked, err := fwd.Forward(context.Background(), makeQ(name, dns.TypeA, dns.ClassINET), shieldedDev, remoteIP)
		if err != nil {
			t.Fatalf("shielded Forward(%s): %v", name, err)
		}
		if !blocked || resp.Rcode != dns.RcodeNameError {
			t.Fatalf("expected shielded device blocked for %s, got blocked=%v rcode=%d", name, blocked, resp.Rcode)
		}
	}
	// Ad-blocking 0.0.0.0 still passes for shielded devices.
	adResp, adBlocked, err := fwd.Forward(context.Background(), makeQ("ads.example.com", dns.TypeA, dns.ClassINET), shieldedDev, remoteIP)
	if err != nil || adBlocked || len(adResp.Answer) != 1 || adResp.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0 preserved for shielded device, got blocked=%v resp=%+v err=%v", adBlocked, adResp, err)
	}

	// Trusted device (AllowLocalDNS=true): resolves single-label, .lan, .local, and private IPs.
	cases := map[string]string{
		"nas":                  "10.1.1.50",
		"nas.lan":              "10.1.1.50",
		"printer.local":        "192.168.1.10",
		"internal.example.org": "10.1.1.99",
		"ads.example.com":      "0.0.0.0",
	}
	for name, wantIP := range cases {
		resp, blocked, err := fwd.Forward(context.Background(), makeQ(name, dns.TypeA, dns.ClassINET), trustedDev, remoteIP)
		if err != nil {
			t.Fatalf("trusted Forward(%s): %v", name, err)
		}
		if blocked || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("expected trusted device allowed for %s, got blocked=%v rcode=%d ans=%v", name, blocked, resp.Rcode, resp.Answer)
		}
		gotIP := resp.Answer[0].(*dns.A).A.String()
		if gotIP != wantIP {
			t.Fatalf("trusted Forward(%s) IP=%q, want %q", name, gotIP, wantIP)
		}
	}

	// Non-IN class queries (e.g. CH TXT version.bind) MUST remain blocked even when AllowLocalDNS=true.
	chResp, chBlocked, err := fwd.Forward(context.Background(), makeQ("version.bind", dns.TypeTXT, dns.ClassCHAOS), trustedDev, remoteIP)
	if err != nil || !chBlocked || chResp.Rcode != dns.RcodeNameError {
		t.Fatalf("expected CH query blocked even for trusted device, got blocked=%v rcode=%d err=%v", chBlocked, chResp.Rcode, err)
	}
}

func TestForwarderLANOnlyAndExternalFallback(t *testing.T) {
	// Mock Pi-hole server returning LAN IPs for local & split-horizon names and 0.0.0.0 for ads.
	phPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	phSrv := &dns.Server{
		PacketConn: phPC,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			if len(r.Question) > 0 {
				q := r.Question[0]
				switch strings.ToLower(q.Name) {
				case "homeserver.home.lan.", "plex.example.com.", "rebind.example.com.":
					rr, _ := dns.NewRR(q.Name + " 60 IN A 10.1.1.50")
					m.Answer = append(m.Answer, rr)
				case "ads.example.com.":
					rr, _ := dns.NewRR(q.Name + " 60 IN A 0.0.0.0")
					m.Answer = append(m.Answer, rr)
				default:
					m.SetRcode(r, dns.RcodeNameError)
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = phSrv.ActivateAndServe() }()
	defer func() { _ = phSrv.Shutdown() }()

	// Mock external fallback DNS (e.g. 1.1.1.1) returning public IP for plex, private IP for rebind test.
	var fbQueries atomic.Int64
	fbPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fbSrv := &dns.Server{
		PacketConn: fbPC,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			fbQueries.Add(1)
			m := new(dns.Msg)
			m.SetReply(r)
			if len(r.Question) > 0 {
				q := r.Question[0]
				switch strings.ToLower(q.Name) {
				case "plex.example.com.":
					rr, _ := dns.NewRR(q.Name + " 60 IN A 203.0.113.77")
					m.Answer = append(m.Answer, rr)
				case "rebind.example.com.":
					rr, _ := dns.NewRR(q.Name + " 60 IN A 10.0.0.1")
					m.Answer = append(m.Answer, rr)
				default:
					m.SetRcode(r, dns.RcodeNameError)
				}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = fbSrv.ActivateAndServe() }()
	defer func() { _ = fbSrv.Shutdown() }()

	filter := NewFilter([]string{".local", ".lan"}, nil, nil)
	trustedCIDRs := []netip.Prefix{
		netip.MustParsePrefix("10.1.1.0/24"),   // Home Wi-Fi LAN
		netip.MustParsePrefix("100.64.0.0/10"), // Tailscale
	}
	fwd := NewForwarder(phPC.LocalAddr().String(), fbPC.LocalAddr().String(), filter, trustedCIDRs...)

	homeLAN := netip.MustParseAddr("10.1.1.196")
	tailscaleIP := netip.MustParseAddr("100.64.5.22")
	remote5G := netip.MustParseAddr("198.51.100.9")

	lanDev := ActiveDevice{ID: "d-lan", Token: "toklan", VirtualIP: netip.MustParseAddr("198.18.200.1"), LocalDNSMode: store.LocalDNSLAN}
	alwaysDev := ActiveDevice{ID: "d-all", Token: "tokall", VirtualIP: netip.MustParseAddr("198.18.200.2"), LocalDNSMode: store.LocalDNSAlways}
	shieldedDev := ActiveDevice{ID: "d-off", Token: "tokoff", VirtualIP: netip.MustParseAddr("198.18.200.3"), LocalDNSMode: store.LocalDNSOff}

	makeQ := func(name string) *dns.Msg {
		m := new(dns.Msg)
		m.Question = []dns.Question{{Name: dns.Fqdn(name), Qtype: dns.TypeA, Qclass: dns.ClassINET}}
		return m
	}

	// 1. LAN Only device on Home LAN and Tailscale resolves local/private records directly.
	for _, src := range []netip.Addr{homeLAN, tailscaleIP} {
		for _, host := range []string{"homeserver.home.lan", "plex.example.com"} {
			resp, blocked, err := fwd.Forward(context.Background(), makeQ(host), lanDev, src)
			if err != nil || blocked || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "10.1.1.50" {
				t.Fatalf("LAN Only from %s for %s failed: blocked=%v resp=%+v err=%v", src, host, blocked, resp, err)
			}
		}
	}

	// 2. LAN Only device on remote 5G:
	//    - purely local name blocked
	resp, blocked, err := fwd.Forward(context.Background(), makeQ("homeserver.home.lan"), lanDev, remote5G)
	if err != nil || !blocked || resp.Rcode != dns.RcodeNameError {
		t.Fatalf("expected remote LAN Only blocked for .lan, got blocked=%v resp=%+v err=%v", blocked, resp, err)
	}
	//    - public domain returning private IP from Pi-hole automatically falls back externally!
	resp, blocked, err = fwd.Forward(context.Background(), makeQ("plex.example.com"), lanDev, remote5G)
	if err != nil || blocked || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "203.0.113.77" {
		t.Fatalf("expected remote fallback 203.0.113.77 for plex.example.com, got blocked=%v resp=%+v err=%v", blocked, resp, err)
	}
	//    - ads (0.0.0.0) preserved without calling external fallback
	beforeAds := fbQueries.Load()
	resp, blocked, err = fwd.Forward(context.Background(), makeQ("ads.example.com"), lanDev, remote5G)
	if err != nil || blocked || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0 preserved for remote LAN Only, got blocked=%v resp=%+v err=%v", blocked, resp, err)
	}
	if fbQueries.Load() != beforeAds {
		t.Fatal("expected ad-blocked 0.0.0.0 query NOT to hit external fallback DNS")
	}
	//    - DNS rebinding (fallback itself returning private IP) stays blocked!
	resp, blocked, err = fwd.Forward(context.Background(), makeQ("rebind.example.com"), lanDev, remote5G)
	if err != nil || !blocked || resp.Rcode != dns.RcodeNameError {
		t.Fatalf("expected rebinding answer from fallback blocked, got blocked=%v resp=%+v err=%v", blocked, resp, err)
	}

	// 3. Always device resolves local/LAN even from remote 5G.
	resp, blocked, err = fwd.Forward(context.Background(), makeQ("homeserver.home.lan"), alwaysDev, remote5G)
	if err != nil || blocked || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "10.1.1.50" {
		t.Fatalf("expected Always device to resolve .lan remotely, got blocked=%v resp=%+v err=%v", blocked, resp, err)
	}

	// 4. Shielded (off) device stays blocked even on home LAN.
	resp, blocked, err = fwd.Forward(context.Background(), makeQ("homeserver.home.lan"), shieldedDev, homeLAN)
	if err != nil || !blocked || resp.Rcode != dns.RcodeNameError {
		t.Fatalf("expected Shielded device blocked even on LAN, got blocked=%v resp=%+v err=%v", blocked, resp, err)
	}
}

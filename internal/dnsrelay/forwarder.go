package dnsrelay

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"securedns/internal/store"
)

// Forwarder handles EDNS0 Client Subnet injection/stripping, Pi-hole UDP/TCP forwarding,
// local-DNS filtering, LAN-aware bypass, and split-horizon public upstream fallback.
type Forwarder struct {
	mu              sync.RWMutex
	piholeAddr      string
	fallbackAddr    string
	trustedLANCIDRs []netip.Prefix
	filter          *Filter
	udpClient       *dns.Client
	tcpClient       *dns.Client
}

// NewForwarder constructs a Forwarder targeting piholeAddr (host:port).
// fallbackAddr is optional; when set, blocked split-horizon domains or remote LAN-only private IPs
// are re-queried against it.
func NewForwarder(piholeAddr, fallbackAddr string, filter *Filter, trustedLANCIDRs ...netip.Prefix) *Forwarder {
	return &Forwarder{
		piholeAddr:      ensureHostPort(piholeAddr, "53"),
		fallbackAddr:    ensureHostPort(fallbackAddr, "53"),
		trustedLANCIDRs: append([]netip.Prefix(nil), trustedLANCIDRs...),
		filter:          filter,
		udpClient: &dns.Client{
			Net:     "udp",
			Timeout: 5 * time.Second,
		},
		tcpClient: &dns.Client{
			Net:     "tcp",
			Timeout: 5 * time.Second,
		},
	}
}

// SetTrustedLANCIDRs replaces the list of client source CIDRs treated as on-LAN.
func (f *Forwarder) SetTrustedLANCIDRs(cidrs []netip.Prefix) {
	f.mu.Lock()
	f.trustedLANCIDRs = append([]netip.Prefix(nil), cidrs...)
	f.mu.Unlock()
}

// Reconfigure atomically updates the upstream Pi-hole, optional fallback DNS addresses, and trusted LAN CIDRs.
func (f *Forwarder) Reconfigure(piholeAddr, fallbackAddr string, trustedLANCIDRs []netip.Prefix) {
	f.mu.Lock()
	f.piholeAddr = ensureHostPort(piholeAddr, "53")
	f.fallbackAddr = ensureHostPort(fallbackAddr, "53")
	f.trustedLANCIDRs = append([]netip.Prefix(nil), trustedLANCIDRs...)
	f.mu.Unlock()
}

func (f *Forwarder) getAddrs() (piholeAddr, fallbackAddr string) {
	f.mu.RLock()
	piholeAddr, fallbackAddr = f.piholeAddr, f.fallbackAddr
	f.mu.RUnlock()
	return piholeAddr, fallbackAddr
}

func (f *Forwarder) isTrustedLAN(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, p := range f.trustedLANCIDRs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Forward processes a single DNS query for dev originating from clientIP.
// Returns (response, blockedLocal, err).
func (f *Forwarder) Forward(ctx context.Context, req *dns.Msg, dev ActiveDevice, clientIP netip.Addr) (*dns.Msg, bool, error) {
	if req == nil {
		return nil, false, fmt.Errorf("nil DNS request")
	}

	mode := dev.LocalDNSMode
	if mode == "" {
		if dev.AllowLocalDNS {
			mode = store.LocalDNSAlways
		} else {
			mode = store.LocalDNSOff
		}
	}
	allowLocalNow := false
	switch mode {
	case store.LocalDNSAlways:
		allowLocalNow = true
	case store.LocalDNSLAN:
		allowLocalNow = f.isTrustedLAN(clientIP)
	}

	// Pre-query filter: always block non-IN DNS classes (e.g. CH TXT version.bind).
	// When local DNS is not allowed for this query, block single-label names, local suffixes, and private rDNS.
	for _, q := range req.Question {
		if q.Qclass != dns.ClassINET {
			return MakeNXDOMAIN(req), true, nil
		}
		if !allowLocalNow {
			if blocked, _ := f.filter.CheckQuery(q.Name); blocked {
				return MakeNXDOMAIN(req), true, nil
			}
		}
	}

	// Prepare outbound copy with incoming ECS stripped and device VirtualIP/32 injected.
	out := req.Copy()
	injectECS(out, dev.VirtualIP)

	piholeAddr, fallbackAddr := f.getAddrs()
	resp, err := f.exchange(ctx, piholeAddr, out)
	if err != nil {
		return nil, false, err
	}

	// Strip ECS from response before returning to client.
	stripECS(resp)

	// Post-query filter: inspect Answer/Extra RRs (allows 0.0.0.0 and :: for ad-blocking).
	// When remote in LAN-only mode, automatically re-query external fallback DNS if Pi-hole returns a private IP.
	if !allowLocalNow {
		if blocked, _ := f.filter.CheckResponse(resp); blocked {
			if fallbackAddr != "" && (mode == store.LocalDNSLAN || f.matchesSplitHorizon(req)) {
				fbReq := req.Copy()
				stripECS(fbReq)
				fbResp, fbErr := f.exchange(ctx, fallbackAddr, fbReq)
				if fbErr == nil {
					stripECS(fbResp)
					if fbBlocked, _ := f.filter.CheckResponse(fbResp); !fbBlocked {
						return fbResp, false, nil
					}
				}
			}
			return MakeNXDOMAIN(req), true, nil
		}
	}

	return resp, false, nil
}

func (f *Forwarder) matchesSplitHorizon(req *dns.Msg) bool {
	for _, q := range req.Question {
		if f.filter.IsSplitHorizonDomain(q.Name) {
			return true
		}
	}
	return false
}

func (f *Forwarder) exchange(ctx context.Context, addr string, msg *dns.Msg) (*dns.Msg, error) {
	resp, _, err := f.udpClient.ExchangeContext(ctx, msg, addr)
	if err != nil {
		// Retry over TCP if UDP failed due to truncation or short read.
		if resp == nil || resp.Truncated {
			tcpResp, _, tcpErr := f.tcpClient.ExchangeContext(ctx, msg, addr)
			if tcpErr == nil {
				return tcpResp, nil
			}
		}
		return nil, err
	}
	if resp != nil && resp.Truncated {
		tcpResp, _, tcpErr := f.tcpClient.ExchangeContext(ctx, msg, addr)
		if tcpErr == nil {
			return tcpResp, nil
		}
	}
	return resp, nil
}

// injectECS strips any existing EDNS0_SUBNET options and adds Option 8 for virtualIP/32.
func injectECS(msg *dns.Msg, virtualIP netip.Addr) {
	stripECS(msg)

	if !virtualIP.IsValid() || !virtualIP.Is4() {
		return
	}

	opt := msg.IsEdns0()
	if opt == nil {
		opt = new(dns.OPT)
		opt.Hdr.Name = "."
		opt.Hdr.Rrtype = dns.TypeOPT
		opt.SetUDPSize(1232)
		msg.Extra = append(msg.Extra, opt)
	}

	ecs := &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1, // IPv4
		SourceNetmask: 32,
		SourceScope:   0,
		Address:       net.IP(virtualIP.AsSlice()),
	}
	opt.Option = append(opt.Option, ecs)
}

// stripECS removes all EDNS0_SUBNET (Option 8) entries from msg's OPT record, if present.
func stripECS(msg *dns.Msg) {
	if msg == nil {
		return
	}
	opt := msg.IsEdns0()
	if opt == nil || len(opt.Option) == 0 {
		return
	}
	kept := opt.Option[:0]
	for _, o := range opt.Option {
		if _, isECS := o.(*dns.EDNS0_SUBNET); isECS {
			continue
		}
		if o.Option() == dns.EDNS0SUBNET {
			continue
		}
		kept = append(kept, o)
	}
	opt.Option = kept
}

func ensureHostPort(addr, defaultPort string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(addr, defaultPort)
}

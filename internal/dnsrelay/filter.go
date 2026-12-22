package dnsrelay

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"

	"securedns/internal/store"
)

var (
	extraBlockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),     // RFC 1122 "this network" (exact 0.0.0.0 allowed separately)
		netip.MustParsePrefix("100.64.0.0/10"), // CGNAT (RFC 6598)
		netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),  // TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"), // Benchmarking
		netip.MustParsePrefix("240.0.0.0/4"),   // Reserved / broadcast
		netip.MustParsePrefix("64:ff9b::/96"),  // NAT64 (RFC 6052)
		netip.MustParsePrefix("100::/64"),      // Discard-only (RFC 6666)
	}

	privateReverseSuffixes = buildPrivateReverseSuffixes()
)

func buildPrivateReverseSuffixes() []string {
	list := []string{
		"168.192.in-addr.arpa",
		"10.in-addr.arpa",
		"127.in-addr.arpa",
		"254.169.in-addr.arpa",
		"d.f.ip6.arpa",
		"c.f.ip6.arpa",
		"8.e.f.ip6.arpa",
		"9.e.f.ip6.arpa",
		"a.e.f.ip6.arpa",
		"b.e.f.ip6.arpa",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
	}
	for i := 16; i <= 31; i++ {
		list = append(list, fmt.Sprintf("%d.172.in-addr.arpa", i))
	}
	for i := 64; i <= 127; i++ {
		list = append(list, fmt.Sprintf("%d.100.in-addr.arpa", i))
	}
	return list
}

type filterSnapshot struct {
	blockedSuffixes []string
	blockedCIDRs    []netip.Prefix
	splitHorizon    []string
}

// Filter enforces pre-query and post-query local-DNS leak protection using lock-free snapshots.
type Filter struct {
	mu              sync.Mutex
	defaultSuffixes []string
	defaultCIDRs    []netip.Prefix
	snap            atomic.Pointer[filterSnapshot]
}

// NewFilter creates a Filter seeded with default suffixes/CIDRs and dynamic DB rules.
func NewFilter(defaultSuffixes []string, defaultCIDRs []netip.Prefix, rules []store.FilterRule) *Filter {
	f := &Filter{
		defaultSuffixes: append([]string(nil), defaultSuffixes...),
		defaultCIDRs:    append([]netip.Prefix(nil), defaultCIDRs...),
	}
	f.Reload(rules)
	return f
}

// SetDefaultsAndReload updates baseline suffixes/CIDRs and rebuilds the lock-free snapshot.
func (f *Filter) SetDefaultsAndReload(defaultSuffixes []string, defaultCIDRs []netip.Prefix, rules []store.FilterRule) {
	f.mu.Lock()
	f.defaultSuffixes = append([]string(nil), defaultSuffixes...)
	f.defaultCIDRs = append([]netip.Prefix(nil), defaultCIDRs...)
	f.reloadLocked(rules)
	f.mu.Unlock()
}

// Reload atomically replaces dynamic filter rules without stalling in-flight DNS queries.
func (f *Filter) Reload(rules []store.FilterRule) {
	f.mu.Lock()
	f.reloadLocked(rules)
	f.mu.Unlock()
}

func (f *Filter) reloadLocked(rules []store.FilterRule) {
	seenSuffix := make(map[string]struct{})
	var suffixes []string
	addSuffix := func(raw string) {
		s := normalizeSuffix(raw)
		if s == "" {
			return
		}
		if _, ok := seenSuffix[s]; ok {
			return
		}
		seenSuffix[s] = struct{}{}
		suffixes = append(suffixes, s)
	}

	for _, s := range f.defaultSuffixes {
		addSuffix(s)
	}
	cidrs := append([]netip.Prefix(nil), f.defaultCIDRs...)
	var splitHorizon []string

	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		switch r.RuleType {
		case store.RuleBlockSuffix:
			addSuffix(r.Value)
		case store.RuleBlockCIDR:
			if p, err := netip.ParsePrefix(strings.TrimSpace(r.Value)); err == nil {
				cidrs = append(cidrs, p.Masked())
			}
		case store.RuleSplitHorizonDomain:
			if d := normalizeDomain(r.Value); d != "" {
				splitHorizon = append(splitHorizon, d)
			}
		}
	}

	f.snap.Store(&filterSnapshot{
		blockedSuffixes: suffixes,
		blockedCIDRs:    cidrs,
		splitHorizon:    splitHorizon,
	})
}

// CheckQuery reports whether a queried domain name must be blocked pre-query with NXDOMAIN.
func (f *Filter) CheckQuery(qname string) (bool, string) {
	name := normalizeDomain(qname)
	if name == "" {
		return false, ""
	}
	// Block single-label names (e.g., "nas", "router", "pihole").
	if !strings.Contains(name, ".") {
		return true, "single-label hostname"
	}

	snap := f.snap.Load()
	for _, sfx := range snap.blockedSuffixes {
		if matchesDomainSuffix(name, sfx) {
			return true, "blocked suffix ." + sfx
		}
	}
	for _, rev := range privateReverseSuffixes {
		if matchesDomainSuffix(name, rev) {
			return true, "private reverse DNS"
		}
	}
	return false, ""
}

// CheckResponse inspects Answer, Ns (Authority), and Extra RRs from upstream and blocks private/local leaks.
// CRITICAL: 0.0.0.0 and :: (addr.IsUnspecified()) are ALWAYS allowed for Pi-hole NULL ad-blocking.
func (f *Filter) CheckResponse(msg *dns.Msg) (bool, string) {
	if msg == nil {
		return false, ""
	}
	snap := f.snap.Load()

	checkIPv4 := func(raw []byte) (bool, string) {
		addr, ok := netip.AddrFromSlice(raw)
		if !ok {
			return false, ""
		}
		if addr.IsUnspecified() {
			return false, "" // Allow Pi-hole NULL-blocking (0.0.0.0)
		}
		if isBlockedIP(addr, snap.blockedCIDRs) {
			return true, "blocked IP " + addr.String()
		}
		return false, ""
	}

	checkIPv6 := func(raw []byte) (bool, string) {
		addr, ok := netip.AddrFromSlice(raw)
		if !ok {
			return false, ""
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() {
			return false, "" // Allow Pi-hole NULL-blocking (::)
		}
		if isBlockedIP(addr, snap.blockedCIDRs) {
			return true, "blocked IP " + addr.String()
		}
		return false, ""
	}

	checkSVCB := func(rrType, target string, values []dns.SVCBKeyValue) (bool, string) {
		if target != "." && target != "" {
			if blocked, reason := checkTargetName(target, snap.blockedSuffixes); blocked {
				return true, rrType + " " + reason
			}
		}
		for _, kv := range values {
			switch h := kv.(type) {
			case *dns.SVCBIPv4Hint:
				for _, ip := range h.Hint {
					if blocked, reason := checkIPv4(ip.To4()); blocked {
						return true, rrType + " IPv4Hint " + reason
					}
				}
			case *dns.SVCBIPv6Hint:
				for _, ip := range h.Hint {
					if blocked, reason := checkIPv6(ip.To16()); blocked {
						return true, rrType + " IPv6Hint " + reason
					}
				}
			}
		}
		return false, ""
	}

	checkRR := func(rr dns.RR) (bool, string) {
		switch v := rr.(type) {
		case *dns.A:
			return checkIPv4(v.A.To4())
		case *dns.AAAA:
			return checkIPv6(v.AAAA.To16())
		case *dns.CNAME:
			if blocked, reason := checkTargetName(v.Target, snap.blockedSuffixes); blocked {
				return true, "CNAME " + reason
			}
		case *dns.PTR:
			if blocked, reason := checkTargetName(v.Ptr, snap.blockedSuffixes); blocked {
				return true, "PTR " + reason
			}
		case *dns.SRV:
			if v.Target != "." && v.Target != "" {
				if blocked, reason := checkTargetName(v.Target, snap.blockedSuffixes); blocked {
					return true, "SRV " + reason
				}
			}
		case *dns.MX:
			if v.Mx != "." && v.Mx != "" {
				if blocked, reason := checkTargetName(v.Mx, snap.blockedSuffixes); blocked {
					return true, "MX " + reason
				}
			}
		case *dns.NS:
			if v.Ns != "." && v.Ns != "" {
				if blocked, reason := checkTargetName(v.Ns, snap.blockedSuffixes); blocked {
					return true, "NS " + reason
				}
			}
		case *dns.SOA:
			if v.Ns != "." && v.Ns != "" {
				if blocked, reason := checkTargetName(v.Ns, snap.blockedSuffixes); blocked {
					return true, "SOA NS " + reason
				}
			}
			if v.Mbox != "." && v.Mbox != "" {
				if blocked, reason := checkTargetName(v.Mbox, snap.blockedSuffixes); blocked {
					return true, "SOA Mbox " + reason
				}
			}
		case *dns.HTTPS:
			return checkSVCB("HTTPS", v.Target, v.Value)
		case *dns.SVCB:
			return checkSVCB("SVCB", v.Target, v.Value)
		}
		return false, ""
	}

	for _, rr := range msg.Answer {
		if blocked, reason := checkRR(rr); blocked {
			return true, reason
		}
	}
	for _, rr := range msg.Ns {
		if blocked, reason := checkRR(rr); blocked {
			return true, reason
		}
	}
	for _, rr := range msg.Extra {
		if blocked, reason := checkRR(rr); blocked {
			return true, reason
		}
	}
	return false, ""
}

// IsSplitHorizonDomain reports whether qname matches an enabled split_horizon_domain rule.
func (f *Filter) IsSplitHorizonDomain(qname string) bool {
	name := normalizeDomain(qname)
	if name == "" {
		return false
	}
	snap := f.snap.Load()
	for _, d := range snap.splitHorizon {
		if matchesDomainSuffix(name, d) {
			return true
		}
	}
	return false
}

func isBlockedIP(addr netip.Addr, customCIDRs []netip.Prefix) bool {
	if addr.IsUnspecified() {
		return false
	}
	if addr.IsPrivate() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() {
		return true
	}
	for _, p := range extraBlockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	for _, p := range customCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func checkTargetName(target string, blockedSuffixes []string) (bool, string) {
	name := normalizeDomain(target)
	if name == "" {
		return false, ""
	}
	for _, sfx := range blockedSuffixes {
		if matchesDomainSuffix(name, sfx) {
			return true, "target suffix ." + sfx
		}
	}
	return false, ""
}

func normalizeDomain(s string) string {
	return strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
}

func normalizeSuffix(s string) string {
	return strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
}

func matchesDomainSuffix(name, suffix string) bool {
	return name == suffix || strings.HasSuffix(name, "."+suffix)
}

// MakeNXDOMAIN builds a clean NXDOMAIN DNS response preserving the query ID and question section.
func MakeNXDOMAIN(req *dns.Msg) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetRcode(req, dns.RcodeNameError)
	resp.RecursionAvailable = true
	if opt := req.IsEdns0(); opt != nil {
		outOpt := new(dns.OPT)
		outOpt.Hdr.Name = "."
		outOpt.Hdr.Rrtype = dns.TypeOPT
		outOpt.SetUDPSize(opt.UDPSize())
		outOpt.SetDo(opt.Do())
		resp.Extra = append(resp.Extra, outOpt)
	}
	return resp
}

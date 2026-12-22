package ipinfo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultRDAPBaseURL  = "https://rdap.org/ip/"
	originCacheTTL      = 24 * time.Hour
	originNegCacheTTL   = 10 * time.Minute
	whoisCacheTTL       = 1 * time.Hour
	maxOriginCacheSize  = 4096
	maxWhoisCacheSize   = 512
	maxRDAPResponseSize = 1 << 20 // 1 MiB
)

var (
	// ErrInvalidIP indicates the supplied IP string could not be parsed as an IPv4 or IPv6 literal.
	ErrInvalidIP = errors.New("invalid IP address")
	// ErrInternalIP indicates the IP is private, loopback, link-local, or configured as trusted LAN.
	ErrInternalIP = errors.New("WHOIS lookup is only available for public external IP addresses")
)

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),    // RFC 6598 CGNAT / Tailscale
	netip.MustParsePrefix("192.0.0.0/24"),     // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),     // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),    // RFC 2544 benchmarking / virtual subnets
	netip.MustParsePrefix("198.51.100.0/24"),  // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),   // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),      // Reserved / broadcast
	netip.MustParsePrefix("64:ff9b::/96"),     // NAT64
	netip.MustParsePrefix("100::/64"),         // Discard-only
	netip.MustParsePrefix("2001:db8::/32"),    // Documentation
}

// Origin describes whether an IP is internal/LAN or its resolved originating country.
type Origin struct {
	IsLocal     bool   `json:"isLocal,omitempty"`
	CountryCode string `json:"countryCode,omitempty"`
	CountryName string `json:"countryName,omitempty"`
}

// WHOISEntity describes a contact or organization from an RDAP response.
type WHOISEntity struct {
	Handle  string   `json:"handle,omitempty"`
	Name    string   `json:"name,omitempty"`
	Roles   []string `json:"roles,omitempty"`
	Email   string   `json:"email,omitempty"`
	Phone   string   `json:"phone,omitempty"`
	Address string   `json:"address,omitempty"`
}

// WHOISResult contains structured RDAP, BGP/ASN, and reverse DNS details for an external IP.
type WHOISResult struct {
	IP            string        `json:"ip"`
	CountryCode   string        `json:"countryCode,omitempty"`
	CountryName   string        `json:"countryName,omitempty"`
	PTR           []string      `json:"ptr,omitempty"`
	ASN           string        `json:"asn,omitempty"`
	ASName        string        `json:"asName,omitempty"`
	BGPPrefix     string        `json:"bgpPrefix,omitempty"`
	RIR           string        `json:"rir,omitempty"`
	AllocatedDate string        `json:"allocatedDate,omitempty"`
	NetworkName   string        `json:"networkName,omitempty"`
	Handle        string        `json:"handle,omitempty"`
	NetworkType   string        `json:"networkType,omitempty"`
	StartAddress  string        `json:"startAddress,omitempty"`
	EndAddress    string        `json:"endAddress,omitempty"`
	CIDRs         []string      `json:"cidrs,omitempty"`
	Status        []string      `json:"status,omitempty"`
	RegisteredAt  string        `json:"registeredAt,omitempty"`
	LastChangedAt string        `json:"lastChangedAt,omitempty"`
	Organization  string        `json:"organization,omitempty"`
	AbuseEmails   []string      `json:"abuseEmails,omitempty"`
	Entities      []WHOISEntity `json:"entities,omitempty"`
	Remarks       []string      `json:"remarks,omitempty"`
	RDAPURL       string        `json:"rdapUrl,omitempty"`
	RDAPError     string        `json:"rdapError,omitempty"`
	Cached        bool          `json:"cached,omitempty"`
	FetchedAt     time.Time     `json:"fetchedAt"`
}

// DNSLookup abstracts TXT and PTR lookups for testing.
type DNSLookup interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

type cachedOrigin struct {
	origin    Origin
	expiresAt time.Time
}

type cachedWhois struct {
	result    WHOISResult
	expiresAt time.Time
}

// Service resolves IP internal/external classification, country origin, and RDAP/WHOIS metadata
// with bounded in-memory TTL caching and SSRF protections.
type Service struct {
	dns         DNSLookup
	httpClient  *http.Client
	rdapBaseURL string
	now         func() time.Time

	mu          sync.RWMutex
	originCache map[netip.Addr]cachedOrigin
	whoisCache  map[netip.Addr]cachedWhois
}

// NewService constructs a production IP intelligence Service with hardened HTTP redirects and timeouts.
func NewService() *Service {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %s", host)
			}
			var v4s, v6s []netip.Addr
			for _, ip := range ips {
				ip = ip.Unmap()
				if IsInternal(ip, nil) {
					return nil, fmt.Errorf("blocked outbound connection to non-public IP %s", ip)
				}
				if ip.Is4() {
					v4s = append(v4s, ip)
				} else {
					v6s = append(v6s, ip)
				}
			}
			ordered := append(v4s, v6s...)
			var lastErr error
			for _, ip := range ordered {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}

	hc := &http.Client{
		Timeout:   12 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			scheme := strings.ToLower(req.URL.Scheme)
			if scheme != "https" && scheme != "http" {
				return fmt.Errorf("disallowed redirect scheme %q", scheme)
			}
			return nil
		},
	}

	return &Service{
		dns:         net.DefaultResolver,
		httpClient:  hc,
		rdapBaseURL: defaultRDAPBaseURL,
		now:         time.Now,
		originCache: make(map[netip.Addr]cachedOrigin),
		whoisCache:  make(map[netip.Addr]cachedWhois),
	}
}

// NewServiceWithDeps constructs a Service with custom DNS/HTTP dependencies (intended for tests).
func NewServiceWithDeps(dnsLookup DNSLookup, hc *http.Client, rdapBaseURL string) *Service {
	if dnsLookup == nil {
		dnsLookup = net.DefaultResolver
	}
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	if rdapBaseURL == "" {
		rdapBaseURL = defaultRDAPBaseURL
	}
	return &Service{
		dns:         dnsLookup,
		httpClient:  hc,
		rdapBaseURL: strings.TrimRight(rdapBaseURL, "/") + "/",
		now:         time.Now,
		originCache: make(map[netip.Addr]cachedOrigin),
		whoisCache:  make(map[netip.Addr]cachedWhois),
	}
}

// ParseIP parses and unmaps a raw IP string into a netip.Addr.
func ParseIP(raw string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, ErrInvalidIP
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return netip.Addr{}, ErrInvalidIP
	}
	return addr.Unmap(), nil
}

// IsInternal reports whether ip is a private, loopback, link-local, CGNAT, reserved,
// or admin-configured trusted LAN address.
func IsInternal(ip netip.Addr, trustedLAN []netip.Prefix) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsPrivate() ||
		ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	for _, p := range trustedLAN {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ResolveOrigins classifies and resolves originating countries for a batch of IP strings.
// Internal/LAN IPs are resolved locally with zero network calls.
// External IPs are resolved concurrently (cached for 24h) within a short batch budget.
func (s *Service) ResolveOrigins(ctx context.Context, rawIPs []string, trustedLAN []netip.Prefix) map[string]Origin {
	out := make(map[string]Origin, len(rawIPs))
	if len(rawIPs) == 0 {
		return out
	}

	type pendingItem struct {
		raw  string
		addr netip.Addr
	}
	seenAddr := make(map[netip.Addr]bool)
	byAddr := make(map[netip.Addr][]string)
	var toLookup []pendingItem

	now := s.now()
	for _, raw := range rawIPs {
		if _, exists := out[raw]; exists {
			continue
		}
		addr, err := ParseIP(raw)
		if err != nil {
			continue
		}
		if IsInternal(addr, trustedLAN) {
			out[raw] = Origin{
				IsLocal:     true,
				CountryCode: "LAN",
				CountryName: "LAN",
			}
			continue
		}
		if cached, ok := s.getOriginCache(addr, now); ok {
			out[raw] = cached
			continue
		}
		byAddr[addr] = append(byAddr[addr], raw)
		if !seenAddr[addr] {
			seenAddr[addr] = true
			toLookup = append(toLookup, pendingItem{raw: raw, addr: addr})
		}
	}

	if len(toLookup) == 0 {
		return out
	}

	batchCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	const maxWorkers = 8
	sem := make(chan struct{}, maxWorkers)
	var (
		wg      sync.WaitGroup
		resMu   sync.Mutex
		results = make(map[netip.Addr]Origin, len(toLookup))
	)

	for _, item := range toLookup {
		wg.Add(1)
		go func(addr netip.Addr) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-batchCtx.Done():
				return
			}

			ipCtx, ipCancel := context.WithTimeout(batchCtx, 1500*time.Millisecond)
			cymru, err := s.lookupCymruOrigin(ipCtx, addr)
			ipCancel()

			var origin Origin
			ttl := originNegCacheTTL
			if err == nil && cymru.countryCode != "" {
				origin = Origin{
					IsLocal:     false,
					CountryCode: cymru.countryCode,
					CountryName: CountryName(cymru.countryCode),
				}
				ttl = originCacheTTL
			}
			s.setOriginCache(addr, origin, ttl)

			resMu.Lock()
			results[addr] = origin
			resMu.Unlock()
		}(item.addr)
	}
	wg.Wait()

	for addr, raws := range byAddr {
		origin := results[addr]
		for _, raw := range raws {
			out[raw] = origin
		}
	}
	return out
}

// LookupWHOIS performs a cached RDAP + Team Cymru BGP/ASN + reverse DNS lookup for a public IP.
func (s *Service) LookupWHOIS(ctx context.Context, rawIP string, trustedLAN []netip.Prefix) (WHOISResult, error) {
	addr, err := ParseIP(rawIP)
	if err != nil {
		return WHOISResult{}, ErrInvalidIP
	}
	if IsInternal(addr, trustedLAN) {
		return WHOISResult{}, ErrInternalIP
	}

	now := s.now()
	if cached, ok := s.getWhoisCache(addr, now); ok {
		cached.Cached = true
		return cached, nil
	}

	lookupCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	var (
		cymru    cymruRecord
		cymruErr error
		asName   string
		ptrs     []string
		rdapData rdapSummary
		rdapErr  error
	)

	// Resolve BGP/RIR origin (fast DNS TXT) and PTR concurrently first so RDAP can hit
	// the authoritative RIR directly instead of stalling on rdap.org redirects.
	var preWG sync.WaitGroup
	preWG.Add(2)
	go func() {
		defer preWG.Done()
		cymruCtx, cymruCancel := context.WithTimeout(lookupCtx, 2*time.Second)
		defer cymruCancel()
		cymru, cymruErr = s.lookupCymruOrigin(cymruCtx, addr)
	}()
	go func() {
		defer preWG.Done()
		ptrCtx, ptrCancel := context.WithTimeout(lookupCtx, 2500*time.Millisecond)
		defer ptrCancel()
		if names, err := s.dns.LookupAddr(ptrCtx, addr.String()); err == nil {
			for _, n := range names {
				n = strings.TrimSuffix(strings.TrimSpace(n), ".")
				if n != "" {
					ptrs = append(ptrs, n)
				}
			}
		}
	}()
	preWG.Wait()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rdapData, rdapErr = s.fetchRDAP(lookupCtx, addr, cymru.rir)
	}()
	if cymruErr == nil && cymru.asn != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if name, err := s.lookupCymruASNName(lookupCtx, cymru.asn); err == nil {
				asName = name
			}
		}()
	}
	wg.Wait()

	if rdapErr != nil && cymruErr != nil && len(ptrs) == 0 {
		return WHOISResult{}, fmt.Errorf("WHOIS lookup failed: %w", rdapErr)
	}

	res := WHOISResult{
		IP:            addr.String(),
		PTR:           ptrs,
		BGPPrefix:     cymru.bgpPrefix,
		RIR:           strings.ToUpper(cymru.rir),
		AllocatedDate: cymru.allocatedDate,
		ASName:        asName,
		NetworkName:   rdapData.name,
		Handle:        rdapData.handle,
		NetworkType:   rdapData.networkType,
		StartAddress:  rdapData.startAddress,
		EndAddress:    rdapData.endAddress,
		CIDRs:         rdapData.cidrs,
		Status:        rdapData.status,
		RegisteredAt:  rdapData.registeredAt,
		LastChangedAt: rdapData.lastChangedAt,
		Organization:  rdapData.organization,
		AbuseEmails:   rdapData.abuseEmails,
		Entities:      rdapData.entities,
		Remarks:       rdapData.remarks,
		RDAPURL:       rdapData.rdapURL,
		FetchedAt:     s.now().UTC(),
	}
	if cymru.asn != "" {
		res.ASN = "AS" + cymru.asn
	}
	if rdapErr != nil {
		res.RDAPError = rdapErr.Error()
	}

	// Prefer RDAP country code when present, falling back to Team Cymru RIR country code.
	cc := normalizeCountryCode(rdapData.countryCode)
	if cc == "" {
		cc = normalizeCountryCode(cymru.countryCode)
	}
	if cc != "" {
		res.CountryCode = cc
		res.CountryName = CountryName(cc)
		s.setOriginCache(addr, Origin{
			IsLocal:     false,
			CountryCode: cc,
			CountryName: res.CountryName,
		}, originCacheTTL)
	}

	if rdapErr == nil {
		s.setWhoisCache(addr, res)
	}
	return res, nil
}

func (s *Service) getOriginCache(addr netip.Addr, now time.Time) (Origin, bool) {
	s.mu.RLock()
	entry, ok := s.originCache[addr]
	s.mu.RUnlock()
	if !ok || now.After(entry.expiresAt) {
		return Origin{}, false
	}
	return entry.origin, true
}

func (s *Service) setOriginCache(addr netip.Addr, origin Origin, ttl time.Duration) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.originCache) >= maxOriginCacheSize {
		for k, v := range s.originCache {
			if now.After(v.expiresAt) {
				delete(s.originCache, k)
			}
		}
		if len(s.originCache) >= maxOriginCacheSize {
			// Clear oldest quarter by simple bounded eviction.
			i := 0
			for k := range s.originCache {
				delete(s.originCache, k)
				i++
				if i >= maxOriginCacheSize/4 {
					break
				}
			}
		}
	}
	s.originCache[addr] = cachedOrigin{
		origin:    origin,
		expiresAt: now.Add(ttl),
	}
}

func (s *Service) getWhoisCache(addr netip.Addr, now time.Time) (WHOISResult, bool) {
	s.mu.RLock()
	entry, ok := s.whoisCache[addr]
	s.mu.RUnlock()
	if !ok || now.After(entry.expiresAt) {
		return WHOISResult{}, false
	}
	return entry.result, true
}

func (s *Service) setWhoisCache(addr netip.Addr, res WHOISResult) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.whoisCache) >= maxWhoisCacheSize {
		for k, v := range s.whoisCache {
			if now.After(v.expiresAt) {
				delete(s.whoisCache, k)
			}
		}
		if len(s.whoisCache) >= maxWhoisCacheSize {
			i := 0
			for k := range s.whoisCache {
				delete(s.whoisCache, k)
				i++
				if i >= maxWhoisCacheSize/4 {
					break
				}
			}
		}
	}
	s.whoisCache[addr] = cachedWhois{
		result:    res,
		expiresAt: now.Add(whoisCacheTTL),
	}
}

// --- Team Cymru DNS-based BGP/ASN/Country lookup ---

type cymruRecord struct {
	asn           string
	bgpPrefix     string
	countryCode   string
	rir           string
	allocatedDate string
}

func cymruOriginQueryName(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", b[3], b[2], b[1], b[0])
	}
	b := addr.As16()
	const hexDigits = "0123456789abcdef"
	parts := make([]byte, 0, 64+len("origin6.asn.cymru.com"))
	for i := 15; i >= 0; i-- {
		lo := b[i] & 0x0f
		hi := (b[i] >> 4) & 0x0f
		parts = append(parts, hexDigits[lo], '.', hexDigits[hi], '.')
	}
	parts = append(parts, "origin6.asn.cymru.com"...)
	return string(parts)
}

func (s *Service) lookupCymruOrigin(ctx context.Context, addr netip.Addr) (cymruRecord, error) {
	qname := cymruOriginQueryName(addr)
	txts, err := s.dns.LookupTXT(ctx, qname)
	if err != nil {
		return cymruRecord{}, err
	}
	for _, txt := range txts {
		rec, ok := parseCymruOriginTXT(txt)
		if ok {
			return rec, nil
		}
	}
	return cymruRecord{}, errors.New("no valid cymru origin TXT record")
}

func parseCymruOriginTXT(txt string) (cymruRecord, bool) {
	// Format: "15169 | 8.8.8.0/24 | US | arin | 2023-12-28"
	parts := strings.Split(txt, "|")
	if len(parts) < 3 {
		return cymruRecord{}, false
	}
	asnField := strings.TrimSpace(parts[0])
	if fields := strings.Fields(asnField); len(fields) > 0 {
		asnField = strings.TrimPrefix(strings.ToUpper(fields[0]), "AS")
	}
	rec := cymruRecord{
		asn:         asnField,
		bgpPrefix:   strings.TrimSpace(parts[1]),
		countryCode: normalizeCountryCode(parts[2]),
	}
	if len(parts) >= 4 {
		rec.rir = strings.TrimSpace(parts[3])
	}
	if len(parts) >= 5 {
		rec.allocatedDate = strings.TrimSpace(parts[4])
	}
	if rec.asn == "" && rec.countryCode == "" && rec.bgpPrefix == "" {
		return cymruRecord{}, false
	}
	return rec, true
}

func (s *Service) lookupCymruASNName(ctx context.Context, asn string) (string, error) {
	asn = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(asn)), "AS")
	if asn == "" {
		return "", errors.New("empty ASN")
	}
	qname := fmt.Sprintf("AS%s.asn.cymru.com", asn)
	txts, err := s.dns.LookupTXT(ctx, qname)
	if err != nil {
		return "", err
	}
	for _, txt := range txts {
		// Format: "15169 | US | arin | 2000-03-30 | GOOGLE, US"
		parts := strings.Split(txt, "|")
		if len(parts) >= 5 {
			if name := strings.TrimSpace(parts[4]); name != "" {
				return name, nil
			}
		}
	}
	return "", errors.New("no ASN name found")
}

// --- RDAP (RFC 9083) lookup & jCard parser ---

type rdapSummary struct {
	handle        string
	name          string
	networkType   string
	countryCode   string
	startAddress  string
	endAddress    string
	cidrs         []string
	status        []string
	registeredAt  string
	lastChangedAt string
	organization  string
	abuseEmails   []string
	entities      []WHOISEntity
	remarks       []string
	rdapURL       string
}

type rdapResponse struct {
	Handle       string           `json:"handle"`
	Name         string           `json:"name"`
	Type         string           `json:"type"`
	Country      string           `json:"country"`
	StartAddress string           `json:"startAddress"`
	EndAddress   string           `json:"endAddress"`
	Status       []string         `json:"status"`
	CIDR0        []rdapCIDR       `json:"cidr0_cidrs"`
	Events       []rdapEvent      `json:"events"`
	Entities     []rdapEntity     `json:"entities"`
	Remarks      []rdapRemark     `json:"remarks"`
}

type rdapCIDR struct {
	V4Prefix string `json:"v4prefix"`
	V6Prefix string `json:"v6prefix"`
	Length   int    `json:"length"`
}

type rdapEvent struct {
	Action string `json:"eventAction"`
	Date   string `json:"eventDate"`
}

type rdapRemark struct {
	Title       string   `json:"title"`
	Description []string `json:"description"`
}

type rdapEntity struct {
	Handle     string            `json:"handle"`
	Roles      []string          `json:"roles"`
	VCardArray []json.RawMessage `json:"vcardArray"`
	Entities   []rdapEntity      `json:"entities"`
}

func rirRDAPBaseURL(rir string) string {
	switch strings.ToLower(strings.TrimSpace(rir)) {
	case "apnic":
		return "https://rdap.apnic.net/ip/"
	case "arin":
		return "https://rdap.arin.net/registry/ip/"
	case "ripencc", "ripe":
		return "https://rdap.db.ripe.net/ip/"
	case "lacnic":
		return "https://rdap.lacnic.net/rdap/ip/"
	case "afrinic":
		return "https://rdap.afrinic.net/rdap/ip/"
	default:
		return ""
	}
}

func (s *Service) fetchRDAP(ctx context.Context, addr netip.Addr, rir string) (rdapSummary, error) {
	if s.rdapBaseURL != defaultRDAPBaseURL {
		return s.fetchRDAPFrom(ctx, s.rdapBaseURL, addr)
	}
	if direct := rirRDAPBaseURL(rir); direct != "" {
		res, err := s.fetchRDAPFrom(ctx, direct, addr)
		if err == nil {
			return res, nil
		}
		if ctx.Err() != nil {
			return rdapSummary{}, err
		}
		fbRes, fbErr := s.fetchRDAPFrom(ctx, s.rdapBaseURL, addr)
		if fbErr == nil {
			return fbRes, nil
		}
		return rdapSummary{}, err
	}
	return s.fetchRDAPFrom(ctx, s.rdapBaseURL, addr)
}

func (s *Service) fetchRDAPFrom(ctx context.Context, baseURL string, addr netip.Addr) (rdapSummary, error) {
	targetURL := baseURL + url.PathEscape(addr.String())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return rdapSummary{}, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "SecureDNS-WHOIS/2.0")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return rdapSummary{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return rdapSummary{}, fmt.Errorf("RDAP server returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRDAPResponseSize))
	if err != nil {
		return rdapSummary{}, err
	}

	var parsed rdapResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return rdapSummary{}, fmt.Errorf("decoding RDAP JSON: %w", err)
	}

	out := rdapSummary{
		handle:       strings.TrimSpace(parsed.Handle),
		name:         strings.TrimSpace(parsed.Name),
		networkType:  strings.TrimSpace(parsed.Type),
		countryCode:  normalizeCountryCode(parsed.Country),
		startAddress: strings.TrimSpace(parsed.StartAddress),
		endAddress:   strings.TrimSpace(parsed.EndAddress),
		status:       cleanStrings(parsed.Status),
	}
	if resp.Request != nil && resp.Request.URL != nil {
		out.rdapURL = resp.Request.URL.String()
	}

	for _, c := range parsed.CIDR0 {
		if c.V4Prefix != "" && c.Length >= 0 {
			out.cidrs = append(out.cidrs, fmt.Sprintf("%s/%d", c.V4Prefix, c.Length))
		} else if c.V6Prefix != "" && c.Length >= 0 {
			out.cidrs = append(out.cidrs, fmt.Sprintf("%s/%d", c.V6Prefix, c.Length))
		}
	}

	for _, ev := range parsed.Events {
		action := strings.ToLower(strings.TrimSpace(ev.Action))
		date := strings.TrimSpace(ev.Date)
		if date == "" {
			continue
		}
		switch action {
		case "registration":
			if out.registeredAt == "" {
				out.registeredAt = date
			}
		case "last changed":
			if out.lastChangedAt == "" {
				out.lastChangedAt = date
			}
		}
	}

	for _, rem := range parsed.Remarks {
		lines := cleanStrings(rem.Description)
		if len(lines) == 0 {
			continue
		}
		joined := strings.Join(lines, " ")
		if len(joined) > 400 {
			joined = joined[:400] + "..."
		}
		if t := strings.TrimSpace(rem.Title); t != "" {
			out.remarks = append(out.remarks, t+": "+joined)
		} else {
			out.remarks = append(out.remarks, joined)
		}
		if len(out.remarks) >= 6 {
			break
		}
	}

	abuseSet := make(map[string]struct{})
	seenEntity := make(map[string]struct{})
	var fallbackCountry string

	var walkEntities func(list []rdapEntity, depth int)
	walkEntities = func(list []rdapEntity, depth int) {
		if depth > 4 {
			return
		}
		for _, e := range list {
			vc := parseJCard(e.VCardArray)
			roles := cleanStrings(e.Roles)

			hasAbuseRole := false
			hasRegistrantRole := false
			for _, r := range roles {
				lr := strings.ToLower(r)
				if lr == "abuse" {
					hasAbuseRole = true
				}
				if lr == "registrant" || lr == "administrative" {
					hasRegistrantRole = true
				}
			}

			if hasAbuseRole {
				for _, email := range vc.emails {
					abuseSet[strings.ToLower(email)] = struct{}{}
				}
			}
			if out.organization == "" && vc.name != "" && (hasRegistrantRole || len(roles) == 0) {
				out.organization = vc.name
			}
			if fallbackCountry == "" && vc.countryCode != "" {
				fallbackCountry = vc.countryCode
			}

			if (vc.name != "" || vc.email != "" || e.Handle != "") && len(out.entities) < 12 {
				key := strings.ToLower(e.Handle + "|" + vc.name + "|" + vc.email + "|" + strings.Join(roles, ","))
				if _, dup := seenEntity[key]; !dup {
					seenEntity[key] = struct{}{}
					out.entities = append(out.entities, WHOISEntity{
						Handle:  strings.TrimSpace(e.Handle),
						Name:    vc.name,
						Roles:   roles,
						Email:   vc.email,
						Phone:   vc.phone,
						Address: vc.address,
					})
				}
			}

			if len(e.Entities) > 0 {
				walkEntities(e.Entities, depth+1)
			}
		}
	}
	walkEntities(parsed.Entities, 0)

	if out.organization == "" && len(out.entities) > 0 {
		for _, e := range out.entities {
			if e.Name != "" {
				out.organization = e.Name
				break
			}
		}
	}
	if out.countryCode == "" && fallbackCountry != "" {
		out.countryCode = fallbackCountry
	}
	if len(abuseSet) > 0 {
		for email := range abuseSet {
			out.abuseEmails = append(out.abuseEmails, email)
		}
		sort.Strings(out.abuseEmails)
	}

	return out, nil
}

type parsedVCard struct {
	name        string
	email       string
	emails      []string
	phone       string
	address     string
	countryCode string
}

func parseJCard(raw []json.RawMessage) parsedVCard {
	var out parsedVCard
	if len(raw) < 2 {
		return out
	}
	var props [][]json.RawMessage
	if err := json.Unmarshal(raw[1], &props); err != nil {
		return out
	}
	seenEmail := make(map[string]struct{})
	hasPreferredEmail := false
	for _, prop := range props {
		if len(prop) < 4 {
			continue
		}
		var propName string
		if err := json.Unmarshal(prop[0], &propName); err != nil {
			continue
		}
		propName = strings.ToLower(strings.TrimSpace(propName))
		switch propName {
		case "fn":
			if out.name == "" {
				out.name = jcardTextValue(prop[3])
			}
		case "org":
			if out.name == "" {
				out.name = jcardTextValue(prop[3])
			}
		case "email":
			if email := jcardTextValue(prop[3]); email != "" {
				lower := strings.ToLower(email)
				if _, dup := seenEmail[lower]; !dup {
					seenEmail[lower] = struct{}{}
					out.emails = append(out.emails, email)
				}
				isPreferred := false
				var params map[string]any
				if err := json.Unmarshal(prop[1], &params); err == nil {
					switch p := params["pref"].(type) {
					case string:
						isPreferred = strings.TrimSpace(p) == "1"
					case float64:
						isPreferred = p == 1
					}
				}
				if out.email == "" || (isPreferred && !hasPreferredEmail) {
					out.email = email
					if isPreferred {
						hasPreferredEmail = true
					}
				}
			}
		case "tel":
			if out.phone == "" {
				out.phone = strings.TrimPrefix(jcardTextValue(prop[3]), "tel:")
			}
		case "adr":
			// Check params.cc (RFC 8605, used by ARIN) and params.label (common in ARIN/RIPE jCards)
			var params map[string]any
			if err := json.Unmarshal(prop[1], &params); err == nil {
				if ccRaw, ok := params["cc"].(string); ok && out.countryCode == "" {
					if cc := normalizeCountryCode(ccRaw); cc != "" {
						out.countryCode = cc
					}
				}
				if lbl, ok := params["label"].(string); ok && strings.TrimSpace(lbl) != "" && out.address == "" {
					out.address = strings.Join(strings.Fields(strings.ReplaceAll(lbl, "\n", ", ")), " ")
				}
			}
			var adrParts []any
			if err := json.Unmarshal(prop[3], &adrParts); err == nil {
				var nonEmpty []string
				for _, part := range adrParts {
					if s, ok := part.(string); ok {
						s = strings.TrimSpace(s)
						if s != "" {
							nonEmpty = append(nonEmpty, s)
						}
					}
				}
				if out.address == "" && len(nonEmpty) > 0 {
					out.address = strings.Join(nonEmpty, ", ")
				}
				if out.countryCode == "" && len(adrParts) >= 7 {
					if s, ok := adrParts[6].(string); ok {
						if cc := normalizeCountryCode(s); cc != "" {
							out.countryCode = cc
						}
					}
				}
			}
		}
	}
	return out
}

func jcardTextValue(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil {
		return strings.TrimSpace(strings.Join(cleanStrings(arr), ", "))
	}
	return ""
}

func cleanStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

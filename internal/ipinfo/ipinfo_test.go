package ipinfo

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
)

type fakeDNS struct {
	txts     map[string][]string
	ptrs     map[string][]string
	txtCalls atomic.Int32
}

func (f *fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.txtCalls.Add(1)
	if v, ok := f.txts[name]; ok {
		return v, nil
	}
	return nil, errors.New("not found")
}

func (f *fakeDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if v, ok := f.ptrs[addr]; ok {
		return v, nil
	}
	return nil, errors.New("not found")
}

func TestIsInternal(t *testing.T) {
	customLAN := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("100.100.0.0/16")}

	cases := []struct {
		ip       string
		internal bool
	}{
		{"10.1.1.84", true},
		{"192.168.1.50", true},
		{"172.16.0.1", true},
		{"127.0.0.1", true},
		{"::1", true},
		{"fd00::1", true},
		{"fe80::1", true},
		{"100.64.200.5", true},
		{"198.18.200.5", true},
		{"100.100.1.5", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"167.94.138.45", false},
		{"2001:4860:4860::8888", false},
	}

	for _, tc := range cases {
		addr, err := ParseIP(tc.ip)
		if err != nil {
			t.Fatalf("ParseIP(%q) failed: %v", tc.ip, err)
		}
		if got := IsInternal(addr, customLAN); got != tc.internal {
			t.Errorf("IsInternal(%q) = %v, want %v", tc.ip, got, tc.internal)
		}
	}
}

func TestCymruQueryNames(t *testing.T) {
	v4 := netip.MustParseAddr("1.2.3.4")
	if got := cymruOriginQueryName(v4); got != "4.3.2.1.origin.asn.cymru.com" {
		t.Fatalf("IPv4 query name = %q", got)
	}

	v6 := netip.MustParseAddr("2001:4860::")
	wantV6 := "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.1.0.0.2.origin6.asn.cymru.com"
	if got := cymruOriginQueryName(v6); got != wantV6 {
		t.Fatalf("IPv6 query name = %q, want %q", got, wantV6)
	}
}

func TestResolveOriginsAndCaching(t *testing.T) {
	dns := &fakeDNS{
		txts: map[string][]string{
			"8.8.8.8.origin.asn.cymru.com": {"15169 | 8.8.8.0/24 | US | arin | 2023-12-28"},
			"1.1.1.1.origin.asn.cymru.com": {"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"},
		},
	}
	svc := NewServiceWithDeps(dns, nil, "")

	ips := []string{"10.1.1.50", "8.8.8.8", "8.8.8.8", "1.1.1.1", "192.168.1.1", "203.0.113.5"}
	res := svc.ResolveOrigins(context.Background(), ips, nil)

	if !res["10.1.1.50"].IsLocal || res["10.1.1.50"].CountryCode != "LAN" {
		t.Fatalf("expected 10.1.1.50 to be LAN, got %+v", res["10.1.1.50"])
	}
	if !res["192.168.1.1"].IsLocal || res["192.168.1.1"].CountryName != "LAN" {
		t.Fatalf("expected 192.168.1.1 to be LAN, got %+v", res["192.168.1.1"])
	}
	if res["8.8.8.8"].IsLocal || res["8.8.8.8"].CountryCode != "US" || res["8.8.8.8"].CountryName != "United States" {
		t.Fatalf("unexpected origin for 8.8.8.8: %+v", res["8.8.8.8"])
	}
	if res["1.1.1.1"].IsLocal || res["1.1.1.1"].CountryCode != "AU" || res["1.1.1.1"].CountryName != "Australia" {
		t.Fatalf("unexpected origin for 1.1.1.1: %+v", res["1.1.1.1"])
	}
	if calls := dns.txtCalls.Load(); calls != 2 {
		t.Fatalf("expected exactly 2 DNS TXT lookups (deduped external IPs only), got %d", calls)
	}

	// Second call should hit cache with 0 additional DNS lookups.
	_ = svc.ResolveOrigins(context.Background(), ips, nil)
	if calls := dns.txtCalls.Load(); calls != 2 {
		t.Fatalf("expected cached origin lookups with 0 new DNS calls, got %d total", calls)
	}
}

func TestLookupWHOIS(t *testing.T) {
	var rdapHits atomic.Int32
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rdapHits.Add(1)
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write([]byte(`{
			"handle": "NET-8-8-8-0-2",
			"name": "GOGL",
			"type": "DIRECT ALLOCATION",
			"startAddress": "8.8.8.0",
			"endAddress": "8.8.8.255",
			"status": ["active"],
			"cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
			"events": [
				{"eventAction": "registration", "eventDate": "2023-12-28T00:00:00Z"},
				{"eventAction": "last changed", "eventDate": "2024-01-15T12:00:00Z"}
			],
			"remarks": [{"title": "Notes", "description": ["Public DNS resolver"]}],
			"entities": [
				{
					"handle": "GOGL",
					"roles": ["registrant"],
					"vcardArray": ["vcard", [
						["version", {}, "text", "4.0"],
						["fn", {}, "text", "Google LLC"],
						["adr", {"cc": "US", "label": "1600 Amphitheatre Pkwy\nMountain View CA"}, "text", ["", "", "", "", "", "", ""]]
					]],
					"entities": [
						{
							"handle": "ABUSE5250-ARIN",
							"roles": ["abuse"],
							"vcardArray": ["vcard", [
								["version", {}, "text", "4.0"],
								["fn", {}, "text", "Abuse"],
								["email", {}, "text", "network-abuse@google.com"]
							]]
						}
					]
				}
			]
		}`))
	}))
	defer rdapSrv.Close()

	dns := &fakeDNS{
		txts: map[string][]string{
			"8.8.8.8.origin.asn.cymru.com": {"15169 | 8.8.8.0/24 | US | arin | 2023-12-28"},
			"AS15169.asn.cymru.com":        {"15169 | US | arin | 2000-03-30 | GOOGLE, US"},
		},
		ptrs: map[string][]string{
			"8.8.8.8": {"dns.google."},
		},
	}

	svc := NewServiceWithDeps(dns, rdapSrv.Client(), rdapSrv.URL+"/ip/")

	// Internal and invalid IPs must be rejected.
	if _, err := svc.LookupWHOIS(context.Background(), "10.1.1.84", nil); !errors.Is(err, ErrInternalIP) {
		t.Fatalf("expected ErrInternalIP for 10.1.1.84, got %v", err)
	}
	if _, err := svc.LookupWHOIS(context.Background(), "not-an-ip", nil); !errors.Is(err, ErrInvalidIP) {
		t.Fatalf("expected ErrInvalidIP for invalid IP, got %v", err)
	}

	res, err := svc.LookupWHOIS(context.Background(), "8.8.8.8", nil)
	if err != nil {
		t.Fatalf("LookupWHOIS failed: %v", err)
	}
	if res.CountryCode != "US" || res.CountryName != "United States" {
		t.Fatalf("unexpected country: %s (%s)", res.CountryCode, res.CountryName)
	}
	if res.ASN != "AS15169" || res.ASName != "GOOGLE, US" || res.BGPPrefix != "8.8.8.0/24" || res.RIR != "ARIN" {
		t.Fatalf("unexpected ASN metadata: %+v", res)
	}
	if len(res.PTR) != 1 || res.PTR[0] != "dns.google" {
		t.Fatalf("unexpected PTR: %+v", res.PTR)
	}
	if res.Organization != "Google LLC" || res.NetworkName != "GOGL" || res.Handle != "NET-8-8-8-0-2" {
		t.Fatalf("unexpected RDAP org/net: %+v", res)
	}
	if len(res.AbuseEmails) != 1 || res.AbuseEmails[0] != "network-abuse@google.com" {
		t.Fatalf("unexpected abuse emails: %+v", res.AbuseEmails)
	}
	if res.Cached {
		t.Fatalf("expected Cached=false on initial lookup")
	}

	// Second call should be served from cache without hitting RDAP again.
	res2, err := svc.LookupWHOIS(context.Background(), "8.8.8.8", nil)
	if err != nil || !res2.Cached {
		t.Fatalf("expected cached WHOIS result on second call, got cached=%v err=%v", res2.Cached, err)
	}
	if rdapHits.Load() != 1 {
		t.Fatalf("expected 1 RDAP HTTP request, got %d", rdapHits.Load())
	}
}

func TestRirRDAPBaseURL(t *testing.T) {
	cases := map[string]string{
		"apnic":   "https://rdap.apnic.net/ip/",
		"APNIC":   "https://rdap.apnic.net/ip/",
		"arin":    "https://rdap.arin.net/registry/ip/",
		"ripencc": "https://rdap.db.ripe.net/ip/",
		"ripe":    "https://rdap.db.ripe.net/ip/",
		"lacnic":  "https://rdap.lacnic.net/rdap/ip/",
		"afrinic": "https://rdap.afrinic.net/rdap/ip/",
		"unknown": "",
		"":        "",
	}
	for rir, want := range cases {
		if got := rirRDAPBaseURL(rir); got != want {
			t.Errorf("rirRDAPBaseURL(%q) = %q, want %q", rir, got, want)
		}
	}
}

func TestLookupWHOISAPNICMultiEmailAndNoCacheOnError(t *testing.T) {
	var failRDAP atomic.Bool
	failRDAP.Store(true)
	var rdapHits atomic.Int32

	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rdapHits.Add(1)
		if failRDAP.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write([]byte(`{
			"country": "NZ",
			"name": "SPARKNZ",
			"handle": "122.56.0.0 - 122.63.255.255",
			"startAddress": "122.56.0.0",
			"endAddress": "122.63.255.255",
			"entities": [
				{
					"handle": "ORG-SNZT1-AP",
					"roles": ["registrant"],
					"vcardArray": ["vcard", [
						["version", {}, "text", "4.0"],
						["fn", {}, "text", "Spark New Zealand Trading Limited"],
						["email", {}, "text", "SparkNZInternetRegistry@spark.co.nz"]
					]]
				},
				{
					"handle": "IRT-SPARK-NZ",
					"roles": ["abuse"],
					"vcardArray": ["vcard", [
						["version", {}, "text", "4.0"],
						["fn", {}, "text", "IRT-SPARK-NZ"],
						["email", {}, "text", "sir@spark.co.nz"],
						["email", {"pref": "1"}, "text", "abuse@xtra.co.nz"]
					]]
				}
			]
		}`))
	}))
	defer rdapSrv.Close()

	dns := &fakeDNS{
		txts: map[string][]string{
			"103.116.63.122.origin.asn.cymru.com": {"4771 | 122.56.0.0/13 | NZ | apnic | 2008-09-16"},
			"AS4771.asn.cymru.com":                {"4771 | NZ | apnic | 1995-08-01 | SPARKNZ, NZ"},
		},
	}

	svc := NewServiceWithDeps(dns, rdapSrv.Client(), rdapSrv.URL+"/ip/")

	// First call: RDAP fails with 500, should still return BGP/ASN data with RDAPError and NOT cache.
	partial, err := svc.LookupWHOIS(context.Background(), "122.63.116.103", nil)
	if err != nil {
		t.Fatalf("expected partial result on RDAP error, got err=%v", err)
	}
	if partial.RDAPError == "" || partial.ASN != "AS4771" {
		t.Fatalf("expected RDAPError and AS4771 on partial result, got %+v", partial)
	}

	// Second call: RDAP recovers, must retry (not serve cached failure) and parse multi-email pref=1.
	failRDAP.Store(false)
	full, err := svc.LookupWHOIS(context.Background(), "122.63.116.103", nil)
	if err != nil {
		t.Fatalf("expected full result after RDAP recovery, got %v", err)
	}
	if rdapHits.Load() != 2 {
		t.Fatalf("expected 2 RDAP requests (failed response must not be cached), got %d", rdapHits.Load())
	}
	if full.RDAPError != "" || full.Cached {
		t.Fatalf("expected fresh non-error result, got rdapError=%q cached=%v", full.RDAPError, full.Cached)
	}
	if full.Organization != "Spark New Zealand Trading Limited" || full.CountryCode != "NZ" {
		t.Fatalf("unexpected org/country: %+v", full)
	}
	if len(full.AbuseEmails) != 2 || full.AbuseEmails[0] != "abuse@xtra.co.nz" || full.AbuseEmails[1] != "sir@spark.co.nz" {
		t.Fatalf("expected both abuse emails, got %+v", full.AbuseEmails)
	}
	var abuseEnt *WHOISEntity
	for i := range full.Entities {
		if full.Entities[i].Handle == "IRT-SPARK-NZ" {
			abuseEnt = &full.Entities[i]
			break
		}
	}
	if abuseEnt == nil || abuseEnt.Email != "abuse@xtra.co.nz" {
		t.Fatalf("expected pref=1 email abuse@xtra.co.nz on IRT-SPARK-NZ entity, got %+v", abuseEnt)
	}

	// Third call should now hit cache.
	cached, err := svc.LookupWHOIS(context.Background(), "122.63.116.103", nil)
	if err != nil || !cached.Cached || rdapHits.Load() != 2 {
		t.Fatalf("expected cached third call with 2 total RDAP hits, got cached=%v hits=%d err=%v", cached.Cached, rdapHits.Load(), err)
	}
}

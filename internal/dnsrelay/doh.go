package dnsrelay

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	dohMediaType   = "application/dns-message"
	maxDoHBodySize = 65535
)

// ServeDoH handles RFC 8484 DNS-over-HTTPS requests (POST application/dns-message and GET ?dns=...).
// Token is extracted from /dns-query/{token} or Host header <token>.<DNS_BASE_DOMAIN>.
// Invalid/paused/revoked tokens receive 404 Not Found with an empty body.
func (r *Relay) ServeDoH(w http.ResponseWriter, req *http.Request) {
	clientIP := r.extractDoHClientIP(req)
	if r.limiter.IsBanned(clientIP) {
		r.recordProbe(clientIP, "DoH", dohProbeLabel(req), "banned_ip")
		w.WriteHeader(http.StatusNotFound)
		return
	}

	token, ok := r.extractDoHToken(req)
	if !ok {
		r.recordInvalidProbe(clientIP, "DoH", dohProbeLabel(req), "doh_missing_token")
		w.WriteHeader(http.StatusNotFound)
		return
	}

	dev, active := r.registry.Lookup(token)
	if !active {
		r.recordInvalidProbe(clientIP, "DoH", dohProbeLabel(req), "doh_invalid_token")
		w.WriteHeader(http.StatusNotFound)
		return
	}

	var wire []byte
	switch req.Method {
	case http.MethodPost:
		ct := strings.ToLower(req.Header.Get("Content-Type"))
		if ct != "" && !strings.Contains(ct, dohMediaType) {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		limited := io.LimitReader(req.Body, maxDoHBodySize+1)
		b, err := io.ReadAll(limited)
		if err != nil || len(b) > maxDoHBodySize || len(b) < 12 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		wire = b
	case http.MethodGet:
		rawParam := req.URL.Query().Get("dns")
		if rawParam == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b, err := base64.RawURLEncoding.DecodeString(rawParam)
		if err != nil {
			b, err = base64.URLEncoding.DecodeString(rawParam)
			if err != nil || len(b) < 12 || len(b) > maxDoHBodySize {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		if len(b) < 12 || len(b) > maxDoHBodySize {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		wire = b
	default:
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	dnsReq := new(dns.Msg)
	if err := dnsReq.Unpack(wire); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	r.registry.RecordQuery(dev.Token)
	qCtx, cancel := context.WithTimeout(req.Context(), 8*time.Second)
	dnsResp, blockedLocal, err := r.forwarder.Forward(qCtx, dnsReq, dev, clientIP)
	cancel()
	if blockedLocal {
		r.registry.RecordBlockedLocalQuery()
	}
	if err != nil {
		dnsResp = new(dns.Msg)
		dnsResp.SetRcode(dnsReq, dns.RcodeServerFailure)
	}

	out, err := dnsResp.Pack()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", dohMediaType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func (r *Relay) extractDoHToken(req *http.Request) (string, bool) {
	// 1. PathValue from Go 1.22+ ServeMux pattern "/dns-query/{token}".
	if tok := strings.TrimSpace(req.PathValue("token")); tok != "" {
		if strings.Contains(tok, "/") || strings.Contains(tok, ".") {
			return "", false
		}
		return strings.ToLower(tok), true
	}

	// 2. Manual path parsing for routers that don't populate PathValue.
	if strings.HasPrefix(req.URL.Path, "/dns-query/") {
		tok := strings.TrimPrefix(req.URL.Path, "/dns-query/")
		tok = strings.TrimSpace(strings.TrimSuffix(tok, "/"))
		if tok != "" && !strings.Contains(tok, "/") && !strings.Contains(tok, ".") {
			return strings.ToLower(tok), true
		}
		if tok != "" {
			return "", false
		}
	}

	// 3. Fallback: Host header <token>.<DNS_BASE_DOMAIN>.
	host := req.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return extractTokenFromSNI(host, r.getBaseDomain())
}

func (r *Relay) extractDoHClientIP(req *http.Request) netip.Addr {
	if r.trustProxy.Load() {
		if cfip := strings.TrimSpace(req.Header.Get("CF-Connecting-IP")); cfip != "" {
			if ip, err := netip.ParseAddr(cfip); err == nil {
				return ip.Unmap()
			}
		}
		if xff := strings.TrimSpace(req.Header.Get("X-Forwarded-For")); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if ip, err := netip.ParseAddr(first); err == nil {
				return ip.Unmap()
			}
		}
		if xri := strings.TrimSpace(req.Header.Get("X-Real-IP")); xri != "" {
			if ip, err := netip.ParseAddr(xri); err == nil {
				return ip.Unmap()
			}
		}
	}
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}

func dohProbeLabel(req *http.Request) string {
	if req.URL != nil && req.URL.Path != "" {
		return req.Host + req.URL.Path
	}
	return req.Host
}

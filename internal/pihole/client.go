package pihole

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"securedns/internal/api"
	"securedns/internal/store"
)

// Client is a Pi-hole v6 REST API client with automatic session authentication and renewal.
type Client struct {
	baseURL    string
	password   string
	httpClient *http.Client

	mu        sync.Mutex
	sid       string
	csrf      string
	expiresAt time.Time
}

// NewClient constructs a Pi-hole v6 API client.
func NewClient(baseURL, password string) *Client {
	return &Client{
		baseURL:  strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		password: password,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// SetHTTPClient overrides the underlying HTTP client (useful for testing).
func (c *Client) SetHTTPClient(hc *http.Client) {
	if hc != nil {
		c.httpClient = hc
	}
}

type authResponse struct {
	Session struct {
		Valid    bool   `json:"valid"`
		SID      string `json:"sid"`
		CSRF     string `json:"csrf"`
		Validity int    `json:"validity"`
		Message  string `json:"message"`
	} `json:"session"`
}

func (c *Client) authenticate(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.authenticateLocked(ctx)
}

func (c *Client) authenticateLocked(ctx context.Context) error {
	if c.baseURL == "" {
		return fmt.Errorf("PIHOLE_API_URL is not configured")
	}

	payload, _ := json.Marshal(map[string]string{
		"password": c.password,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/auth", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("building pihole auth request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("pihole auth request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("reading pihole auth response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("pihole auth failed with HTTP %d", resp.StatusCode)
	}

	var ar authResponse
	if err := json.Unmarshal(body, &ar); err != nil {
		return fmt.Errorf("decoding pihole auth response: %w", err)
	}
	if !ar.Session.Valid {
		msg := ar.Session.Message
		if msg == "" {
			msg = "invalid credentials"
		}
		return fmt.Errorf("pihole auth rejected: %s", msg)
	}

	c.sid = ar.Session.SID
	c.csrf = ar.Session.CSRF
	validity := time.Duration(ar.Session.Validity) * time.Second
	if validity <= 0 {
		validity = 5 * time.Minute
	}
	// Refresh slightly before server-side expiration.
	if validity > 30*time.Second {
		validity -= 15 * time.Second
	}
	c.expiresAt = time.Now().Add(validity)
	return nil
}

func (c *Client) ensureSession(ctx context.Context) (string, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sid != "" && time.Now().Before(c.expiresAt) {
		return c.sid, c.csrf, nil
	}
	if err := c.authenticateLocked(ctx); err != nil {
		return "", "", err
	}
	return c.sid, c.csrf, nil
}

func (c *Client) clearSession() {
	c.mu.Lock()
	c.sid = ""
	c.csrf = ""
	c.expiresAt = time.Time{}
	c.mu.Unlock()
}

// Reconfigure updates the Pi-hole API URL and password and clears any cached session.
func (c *Client) Reconfigure(baseURL, password string) {
	c.mu.Lock()
	c.baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	c.password = password
	c.sid = ""
	c.csrf = ""
	c.expiresAt = time.Time{}
	c.mu.Unlock()
}

func (c *Client) getConfig() (string, string) {
	c.mu.Lock()
	u, pw := c.baseURL, c.password
	c.mu.Unlock()
	return u, pw
}

// TestConnection probes Pi-hole v6 API auth/ECS and a live DNS query against dnsAddr
// without mutating the active client state when overrides are supplied.
func (c *Client) TestConnection(ctx context.Context, overrideURL, overridePassword, dnsAddr string) api.PiholeTestResult {
	curURL, curPW := c.getConfig()
	targetURL := strings.TrimRight(strings.TrimSpace(overrideURL), "/")
	if targetURL == "" {
		targetURL = curURL
	}
	targetPW := overridePassword
	if targetPW == "" {
		targetPW = curPW
	}

	res := api.PiholeTestResult{
		APIURL:  targetURL,
		DNSAddr: strings.TrimSpace(dnsAddr),
	}

	tempClient := NewClient(targetURL, targetPW)
	tempClient.SetHTTPClient(c.httpClient)
	health := tempClient.HealthCheck(ctx)
	res.APIConnected = health.Connected
	res.EDNS0ECSEnabled = health.EDNS0ECSEnabled
	res.APIError = health.LastError
	res.Message = health.Message

	if res.DNSAddr != "" {
		addr := res.DNSAddr
		if !strings.Contains(addr, ":") {
			addr += ":53"
		}
		res.DNSAddr = addr
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn("example.com"), dns.TypeA)
		dnsClient := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
		start := time.Now()
		_, _, err := dnsClient.ExchangeContext(ctx, msg, addr)
		if err != nil {
			tcpClient := &dns.Client{Net: "tcp", Timeout: 3 * time.Second}
			_, _, tcpErr := tcpClient.ExchangeContext(ctx, msg, addr)
			if tcpErr != nil {
				res.DNSError = err.Error()
			} else {
				res.DNSReachable = true
				res.DNSLatencyMs = time.Since(start).Milliseconds()
			}
		} else {
			res.DNSReachable = true
			res.DNSLatencyMs = time.Since(start).Milliseconds()
		}
	}

	return res
}

// doRequest performs an authenticated HTTP request, retrying once after re-authenticating on HTTP 401.
func (c *Client) doRequest(ctx context.Context, method, path string, body any) (int, []byte, error) {
	baseURL, password := c.getConfig()
	if baseURL == "" {
		return 0, nil, fmt.Errorf("Pi-hole API URL is not configured")
	}

	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return 0, nil, fmt.Errorf("encoding request body: %w", err)
		}
	}

	for attempt := 0; attempt < 2; attempt++ {
		var sid, csrf string
		if password != "" || attempt > 0 {
			var err error
			sid, csrf, err = c.ensureSession(ctx)
			if err != nil {
				return 0, nil, err
			}
		} else {
			c.mu.Lock()
			sid, csrf = c.sid, c.csrf
			c.mu.Unlock()
		}

		var reader io.Reader
		if payload != nil {
			reader = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, baseURL+path, reader)
		if err != nil {
			return 0, nil, fmt.Errorf("creating pihole request: %w", err)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if sid != "" {
			req.Header.Set("X-FTL-SID", sid)
		}
		if csrf != "" {
			req.Header.Set("X-FTL-CSRF", csrf)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return 0, nil, fmt.Errorf("pihole %s %s failed: %w", method, path, err)
		}
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()
		if readErr != nil {
			return resp.StatusCode, nil, fmt.Errorf("reading pihole response: %w", readErr)
		}

		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			c.clearSession()
			if err := c.authenticate(ctx); err != nil {
				return http.StatusUnauthorized, respBody, err
			}
			continue
		}

		return resp.StatusCode, respBody, nil
	}

	return 0, nil, fmt.Errorf("pihole request failed after re-authentication")
}

func deviceComment(dev *store.Device) string {
	owner := strings.TrimSpace(dev.OwnerName)
	if owner == "" {
		owner = strings.TrimSpace(dev.OwnerEmail)
	}
	if owner == "" {
		owner = dev.UserID
	}
	name := strings.TrimSpace(dev.Name)
	if name == "" {
		name = dev.PiholeHostname
	}
	return fmt.Sprintf("%s - %s (SecureDNS)", owner, name)
}

func hostEntryPath(dev *store.Device) string {
	entry := dev.VirtualIP + " " + dev.PiholeHostname
	return "/api/config/dns/hosts/" + url.PathEscape(entry)
}

// SyncDevice registers or updates a device's custom DNS host entry and client record in Pi-hole v6.
func (c *Client) SyncDevice(ctx context.Context, dev *store.Device) error {
	if dev == nil {
		return nil
	}
	if c.baseURL == "" {
		return fmt.Errorf("PIHOLE_API_URL is not configured")
	}
	if dev.VirtualIP == "" || dev.PiholeHostname == "" {
		return fmt.Errorf("device %s missing virtualIP or piholeHostname", dev.ID)
	}

	// 1. Custom DNS host entry: PUT /api/config/dns/hosts/<url.PathEscape(ip + " " + hostname)>
	hostPath := hostEntryPath(dev)
	status, body, err := c.doRequest(ctx, http.MethodPut, hostPath, nil)
	if err != nil {
		return fmt.Errorf("syncing pihole host for %s: %w", dev.VirtualIP, err)
	}
	if status < 200 || status >= 300 {
		// Treat 409 Conflict / already exists as idempotent success.
		if status != http.StatusConflict && !strings.Contains(strings.ToLower(string(body)), "already exists") {
			return fmt.Errorf("syncing pihole host for %s failed with HTTP %d", dev.VirtualIP, status)
		}
	}

	// 2. Client entry: try PUT /api/clients/<virtualIP>, fallback to POST /api/clients if not found / unsupported.
	comment := deviceComment(dev)
	clientPath := "/api/clients/" + url.PathEscape(dev.VirtualIP)
	putPayload := map[string]any{
		"comment": comment,
		"groups":  []int{0},
	}
	status, _, err = c.doRequest(ctx, http.MethodPut, clientPath, putPayload)
	if err != nil {
		return fmt.Errorf("syncing pihole client for %s: %w", dev.VirtualIP, err)
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		postPayload := map[string]any{
			"client":  dev.VirtualIP,
			"comment": comment,
			"groups":  []int{0},
		}
		status, body, err = c.doRequest(ctx, http.MethodPost, "/api/clients", postPayload)
		if err != nil {
			return fmt.Errorf("creating pihole client for %s: %w", dev.VirtualIP, err)
		}
		if status < 200 || status >= 300 {
			if status != http.StatusConflict && !strings.Contains(strings.ToLower(string(body)), "unique") {
				return fmt.Errorf("creating pihole client for %s failed with HTTP %d", dev.VirtualIP, status)
			}
		}
	} else if status < 200 || status >= 300 {
		return fmt.Errorf("syncing pihole client for %s failed with HTTP %d", dev.VirtualIP, status)
	}

	return nil
}

// RemoveDevice deletes a device's host entry and client record from Pi-hole v6.
func (c *Client) RemoveDevice(ctx context.Context, dev *store.Device) error {
	if dev == nil {
		return nil
	}
	if c.baseURL == "" {
		return fmt.Errorf("PIHOLE_API_URL is not configured")
	}

	var firstErr error

	if dev.VirtualIP != "" && dev.PiholeHostname != "" {
		status, _, err := c.doRequest(ctx, http.MethodDelete, hostEntryPath(dev), nil)
		if err != nil {
			firstErr = fmt.Errorf("removing pihole host for %s: %w", dev.VirtualIP, err)
		} else if status >= 300 && status != http.StatusNotFound {
			firstErr = fmt.Errorf("removing pihole host for %s failed with HTTP %d", dev.VirtualIP, status)
		}
	}

	if dev.VirtualIP != "" {
		clientPath := "/api/clients/" + url.PathEscape(dev.VirtualIP)
		status, _, err := c.doRequest(ctx, http.MethodDelete, clientPath, nil)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("removing pihole client for %s: %w", dev.VirtualIP, err)
			}
		} else if status >= 300 && status != http.StatusNotFound {
			if firstErr == nil {
				firstErr = fmt.Errorf("removing pihole client for %s failed with HTTP %d", dev.VirtualIP, status)
			}
		}
	}

	return firstErr
}

// SyncAll reconciles all provided active devices against Pi-hole v6.
func (c *Client) SyncAll(ctx context.Context, devices []store.Device) error {
	baseURL, _ := c.getConfig()
	if baseURL == "" {
		return fmt.Errorf("Pi-hole API URL is not configured")
	}
	var (
		synced int
		errs   []string
	)
	for i := range devices {
		dev := &devices[i]
		if dev.Status != store.DeviceStatusActive {
			continue
		}
		if err := c.SyncDevice(ctx, dev); err != nil {
			slog.Warn("pihole device sync failed", "device_id", dev.ID, "virtual_ip", dev.VirtualIP, "err", err)
			errs = append(errs, fmt.Sprintf("%s: %v", dev.VirtualIP, err))
			continue
		}
		synced++
	}
	if len(errs) > 0 {
		return fmt.Errorf("pihole sync completed with %d/%d failures (synced %d): %s",
			len(errs), synced+len(errs), synced, strings.Join(errs, "; "))
	}
	slog.Info("pihole device sync complete", "synced", synced)
	return nil
}

// HealthCheck checks Pi-hole v6 API connectivity and reads dns.EDNS0ECS if accessible.
func (c *Client) HealthCheck(ctx context.Context) api.PiholeHealth {
	baseURL, _ := c.getConfig()
	h := api.PiholeHealth{
		URL: baseURL,
	}
	if baseURL == "" {
		h.LastError = "Pi-hole API URL is not configured"
		return h
	}

	status, body, err := c.doRequest(ctx, http.MethodGet, "/api/config/dns/EDNS0ECS", nil)
	if err != nil {
		h.LastError = err.Error()
		return h
	}
	if status >= 200 && status < 300 {
		h.Connected = true
		if enabled, ok := parseEDNS0ECS(body); ok {
			h.EDNS0ECSEnabled = &enabled
			if enabled {
				h.Message = "Connected; EDNS0 ECS is enabled"
			} else {
				h.Message = "Connected; WARNING: dns.EDNS0ECS is disabled — enable FTLCONF_dns_EDNS0ECS=true"
			}
		} else {
			h.Message = "Connected"
		}
		return h
	}

	// Fallback probe for /api/config/dns (or /api/info/version) if specific key path isn't supported.
	status2, body2, err2 := c.doRequest(ctx, http.MethodGet, "/api/config/dns", nil)
	if err2 == nil && status2 >= 200 && status2 < 300 {
		h.Connected = true
		if enabled, ok := parseEDNS0ECS(body2); ok {
			h.EDNS0ECSEnabled = &enabled
			if enabled {
				h.Message = "Connected; EDNS0 ECS is enabled"
			} else {
				h.Message = "Connected; WARNING: dns.EDNS0ECS is disabled — enable FTLCONF_dns_EDNS0ECS=true"
			}
		} else {
			h.Message = "Connected"
		}
		return h
	}

	h.LastError = fmt.Sprintf("Pi-hole API returned HTTP %d", status)
	return h
}

func parseEDNS0ECS(body []byte) (bool, bool) {
	var parsed struct {
		Config struct {
			DNS struct {
				EDNS0ECS *bool `json:"EDNS0ECS"`
			} `json:"dns"`
		} `json:"config"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false, false
	}
	if parsed.Config.DNS.EDNS0ECS == nil {
		return false, false
	}
	return *parsed.Config.DNS.EDNS0ECS, true
}

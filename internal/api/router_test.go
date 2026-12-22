package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/smallstep/pkcs7"

	"securedns/internal/auth"
	"securedns/internal/config"
	"securedns/internal/crypto"
	"securedns/internal/ipinfo"
	"securedns/internal/notify"
	"securedns/internal/store"
	"securedns/internal/updatecheck"
)

type fakeRelay struct {
	synced       map[string]*store.Device
	removed      []string
	dohHits      int
	rules        int
	probes       []BlockedProbeEvent
	bans         []BannedIPEntry
	liveStats    map[string]DeviceLiveStat
	reconfigured int
	baseDomain   string
	piholeAddr   string
}

func (f *fakeRelay) SyncDevice(dev *store.Device) {
	if f.synced == nil {
		f.synced = make(map[string]*store.Device)
	}
	c := *dev
	f.synced[dev.Token] = &c
}
func (f *fakeRelay) RemoveDevice(token string) {
	delete(f.synced, token)
	f.removed = append(f.removed, token)
}
func (f *fakeRelay) ReplaceDevices(devices []store.Device) {
	next := make(map[string]*store.Device, len(devices))
	for i := range devices {
		if devices[i].Status == store.DeviceStatusActive {
			c := devices[i]
			next[c.Token] = &c
		}
	}
	f.synced = next
}
func (f *fakeRelay) ReloadFilterRules(rules []store.FilterRule) { f.rules = len(rules) }
func (f *fakeRelay) Reconfigure(baseDomain string, _ bool, piholeAddr, _ string, _ []string, _, _ []netip.Prefix, rules []store.FilterRule) {
	f.reconfigured++
	f.baseDomain = baseDomain
	f.piholeAddr = piholeAddr
	f.rules = len(rules)
}
func (f *fakeRelay) Metrics() RelayMetrics {
	return RelayMetrics{TotalQueries: 99, ActiveDevices: len(f.synced), BlockedProbes: 7, BlockedLocalQueries: 3, BannedIPs: len(f.bans)}
}
func (f *fakeRelay) ServeDoH(w http.ResponseWriter, _ *http.Request) {
	f.dohHits++
	w.Header().Set("Content-Type", "application/dns-message")
	w.WriteHeader(http.StatusOK)
}
func (f *fakeRelay) RecentProbes(limit int) []BlockedProbeEvent {
	if limit > 0 && len(f.probes) > limit {
		return f.probes[:limit]
	}
	return f.probes
}
func (f *fakeRelay) FlushStats(context.Context) error {
	return nil
}
func (f *fakeRelay) FlushProbes(context.Context) error {
	return nil
}
func (f *fakeRelay) BannedIPs() []BannedIPEntry {
	return f.bans
}
func (f *fakeRelay) UnbanIP(ip string) bool {
	for i, b := range f.bans {
		if b.IP == ip {
			f.bans = append(f.bans[:i], f.bans[i+1:]...)
			return true
		}
	}
	return false
}
func (f *fakeRelay) LiveDeviceStats() map[string]DeviceLiveStat {
	return f.liveStats
}

type fakeCerts struct {
	reconfigured int
	reloaded     int
	cert         *tls.Certificate
	trusted      bool
}

func (f *fakeCerts) Status() CertStatus {
	if f.trusted && f.cert != nil && f.cert.Leaf != nil {
		return CertStatus{
			Mode:       "acme",
			Subject:    f.cert.Leaf.Subject.CommonName,
			DaysLeft:   89,
			SelfSigned: false,
		}
	}
	return CertStatus{Mode: "selfsigned", Subject: "*.dns.example.com", DaysLeft: 365, SelfSigned: true}
}
func (f *fakeCerts) CurrentCertificate() (*tls.Certificate, bool) {
	return f.cert, f.trusted
}
func (f *fakeCerts) Reconfigure(context.Context, config.RuntimeConfig) error {
	f.reconfigured++
	return nil
}
func (f *fakeCerts) Reload(context.Context) error {
	f.reloaded++
	return nil
}

type fakePihole struct {
	synced       int
	reconfigured int
	apiURL       string
	password     string
}

func (f *fakePihole) SyncDevice(context.Context, *store.Device) error { f.synced++; return nil }
func (f *fakePihole) RemoveDevice(context.Context, *store.Device) error {
	return nil
}
func (f *fakePihole) SyncAll(_ context.Context, devs []store.Device) error {
	f.synced = len(devs)
	return nil
}
func (f *fakePihole) HealthCheck(context.Context) PiholeHealth {
	ok := true
	return PiholeHealth{Connected: true, URL: f.apiURL, EDNS0ECSEnabled: &ok}
}
func (f *fakePihole) Reconfigure(baseURL, password string) {
	f.reconfigured++
	f.apiURL = baseURL
	f.password = password
}
func (f *fakePihole) TestConnection(_ context.Context, overrideURL, _ string, dnsAddr string) PiholeTestResult {
	ok := true
	return PiholeTestResult{
		APIConnected:    true,
		APIURL:          overrideURL,
		EDNS0ECSEnabled: &ok,
		DNSReachable:    true,
		DNSAddr:         dnsAddr,
		DNSLatencyMs:    3,
		Message:         "Connected; EDNS0 ECS is enabled",
	}
}

func newTestAPIServer(t *testing.T) (*Server, *fakeRelay, *fakePihole) {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	c, err := crypto.NewCipher(key, "api-test")
	if err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	st, err := store.Open(filepath.Join(dataDir, "api.db"), c, netip.MustParsePrefix("100.64.200.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := &config.Config{
		PortalURL:          "http://localhost:8080",
		DNSBaseDomain:      "dns.example.com",
		TrustProxy:         true,
		DataDir:            dataDir,
		MasterKey:          key,
		DeviceSubnetPrefix: netip.MustParsePrefix("100.64.200.0/16"),
		TZ:                 "UTC",
		TLSMode:            "selfsigned",
		MobileConfigSignMode: "auto",
		ProbeRetentionDays: 30,
	}
	authSvc := auth.NewService(cfg, st, nil)
	relay := &fakeRelay{}
	ph := &fakePihole{}
	webFS := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<html><body>SecureDNS SPA</body></html>")},
	}
	srv := NewServer(ServerConfig{
		Config: cfg,
		Store:  st,
		Auth:   authSvc,
		Relay:  relay,
		Certs:  &fakeCerts{},
		Pihole: ph,
		WebFS:  webFS,
	})
	return srv, relay, ph
}

func doJSON(h http.Handler, method, path string, body any, cookies []*http.Cookie, csrf string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestEndToEndAPIAndCSRF(t *testing.T) {
	srv, relay, ph := newTestAPIServer(t)
	h := srv.Handler()

	// Health check & security headers.
	rec := doJSON(h, "GET", "/healthz", nil, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing security headers")
	}

	// SPA fallback.
	rec = doJSON(h, "GET", "/admin/overview", nil, nil, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SecureDNS SPA") {
		t.Fatalf("expected SPA fallback, got %d %q", rec.Code, rec.Body.String())
	}

	// DoH route bypasses CSRF and session auth.
	rec = doJSON(h, "POST", "/dns-query/abcdefghijklmnop2345", nil, nil, "")
	if rec.Code != http.StatusOK || relay.dohHits != 1 {
		t.Fatalf("expected DoH delegation, code=%d hits=%d", rec.Code, relay.dohHits)
	}

	// Bootstrap admin.
	rec = doJSON(h, "POST", "/api/auth/bootstrap", map[string]string{
		"email":       "admin@example.com",
		"displayName": "Admin",
		"password":    "StrongPassw0rd!",
	}, nil, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("bootstrap = %d: %s", rec.Code, rec.Body.String())
	}
	var bootResp struct {
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &bootResp)
	cookies := rec.Result().Cookies()

	// CSRF MUST reject missing token.
	rec = doJSON(h, "POST", "/api/auth/totp/setup", nil, cookies, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing CSRF token, got %d", rec.Code)
	}

	// Setup TOTP with CSRF token.
	rec = doJSON(h, "POST", "/api/auth/totp/setup", nil, cookies, bootResp.CSRFToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("totp setup = %d: %s", rec.Code, rec.Body.String())
	}
	var setupResp struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &setupResp)

	// Confirm TOTP -> rotates to verified session.
	code, _ := totp.GenerateCode(setupResp.Secret, time.Now())
	rec = doJSON(h, "POST", "/api/auth/totp/confirm", map[string]string{"code": code}, cookies, bootResp.CSRFToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("totp confirm = %d: %s", rec.Code, rec.Body.String())
	}
	var confirmResp struct {
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &confirmResp)
	cookies = rec.Result().Cookies()
	csrf := confirmResp.CSRFToken

	// Create device.
	rec = doJSON(h, "POST", "/api/me/devices", map[string]string{"name": "Pixel 9", "platform": "android"}, cookies, csrf)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create device = %d: %s", rec.Code, rec.Body.String())
	}
	var devResp struct {
		Device store.Device `json:"device"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &devResp)
	if devResp.Device.VirtualIP != "100.64.200.1" {
		t.Fatalf("expected virtual IP 100.64.200.1, got %s", devResp.Device.VirtualIP)
	}
	if devResp.Device.Token != "" {
		t.Fatalf("expected pending device token to be hidden on create, got %q", devResp.Device.Token)
	}

	// GET /api/me/devices also hides pending token, and mobileconfig returns 403 while pending.
	rec = doJSON(h, "GET", "/api/me/devices", nil, cookies, csrf)
	if rec.Code != http.StatusOK {
		t.Fatalf("list my devices = %d: %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Devices []store.Device `json:"devices"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if len(listResp.Devices) != 1 || listResp.Devices[0].Token != "" {
		t.Fatalf("expected pending device token hidden on list, got %+v", listResp.Devices)
	}
	rec = doJSON(h, "GET", "/api/me/devices/"+devResp.Device.ID+"/mobileconfig?protocol=dot", nil, cookies, csrf)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 downloading mobileconfig for pending device, got %d", rec.Code)
	}

	// Approve device -> syncs relay & pihole and reveals token.
	rec = doJSON(h, "POST", "/api/admin/devices/"+devResp.Device.ID+"/approve", nil, cookies, csrf)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve device = %d: %s", rec.Code, rec.Body.String())
	}
	var approveResp struct {
		Device store.Device `json:"device"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &approveResp)
	activeToken := approveResp.Device.Token
	if activeToken == "" {
		t.Fatal("expected approved device response to include token")
	}
	if _, ok := relay.synced[activeToken]; !ok {
		t.Fatal("expected approved device to be synced to relay")
	}
	if ph.synced != 1 {
		t.Fatalf("expected pihole SyncDevice called once, got %d", ph.synced)
	}

	// Download .mobileconfig.
	rec = doJSON(h, "GET", "/api/me/devices/"+devResp.Device.ID+"/mobileconfig?protocol=dot", nil, cookies, csrf)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), activeToken+".dns.example.com") {
		t.Fatalf("mobileconfig download failed: code=%d", rec.Code)
	}

	// Mint a short-lived cookie-free ticket for iOS handoffs.
	rec = doJSON(h, "POST", "/api/me/devices/"+devResp.Device.ID+"/mobileconfig-ticket?protocol=dot", nil, cookies, csrf)
	if rec.Code != http.StatusOK {
		t.Fatalf("mobileconfig-ticket mint failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var ticketResp struct {
		URL              string `json:"url"`
		ExpiresInSeconds int    `json:"expiresInSeconds"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ticketResp)
	if !strings.HasPrefix(ticketResp.URL, "/api/mobileconfig/") || ticketResp.ExpiresInSeconds != 120 {
		t.Fatalf("unexpected ticket response: %+v", ticketResp)
	}

	// HEAD without cookies succeeds and must NOT consume a use.
	rec = doJSON(h, "HEAD", ticketResp.URL, nil, nil, "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-apple-aspen-config" {
		t.Fatalf("ticket HEAD failed: code=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}

	// Up to 3 cookie-free GETs succeed; 4th returns 404.
	for i := 1; i <= 3; i++ {
		rec = doJSON(h, "GET", ticketResp.URL, nil, nil, "")
		if rec.Code != http.StatusOK ||
			rec.Header().Get("Content-Type") != "application/x-apple-aspen-config" ||
			rec.Header().Get("Cache-Control") != "no-store" ||
			rec.Header().Get("Referrer-Policy") != "no-referrer" ||
			!strings.Contains(rec.Body.String(), activeToken+".dns.example.com") {
			t.Fatalf("ticket GET #%d failed: code=%d headers=%v", i, rec.Code, rec.Header())
		}
	}
	rec = doJSON(h, "GET", ticketResp.URL, nil, nil, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on 4th ticket GET, got %d", rec.Code)
	}

	// Create filter rule -> reloads relay.
	rec = doJSON(h, "POST", "/api/admin/filters", map[string]any{
		"ruleType": "block_suffix",
		"value":    ".corp.local",
		"comment":  "block corp",
		"enabled":  true,
	}, cookies, csrf)
	if rec.Code != http.StatusCreated || relay.rules != 1 {
		t.Fatalf("create filter failed: code=%d rules=%d body=%s", rec.Code, relay.rules, rec.Body.String())
	}

	// Overview endpoint.
	rec = doJSON(h, "GET", "/api/admin/overview", nil, cookies, csrf)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"totalQueries":99`) {
		t.Fatalf("overview failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Live device stats overlay on both /api/me/devices and /api/admin/devices.
	liveTime := time.Now().UTC().Truncate(time.Second)
	relay.liveStats = map[string]DeviceLiveStat{
		activeToken: {PendingDelta: 15, LastSeen: liveTime},
	}
	rec = doJSON(h, "GET", "/api/me/devices", nil, cookies, csrf)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"queryCount":15`) || !strings.Contains(rec.Body.String(), activeToken) {
		t.Fatalf("expected live queryCount overlay and token on /api/me/devices, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, "GET", "/api/admin/devices", nil, cookies, csrf)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"queryCount":15`) {
		t.Fatalf("expected live queryCount overlay on /api/admin/devices, got %d %s", rec.Code, rec.Body.String())
	}

	// Probes & bans endpoints.
	relay.probes = []BlockedProbeEvent{{
		Timestamp: time.Now().UTC(),
		IP:        "198.51.100.42",
		Protocol:  "DoT",
		SNI:       "evil.example.com",
		Reason:    "unknown_or_inactive_token",
	}}
	relay.bans = []BannedIPEntry{{
		IP:        "198.51.100.42",
		Strikes:   10,
		BannedAt:  time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(15 * time.Minute),
	}}
	rec = doJSON(h, "GET", "/api/admin/probes", nil, cookies, csrf)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"evil.example.com"`) || !strings.Contains(rec.Body.String(), `"198.51.100.42"`) {
		t.Fatalf("GET /api/admin/probes failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, "DELETE", "/api/admin/bans/198.51.100.42", nil, cookies, csrf)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"unbanned":true`) {
		t.Fatalf("DELETE /api/admin/bans failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(h, "DELETE", "/api/admin/bans/198.51.100.42", nil, cookies, csrf)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 unbanning already-unbanned IP, got %d", rec.Code)
	}
}

func TestPendingUserStatusAndMFAGuard(t *testing.T) {
	srv, _, _ := newTestAPIServer(t)
	h := srv.Handler()
	ctx := context.Background()

	// Seed an admin so needsBootstrap is false, plus a pending Google user with a session.
	admin := &store.User{Email: "admin@example.com", DisplayName: "Admin", PasswordHash: "hash"}
	if err := srv.store.BootstrapAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	pending := &store.User{
		Email:       "friend@gmail.com",
		DisplayName: "Friend",
		Role:        store.RoleUser,
		Status:      store.UserStatusPending,
		GoogleSub:   "sub-friend",
		GoogleEmail: "friend@gmail.com",
	}
	if err := srv.store.CreateUser(ctx, pending); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	sess, err := srv.auth.CreateSession(ctx, rec, httptest.NewRequest("GET", "/", nil), pending, true)
	if err != nil {
		t.Fatal(err)
	}
	cookies := rec.Result().Cookies()

	// /api/auth/status should expose user & csrfToken while keeping authenticated=false, mfaPending=false.
	statusRec := doJSON(h, "GET", "/api/auth/status", nil, cookies, "")
	if statusRec.Code != http.StatusOK {
		t.Fatalf("status = %d", statusRec.Code)
	}
	var stResp struct {
		Authenticated bool `json:"authenticated"`
		MFAPending    bool `json:"mfaPending"`
		CSRFToken     string `json:"csrfToken"`
		User          struct {
			Status       string `json:"status"`
			GoogleLinked bool   `json:"googleLinked"`
			GoogleEmail  string `json:"googleEmail"`
			HasPassword  bool   `json:"hasPassword"`
		} `json:"user"`
	}
	if err := json.Unmarshal(statusRec.Body.Bytes(), &stResp); err != nil {
		t.Fatal(err)
	}
	if stResp.Authenticated || stResp.MFAPending || stResp.CSRFToken != sess.CSRFToken {
		t.Fatalf("unexpected pending auth status: %+v", stResp)
	}
	if stResp.User.Status != "pending" || !stResp.User.GoogleLinked || stResp.User.GoogleEmail != "friend@gmail.com" || stResp.User.HasPassword {
		t.Fatalf("unexpected pending user payload: %+v", stResp.User)
	}

	// Pending user MUST be blocked from enrolling MFA.
	mfaRec := doJSON(h, "POST", "/api/auth/totp/setup", nil, cookies, sess.CSRFToken)
	if mfaRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for pending user MFA setup, got %d", mfaRec.Code)
	}

	// Pending user CAN log out.
	logoutRec := doJSON(h, "POST", "/api/auth/logout", nil, cookies, sess.CSRFToken)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("expected pending user logout 200, got %d", logoutRec.Code)
	}
}

func TestAdminMergeAndRoleEndpoints(t *testing.T) {
	srv, relay, _ := newTestAPIServer(t)
	h := srv.Handler()
	ctx := context.Background()

	// Bootstrap admin + confirm TOTP.
	rec := doJSON(h, "POST", "/api/auth/bootstrap", map[string]string{
		"email":       "admin@example.com",
		"displayName": "Admin",
		"password":    "StrongPassw0rd!",
	}, nil, "")
	var boot struct{ CSRFToken string `json:"csrfToken"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &boot)
	cookies := rec.Result().Cookies()

	rec = doJSON(h, "POST", "/api/auth/totp/setup", nil, cookies, boot.CSRFToken)
	var setup struct{ Secret string `json:"secret"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &setup)
	code, _ := totp.GenerateCode(setup.Secret, time.Now())
	rec = doJSON(h, "POST", "/api/auth/totp/confirm", map[string]string{"code": code}, cookies, boot.CSRFToken)
	var conf struct{ CSRFToken string `json:"csrfToken"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &conf)
	cookies = rec.Result().Cookies()
	csrf := conf.CSRFToken

	users, _ := srv.store.ListUsers(ctx)
	adminID := users[0].ID

	// Create second Google user with active device.
	src := &store.User{
		Email:       "admin-google@gmail.com",
		DisplayName: "Admin Google",
		Role:        store.RoleUser,
		Status:      store.UserStatusPending,
		GoogleSub:   "sub-admin-g",
		GoogleEmail: "admin-google@gmail.com",
	}
	if err := srv.store.CreateUser(ctx, src); err != nil {
		t.Fatal(err)
	}
	dev := &store.Device{UserID: src.ID, Name: "iPhone", Platform: "ios", Status: store.DeviceStatusActive}
	if err := srv.store.CreateDevice(ctx, dev, src.DisplayName); err != nil {
		t.Fatal(err)
	}

	// Merge src into admin via API.
	mergeRec := doJSON(h, "POST", "/api/admin/users/merge", map[string]string{
		"targetUserId": adminID,
		"sourceUserId": src.ID,
	}, cookies, csrf)
	if mergeRec.Code != http.StatusOK {
		t.Fatalf("merge = %d: %s", mergeRec.Code, mergeRec.Body.String())
	}
	if _, ok := relay.synced[dev.Token]; !ok {
		t.Fatal("expected merged active device synced to relay")
	}

	// Admin can unlink Google because password is set.
	unlinkRec := doJSON(h, "DELETE", "/api/auth/google/link", nil, cookies, csrf)
	if unlinkRec.Code != http.StatusOK {
		t.Fatalf("unlink = %d: %s", unlinkRec.Code, unlinkRec.Body.String())
	}

	// Cannot demote last admin via API.
	roleRec := doJSON(h, "POST", "/api/admin/users/"+adminID+"/role", map[string]string{"role": "user"}, cookies, csrf)
	if roleRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 demoting last admin, got %d %s", roleRec.Code, roleRec.Body.String())
	}
}

func TestAdminSettingsLifecycleAndHotReload(t *testing.T) {
	srv, relay, ph := newTestAPIServer(t)
	h := srv.Handler()

	rec := doJSON(h, "POST", "/api/auth/bootstrap", map[string]string{
		"email":       "admin@example.com",
		"displayName": "Admin",
		"password":    "StrongPassw0rd!",
	}, nil, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("bootstrap = %d: %s", rec.Code, rec.Body.String())
	}
	var bootResp struct{ CSRFToken string `json:"csrfToken"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &bootResp)
	pendingCookies := rec.Result().Cookies()

	rec = doJSON(h, "POST", "/api/auth/totp/setup", nil, pendingCookies, bootResp.CSRFToken)
	var setupResp struct{ Secret string `json:"secret"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &setupResp)
	code, _ := totp.GenerateCode(setupResp.Secret, time.Now())
	rec = doJSON(h, "POST", "/api/auth/totp/confirm", map[string]string{"code": code}, pendingCookies, bootResp.CSRFToken)
	var confResp struct{ CSRFToken string `json:"csrfToken"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &confResp)
	cookies := rec.Result().Cookies()
	csrf := confResp.CSRFToken

	// GET initial settings.
	rec = doJSON(h, "GET", "/api/admin/settings", nil, cookies, csrf)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET settings = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"cloudflare"`) {
		t.Fatalf("expected acmeProviders metadata in settings response, got %s", rec.Body.String())
	}

	// PUT updates domain, pihole settings, and secret password.
	const secretPW = "super-secret-pihole-pw-99"
	const cfToken = "cf-secret-token-xyz"
	putRec := doJSON(h, "PUT", "/api/admin/settings", map[string]any{
		"dnsBaseDomain":      "dns.newdomain.nz",
		"piholeDnsAddr":      "10.0.0.5:53",
		"piholeApiUrl":       "http://10.0.0.5:8085",
		"piholeApiPassword":  secretPW,
		"deviceSubnetPrefix": "198.18.200.0/24",
		"acmeDnsCreds": map[string]string{
			"CF_DNS_API_TOKEN": cfToken,
		},
	}, cookies, csrf)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT settings = %d: %s", putRec.Code, putRec.Body.String())
	}
	if strings.Contains(putRec.Body.String(), secretPW) || strings.Contains(putRec.Body.String(), cfToken) {
		t.Fatal("PUT settings response leaked plaintext secret!")
	}
	if relay.reconfigured == 0 || relay.baseDomain != "dns.newdomain.nz" || relay.piholeAddr != "10.0.0.5:53" {
		t.Fatalf("expected relay hot-reload, got %+v", relay)
	}
	if ph.reconfigured == 0 || ph.apiURL != "http://10.0.0.5:8085" || ph.password != secretPW {
		t.Fatalf("expected pihole hot-reload, got %+v", ph)
	}

	// Sending blank secret must preserve existing saved secret.
	putRec2 := doJSON(h, "PUT", "/api/admin/settings", map[string]any{
		"piholeApiPassword": "",
		"trustProxy":        false,
	}, cookies, csrf)
	if putRec2.Code != http.StatusOK {
		t.Fatalf("PUT settings preserve secret = %d: %s", putRec2.Code, putRec2.Body.String())
	}
	if srv.cfg.RuntimeSnapshot().PiholeAPIPassword != secretPW {
		t.Fatal("expected blank secret to preserve existing password")
	}

	// Explicit clearSecrets removes the secret.
	putRec3 := doJSON(h, "PUT", "/api/admin/settings", map[string]any{
		"clearSecrets": []string{config.KeyPiholeAPIPassword},
	}, cookies, csrf)
	if putRec3.Code != http.StatusOK {
		t.Fatalf("PUT clearSecrets = %d: %s", putRec3.Code, putRec3.Body.String())
	}
	if srv.cfg.RuntimeSnapshot().PiholeAPIPassword != "" {
		t.Fatal("expected clearSecrets to clear password")
	}

	// Test resetKeys reverts dnsBaseDomain back to default.
	putRec4 := doJSON(h, "PUT", "/api/admin/settings", map[string]any{
		"resetKeys": []string{config.KeyDNSBaseDomain},
	}, cookies, csrf)
	if putRec4.Code != http.StatusOK {
		t.Fatalf("PUT resetKeys = %d: %s", putRec4.Code, putRec4.Body.String())
	}
	if srv.cfg.RuntimeSnapshot().DNSBaseDomain != "dns.example.com" {
		t.Fatalf("expected resetKeys to revert dnsBaseDomain, got %q", srv.cfg.RuntimeSnapshot().DNSBaseDomain)
	}

	// Test Pi-hole endpoint.
	testRec := doJSON(h, "POST", "/api/admin/settings/test-pihole", map[string]string{
		"piholeApiUrl":  "http://10.0.0.9:8085",
		"piholeDnsAddr": "10.0.0.9:53",
	}, cookies, csrf)
	if testRec.Code != http.StatusOK || !strings.Contains(testRec.Body.String(), `"apiConnected":true`) {
		t.Fatalf("test-pihole failed: %d %s", testRec.Code, testRec.Body.String())
	}

	// Reload TLS endpoint.
	tlsRec := doJSON(h, "POST", "/api/admin/settings/reload-tls", nil, cookies, csrf)
	if tlsRec.Code != http.StatusOK || !strings.Contains(tlsRec.Body.String(), `"ok":true`) {
		t.Fatalf("reload-tls failed: %d %s", tlsRec.Code, tlsRec.Body.String())
	}

	// Audit log must never contain plaintext secrets.
	auditRec := doJSON(h, "GET", "/api/admin/audit?limit=50", nil, cookies, csrf)
	if strings.Contains(auditRec.Body.String(), secretPW) || strings.Contains(auditRec.Body.String(), cfToken) {
		t.Fatal("audit log leaked plaintext secret!")
	}
}

func makeTestSigningCert(t *testing.T, cn string) (*tls.Certificate, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now,
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}, certPEM, keyPEM
}

func TestMobileConfigSigningModesAndSecretSafety(t *testing.T) {
	srv, _, _ := newTestAPIServer(t)
	h := srv.Handler()

	rec := doJSON(h, "POST", "/api/auth/bootstrap", map[string]string{
		"email":       "admin-mc@example.com",
		"displayName": "Admin",
		"password":    "StrongAdminPass123!",
	}, nil, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("bootstrap = %d: %s", rec.Code, rec.Body.String())
	}
	var bootResp struct{ CSRFToken string `json:"csrfToken"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &bootResp)
	pendingCookies := rec.Result().Cookies()

	rec = doJSON(h, "POST", "/api/auth/totp/setup", nil, pendingCookies, bootResp.CSRFToken)
	var setupResp struct{ Secret string `json:"secret"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &setupResp)
	code, _ := totp.GenerateCode(setupResp.Secret, time.Now())
	rec = doJSON(h, "POST", "/api/auth/totp/confirm", map[string]string{"code": code}, pendingCookies, bootResp.CSRFToken)
	var confResp struct{ CSRFToken string `json:"csrfToken"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &confResp)
	cookies := rec.Result().Cookies()
	csrf := confResp.CSRFToken

	// Install a trusted active TLS cert into fakeCerts.
	autoCert, _, _ := makeTestSigningCert(t, "*.dns.example.com")
	fc := srv.certs.(*fakeCerts)
	fc.cert = autoCert
	fc.trusted = true

	// Create and approve a device.
	devRec := doJSON(h, "POST", "/api/me/devices", map[string]string{"name": "iPad Pro", "platform": "ios"}, cookies, csrf)
	if devRec.Code != http.StatusCreated {
		t.Fatalf("create device = %d: %s", devRec.Code, devRec.Body.String())
	}
	var devResp struct {
		Device store.Device `json:"device"`
	}
	_ = json.Unmarshal(devRec.Body.Bytes(), &devResp)
	appRec := doJSON(h, "POST", "/api/admin/devices/"+devResp.Device.ID+"/approve", nil, cookies, csrf)
	if appRec.Code != http.StatusOK {
		t.Fatalf("approve device = %d: %s", appRec.Code, appRec.Body.String())
	}
	var appResp struct {
		Device store.Device `json:"device"`
	}
	_ = json.Unmarshal(appRec.Body.Bytes(), &appResp)
	activeToken := appResp.Device.Token

	// 1. Default auto mode with trusted active cert returns signed PKCS#7 DER.
	mcRec := doJSON(h, "GET", "/api/me/devices/"+devResp.Device.ID+"/mobileconfig?protocol=dot", nil, cookies, csrf)
	if mcRec.Code != http.StatusOK || mcRec.Header().Get("X-MobileConfig-Signed") != "true" {
		t.Fatalf("expected auto-signed mobileconfig, code=%d signed=%q", mcRec.Code, mcRec.Header().Get("X-MobileConfig-Signed"))
	}
	p7, err := pkcs7.Parse(mcRec.Body.Bytes())
	if err != nil {
		t.Fatalf("pkcs7.Parse auto-signed: %v", err)
	}
	if !strings.Contains(string(p7.Content), activeToken+".dns.example.com") {
		t.Fatal("signed PKCS#7 content missing device hostname")
	}
	if p7.Certificates[0].Subject.CommonName != "*.dns.example.com" {
		t.Fatalf("unexpected auto signer CN: %q", p7.Certificates[0].Subject.CommonName)
	}

	// 2. Mode "off" returns unsigned raw XML.
	if rec := doJSON(h, "PUT", "/api/admin/settings", map[string]any{"mobileconfigSignMode": "off"}, cookies, csrf); rec.Code != http.StatusOK {
		t.Fatalf("PUT mode=off = %d: %s", rec.Code, rec.Body.String())
	}
	mcRec = doJSON(h, "GET", "/api/me/devices/"+devResp.Device.ID+"/mobileconfig?protocol=dot", nil, cookies, csrf)
	if mcRec.Code != http.StatusOK || mcRec.Header().Get("X-MobileConfig-Signed") != "false" {
		t.Fatalf("expected unsigned mobileconfig in off mode, code=%d signed=%q", mcRec.Code, mcRec.Header().Get("X-MobileConfig-Signed"))
	}
	if !strings.Contains(mcRec.Body.String(), activeToken+".dns.example.com") {
		t.Fatal("unsigned XML missing device hostname")
	}

	// 3. Custom mode rejects mismatched cert/key pair with 400.
	_, customCertPEM, customKeyPEM := makeTestSigningCert(t, "Apple Profile Signer")
	_, _, wrongKeyPEM := makeTestSigningCert(t, "Other Signer")
	badRec := doJSON(h, "PUT", "/api/admin/settings", map[string]any{
		"mobileconfigSignMode":    "custom",
		"mobileconfigSignCertPem": customCertPEM,
		"mobileconfigSignKeyPem":  wrongKeyPEM,
	}, cookies, csrf)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched custom signing pair, got %d: %s", badRec.Code, badRec.Body.String())
	}

	// 4. Custom mode accepts valid pair, hides private key from GET/audit, and signs with custom cert.
	okRec := doJSON(h, "PUT", "/api/admin/settings", map[string]any{
		"mobileconfigSignMode":    "custom",
		"mobileconfigSignCertPem": customCertPEM,
		"mobileconfigSignKeyPem":  customKeyPEM,
	}, cookies, csrf)
	if okRec.Code != http.StatusOK {
		t.Fatalf("PUT valid custom pair = %d: %s", okRec.Code, okRec.Body.String())
	}
	if strings.Contains(okRec.Body.String(), "PRIVATE KEY") {
		t.Fatal("PUT /api/admin/settings leaked private key!")
	}
	getRec := doJSON(h, "GET", "/api/admin/settings", nil, cookies, csrf)
	if strings.Contains(getRec.Body.String(), "PRIVATE KEY") || !strings.Contains(getRec.Body.String(), `"mobileconfigSignActive":true`) {
		t.Fatalf("GET /api/admin/settings leaked key or missed active state: %s", getRec.Body.String())
	}
	auditRec := doJSON(h, "GET", "/api/admin/audit?limit=50", nil, cookies, csrf)
	if strings.Contains(auditRec.Body.String(), "PRIVATE KEY") {
		t.Fatal("audit log leaked private key!")
	}

	mcRec = doJSON(h, "GET", "/api/me/devices/"+devResp.Device.ID+"/mobileconfig?protocol=dot", nil, cookies, csrf)
	if mcRec.Code != http.StatusOK || mcRec.Header().Get("X-MobileConfig-Signed") != "true" {
		t.Fatalf("expected custom-signed mobileconfig, code=%d signed=%q", mcRec.Code, mcRec.Header().Get("X-MobileConfig-Signed"))
	}
	p7Custom, err := pkcs7.Parse(mcRec.Body.Bytes())
	if err != nil {
		t.Fatalf("pkcs7.Parse custom-signed: %v", err)
	}
	if p7Custom.Certificates[0].Subject.CommonName != "Apple Profile Signer" {
		t.Fatalf("expected custom signer CN, got %q", p7Custom.Certificates[0].Subject.CommonName)
	}
}

func TestAdminDeviceLocalDNSToggle(t *testing.T) {
	srv, relay, _ := newTestAPIServer(t)
	h := srv.Handler()

	rec := doJSON(h, "POST", "/api/auth/bootstrap", map[string]string{
		"email":       "admin-ldns@example.com",
		"displayName": "Admin",
		"password":    "StrongAdminPass123!",
	}, nil, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("bootstrap = %d: %s", rec.Code, rec.Body.String())
	}
	var bootResp struct{ CSRFToken string `json:"csrfToken"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &bootResp)
	pendingCookies := rec.Result().Cookies()

	rec = doJSON(h, "POST", "/api/auth/totp/setup", nil, pendingCookies, bootResp.CSRFToken)
	var setupResp struct{ Secret string `json:"secret"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &setupResp)
	code, _ := totp.GenerateCode(setupResp.Secret, time.Now())
	rec = doJSON(h, "POST", "/api/auth/totp/confirm", map[string]string{"code": code}, pendingCookies, bootResp.CSRFToken)
	var confResp struct{ CSRFToken string `json:"csrfToken"` }
	_ = json.Unmarshal(rec.Body.Bytes(), &confResp)
	cookies := rec.Result().Cookies()
	csrf := confResp.CSRFToken

	// Create and approve a device.
	devRec := doJSON(h, "POST", "/api/me/devices", map[string]string{"name": "Pixel 9", "platform": "android"}, cookies, csrf)
	if devRec.Code != http.StatusCreated {
		t.Fatalf("create device = %d: %s", devRec.Code, devRec.Body.String())
	}
	var devResp struct {
		Device store.Device `json:"device"`
	}
	_ = json.Unmarshal(devRec.Body.Bytes(), &devResp)
	if devResp.Device.AllowLocalDNS {
		t.Fatal("expected new device allowLocalDns to default to false")
	}

	appRec := doJSON(h, "POST", "/api/admin/devices/"+devResp.Device.ID+"/approve", nil, cookies, csrf)
	if appRec.Code != http.StatusOK {
		t.Fatalf("approve device = %d: %s", appRec.Code, appRec.Body.String())
	}
	var appResp struct {
		Device store.Device `json:"device"`
	}
	_ = json.Unmarshal(appRec.Body.Bytes(), &appResp)
	tok := appResp.Device.Token

	// Enable Local DNS in "lan" mode -> persists and syncs live to relay.
	lanRec := doJSON(h, "POST", "/api/admin/devices/"+devResp.Device.ID+"/local-dns", map[string]string{"mode": "lan"}, cookies, csrf)
	if lanRec.Code != http.StatusOK {
		t.Fatalf("enable local-dns lan = %d: %s", lanRec.Code, lanRec.Body.String())
	}
	var lanResp struct {
		Device store.Device `json:"device"`
	}
	_ = json.Unmarshal(lanRec.Body.Bytes(), &lanResp)
	if lanResp.Device.LocalDNSMode != store.LocalDNSLAN || !lanResp.Device.AllowLocalDNS {
		t.Fatalf("expected mode=lan allow=true, got %+v", lanResp.Device)
	}
	if synced := relay.synced[tok]; synced == nil || synced.LocalDNSMode != store.LocalDNSLAN {
		t.Fatalf("expected relay synced with LocalDNSMode=lan, got %+v", synced)
	}

	// Switch to "always" mode via legacy bool field compatibility.
	onRec := doJSON(h, "POST", "/api/admin/devices/"+devResp.Device.ID+"/local-dns", map[string]bool{"allowLocalDns": true}, cookies, csrf)
	if onRec.Code != http.StatusOK {
		t.Fatalf("enable local-dns = %d: %s", onRec.Code, onRec.Body.String())
	}
	var onResp struct {
		Device store.Device `json:"device"`
	}
	_ = json.Unmarshal(onRec.Body.Bytes(), &onResp)
	if !onResp.Device.AllowLocalDNS || onResp.Device.LocalDNSMode != store.LocalDNSAlways {
		t.Fatalf("expected allowLocalDns=true mode=always, got %+v", onResp.Device)
	}
	if synced := relay.synced[tok]; synced == nil || !synced.AllowLocalDNS || synced.LocalDNSMode != store.LocalDNSAlways {
		t.Fatalf("expected relay synced with LocalDNSMode=always, got %+v", synced)
	}

	// Invalid mode rejected with 400.
	if badRec := doJSON(h, "POST", "/api/admin/devices/"+devResp.Device.ID+"/local-dns", map[string]string{"mode": "invalid"}, cookies, csrf); badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid mode, got %d", badRec.Code)
	}

	// Disable Local DNS ("off") -> persists and syncs live to relay.
	offRec := doJSON(h, "POST", "/api/admin/devices/"+devResp.Device.ID+"/local-dns", map[string]string{"mode": "off"}, cookies, csrf)
	if offRec.Code != http.StatusOK {
		t.Fatalf("disable local-dns = %d: %s", offRec.Code, offRec.Body.String())
	}
	if synced := relay.synced[tok]; synced == nil || synced.AllowLocalDNS || synced.LocalDNSMode != store.LocalDNSOff {
		t.Fatalf("expected relay synced with LocalDNSMode=off, got %+v", synced)
	}

	// Audit log contains both actions.
	auditRec := doJSON(h, "GET", "/api/admin/audit?limit=20", nil, cookies, csrf)
	body := auditRec.Body.String()
	if !strings.Contains(body, "device.local_dns_enabled") || !strings.Contains(body, "device.local_dns_disabled") {
		t.Fatalf("expected local_dns audit actions, got %s", body)
	}
}

type fakeIPInfoDNS struct {
	txts map[string][]string
	ptrs map[string][]string
}

func (f *fakeIPInfoDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := f.txts[name]; ok {
		return v, nil
	}
	return nil, context.DeadlineExceeded
}

func (f *fakeIPInfoDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if v, ok := f.ptrs[addr]; ok {
		return v, nil
	}
	return nil, context.DeadlineExceeded
}

func TestAdminProbesOriginAndIPWhois(t *testing.T) {
	srv, relay, _ := newTestAPIServer(t)

	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write([]byte(`{
			"handle": "NET-8-8-8-0-2",
			"name": "GOGL",
			"country": "US",
			"startAddress": "8.8.8.0",
			"endAddress": "8.8.8.255",
			"entities": [{
				"roles": ["registrant"],
				"vcardArray": ["vcard", [["fn", {}, "text", "Google LLC"]]]
			}]
		}`))
	}))
	defer rdapSrv.Close()

	srv.ipInfo = ipinfo.NewServiceWithDeps(&fakeIPInfoDNS{
		txts: map[string][]string{
			"8.8.8.8.origin.asn.cymru.com": {"15169 | 8.8.8.0/24 | US | arin | 2023-12-28"},
			"AS15169.asn.cymru.com":        {"15169 | US | arin | 2000-03-30 | GOOGLE, US"},
		},
		ptrs: map[string][]string{
			"8.8.8.8": {"dns.google."},
		},
	}, rdapSrv.Client(), rdapSrv.URL+"/ip/")

	h := srv.Handler()
	admin := &store.User{Email: "admin@example.com", DisplayName: "Admin", Role: store.RoleAdmin, Status: store.UserStatusApproved}
	if err := srv.store.CreateUser(context.Background(), admin); err != nil {
		t.Fatal(err)
	}
	cookies, csrf := loginVerifiedUser(t, srv, h, admin)

	relay.probes = []BlockedProbeEvent{
		{Timestamp: time.Now().UTC(), IP: "10.1.1.42", Protocol: "DoT", SNI: "", Reason: "no_sni"},
		{Timestamp: time.Now().UTC(), IP: "8.8.8.8", Protocol: "DoT", SNI: "bad.example", Reason: "unknown_or_inactive_token"},
	}
	relay.bans = []BannedIPEntry{
		{IP: "8.8.8.8", Strikes: 10, BannedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(15 * time.Minute)},
	}

	rec := doJSON(h, "GET", "/api/admin/probes", nil, cookies, csrf)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/admin/probes = %d: %s", rec.Code, rec.Body.String())
	}
	var probesResp struct {
		Probes    []BlockedProbeEvent `json:"probes"`
		BannedIPs []BannedIPEntry     `json:"bannedIPs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &probesResp); err != nil {
		t.Fatalf("decode probes response: %v", err)
	}
	if len(probesResp.Probes) != 2 {
		t.Fatalf("expected 2 probes, got %d", len(probesResp.Probes))
	}
	if !probesResp.Probes[0].IsLocal || probesResp.Probes[0].CountryCode != "LAN" {
		t.Fatalf("expected LAN origin for 10.1.1.42, got %+v", probesResp.Probes[0])
	}
	if probesResp.Probes[1].IsLocal || probesResp.Probes[1].CountryCode != "US" || probesResp.Probes[1].CountryName != "United States" {
		t.Fatalf("expected US origin for 8.8.8.8, got %+v", probesResp.Probes[1])
	}
	if len(probesResp.BannedIPs) != 1 || probesResp.BannedIPs[0].CountryCode != "US" {
		t.Fatalf("expected US origin on banned IP, got %+v", probesResp.BannedIPs)
	}

	whoisRec := doJSON(h, "GET", "/api/admin/ip/8.8.8.8/whois", nil, cookies, csrf)
	if whoisRec.Code != http.StatusOK {
		t.Fatalf("GET /api/admin/ip/8.8.8.8/whois = %d: %s", whoisRec.Code, whoisRec.Body.String())
	}
	var whois ipinfo.WHOISResult
	if err := json.Unmarshal(whoisRec.Body.Bytes(), &whois); err != nil {
		t.Fatalf("decode whois response: %v", err)
	}
	if whois.ASN != "AS15169" || whois.Organization != "Google LLC" || whois.CountryCode != "US" || len(whois.PTR) != 1 || whois.PTR[0] != "dns.google" {
		t.Fatalf("unexpected whois payload: %+v", whois)
	}

	// Internal IP rejected with 400.
	lanRec := doJSON(h, "GET", "/api/admin/ip/10.1.1.42/whois", nil, cookies, csrf)
	if lanRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for LAN IP whois, got %d", lanRec.Code)
	}

	// Persisted blocked probes + configurable retention days.
	now := time.Now().UTC()
	if err := srv.store.InsertBlockedProbes(context.Background(), []store.BlockedProbeRecord{
		{Timestamp: now.Add(-20 * 24 * time.Hour), IP: "8.8.8.8", Protocol: "DoT", SNI: "old20d.example", Reason: "invalid_domain"},
		{Timestamp: now.Add(-2 * time.Hour), IP: "10.1.1.42", Protocol: "DoT", SNI: "", Reason: "not_tls_or_no_sni"},
	}); err != nil {
		t.Fatalf("InsertBlockedProbes: %v", err)
	}

	rec2 := doJSON(h, "GET", "/api/admin/probes?limit=10&offset=0", nil, cookies, csrf)
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET /api/admin/probes (persisted) = %d: %s", rec2.Code, rec2.Body.String())
	}
	var persistedResp struct {
		Probes        []BlockedProbeEvent `json:"probes"`
		Total         int                 `json:"total"`
		RetentionDays int                 `json:"retentionDays"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &persistedResp)
	if persistedResp.Total != 2 || len(persistedResp.Probes) != 2 || persistedResp.RetentionDays != 30 {
		t.Fatalf("expected 2 persisted probes with 30d retention, got %+v", persistedResp)
	}

	// Update retention to 7 days via settings -> prunes the 20-day-old probe immediately.
	updRec := doJSON(h, "PUT", "/api/admin/settings", map[string]any{"probeRetentionDays": 7}, cookies, csrf)
	if updRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/admin/settings probeRetentionDays = %d: %s", updRec.Code, updRec.Body.String())
	}
	rec3 := doJSON(h, "GET", "/api/admin/probes?limit=10&offset=0", nil, cookies, csrf)
	_ = json.Unmarshal(rec3.Body.Bytes(), &persistedResp)
	if persistedResp.Total != 1 || len(persistedResp.Probes) != 1 || persistedResp.RetentionDays != 7 {
		t.Fatalf("expected 1 probe remaining after 7d retention update, got %+v", persistedResp)
	}

	// Out-of-range retention rejected with 400.
	badRet := doJSON(h, "PUT", "/api/admin/settings", map[string]any{"probeRetentionDays": 999}, cookies, csrf)
	if badRet.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid probeRetentionDays, got %d", badRet.Code)
	}
}

func TestAdminProbesHideLANFilter(t *testing.T) {
	srv, relay, _ := newTestAPIServer(t)
	h := srv.Handler()
	ctx := context.Background()

	admin := &store.User{Email: "admin-lan@example.com", DisplayName: "Admin", Role: store.RoleAdmin, Status: store.UserStatusApproved}
	if err := srv.store.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	cookies, csrf := loginVerifiedUser(t, srv, h, admin)

	type probesPayload struct {
		Probes         []BlockedProbeEvent `json:"probes"`
		BannedIPs      []BannedIPEntry     `json:"bannedIPs"`
		Total          int                 `json:"total"`
		HiddenLanCount int                 `json:"hiddenLanCount"`
		HideLan        bool                `json:"hideLan"`
	}

	// 1. In-memory fallback with LAN + external probe and a banned IP.
	now := time.Now().UTC()
	relay.probes = []BlockedProbeEvent{
		{Timestamp: now.Add(-1 * time.Minute), IP: "10.1.1.42", Protocol: "DoT", SNI: "", Reason: "not_tls_or_no_sni"},
		{Timestamp: now.Add(-2 * time.Minute), IP: "8.8.8.8", Protocol: "DoT", SNI: "ext.example", Reason: "unknown_or_inactive_token"},
	}
	relay.bans = []BannedIPEntry{
		{IP: "10.1.1.42", Strikes: 10, BannedAt: now, ExpiresAt: now.Add(15 * time.Minute)},
	}

	recMem := doJSON(h, "GET", "/api/admin/probes?hide_lan=true", nil, cookies, csrf)
	if recMem.Code != http.StatusOK {
		t.Fatalf("GET /api/admin/probes?hide_lan=true (mem) = %d: %s", recMem.Code, recMem.Body.String())
	}
	var memResp probesPayload
	if err := json.Unmarshal(recMem.Body.Bytes(), &memResp); err != nil {
		t.Fatalf("decode memResp: %v", err)
	}
	if !memResp.HideLan || memResp.Total != 1 || memResp.HiddenLanCount != 1 || len(memResp.Probes) != 1 || memResp.Probes[0].IP != "8.8.8.8" {
		t.Fatalf("unexpected in-memory hide_lan=true response: %+v", memResp)
	}
	if len(memResp.BannedIPs) != 1 || memResp.BannedIPs[0].IP != "10.1.1.42" {
		t.Fatalf("expected bannedIPs unfiltered even when hide_lan=true, got %+v", memResp.BannedIPs)
	}

	// 2. All-LAN SQLite table with external probe in relay.probes MUST NOT fall back to in-memory buffer.
	if err := srv.store.InsertBlockedProbes(ctx, []store.BlockedProbeRecord{
		{Timestamp: now.Add(-3 * time.Minute), IP: "10.1.1.42", Protocol: "DoT", SNI: "", Reason: "not_tls_or_no_sni"},
		{Timestamp: now.Add(-4 * time.Minute), IP: "192.168.1.20", Protocol: "DoT", SNI: "", Reason: "not_tls_or_no_sni"},
	}); err != nil {
		t.Fatalf("InsertBlockedProbes all-LAN: %v", err)
	}
	recAllLan := doJSON(h, "GET", "/api/admin/probes?hide_lan=true", nil, cookies, csrf)
	if recAllLan.Code != http.StatusOK {
		t.Fatalf("GET /api/admin/probes?hide_lan=true (all-LAN) = %d: %s", recAllLan.Code, recAllLan.Body.String())
	}
	var allLanResp probesPayload
	if err := json.Unmarshal(recAllLan.Body.Bytes(), &allLanResp); err != nil {
		t.Fatalf("decode allLanResp: %v", err)
	}
	if allLanResp.Total != 0 || allLanResp.HiddenLanCount != 2 || len(allLanResp.Probes) != 0 || !allLanResp.HideLan {
		t.Fatalf("expected empty probes without in-memory fallback for all-LAN DB, got %+v", allLanResp)
	}

	// 3. Interleaved LAN and external persisted probes with pagination.
	if err := srv.store.InsertBlockedProbes(ctx, []store.BlockedProbeRecord{
		{Timestamp: now.Add(-5 * time.Minute), IP: "1.1.1.1", Protocol: "DoT", SNI: "ext1.example", Reason: "invalid_domain"},
		{Timestamp: now.Add(-6 * time.Minute), IP: "::1", Protocol: "DoT", SNI: "", Reason: "not_tls_or_no_sni"},
		{Timestamp: now.Add(-7 * time.Minute), IP: "8.8.8.8", Protocol: "DoT", SNI: "ext2.example", Reason: "invalid_domain"},
		{Timestamp: now.Add(-8 * time.Minute), IP: "9.9.9.9", Protocol: "DoT", SNI: "ext3.example", Reason: "invalid_domain"},
	}); err != nil {
		t.Fatalf("InsertBlockedProbes interleaved: %v", err)
	}

	// Page 1: limit=2, offset=0, hide_lan=true
	p1Rec := doJSON(h, "GET", "/api/admin/probes?limit=2&offset=0&hide_lan=true", nil, cookies, csrf)
	var p1 probesPayload
	_ = json.Unmarshal(p1Rec.Body.Bytes(), &p1)
	if p1.Total != 3 || p1.HiddenLanCount != 3 || len(p1.Probes) != 2 || !p1.HideLan {
		t.Fatalf("unexpected page 1 hide_lan=true: %+v", p1)
	}
	if p1.Probes[0].IP != "1.1.1.1" || p1.Probes[1].IP != "8.8.8.8" {
		t.Fatalf("unexpected page 1 ordering/IPs: %+v", p1.Probes)
	}

	// Page 2: limit=2, offset=2, hide_lan=true
	p2Rec := doJSON(h, "GET", "/api/admin/probes?limit=2&offset=2&hide_lan=true", nil, cookies, csrf)
	var p2 probesPayload
	_ = json.Unmarshal(p2Rec.Body.Bytes(), &p2)
	if p2.Total != 3 || p2.HiddenLanCount != 3 || len(p2.Probes) != 1 || p2.Probes[0].IP != "9.9.9.9" {
		t.Fatalf("unexpected page 2 hide_lan=true: %+v", p2)
	}

	// hide_lan=false returns all 6 rows with hiddenLanCount=0.
	showRec := doJSON(h, "GET", "/api/admin/probes?limit=10&offset=0&hide_lan=false", nil, cookies, csrf)
	var showResp probesPayload
	_ = json.Unmarshal(showRec.Body.Bytes(), &showResp)
	if showResp.Total != 6 || showResp.HiddenLanCount != 0 || len(showResp.Probes) != 6 || showResp.HideLan {
		t.Fatalf("unexpected hide_lan=false response: %+v", showResp)
	}
}

func TestSetupWizardStatusLifecycle(t *testing.T) {
	srv, _, _ := newTestAPIServer(t)
	h := srv.Handler()
	ctx := context.Background()

	// Reset config to fresh default values (localhost + dns.example.com).
	if err := srv.cfg.ApplyDBSettings(map[string]string{
		config.KeyPortalURL:     "http://localhost:8080",
		config.KeyDNSBaseDomain: "dns.example.com",
	}); err != nil {
		t.Fatalf("ApplyDBSettings: %v", err)
	}

	// Unauthenticated visitor must NEVER see needsSetupWizard=true.
	unauthRec := doJSON(h, "GET", "/api/auth/status", nil, nil, "")
	var st struct {
		NeedsSetupWizard bool `json:"needsSetupWizard"`
	}
	_ = json.Unmarshal(unauthRec.Body.Bytes(), &st)
	if st.NeedsSetupWizard {
		t.Fatal("expected needsSetupWizard=false for unauthenticated visitor")
	}

	admin := &store.User{Email: "admin@example.com", DisplayName: "Admin", Role: store.RoleAdmin, Status: store.UserStatusApproved}
	user := &store.User{Email: "user@example.com", DisplayName: "User", Role: store.RoleUser, Status: store.UserStatusApproved}
	if err := srv.store.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}

	userCookies, _ := loginVerifiedUser(t, srv, h, user)
	userRec := doJSON(h, "GET", "/api/auth/status", nil, userCookies, "")
	_ = json.Unmarshal(userRec.Body.Bytes(), &st)
	if st.NeedsSetupWizard {
		t.Fatal("expected needsSetupWizard=false for regular non-admin user")
	}

	// Verified admin on unconfigured install -> needsSetupWizard=true.
	adminCookies, adminCSRF := loginVerifiedUser(t, srv, h, admin)
	adminRec := doJSON(h, "GET", "/api/auth/status", nil, adminCookies, "")
	_ = json.Unmarshal(adminRec.Body.Bytes(), &st)
	if !st.NeedsSetupWizard {
		t.Fatal("expected needsSetupWizard=true for verified admin on fresh install")
	}

	// Marking wizard completed -> needsSetupWizard=false.
	doneRec := doJSON(h, "PUT", "/api/admin/settings", map[string]any{"setupWizardCompleted": true}, adminCookies, adminCSRF)
	if doneRec.Code != http.StatusOK {
		t.Fatalf("PUT setupWizardCompleted=true failed: %d %s", doneRec.Code, doneRec.Body.String())
	}
	adminRec2 := doJSON(h, "GET", "/api/auth/status", nil, adminCookies, "")
	_ = json.Unmarshal(adminRec2.Body.Bytes(), &st)
	if st.NeedsSetupWizard {
		t.Fatal("expected needsSetupWizard=false after wizard completion")
	}
}

func TestHandleDiscordUnbanIP(t *testing.T) {
	srv, relay, _ := newTestAPIServer(t)
	ctx := context.Background()

	// Invalid IP rejected.
	if _, err := srv.HandleDiscordDecision(ctx, notify.DecisionAction{
		Kind:        "ip",
		Decision:    "unban",
		TargetID:    "not-an-ip",
		DiscordUser: "12345",
		DiscordName: "admin",
	}); err == nil {
		t.Fatal("expected error for invalid IP")
	}

	// Ban an IP in fakeRelay, then unban via Discord.
	relay.bans = []BannedIPEntry{{
		IP:        "198.51.100.42",
		Strikes:   10,
		BannedAt:  time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(15 * time.Minute),
	}}
	summary, err := srv.HandleDiscordDecision(ctx, notify.DecisionAction{
		Kind:        "ip",
		Decision:    "unban",
		TargetID:    "198.51.100.42",
		DiscordUser: "12345",
		DiscordName: "admin",
	})
	if err != nil {
		t.Fatalf("HandleDiscordDecision unban failed: %v", err)
	}
	if !strings.Contains(summary, "unbanned") {
		t.Fatalf("unexpected summary: %q", summary)
	}
	if len(relay.bans) != 0 {
		t.Fatalf("expected IP removed from bans, got %+v", relay.bans)
	}

	// Audit log contains stealth.ip_unbanned_discord.
	logs, _, err := srv.store.ListAuditLogs(ctx, 10, 0)
	if err != nil || len(logs) == 0 || logs[0].Action != "stealth.ip_unbanned_discord" || logs[0].TargetID != "198.51.100.42" {
		t.Fatalf("expected stealth.ip_unbanned_discord audit log, got %+v err=%v", logs, err)
	}

	// Unbanning an already-unbanned / expired IP succeeds gracefully without error.
	summary2, err := srv.HandleDiscordDecision(ctx, notify.DecisionAction{
		Kind:        "ip",
		Decision:    "unban",
		TargetID:    "198.51.100.42",
		DiscordUser: "12345",
		DiscordName: "admin",
	})
	if err != nil || !strings.Contains(summary2, "no longer banned") {
		t.Fatalf("expected graceful already-unbanned message, got summary=%q err=%v", summary2, err)
	}
}

func TestAdminUpdateEndpoints(t *testing.T) {
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/PressStartNZ/SecureDNS/releases/latest" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name":     "v2.9.0",
			"name":         "SecureDNS v2.9.0",
			"html_url":     "https://github.com/PressStartNZ/SecureDNS/releases/tag/v2.9.0",
			"published_at": "2026-12-22T00:00:00Z",
		})
	}))
	defer ghSrv.Close()

	srv, _, _ := newTestAPIServer(t)
	srv.updateChecker = updatecheck.New(updatecheck.Options{
		Enabled:        true,
		APIBaseURL:     ghSrv.URL,
		CurrentVersion: func() string { return "v2.1.0" },
	})
	h := srv.Handler()

	// Bootstrap admin and login.
	bootRec := doJSON(h, "POST", "/api/auth/bootstrap", map[string]string{
		"email":       "admin@example.com",
		"displayName": "Admin",
		"password":    "StrongPassw0rd!",
	}, nil, "")
	if bootRec.Code != http.StatusCreated {
		t.Fatalf("bootstrap = %d: %s", bootRec.Code, bootRec.Body.String())
	}
	adminUsers, err := srv.store.ListUsers(context.Background())
	if err != nil || len(adminUsers) == 0 {
		t.Fatalf("ListUsers: %v", err)
	}
	cookies, csrf := loginVerifiedUser(t, srv, h, &adminUsers[0])

	// Trigger check via POST /api/admin/update-check.
	checkRec := doJSON(h, "POST", "/api/admin/update-check", nil, cookies, csrf)
	if checkRec.Code != http.StatusOK {
		t.Fatalf("POST /api/admin/update-check = %d: %s", checkRec.Code, checkRec.Body.String())
	}
	var checkBody updatecheck.Status
	if err := json.Unmarshal(checkRec.Body.Bytes(), &checkBody); err != nil {
		t.Fatalf("decode update-check: %v", err)
	}
	if !checkBody.UpdateAvailable || checkBody.LatestVersion != "v2.9.0" || checkBody.ReleaseURL != "https://github.com/PressStartNZ/SecureDNS/releases/tag/v2.9.0" {
		t.Fatalf("unexpected update-check response: %+v", checkBody)
	}

	// Read cached status via GET /api/admin/update-status.
	statusRec := doJSON(h, "GET", "/api/admin/update-status", nil, cookies, csrf)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("GET /api/admin/update-status = %d: %s", statusRec.Code, statusRec.Body.String())
	}
	var statusBody updatecheck.Status
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusBody); err != nil {
		t.Fatalf("decode update-status: %v", err)
	}
	if !statusBody.UpdateAvailable || statusBody.LatestVersion != "v2.9.0" || statusBody.ReleaseURL != "https://github.com/PressStartNZ/SecureDNS/releases/tag/v2.9.0" {
		t.Fatalf("unexpected update-status response: %+v", statusBody)
	}
}

func TestSPAFaviconServing(t *testing.T) {
	srv, _, _ := newTestAPIServer(t)
	icoBytes := []byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00}
	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00, 0x00, 0x0d}
	srv.webFS = fstest.MapFS{
		"index.html":  &fstest.MapFile{Data: []byte("<html><body>SecureDNS SPA</body></html>")},
		"favicon.ico": &fstest.MapFile{Data: icoBytes},
		"favicon.png": &fstest.MapFile{Data: pngBytes},
	}
	h := srv.Handler()

	for _, tc := range []struct {
		path    string
		want    []byte
		wantCTs []string
	}{
		{
			path:    "/favicon.ico",
			want:    icoBytes,
			wantCTs: []string{"image/x-icon", "image/vnd.microsoft.icon"},
		},
		{
			path:    "/favicon.ico?v=2",
			want:    icoBytes,
			wantCTs: []string{"image/x-icon", "image/vnd.microsoft.icon"},
		},
		{
			path:    "/favicon.png",
			want:    pngBytes,
			wantCTs: []string{"image/png"},
		},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", tc.path, rec.Code)
		}
		if !bytes.Equal(rec.Body.Bytes(), tc.want) {
			t.Fatalf("GET %s body mismatch: got %q, want %q", tc.path, rec.Body.Bytes(), tc.want)
		}
		ct := rec.Header().Get("Content-Type")
		matched := false
		for _, wantCT := range tc.wantCTs {
			if strings.HasPrefix(ct, wantCT) {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("GET %s Content-Type = %q, want one of %v", tc.path, ct, tc.wantCTs)
		}
	}
}

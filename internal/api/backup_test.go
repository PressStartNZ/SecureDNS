package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"securedns/internal/auth"
	"securedns/internal/backup"
	"securedns/internal/config"
	"securedns/internal/crypto"
	"securedns/internal/store"
)

func doMultipartUpload(h http.Handler, path string, fileBytes []byte, filename, masterKey string, cookies []*http.Cookie, csrf string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("masterKey", masterKey)
	fw, _ := mw.CreateFormFile("file", filename)
	_, _ = fw.Write(fileBytes)
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestBackupExportInspectAndFreshInstallRestore(t *testing.T) {
	// --- Server A (source instance with Master Key K1) ---
	srvA, _, _ := newTestAPIServer(t)
	hA := srvA.Handler()
	ctx := context.Background()
	keyAHex := hex.EncodeToString(srvA.cfg.MasterKey)

	// Bootstrap admin on Server A and enroll TOTP.
	pwHash, err := crypto.HashPassword("SuperSecretAdmin123!")
	if err != nil {
		t.Fatal(err)
	}
	adminA := &store.User{
		Email:        "admin@source.nz",
		DisplayName:  "Source Admin",
		Role:         store.RoleAdmin,
		Status:       store.UserStatusApproved,
		PasswordHash: pwHash,
	}
	if err := srvA.store.CreateUser(ctx, adminA); err != nil {
		t.Fatal(err)
	}
	totpKey, err := totp.Generate(totp.GenerateOpts{Issuer: "SecureDNS", AccountName: adminA.Email})
	if err != nil {
		t.Fatal(err)
	}
	if err := srvA.store.SetUserTOTPSecret(ctx, adminA.ID, totpKey.Secret(), true); err != nil {
		t.Fatal(err)
	}
	if err := srvA.store.ReplaceRecoveryCodes(ctx, adminA.ID, []string{crypto.HashRecoveryCode("AAAA-BBBB")}); err != nil {
		t.Fatal(err)
	}
	if err := srvA.store.SaveWebAuthnCredential(ctx, &store.WebAuthnCredential{
		UserID:       adminA.ID,
		Name:         "YubiKey",
		CredentialID: "cred-abc",
	}, []byte(`{"id":"cred-abc","publicKey":"xyz"}`)); err != nil {
		t.Fatal(err)
	}

	// Regular user + active & paused devices.
	alice := &store.User{Email: "alice@source.nz", DisplayName: "Alice", Role: store.RoleUser, Status: store.UserStatusApproved}
	if err := srvA.store.CreateUser(ctx, alice); err != nil {
		t.Fatal(err)
	}
	devActive := &store.Device{
		UserID:       alice.ID,
		Name:         "Alice iPhone",
		Platform:     "ios",
		Status:       store.DeviceStatusActive,
		LocalDNSMode: store.LocalDNSLAN,
		QueryCount:   123,
	}
	if err := srvA.store.CreateDevice(ctx, devActive, alice.DisplayName); err != nil {
		t.Fatal(err)
	}
	devPaused := &store.Device{
		UserID:   adminA.ID,
		Name:     "Old Tablet",
		Platform: "android",
		Status:   store.DeviceStatusPaused,
	}
	if err := srvA.store.CreateDevice(ctx, devPaused, adminA.DisplayName); err != nil {
		t.Fatal(err)
	}

	// Filter rule, settings + encrypted secrets, blocked probe, and ACME cert files.
	if err := srvA.store.CreateFilterRule(ctx, &store.FilterRule{
		RuleType: store.RuleBlockSuffix,
		Value:    ".homelab.lan",
		Comment:  "block lan",
		Enabled:  true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := srvA.store.SetSettings(ctx, map[string]store.SettingUpdate{
		config.KeyPortalURL:                           {Value: "https://securedns.source.nz", Encrypted: false},
		config.KeyDNSBaseDomain:                       {Value: "dns.source.nz", Encrypted: false},
		config.KeyPiholeAPIPassword:                   {Value: "pihole-secret-99", Encrypted: true},
		config.KeyGoogleClientSecret:                  {Value: "google-secret-88", Encrypted: true},
		config.KeyDiscordBotToken:                     {Value: "discord-token-77", Encrypted: true},
		config.KeyACMEDNSCredPrefix + "CF_DNS_API_TOKEN": {Value: "cf-token-66", Encrypted: true},
	}, adminA.Email); err != nil {
		t.Fatal(err)
	}
	dbA, _ := srvA.loadDBSettingsMap(ctx)
	if err := srvA.cfg.ApplyDBSettings(dbA); err != nil {
		t.Fatal(err)
	}
	if err := srvA.store.InsertBlockedProbes(ctx, []store.BlockedProbeRecord{
		{Timestamp: time.Now().UTC(), IP: "203.0.113.10", Protocol: "DoT", SNI: "bad.example", Reason: "invalid_domain"},
	}); err != nil {
		t.Fatal(err)
	}
	certContent := map[string][]byte{
		"fullchain.pem": []byte("CERT-CHAIN-A"),
		"privkey.pem":   []byte("CERT-KEY-A"),
	}
	if err := backup.WriteCertFiles(srvA.cfg.DataDir, certContent); err != nil {
		t.Fatal(err)
	}

	adminCookiesA, adminCSRFA := loginVerifiedUser(t, srvA, hA, adminA)

	// 1. Initial backup status shows no backup yet.
	statusRec := doJSON(hA, "GET", "/api/admin/backup/status", nil, adminCookiesA, adminCSRFA)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("backup status = %d: %s", statusRec.Code, statusRec.Body.String())
	}
	var stBefore map[string]any
	_ = json.Unmarshal(statusRec.Body.Bytes(), &stBefore)
	if stBefore["lastBackupAt"] != "" {
		t.Fatalf("expected empty lastBackupAt initially, got %v", stBefore["lastBackupAt"])
	}

	// 2. Export CONFIG ONLY backup and verify filename pattern & status update.
	cfgExpRec := doJSON(hA, "POST", "/api/admin/backup/export", map[string]string{"type": "config"}, adminCookiesA, adminCSRFA)
	if cfgExpRec.Code != http.StatusOK {
		t.Fatalf("config export = %d: %s", cfgExpRec.Code, cfgExpRec.Body.String())
	}
	cfgFilename := cfgExpRec.Header().Get("X-Backup-Filename")
	if !regexp.MustCompile(`^securedns_backup_config_\d{8}_\d{4}\.bak$`).MatchString(cfgFilename) {
		t.Fatalf("unexpected config backup filename: %q", cfgFilename)
	}
	if !strings.Contains(cfgExpRec.Header().Get("Content-Disposition"), cfgFilename) {
		t.Fatalf("Content-Disposition missing filename: %q", cfgExpRec.Header().Get("Content-Disposition"))
	}
	cfgBlob := cfgExpRec.Body.Bytes()

	// 3. Export CONFIG + DATA backup.
	fullExpRec := doJSON(hA, "POST", "/api/admin/backup/export", map[string]string{"type": "configdata"}, adminCookiesA, adminCSRFA)
	if fullExpRec.Code != http.StatusOK {
		t.Fatalf("configdata export = %d: %s", fullExpRec.Code, fullExpRec.Body.String())
	}
	fullFilename := fullExpRec.Header().Get("X-Backup-Filename")
	if !regexp.MustCompile(`^securedns_backup_configdata_\d{8}_\d{4}\.bak$`).MatchString(fullFilename) {
		t.Fatalf("unexpected configdata backup filename: %q", fullFilename)
	}
	fullBlob := fullExpRec.Body.Bytes()

	// Backup status now tracks both timestamps.
	statusAfterRec := doJSON(hA, "GET", "/api/admin/backup/status", nil, adminCookiesA, adminCSRFA)
	var stAfter map[string]any
	_ = json.Unmarshal(statusAfterRec.Body.Bytes(), &stAfter)
	if stAfter["lastConfigBackupAt"] == "" || stAfter["lastConfigDataBackupAt"] == "" || stAfter["lastBackupType"] != "configdata" {
		t.Fatalf("expected updated backup timestamps, got %+v", stAfter)
	}

	// --- Server B (fresh install with DIFFERENT Master Key K2) ---
	srvB, relayB, _ := newTestAPIServer(t)
	hB := srvB.Handler()
	keyBHex := hex.EncodeToString(srvB.cfg.MasterKey)

	// Wrong Master Key (K2) MUST fail on inspect and restore.
	badInspect := doMultipartUpload(hB, "/api/auth/bootstrap/inspect", fullBlob, fullFilename, keyBHex, nil, "")
	if badInspect.Code != http.StatusBadRequest {
		t.Fatalf("inspect with wrong key expected 400, got %d", badInspect.Code)
	}
	badRestore := doMultipartUpload(hB, "/api/auth/bootstrap/restore", fullBlob, fullFilename, keyBHex, nil, "")
	if badRestore.Code != http.StatusBadRequest {
		t.Fatalf("restore with wrong key expected 400, got %d", badRestore.Code)
	}

	// Correct Master Key (K1) succeeds on inspect without mutating DB.
	okInspect := doMultipartUpload(hB, "/api/auth/bootstrap/inspect", fullBlob, fullFilename, keyAHex, nil, "")
	if okInspect.Code != http.StatusOK {
		t.Fatalf("inspect with valid key expected 200, got %d: %s", okInspect.Code, okInspect.Body.String())
	}
	var inspResp struct {
		Summary backup.Summary `json:"summary"`
	}
	_ = json.Unmarshal(okInspect.Body.Bytes(), &inspResp)
	if inspResp.Summary.Type != backup.TypeConfigData || inspResp.Summary.UsersCount != 2 || inspResp.Summary.DevicesCount != 2 || inspResp.Summary.ActiveDevicesCount != 1 {
		t.Fatalf("unexpected inspect summary: %+v", inspResp.Summary)
	}
	if n, _ := srvB.store.CountAdmins(ctx); n != 0 {
		t.Fatalf("inspect should not modify DB; adminCount=%d", n)
	}

	// Restore config+data onto fresh Server B using K1.
	restRec := doMultipartUpload(hB, "/api/auth/bootstrap/restore", fullBlob, fullFilename, keyAHex, nil, "")
	if restRec.Code != http.StatusOK {
		t.Fatalf("bootstrap restore expected 200, got %d: %s", restRec.Code, restRec.Body.String())
	}
	var restResp struct {
		OK              bool   `json:"ok"`
		RequiresRelogin bool   `json:"requiresRelogin"`
		NeedsBootstrap  bool   `json:"needsBootstrap"`
		Type            string `json:"type"`
	}
	_ = json.Unmarshal(restRec.Body.Bytes(), &restResp)
	if !restResp.OK || !restResp.RequiresRelogin || restResp.NeedsBootstrap || restResp.Type != "configdata" {
		t.Fatalf("unexpected restore response: %+v", restResp)
	}

	// Second bootstrap restore MUST return 409 Conflict.
	againRec := doMultipartUpload(hB, "/api/auth/bootstrap/restore", fullBlob, fullFilename, keyAHex, nil, "")
	if againRec.Code != http.StatusConflict {
		t.Fatalf("second bootstrap restore expected 409, got %d", againRec.Code)
	}

	// Verify Server B has restored settings, decrypted secrets under K2, certs, devices, and login works!
	snapB := srvB.cfg.RuntimeSnapshot()
	if snapB.PortalURL != "https://securedns.source.nz" || snapB.DNSBaseDomain != "dns.source.nz" {
		t.Fatalf("Server B config mismatch: %+v", snapB)
	}
	if snapB.PiholeAPIPassword != "pihole-secret-99" || snapB.GoogleClientSecret != "google-secret-88" || snapB.DiscordBotToken != "discord-token-77" {
		t.Fatalf("Server B secret re-encryption mismatch")
	}
	if snapB.ACMEDNSCredentials["CF_DNS_API_TOKEN"] != "cf-token-66" {
		t.Fatalf("Server B ACME cred mismatch: %+v", snapB.ACMEDNSCredentials)
	}
	if gotCert, err := os.ReadFile(filepath.Join(srvB.cfg.DataDir, "certs", "privkey.pem")); err != nil || string(gotCert) != "CERT-KEY-A" {
		t.Fatalf("restored cert mismatch: err=%v got=%q", err, gotCert)
	}
	if relayB.synced[devActive.Token] == nil || relayB.synced[devPaused.Token] != nil {
		t.Fatalf("relayB active device sync mismatch: %+v", relayB.synced)
	}
	restoredAdmin, err := srvB.store.GetUserByEmail(ctx, adminA.Email)
	if err != nil {
		t.Fatalf("restored admin lookup failed: %v", err)
	}
	if ok, err := crypto.VerifyPassword("SuperSecretAdmin123!", restoredAdmin.PasswordHash); err != nil || !ok {
		t.Fatalf("restored admin password verify failed: ok=%v err=%v", ok, err)
	}
	totpSecretB, totpEnabledB, err := srvB.store.GetUserTOTPSecret(ctx, restoredAdmin.ID)
	if err != nil || !totpEnabledB || totpSecretB != totpKey.Secret() {
		t.Fatalf("restored TOTP mismatch: enabled=%v err=%v", totpEnabledB, err)
	}
	waCredsB, err := srvB.store.ListWebAuthnCredentials(ctx, restoredAdmin.ID)
	if err != nil || len(waCredsB) != 1 || waCredsB[0].Meta.CredentialID != "cred-abc" {
		t.Fatalf("restored WebAuthn credentials mismatch: %+v err=%v", waCredsB, err)
	}
	restoredDev, err := srvB.store.GetDeviceByToken(ctx, devActive.Token)
	if err != nil || restoredDev.QueryCount != 123 || restoredDev.LocalDNSMode != store.LocalDNSLAN {
		t.Fatalf("restored device lookup by token failed: %+v err=%v", restoredDev, err)
	}

	// Re-open Server B's SQLite DB strictly with K2 cipher to confirm zero K1 ciphertext remains!
	c2, err := crypto.NewCipher(srvB.cfg.MasterKey, "api-test")
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(filepath.Join(srvB.cfg.DataDir, "api.db"), c2, netip.MustParsePrefix("100.64.200.0/16"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	if _, err := reopened.GetAllSettings(ctx); err != nil {
		t.Fatalf("reopening DB with K2 failed to decrypt settings: %v", err)
	}

	// --- Server C (fresh install restoring CONFIG ONLY keeps needsBootstrap=true) ---
	srvC, _, _ := newTestAPIServer(t)
	hC := srvC.Handler()
	cfgRestRec := doMultipartUpload(hC, "/api/auth/bootstrap/restore", cfgBlob, cfgFilename, keyAHex, nil, "")
	if cfgRestRec.Code != http.StatusOK {
		t.Fatalf("config-only bootstrap restore expected 200, got %d: %s", cfgRestRec.Code, cfgRestRec.Body.String())
	}
	var cfgRestResp struct {
		OK              bool `json:"ok"`
		NeedsBootstrap  bool `json:"needsBootstrap"`
		RequiresRelogin bool `json:"requiresRelogin"`
	}
	_ = json.Unmarshal(cfgRestRec.Body.Bytes(), &cfgRestResp)
	if !cfgRestResp.OK || !cfgRestResp.NeedsBootstrap || cfgRestResp.RequiresRelogin {
		t.Fatalf("expected config-only restore to leave needsBootstrap=true, got %+v", cfgRestResp)
	}
	if srvC.cfg.RuntimeSnapshot().DNSBaseDomain != "dns.source.nz" {
		t.Fatalf("expected Server C DNSBaseDomain restored, got %q", srvC.cfg.RuntimeSnapshot().DNSBaseDomain)
	}

	// --- Existing Server A: config-only restore preserves users & devices ---
	adminRestoreRec := doMultipartUpload(hA, "/api/admin/backup/restore", cfgBlob, cfgFilename, keyAHex, adminCookiesA, adminCSRFA)
	if adminRestoreRec.Code != http.StatusOK {
		t.Fatalf("admin config restore expected 200, got %d: %s", adminRestoreRec.Code, adminRestoreRec.Body.String())
	}
	if devs, err := srvA.store.ListDevices(ctx); err != nil || len(devs) != 2 {
		t.Fatalf("expected existing devices preserved after config-only restore, got len=%d err=%v", len(devs), err)
	}

	// Confirm rate limiting triggers 429 after 5 failed Master Key attempts on fresh Server D.
	srvD, _, _ := newTestAPIServer(t)
	hD := srvD.Handler()
	badKey := make([]byte, 32)
	_, _ = rand.Read(badKey)
	badKeyHex := hex.EncodeToString(badKey)
	for i := 0; i < 5; i++ {
		r := doMultipartUpload(hD, "/api/auth/bootstrap/inspect", cfgBlob, cfgFilename, badKeyHex, nil, "")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d expected 400, got %d", i+1, r.Code)
		}
	}
	if r := doMultipartUpload(hD, "/api/auth/bootstrap/inspect", cfgBlob, cfgFilename, badKeyHex, nil, ""); r.Code != http.StatusTooManyRequests {
		t.Fatalf("6th failed Master Key attempt expected 429, got %d", r.Code)
	}
	_ = auth.ErrRateLimited
}

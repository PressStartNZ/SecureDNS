package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"securedns/internal/crypto"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	c, err := crypto.NewCipher(key, "test")
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	prefix := netip.MustParsePrefix("100.64.200.0/16")
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := Open(dbPath, c, prefix)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestStoreBootstrapAndVirtualIPAllocation(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	admin := &User{
		Email:        "Admin@Example.com",
		DisplayName:  "Alice",
		PasswordHash: "hash",
	}
	if err := st.BootstrapAdmin(ctx, admin); err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	// Second bootstrap must fail with ErrConflict.
	if err := st.BootstrapAdmin(ctx, &User{Email: "other@example.com", DisplayName: "Bob", PasswordHash: "hash"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on second bootstrap, got %v", err)
	}

	d1 := &Device{UserID: admin.ID, Name: "Pixel 9", Platform: "android"}
	if err := st.CreateDevice(ctx, d1, admin.DisplayName); err != nil {
		t.Fatalf("CreateDevice 1: %v", err)
	}
	if d1.VirtualIP != "100.64.200.1" {
		t.Fatalf("expected first IP 100.64.200.1, got %s", d1.VirtualIP)
	}

	d2 := &Device{UserID: admin.ID, Name: "iPhone 16", Platform: "ios"}
	if err := st.CreateDevice(ctx, d2, admin.DisplayName); err != nil {
		t.Fatalf("CreateDevice 2: %v", err)
	}
	if d2.VirtualIP != "100.64.200.2" {
		t.Fatalf("expected second IP 100.64.200.2, got %s", d2.VirtualIP)
	}

	// Delete d1 and confirm IP reuse works transactionally.
	if err := st.DeleteDevice(ctx, d1.ID); err != nil {
		t.Fatalf("DeleteDevice: %v", err)
	}
	ip, err := st.AllocateVirtualIP(ctx)
	if err != nil {
		t.Fatalf("AllocateVirtualIP: %v", err)
	}
	if ip != "100.64.200.1" {
		t.Fatalf("expected recycled IP 100.64.200.1, got %s", ip)
	}

	// Flush stats.
	now := time.Now().UTC()
	if err := st.FlushDeviceStats(ctx, []DeviceQueryDelta{{Token: d2.Token, CountDelta: 42, LastSeen: now}}); err != nil {
		t.Fatalf("FlushDeviceStats: %v", err)
	}
	got, err := st.GetDeviceByToken(ctx, d2.Token)
	if err != nil {
		t.Fatalf("GetDeviceByToken: %v", err)
	}
	if got.QueryCount != 42 || got.LastSeenAt == nil {
		t.Fatalf("expected query_count=42 and last_seen_at set, got count=%d last=%v", got.QueryCount, got.LastSeenAt)
	}
}

func TestStoreEncryptedTOTPAndRecoveryCodes(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &User{Email: "user@example.com", DisplayName: "User", Role: RoleUser, Status: UserStatusApproved}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	if err := st.SetUserTOTPSecret(ctx, u.ID, "MYSECRETBASE32", true); err != nil {
		t.Fatalf("SetUserTOTPSecret: %v", err)
	}
	// Verify stored value in DB is encrypted (not plaintext).
	rawUser, err := st.GetUserByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if rawUser.TOTPSecretEnc == "MYSECRETBASE32" || rawUser.TOTPSecretEnc == "" {
		t.Fatalf("expected encrypted TOTP secret in DB, got %q", rawUser.TOTPSecretEnc)
	}
	plain, enabled, err := st.GetUserTOTPSecret(ctx, u.ID)
	if err != nil || !enabled || plain != "MYSECRETBASE32" {
		t.Fatalf("unexpected decrypted TOTP: plain=%q enabled=%v err=%v", plain, enabled, err)
	}

	// Single-use recovery code.
	h1 := crypto.HashRecoveryCode("ABCD-EFGH-JKLM")
	if err := st.ReplaceRecoveryCodes(ctx, u.ID, []string{h1}); err != nil {
		t.Fatalf("ReplaceRecoveryCodes: %v", err)
	}
	ok, err := st.ConsumeRecoveryCode(ctx, u.ID, h1)
	if err != nil || !ok {
		t.Fatalf("expected first recovery consumption to succeed, ok=%v err=%v", ok, err)
	}
	ok, err = st.ConsumeRecoveryCode(ctx, u.ID, h1)
	if err != nil || ok {
		t.Fatalf("expected second recovery consumption to fail, ok=%v err=%v", ok, err)
	}
}

func TestStoreGoogleLinkRoleAndMergeUsers(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	admin := &User{Email: "admin@example.com", DisplayName: "Admin", PasswordHash: "pw-hash"}
	if err := st.BootstrapAdmin(ctx, admin); err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}

	// Cannot demote the last admin.
	if err := st.UpdateUserRole(ctx, admin.ID, RoleUser); err == nil {
		t.Fatal("expected error demoting last admin")
	}

	// Cannot unlink Google if password_hash is empty.
	googleOnly := &User{
		Email:       "friend@gmail.com",
		DisplayName: "Friend",
		Role:        RoleUser,
		Status:      UserStatusPending,
		GoogleSub:   "sub-123",
		GoogleEmail: "friend@gmail.com",
	}
	if err := st.CreateUser(ctx, googleOnly); err != nil {
		t.Fatalf("CreateUser googleOnly: %v", err)
	}
	if err := st.UnlinkUserGoogle(ctx, googleOnly.ID); err == nil {
		t.Fatal("expected error unlinking Google on passwordless user")
	}

	// Linking a Google sub already owned by another user must return ErrConflict.
	if err := st.LinkUserGoogle(ctx, admin.ID, "sub-123", "friend@gmail.com"); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict linking duplicate google_sub, got %v", err)
	}

	// Attach device, passkey, recovery code, and session to googleOnly.
	d := &Device{UserID: googleOnly.ID, Name: "Pixel", Platform: "android", Status: DeviceStatusActive}
	if err := st.CreateDevice(ctx, d, googleOnly.DisplayName); err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	if err := st.SaveWebAuthnCredential(ctx, &WebAuthnCredential{
		UserID:       googleOnly.ID,
		Name:         "Key1",
		CredentialID: "cred-1",
	}, []byte(`{"id":"cred-1"}`)); err != nil {
		t.Fatalf("SaveWebAuthnCredential: %v", err)
	}
	if err := st.ReplaceRecoveryCodes(ctx, googleOnly.ID, []string{"hash-rc-1"}); err != nil {
		t.Fatalf("ReplaceRecoveryCodes: %v", err)
	}
	if err := st.CreateSession(ctx, &Session{
		UserID:    googleOnly.ID,
		TokenHash: "tok-source",
		CSRFToken: "csrf-source",
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// Merge googleOnly into admin.
	merged, err := st.MergeUsers(ctx, admin.ID, googleOnly.ID)
	if err != nil {
		t.Fatalf("MergeUsers: %v", err)
	}
	if merged.Role != RoleAdmin || merged.Status != UserStatusApproved {
		t.Fatalf("expected merged user to stay admin/approved, got %s/%s", merged.Role, merged.Status)
	}
	if !merged.GoogleLinked || merged.GoogleEmail != "friend@gmail.com" || !merged.HasPassword {
		t.Fatalf("expected Google link and password preserved, got linked=%v email=%q hasPw=%v", merged.GoogleLinked, merged.GoogleEmail, merged.HasPassword)
	}
	if merged.DeviceCount != 1 || merged.PasskeyCount != 1 {
		t.Fatalf("expected deviceCount=1 passkeyCount=1, got %d/%d", merged.DeviceCount, merged.PasskeyCount)
	}
	unusedRC, _ := st.CountUnusedRecoveryCodes(ctx, admin.ID)
	if unusedRC != 1 {
		t.Fatalf("expected recovery code moved to target, got %d", unusedRC)
	}
	if _, err := st.GetUserByID(ctx, googleOnly.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected source user deleted, got %v", err)
	}
	if _, err := st.GetSessionByTokenHash(ctx, "tok-source"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected source sessions deleted, got %v", err)
	}

	// Admin now has password, so unlinking Google should succeed.
	if err := st.UnlinkUserGoogle(ctx, admin.ID); err != nil {
		t.Fatalf("UnlinkUserGoogle failed: %v", err)
	}
	reloaded, _ := st.GetUserByID(ctx, admin.ID)
	if reloaded.GoogleLinked || reloaded.GoogleEmail != "" {
		t.Fatal("expected Google linkage cleared after unlink")
	}

	// Promote another user to admin, then demote the first admin.
	u2 := &User{Email: "u2@example.com", DisplayName: "U2", Role: RoleUser, Status: UserStatusApproved}
	if err := st.CreateUser(ctx, u2); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateUserRole(ctx, u2.ID, RoleAdmin); err != nil {
		t.Fatalf("promote u2: %v", err)
	}
	if err := st.UpdateUserRole(ctx, admin.ID, RoleUser); err != nil {
		t.Fatalf("demote admin when 2 admins exist: %v", err)
	}
}

func TestStoreDeviceTokenEncryptedAtRest(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	admin := &User{Email: "enc-admin@example.com", DisplayName: "Alice", PasswordHash: "pw-hash"}
	if err := st.BootstrapAdmin(ctx, admin); err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}

	d := &Device{UserID: admin.ID, Name: "Pixel 9", Platform: "android"}
	if err := st.CreateDevice(ctx, d, admin.DisplayName); err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	origToken := d.Token
	if origToken == "" {
		t.Fatal("expected generated plaintext token in memory")
	}

	// Raw SQLite row must contain enc:v1: ciphertext, never plaintext.
	var rawToken, rawHash string
	if err := st.db.QueryRow(`SELECT token, token_hash FROM devices WHERE id = ?`, d.ID).Scan(&rawToken, &rawHash); err != nil {
		t.Fatalf("query raw devices row: %v", err)
	}
	if !strings.HasPrefix(rawToken, "enc:v1:") {
		t.Fatalf("expected enc:v1: prefix in raw token column, got %q", rawToken)
	}
	if rawToken == origToken || strings.Contains(rawToken, origToken) {
		t.Fatalf("raw token column leaked plaintext token")
	}
	if rawHash != hashDeviceToken(origToken) {
		t.Fatalf("unexpected token_hash: got %q, want %q", rawHash, hashDeviceToken(origToken))
	}

	// Duplicate plaintext token must fail with ErrConflict (via token_hash UNIQUE index).
	dup := &Device{UserID: admin.ID, Name: "Dup Phone", Platform: "android", Token: strings.ToUpper(origToken)}
	if err := st.CreateDevice(ctx, dup, admin.DisplayName); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate device token, got %v", err)
	}

	// Approve device so ListActiveDevices includes it.
	if err := st.UpdateDeviceStatus(ctx, d.ID, DeviceStatusActive, admin.Email); err != nil {
		t.Fatalf("UpdateDeviceStatus: %v", err)
	}

	// All read paths must return plaintext token.
	byID, err := st.GetDeviceByID(ctx, d.ID)
	if err != nil || byID.Token != origToken {
		t.Fatalf("GetDeviceByID: token=%q err=%v", byID.Token, err)
	}
	byTokLower, err := st.GetDeviceByToken(ctx, origToken)
	if err != nil || byTokLower.ID != d.ID || byTokLower.Token != origToken {
		t.Fatalf("GetDeviceByToken(lower): err=%v", err)
	}
	byTokUpper, err := st.GetDeviceByToken(ctx, strings.ToUpper(origToken))
	if err != nil || byTokUpper.ID != d.ID || byTokUpper.Token != origToken {
		t.Fatalf("GetDeviceByToken(upper): err=%v", err)
	}
	all, err := st.ListDevices(ctx)
	if err != nil || len(all) != 1 || all[0].Token != origToken {
		t.Fatalf("ListDevices: len=%d err=%v", len(all), err)
	}
	mine, err := st.ListDevicesByUser(ctx, admin.ID)
	if err != nil || len(mine) != 1 || mine[0].Token != origToken {
		t.Fatalf("ListDevicesByUser: len=%d err=%v", len(mine), err)
	}
	active, err := st.ListActiveDevices(ctx)
	if err != nil || len(active) != 1 || active[0].Token != origToken {
		t.Fatalf("ListActiveDevices: len=%d err=%v", len(active), err)
	}

	// FlushDeviceStats must match via token_hash.
	now := time.Now().UTC()
	if err := st.FlushDeviceStats(ctx, []DeviceQueryDelta{{Token: origToken, CountDelta: 17, LastSeen: now}}); err != nil {
		t.Fatalf("FlushDeviceStats: %v", err)
	}
	afterStats, err := st.GetDeviceByToken(ctx, origToken)
	if err != nil || afterStats.QueryCount != 17 || afterStats.LastSeenAt == nil {
		t.Fatalf("expected stats updated (17), got count=%d last=%v err=%v", afterStats.QueryCount, afterStats.LastSeenAt, err)
	}

	// RotateDeviceToken must return plaintext old token and store encrypted new token.
	newToken := "rotatedtok2345678901"
	newHostname := BuildPiholeHostname(admin.DisplayName, d.Name, newToken)
	returnedOld, err := st.RotateDeviceToken(ctx, d.ID, newToken, newHostname)
	if err != nil {
		t.Fatalf("RotateDeviceToken: %v", err)
	}
	if returnedOld != origToken {
		t.Fatalf("RotateDeviceToken returned old=%q, want %q", returnedOld, origToken)
	}
	var rotatedRawToken, rotatedRawHash string
	if err := st.db.QueryRow(`SELECT token, token_hash FROM devices WHERE id = ?`, d.ID).Scan(&rotatedRawToken, &rotatedRawHash); err != nil {
		t.Fatalf("query rotated raw devices row: %v", err)
	}
	if !strings.HasPrefix(rotatedRawToken, "enc:v1:") || strings.Contains(rotatedRawToken, newToken) || rotatedRawToken == rawToken {
		t.Fatalf("unexpected rotated raw token: %q", rotatedRawToken)
	}
	if rotatedRawHash != hashDeviceToken(newToken) {
		t.Fatalf("unexpected rotated token_hash: got %q, want %q", rotatedRawHash, hashDeviceToken(newToken))
	}
	if _, err := st.GetDeviceByToken(ctx, origToken); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for old token after rotation, got %v", err)
	}
	gotNew, err := st.GetDeviceByToken(ctx, newToken)
	if err != nil || gotNew.Token != newToken {
		t.Fatalf("GetDeviceByToken(new): err=%v", err)
	}
}

func TestStoreDeviceTokenLegacyPlaintextMigration(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	c, err := crypto.NewCipher(key, "test")
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	prefix := netip.MustParsePrefix("198.18.200.0/24")
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	st, err := Open(dbPath, c, prefix)
	if err != nil {
		t.Fatalf("Open initial: %v", err)
	}
	admin := &User{Email: "legacy-admin@example.com", DisplayName: "Legacy", PasswordHash: "pw-hash"}
	if err := st.BootstrapAdmin(ctx, admin); err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close initial: %v", err)
	}

	// Simulate an existing production database row with plaintext token and NULL token_hash.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("raw sql.Open: %v", err)
	}
	const legacyToken = "legacyabcde234567890"
	nowStr := formatTime(time.Now().UTC())
	if _, err := rawDB.Exec(`
		INSERT INTO devices (
			id, user_id, name, platform, token, token_hash, virtual_ip, pihole_hostname,
			status, query_count, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, 0, ?, ?)`,
		"dev-legacy-1", admin.ID, "Old Phone", "android", legacyToken,
		"198.18.200.1", "legacy-old-phone.dnsrelay", "active", nowStr, nowStr,
	); err != nil {
		_ = rawDB.Close()
		t.Fatalf("insert legacy row: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close rawDB: %v", err)
	}

	// Re-open store: migration must encrypt token and populate token_hash automatically.
	st, err = Open(dbPath, c, prefix)
	if err != nil {
		t.Fatalf("Open migrated: %v", err)
	}
	var migratedToken, migratedHash string
	if err := st.db.QueryRow(`SELECT token, token_hash FROM devices WHERE id = ?`, "dev-legacy-1").Scan(&migratedToken, &migratedHash); err != nil {
		_ = st.Close()
		t.Fatalf("query migrated row: %v", err)
	}
	if !strings.HasPrefix(migratedToken, "enc:v1:") || strings.Contains(migratedToken, legacyToken) {
		_ = st.Close()
		t.Fatalf("expected encrypted token after migration, got %q", migratedToken)
	}
	if migratedHash != hashDeviceToken(legacyToken) {
		_ = st.Close()
		t.Fatalf("expected hash %q after migration, got %q", hashDeviceToken(legacyToken), migratedHash)
	}
	dev, err := st.GetDeviceByToken(ctx, legacyToken)
	if err != nil || dev.Token != legacyToken {
		_ = st.Close()
		t.Fatalf("GetDeviceByToken after migration failed: dev=%v err=%v", dev, err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close after migration: %v", err)
	}

	// Re-open a second time with the same key to verify idempotency.
	st, err = Open(dbPath, c, prefix)
	if err != nil {
		t.Fatalf("Open idempotent: %v", err)
	}
	var secondToken string
	if err := st.db.QueryRow(`SELECT token FROM devices WHERE id = ?`, "dev-legacy-1").Scan(&secondToken); err != nil {
		_ = st.Close()
		t.Fatalf("query idempotent row: %v", err)
	}
	if secondToken != migratedToken {
		_ = st.Close()
		t.Fatalf("expected encrypted token unchanged on idempotent reopen")
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close idempotent: %v", err)
	}

	// Re-open with a different key: decryption must fail (proving real key-bound encryption).
	otherKey := make([]byte, 32)
	_, _ = rand.Read(otherKey)
	otherCipher, err := crypto.NewCipher(otherKey, "test")
	if err != nil {
		t.Fatalf("NewCipher other: %v", err)
	}
	stWrong, err := Open(dbPath, otherCipher, prefix)
	if err != nil {
		t.Fatalf("Open with wrong key: %v", err)
	}
	defer func() { _ = stWrong.Close() }()
	if _, err := stWrong.GetDeviceByToken(ctx, legacyToken); err == nil {
		t.Fatal("expected decryption error when reading encrypted device token with wrong key")
	}
}

func TestStoreDeviceAllowLocalDNS(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	admin := &User{Email: "localdns-admin@example.com", DisplayName: "Alice", PasswordHash: "pw-hash"}
	if err := st.BootstrapAdmin(ctx, admin); err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}

	d := &Device{UserID: admin.ID, Name: "Admin Phone", Platform: "android", Status: DeviceStatusActive}
	if err := st.CreateDevice(ctx, d, admin.DisplayName); err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	if d.AllowLocalDNS {
		t.Fatal("expected new device AllowLocalDNS to default to false")
	}

	if err := st.UpdateDeviceAllowLocalDNS(ctx, "missing-id", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown device, got %v", err)
	}
	if err := st.UpdateDeviceAllowLocalDNS(ctx, d.ID, true); err != nil {
		t.Fatalf("UpdateDeviceAllowLocalDNS(true): %v", err)
	}

	byID, err := st.GetDeviceByID(ctx, d.ID)
	if err != nil || !byID.AllowLocalDNS {
		t.Fatalf("GetDeviceByID: allow=%v err=%v", byID.AllowLocalDNS, err)
	}
	byTok, err := st.GetDeviceByToken(ctx, d.Token)
	if err != nil || !byTok.AllowLocalDNS {
		t.Fatalf("GetDeviceByToken: allow=%v err=%v", byTok.AllowLocalDNS, err)
	}
	all, err := st.ListDevices(ctx)
	if err != nil || len(all) != 1 || !all[0].AllowLocalDNS {
		t.Fatalf("ListDevices: len=%d err=%v", len(all), err)
	}
	active, err := st.ListActiveDevices(ctx)
	if err != nil || len(active) != 1 || !active[0].AllowLocalDNS {
		t.Fatalf("ListActiveDevices: len=%d err=%v", len(active), err)
	}

	if err := st.UpdateDeviceAllowLocalDNS(ctx, d.ID, false); err != nil {
		t.Fatalf("UpdateDeviceAllowLocalDNS(false): %v", err)
	}
	reloaded, err := st.GetDeviceByID(ctx, d.ID)
	if err != nil || reloaded.AllowLocalDNS || reloaded.LocalDNSMode != LocalDNSOff {
		t.Fatalf("expected AllowLocalDNS=false mode=off after toggle off, got %v mode=%s err=%v", reloaded.AllowLocalDNS, reloaded.LocalDNSMode, err)
	}

	if err := st.UpdateDeviceLocalDNSMode(ctx, d.ID, LocalDNSLAN); err != nil {
		t.Fatalf("UpdateDeviceLocalDNSMode(lan): %v", err)
	}
	lanDev, err := st.GetDeviceByID(ctx, d.ID)
	if err != nil || lanDev.LocalDNSMode != LocalDNSLAN || !lanDev.AllowLocalDNS {
		t.Fatalf("expected mode=lan allow=true, got mode=%s allow=%v err=%v", lanDev.LocalDNSMode, lanDev.AllowLocalDNS, err)
	}
	if err := st.UpdateDeviceLocalDNSMode(ctx, d.ID, LocalDNSAlways); err != nil {
		t.Fatalf("UpdateDeviceLocalDNSMode(always): %v", err)
	}
	alwaysDev, err := st.GetDeviceByID(ctx, d.ID)
	if err != nil || alwaysDev.LocalDNSMode != LocalDNSAlways || !alwaysDev.AllowLocalDNS {
		t.Fatalf("expected mode=always allow=true, got mode=%s allow=%v err=%v", alwaysDev.LocalDNSMode, alwaysDev.AllowLocalDNS, err)
	}
	if err := st.UpdateDeviceLocalDNSMode(ctx, d.ID, DeviceLocalDNSMode("bogus")); err == nil {
		t.Fatal("expected error for invalid local DNS mode")
	}
}

func TestStoreBlockedProbesPersistenceAndRetention(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	now := time.Now().UTC()
	records := []BlockedProbeRecord{
		{Timestamp: now.Add(-45 * 24 * time.Hour), IP: "203.0.113.1", Protocol: "DoT", SNI: "old.example", Reason: "invalid_domain"},
		{Timestamp: now.Add(-10 * 24 * time.Hour), IP: "8.8.8.8", Protocol: "DoT", SNI: "mid\x00\n.example", Reason: "unknown_or_inactive_token"},
		{Timestamp: now.Add(-1 * time.Hour), IP: "10.1.1.50", Protocol: "DoH", SNI: "", Reason: "doh_missing_token"},
	}
	if err := st.InsertBlockedProbes(ctx, records); err != nil {
		t.Fatalf("InsertBlockedProbes: %v", err)
	}

	// Within 30-day retention: only 2 recent records should be returned newest-first, with control chars stripped.
	list, total, err := st.ListBlockedProbes(ctx, 50, 0, 30)
	if err != nil {
		t.Fatalf("ListBlockedProbes: %v", err)
	}
	if total != 2 || len(list) != 2 {
		t.Fatalf("expected 2 probes within 30d, got total=%d len=%d", total, len(list))
	}
	if list[0].IP != "10.1.1.50" || list[1].IP != "8.8.8.8" {
		t.Fatalf("expected newest-first order, got %+v", list)
	}
	if list[1].SNI != "mid.example" {
		t.Fatalf("expected control chars stripped from SNI, got %q", list[1].SNI)
	}

	// Count within 7-day retention should only include the 1h-old probe.
	cnt7, err := st.CountBlockedProbes(ctx, 7)
	if err != nil || cnt7 != 1 {
		t.Fatalf("expected CountBlockedProbes(7)=1, got %d err=%v", cnt7, err)
	}

	// Cleanup with 30-day retention deletes the 45-day-old record.
	deleted, err := st.CleanupBlockedProbes(ctx, 30)
	if err != nil || deleted != 1 {
		t.Fatalf("expected CleanupBlockedProbes(30) to delete 1 row, got %d err=%v", deleted, err)
	}

	// Even with 365-day window now, only 2 rows remain in SQLite.
	cntAll, err := st.CountBlockedProbes(ctx, 365)
	if err != nil || cntAll != 2 {
		t.Fatalf("expected 2 remaining rows after cleanup, got %d err=%v", cntAll, err)
	}
}

func TestStoreListBlockedProbesFiltered(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	now := time.Now().UTC()
	records := []BlockedProbeRecord{
		{Timestamp: now.Add(-45 * 24 * time.Hour), IP: "8.8.4.4", Protocol: "DoT", SNI: "expired.example", Reason: "invalid_domain"},
		{Timestamp: now.Add(-5 * time.Hour), IP: "1.1.1.1", Protocol: "DoT", SNI: "ext1.example", Reason: "invalid_domain"},
		{Timestamp: now.Add(-4 * time.Hour), IP: "10.1.1.10", Protocol: "DoT", SNI: "", Reason: "not_tls_or_no_sni"},
		{Timestamp: now.Add(-3 * time.Hour), IP: "8.8.8.8", Protocol: "DoT", SNI: "ext2.example", Reason: "invalid_domain"},
		{Timestamp: now.Add(-2 * time.Hour), IP: "192.168.1.5", Protocol: "DoT", SNI: "", Reason: "not_tls_or_no_sni"},
		{Timestamp: now.Add(-1 * time.Hour), IP: "9.9.9.9", Protocol: "DoT", SNI: "ext3.example", Reason: "invalid_domain"},
	}
	if err := st.InsertBlockedProbes(ctx, records); err != nil {
		t.Fatalf("InsertBlockedProbes: %v", err)
	}

	// nil filter returns all non-expired rows with filteredOut == 0.
	all, total, filteredOut, err := st.ListBlockedProbesFiltered(ctx, 10, 0, 30, nil)
	if err != nil {
		t.Fatalf("ListBlockedProbesFiltered(nil): %v", err)
	}
	if total != 5 || filteredOut != 0 || len(all) != 5 {
		t.Fatalf("expected 5 rows with 0 filtered, got total=%d filteredOut=%d len=%d", total, filteredOut, len(all))
	}

	excludeLAN := func(ip string) bool {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return true
		}
		return !addr.IsPrivate()
	}

	// Page 1: limit=2, offset=0 -> newest 2 external entries.
	p1, total1, skip1, err := st.ListBlockedProbesFiltered(ctx, 2, 0, 30, excludeLAN)
	if err != nil {
		t.Fatalf("ListBlockedProbesFiltered page 1: %v", err)
	}
	if total1 != 3 || skip1 != 2 || len(p1) != 2 {
		t.Fatalf("expected total=3 skip=2 len=2, got total=%d skip=%d len=%d", total1, skip1, len(p1))
	}
	if p1[0].IP != "9.9.9.9" || p1[1].IP != "8.8.8.8" {
		t.Fatalf("unexpected page 1 rows: %+v", p1)
	}

	// Page 2: limit=2, offset=2 -> oldest external entry without LAN entries or gaps.
	p2, total2, skip2, err := st.ListBlockedProbesFiltered(ctx, 2, 2, 30, excludeLAN)
	if err != nil {
		t.Fatalf("ListBlockedProbesFiltered page 2: %v", err)
	}
	if total2 != 3 || skip2 != 2 || len(p2) != 1 || p2[0].IP != "1.1.1.1" {
		t.Fatalf("unexpected page 2: total=%d skip=%d rows=%+v", total2, skip2, p2)
	}
}

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"

	"securedns/internal/crypto"
)

var (
	// ErrNotFound is returned when a requested record does not exist.
	ErrNotFound = errors.New("not found")
	// ErrConflict is returned when a unique constraint is violated.
	ErrConflict = errors.New("conflict")
	// ErrPoolExhausted is returned when no virtual IPs remain in the subnet.
	ErrPoolExhausted = errors.New("virtual IP pool exhausted")
)

var hostnameCleanRe = regexp.MustCompile(`[^a-z0-9-]+`)

// Store wraps a pure-Go SQLite database with encrypted sensitive fields.
type Store struct {
	db           *sql.DB
	cipher       *crypto.Cipher
	subnetMu     sync.RWMutex
	subnetPrefix netip.Prefix
}

// Open initializes the SQLite database at path with WAL mode, foreign keys, busy timeout,
// and single-connection pool, then runs schema migrations.
func Open(path string, cipher *crypto.Cipher, subnetPrefix netip.Prefix) (*Store, error) {
	if cipher == nil {
		return nil, errors.New("cipher is required")
	}
	if _, _, err := virtualIPRange(subnetPrefix); err != nil {
		return nil, err
	}
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("creating db directory: %w", err)
		}
	}

	dsn := path
	if strings.Contains(dsn, "?") {
		dsn += "&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"
	} else if dsn != ":memory:" {
		dsn += "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening sqlite database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	// Explicitly execute pragmas to ensure they apply even for :memory:.
	pragmas := []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA busy_timeout = 5000",
	}
	if path != ":memory:" {
		pragmas = append([]string{"PRAGMA journal_mode = WAL"}, pragmas...)
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("executing %s: %w", p, err)
		}
	}

	s := &Store{
		db:           db,
		cipher:       cipher,
		subnetPrefix: subnetPrefix,
	}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("running migrations: %w", err)
	}
	return s, nil
}

// Close closes the underlying SQLite database.
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate(ctx context.Context) error {
	schema := `
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	email TEXT NOT NULL UNIQUE COLLATE NOCASE,
	display_name TEXT NOT NULL,
	role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
	status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'suspended')),
	google_sub TEXT UNIQUE,
	password_hash TEXT,
	totp_secret_enc TEXT,
	totp_enabled INTEGER NOT NULL DEFAULT 0,
	discord_msg_id TEXT,
	discord_chan_id TEXT,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	approved_at TEXT,
	approved_by TEXT,
	last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS devices (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	platform TEXT NOT NULL,
	token TEXT NOT NULL UNIQUE,
	token_hash TEXT,
	virtual_ip TEXT NOT NULL UNIQUE,
	pihole_hostname TEXT NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'paused', 'revoked', 'denied')),
	allow_local_dns INTEGER NOT NULL DEFAULT 0,
	local_dns_mode TEXT NOT NULL DEFAULT 'off',
	query_count INTEGER NOT NULL DEFAULT 0,
	last_seen_at TEXT,
	discord_msg_id TEXT,
	discord_chan_id TEXT,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	approved_at TEXT,
	approved_by TEXT
);
CREATE INDEX IF NOT EXISTS idx_devices_user_id ON devices(user_id);
CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	credential_id TEXT NOT NULL UNIQUE,
	credential_json_enc TEXT NOT NULL,
	created_at TEXT NOT NULL,
	last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_webauthn_user_id ON webauthn_credentials(user_id);

CREATE TABLE IF NOT EXISTS recovery_codes (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	code_hash TEXT NOT NULL,
	used_at TEXT,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_recovery_user_id ON recovery_codes(user_id);

CREATE TABLE IF NOT EXISTS sessions (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	token_hash TEXT NOT NULL UNIQUE,
	csrf_token TEXT NOT NULL,
	mfa_pending INTEGER NOT NULL DEFAULT 1,
	mfa_verified INTEGER NOT NULL DEFAULT 0,
	ip_address TEXT,
	user_agent TEXT,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS filter_rules (
	id TEXT PRIMARY KEY,
	rule_type TEXT NOT NULL CHECK (rule_type IN ('block_suffix', 'block_cidr', 'split_horizon_domain')),
	value TEXT NOT NULL,
	comment TEXT,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(rule_type, value)
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	actor_id TEXT,
	actor_email TEXT,
	action TEXT NOT NULL,
	target_type TEXT,
	target_id TEXT,
	ip_address TEXT,
	details TEXT,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS app_settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	encrypted INTEGER NOT NULL DEFAULT 0,
	updated_at TEXT NOT NULL,
	updated_by TEXT
);

CREATE TABLE IF NOT EXISTS blocked_probes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	timestamp TEXT NOT NULL,
	ip TEXT NOT NULL,
	protocol TEXT NOT NULL,
	sni TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_blocked_probes_ts ON blocked_probes(timestamp DESC);
`
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return err
	}
	// Safe additive migrations for existing databases.
	if _, err := s.db.ExecContext(ctx, `ALTER TABLE users ADD COLUMN google_email TEXT`); err != nil &&
		!strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `ALTER TABLE devices ADD COLUMN token_hash TEXT`); err != nil &&
		!strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `ALTER TABLE devices ADD COLUMN allow_local_dns INTEGER NOT NULL DEFAULT 0`); err != nil &&
		!strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `ALTER TABLE devices ADD COLUMN local_dns_mode TEXT NOT NULL DEFAULT 'off'`); err != nil &&
		!strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `
		UPDATE devices SET local_dns_mode = 'always'
		WHERE allow_local_dns = 1 AND (local_dns_mode IS NULL OR local_dns_mode = '' OR local_dns_mode = 'off')`); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_token_hash ON devices(token_hash)`); err != nil {
		return err
	}
	if err := s.migrateDeviceTokens(ctx); err != nil {
		return err
	}
	return nil
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(raw string) time.Time {
	if raw == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t
	}
	return time.Time{}
}

func parseNullTime(nt sql.NullString) *time.Time {
	if !nt.Valid || nt.String == "" {
		return nil
	}
	t := parseTime(nt.String)
	if t.IsZero() {
		return nil
	}
	return &t
}

func nullStr(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func nullTime(t *time.Time) sql.NullString {
	if t == nil || t.IsZero() {
		return sql.NullString{}
	}
	return sql.NullString{String: formatTime(*t), Valid: true}
}

func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint failed") || strings.Contains(msg, "constraint failed: unique")
}

// BuildPiholeHostname builds a DNS-safe local hostname for Pi-hole client identification.
func BuildPiholeHostname(ownerName, deviceName, token string) string {
	clean := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		s = hostnameCleanRe.ReplaceAllString(s, "-")
		s = strings.Trim(s, "-")
		if len(s) > 20 {
			s = strings.Trim(s[:20], "-")
		}
		return s
	}
	ownerPart := clean(ownerName)
	devPart := clean(deviceName)
	shortTok := strings.ToLower(token)
	if len(shortTok) > 6 {
		shortTok = shortTok[:6]
	}
	parts := make([]string, 0, 3)
	if ownerPart != "" {
		parts = append(parts, ownerPart)
	}
	if devPart != "" {
		parts = append(parts, devPart)
	}
	if shortTok != "" {
		parts = append(parts, shortTok)
	}
	if len(parts) == 0 {
		return "device.dnsrelay"
	}
	return strings.Join(parts, "-") + ".dnsrelay"
}

// ---- Users ----

func (s *Store) CountAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = ?`, string(RoleAdmin)).Scan(&n)
	return n, err
}

func (s *Store) CountPendingUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE status = ?`, string(UserStatusPending)).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(ctx context.Context, u *User) error {
	if u.ID == "" {
		u.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	u.CreatedAt = now
	u.UpdatedAt = now
	u.Email = strings.ToLower(strings.TrimSpace(u.Email))

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO users (
			id, email, display_name, role, status, google_sub, google_email, password_hash,
			totp_secret_enc, totp_enabled, discord_msg_id, discord_chan_id,
			created_at, updated_at, approved_at, approved_by, last_login_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Email, u.DisplayName, string(u.Role), string(u.Status),
		nullStr(u.GoogleSub), nullStr(u.GoogleEmail), nullStr(u.PasswordHash), nullStr(u.TOTPSecretEnc),
		boolToInt(u.TOTPEnabled), nullStr(u.DiscordMsgID), nullStr(u.DiscordChanID),
		formatTime(u.CreatedAt), formatTime(u.UpdatedAt), nullTime(u.ApprovedAt),
		nullStr(u.ApprovedBy), nullTime(u.LastLoginAt),
	)
	if isUniqueConstraintErr(err) {
		return ErrConflict
	}
	return err
}

// BootstrapAdmin atomically creates the first admin user only if COUNT(admin) == 0.
func (s *Store) BootstrapAdmin(ctx context.Context, u *User) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var adminCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = ?`, string(RoleAdmin)).Scan(&adminCount); err != nil {
		return err
	}
	if adminCount > 0 {
		return ErrConflict
	}

	if u.ID == "" {
		u.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	u.Role = RoleAdmin
	u.Status = UserStatusApproved
	u.Email = strings.ToLower(strings.TrimSpace(u.Email))
	u.CreatedAt = now
	u.UpdatedAt = now
	u.ApprovedAt = &now
	u.ApprovedBy = "bootstrap"

	_, err = tx.ExecContext(ctx, `
		INSERT INTO users (
			id, email, display_name, role, status, password_hash, totp_enabled,
			created_at, updated_at, approved_at, approved_by
		) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`,
		u.ID, u.Email, u.DisplayName, string(u.Role), string(u.Status),
		nullStr(u.PasswordHash), formatTime(u.CreatedAt), formatTime(u.UpdatedAt),
		nullTime(u.ApprovedAt), nullStr(u.ApprovedBy),
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return ErrConflict
		}
		return err
	}
	return tx.Commit()
}

const userSelectCols = `
	u.id, u.email, u.display_name, u.role, u.status, u.google_sub, u.google_email, u.password_hash,
	u.totp_secret_enc, u.totp_enabled, u.discord_msg_id, u.discord_chan_id,
	u.created_at, u.updated_at, u.approved_at, u.approved_by, u.last_login_at,
	(SELECT COUNT(*) FROM webauthn_credentials wc WHERE wc.user_id = u.id) AS passkey_count,
	(SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id) AS device_count
`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	var role, status, createdAt, updatedAt string
	var googleSub, googleEmail, pwHash, totpEnc, discMsg, discChan, approvedAt, approvedBy, lastLogin sql.NullString
	var totpEnabled int
	err := row.Scan(
		&u.ID, &u.Email, &u.DisplayName, &role, &status, &googleSub, &googleEmail, &pwHash,
		&totpEnc, &totpEnabled, &discMsg, &discChan,
		&createdAt, &updatedAt, &approvedAt, &approvedBy, &lastLogin,
		&u.PasskeyCount, &u.DeviceCount,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	u.Role = UserRole(role)
	u.Status = UserStatus(status)
	u.GoogleSub = googleSub.String
	u.GoogleEmail = googleEmail.String
	u.GoogleLinked = u.GoogleSub != ""
	u.PasswordHash = pwHash.String
	u.HasPassword = u.PasswordHash != ""
	u.TOTPSecretEnc = totpEnc.String
	u.TOTPEnabled = totpEnabled != 0
	u.DiscordMsgID = discMsg.String
	u.DiscordChanID = discChan.String
	u.CreatedAt = parseTime(createdAt)
	u.UpdatedAt = parseTime(updatedAt)
	u.ApprovedAt = parseNullTime(approvedAt)
	u.ApprovedBy = approvedBy.String
	u.LastLoginAt = parseNullTime(lastLogin)
	return &u, nil
}

func (s *Store) GetUserByID(ctx context.Context, id string) (*User, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+userSelectCols+` FROM users u WHERE u.id = ?`, id)
	return scanUser(row)
}

func (s *Store) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+userSelectCols+` FROM users u WHERE u.email = ? COLLATE NOCASE`, strings.TrimSpace(email))
	return scanUser(row)
}

func (s *Store) GetUserByGoogleSub(ctx context.Context, sub string) (*User, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+userSelectCols+` FROM users u WHERE u.google_sub = ?`, sub)
	return scanUser(row)
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userSelectCols+` FROM users u ORDER BY u.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateUserStatus(ctx context.Context, id string, status UserStatus, approvedBy string) error {
	now := time.Now().UTC()
	var approvedAt sql.NullString
	if status == UserStatusApproved {
		approvedAt = nullTime(&now)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE users SET status = ?, updated_at = ?,
			approved_at = CASE WHEN ? = 'approved' THEN ? ELSE approved_at END,
			approved_by = CASE WHEN ? = 'approved' THEN ? ELSE approved_by END
		WHERE id = ?`,
		string(status), formatTime(now), string(status), approvedAt, string(status), nullStr(approvedBy), id,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateUserGoogleSub(ctx context.Context, id, googleSub string) error {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx, `UPDATE users SET google_sub = ?, updated_at = ? WHERE id = ?`, googleSub, formatTime(now), id)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return ErrConflict
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// LinkUserGoogle associates a Google subject and email with an existing user.
// Returns ErrConflict if googleSub is already linked to a different user.
func (s *Store) LinkUserGoogle(ctx context.Context, userID, googleSub, googleEmail string) error {
	googleSub = strings.TrimSpace(googleSub)
	googleEmail = strings.ToLower(strings.TrimSpace(googleEmail))
	if googleSub == "" {
		return errors.New("google_sub is required")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var ownerID string
	err = tx.QueryRowContext(ctx, `SELECT id FROM users WHERE google_sub = ?`, googleSub).Scan(&ownerID)
	if err == nil && ownerID != userID {
		return ErrConflict
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE users SET google_sub = ?, google_email = ?, updated_at = ? WHERE id = ?`,
		googleSub, nullStr(googleEmail), formatTime(time.Now().UTC()), userID)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return ErrConflict
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// UnlinkUserGoogle clears Google linkage from a user, refusing if the user has no password_hash.
func (s *Store) UnlinkUserGoogle(ctx context.Context, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var pwHash sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = ?`, userID).Scan(&pwHash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if !pwHash.Valid || pwHash.String == "" {
		return errors.New("cannot unlink Google account without a password set")
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE users SET google_sub = NULL, google_email = NULL, updated_at = ? WHERE id = ?`,
		formatTime(time.Now().UTC()), userID); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateUserRole promotes or demotes a user, preventing demotion of the last admin.
func (s *Store) UpdateUserRole(ctx context.Context, userID string, role UserRole) error {
	if role != RoleAdmin && role != RoleUser {
		return fmt.Errorf("invalid role %q", role)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var currentRole string
	if err := tx.QueryRowContext(ctx, `SELECT role FROM users WHERE id = ?`, userID).Scan(&currentRole); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if currentRole == string(RoleAdmin) && role != RoleAdmin {
		var adminCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = ?`, string(RoleAdmin)).Scan(&adminCount); err != nil {
			return err
		}
		if adminCount <= 1 {
			return errors.New("cannot demote the last admin account")
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET role = ?, updated_at = ? WHERE id = ?`,
		string(role), formatTime(time.Now().UTC()), userID); err != nil {
		return err
	}
	return tx.Commit()
}

// MergeUsers merges sourceUserID into targetUserID within a single transaction,
// preserving credentials, Google linkage, devices, passkeys, recovery codes, admin role, and approved status.
func (s *Store) MergeUsers(ctx context.Context, targetUserID, sourceUserID string) (*User, error) {
	if targetUserID == "" || sourceUserID == "" {
		return nil, errors.New("target and source user IDs are required")
	}
	if targetUserID == sourceUserID {
		return nil, errors.New("cannot merge a user into itself")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	type mergeRow struct {
		role, status                     string
		googleSub, googleEmail, pwHash   sql.NullString
		totpSecretEnc                    sql.NullString
		totpEnabled                      int
	}
	readRow := func(id string) (mergeRow, error) {
		var r mergeRow
		err := tx.QueryRowContext(ctx, `
			SELECT role, status, google_sub, google_email, password_hash, totp_secret_enc, totp_enabled
			FROM users WHERE id = ?`, id).Scan(
			&r.role, &r.status, &r.googleSub, &r.googleEmail, &r.pwHash, &r.totpSecretEnc, &r.totpEnabled,
		)
		if errors.Is(err, sql.ErrNoRows) {
			return r, ErrNotFound
		}
		return r, err
	}

	target, err := readRow(targetUserID)
	if err != nil {
		return nil, fmt.Errorf("target user: %w", err)
	}
	source, err := readRow(sourceUserID)
	if err != nil {
		return nil, fmt.Errorf("source user: %w", err)
	}

	// Clear source.google_sub first so moving it to target does not trigger UNIQUE constraint violation.
	if source.googleSub.Valid && source.googleSub.String != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET google_sub = NULL, google_email = NULL WHERE id = ?`, sourceUserID); err != nil {
			return nil, err
		}
	}

	newRole := target.role
	if source.role == string(RoleAdmin) {
		newRole = string(RoleAdmin)
	}
	newStatus := target.status
	if source.status == string(UserStatusApproved) {
		newStatus = string(UserStatusApproved)
	}
	newGoogleSub := target.googleSub
	newGoogleEmail := target.googleEmail
	if (!newGoogleSub.Valid || newGoogleSub.String == "") && source.googleSub.Valid && source.googleSub.String != "" {
		newGoogleSub = source.googleSub
		newGoogleEmail = source.googleEmail
	}
	newPWHash := target.pwHash
	if (!newPWHash.Valid || newPWHash.String == "") && source.pwHash.Valid && source.pwHash.String != "" {
		newPWHash = source.pwHash
	}
	newTOTPEnc := target.totpSecretEnc
	newTOTPEnabled := target.totpEnabled
	if newTOTPEnabled == 0 && source.totpEnabled != 0 && source.totpSecretEnc.Valid && source.totpSecretEnc.String != "" {
		newTOTPEnc = source.totpSecretEnc
		newTOTPEnabled = 1
	}

	now := formatTime(time.Now().UTC())
	if _, err := tx.ExecContext(ctx, `
		UPDATE users
		SET role = ?, status = ?, google_sub = ?, google_email = ?, password_hash = ?,
		    totp_secret_enc = ?, totp_enabled = ?,
		    approved_at = CASE WHEN ? = 'approved' AND approved_at IS NULL THEN ? ELSE approved_at END,
		    updated_at = ?
		WHERE id = ?`,
		newRole, newStatus, newGoogleSub, newGoogleEmail, newPWHash,
		newTOTPEnc, newTOTPEnabled, newStatus, now, now, targetUserID); err != nil {
		return nil, err
	}

	if _, err := tx.ExecContext(ctx, `UPDATE devices SET user_id = ?, updated_at = ? WHERE user_id = ?`, targetUserID, now, sourceUserID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE webauthn_credentials SET user_id = ? WHERE user_id = ?`, targetUserID, sourceUserID); err != nil {
		return nil, err
	}

	var targetRecoveryCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL`, targetUserID).Scan(&targetRecoveryCount); err != nil {
		return nil, err
	}
	if targetRecoveryCount == 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE recovery_codes SET user_id = ? WHERE user_id = ?`, targetUserID, sourceUserID); err != nil {
			return nil, err
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, sourceUserID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, sourceUserID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetUserByID(ctx, targetUserID)
}

func (s *Store) UpdateUserLastLogin(ctx context.Context, id string) error {
	now := formatTime(time.Now().UTC())
	_, err := s.db.ExecContext(ctx, `UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?`, now, now, id)
	return err
}

func (s *Store) SetUserDiscordMessage(ctx context.Context, id, chanID, msgID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET discord_chan_id = ?, discord_msg_id = ?, updated_at = ? WHERE id = ?`,
		nullStr(chanID), nullStr(msgID), formatTime(time.Now().UTC()), id)
	return err
}

// SetUserTOTPSecret encrypts and stores a pending or active TOTP secret.
func (s *Store) SetUserTOTPSecret(ctx context.Context, id, plainSecret string, enabled bool) error {
	enc, err := s.cipher.EncryptString(plainSecret)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE users SET totp_secret_enc = ?, totp_enabled = ?, updated_at = ? WHERE id = ?`,
		enc, boolToInt(enabled), formatTime(time.Now().UTC()), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetUserTOTPSecret decrypts and returns a user's TOTP secret.
func (s *Store) GetUserTOTPSecret(ctx context.Context, id string) (secret string, enabled bool, err error) {
	var enc sql.NullString
	var en int
	err = s.db.QueryRowContext(ctx, `SELECT totp_secret_enc, totp_enabled FROM users WHERE id = ?`, id).Scan(&enc, &en)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, ErrNotFound
		}
		return "", false, err
	}
	if !enc.Valid || enc.String == "" {
		return "", en != 0, nil
	}
	plain, err := s.cipher.DecryptString(enc.String)
	if err != nil {
		return "", false, err
	}
	return plain, en != 0, nil
}

// DisableUserTOTP clears the encrypted TOTP secret and marks TOTP disabled.
func (s *Store) DisableUserTOTP(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE users SET totp_secret_enc = NULL, totp_enabled = 0, updated_at = ? WHERE id = ?`,
		formatTime(time.Now().UTC()), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteUser(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- Devices ----

const encryptedDeviceTokenPrefix = "enc:"

func hashDeviceToken(token string) string {
	return crypto.HashToken("device:" + strings.ToLower(strings.TrimSpace(token)))
}

func (s *Store) encryptDeviceToken(plain string) (string, error) {
	enc, err := s.cipher.EncryptString(strings.ToLower(strings.TrimSpace(plain)))
	if err != nil {
		return "", err
	}
	return encryptedDeviceTokenPrefix + enc, nil
}

func (s *Store) decryptDeviceToken(stored string) (string, error) {
	if strings.HasPrefix(stored, encryptedDeviceTokenPrefix) {
		return s.cipher.DecryptString(strings.TrimPrefix(stored, encryptedDeviceTokenPrefix))
	}
	return stored, nil
}

func (s *Store) migrateDeviceTokens(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	type deviceTokenRow struct {
		id        string
		token     string
		tokenHash string
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, token, COALESCE(token_hash, '') FROM devices`)
	if err != nil {
		return err
	}
	var toMigrate []deviceTokenRow
	for rows.Next() {
		var r deviceTokenRow
		if err := rows.Scan(&r.id, &r.token, &r.tokenHash); err != nil {
			_ = rows.Close()
			return err
		}
		if !strings.HasPrefix(r.token, encryptedDeviceTokenPrefix) || r.tokenHash == "" {
			toMigrate = append(toMigrate, r)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}

	for _, r := range toMigrate {
		if !strings.HasPrefix(r.token, encryptedDeviceTokenPrefix) {
			plain := strings.ToLower(strings.TrimSpace(r.token))
			enc, err := s.encryptDeviceToken(plain)
			if err != nil {
				return fmt.Errorf("encrypting legacy token for device %s: %w", r.id, err)
			}
			hash := hashDeviceToken(plain)
			if _, err := tx.ExecContext(ctx, `UPDATE devices SET token = ?, token_hash = ? WHERE id = ?`, enc, hash, r.id); err != nil {
				return fmt.Errorf("migrating legacy token for device %s: %w", r.id, err)
			}
		} else if r.tokenHash == "" {
			plain, err := s.decryptDeviceToken(r.token)
			if err != nil {
				return fmt.Errorf("decrypting token for device %s to backfill hash: %w", r.id, err)
			}
			hash := hashDeviceToken(plain)
			if _, err := tx.ExecContext(ctx, `UPDATE devices SET token_hash = ? WHERE id = ?`, hash, r.id); err != nil {
				return fmt.Errorf("backfilling token hash for device %s: %w", r.id, err)
			}
		}
	}
	return tx.Commit()
}

func (s *Store) AllocateVirtualIP(ctx context.Context) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	ip, err := s.allocateVirtualIPTx(ctx, tx)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return ip, nil
}

func (s *Store) allocateVirtualIPTx(ctx context.Context, tx *sql.Tx) (string, error) {
	start, end, err := virtualIPRange(s.GetSubnetPrefix())
	if err != nil {
		return "", err
	}
	rows, err := tx.QueryContext(ctx, `SELECT virtual_ip FROM devices`)
	if err != nil {
		return "", err
	}
	defer rows.Close()

	used := make(map[uint32]struct{})
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return "", err
		}
		addr, err := netip.ParseAddr(raw)
		if err == nil && addr.Is4() {
			b := addr.As4()
			u := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
			used[u] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}

	for candidate := start; candidate <= end; candidate++ {
		if _, taken := used[candidate]; !taken {
			return uint32ToIPv4(candidate), nil
		}
		if candidate == ^uint32(0) {
			break
		}
	}
	return "", ErrPoolExhausted
}

// CreateDevice transactionally allocates a virtual IP and creates the device record.
func (s *Store) CreateDevice(ctx context.Context, d *Device, ownerName string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if d.ID == "" {
		d.ID = uuid.NewString()
	}
	if d.Token == "" {
		tok, err := crypto.GenerateDeviceToken()
		if err != nil {
			return err
		}
		d.Token = tok
	}
	d.Token = strings.ToLower(strings.TrimSpace(d.Token))
	encToken, err := s.encryptDeviceToken(d.Token)
	if err != nil {
		return err
	}
	tokenHash := hashDeviceToken(d.Token)
	if d.VirtualIP == "" {
		ip, err := s.allocateVirtualIPTx(ctx, tx)
		if err != nil {
			return err
		}
		d.VirtualIP = ip
	}
	if d.PiholeHostname == "" {
		d.PiholeHostname = BuildPiholeHostname(ownerName, d.Name, d.Token)
	}
	if d.Status == "" {
		d.Status = DeviceStatusPending
	}
	mode := d.EffectiveLocalDNSMode()
	d.LocalDNSMode = mode
	d.AllowLocalDNS = mode != LocalDNSOff
	now := time.Now().UTC()
	d.CreatedAt = now
	d.UpdatedAt = now

	_, err = tx.ExecContext(ctx, `
		INSERT INTO devices (
			id, user_id, name, platform, token, token_hash, virtual_ip, pihole_hostname,
			status, allow_local_dns, local_dns_mode, query_count, last_seen_at, discord_msg_id, discord_chan_id,
			created_at, updated_at, approved_at, approved_by
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.UserID, d.Name, d.Platform, encToken, tokenHash, d.VirtualIP, d.PiholeHostname,
		string(d.Status), boolToInt(d.AllowLocalDNS), string(d.LocalDNSMode), d.QueryCount, nullTime(d.LastSeenAt),
		nullStr(d.DiscordMsgID), nullStr(d.DiscordChanID),
		formatTime(d.CreatedAt), formatTime(d.UpdatedAt),
		nullTime(d.ApprovedAt), nullStr(d.ApprovedBy),
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return ErrConflict
		}
		return err
	}
	return tx.Commit()
}

const deviceSelectCols = `
	d.id, d.user_id, u.email, u.display_name, d.name, d.platform, d.token,
	d.virtual_ip, d.pihole_hostname, d.status, d.allow_local_dns, COALESCE(d.local_dns_mode, ''), d.query_count, d.last_seen_at,
	d.discord_msg_id, d.discord_chan_id, d.created_at, d.updated_at, d.approved_at, d.approved_by
`

func (s *Store) scanDevice(row interface{ Scan(...any) error }) (*Device, error) {
	var d Device
	var rawToken, status, rawLocalMode, createdAt, updatedAt string
	var allowLocalDNS int
	var lastSeen, discMsg, discChan, approvedAt, approvedBy sql.NullString
	err := row.Scan(
		&d.ID, &d.UserID, &d.OwnerEmail, &d.OwnerName, &d.Name, &d.Platform, &rawToken,
		&d.VirtualIP, &d.PiholeHostname, &status, &allowLocalDNS, &rawLocalMode, &d.QueryCount, &lastSeen,
		&discMsg, &discChan, &createdAt, &updatedAt, &approvedAt, &approvedBy,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	plainToken, err := s.decryptDeviceToken(rawToken)
	if err != nil {
		return nil, fmt.Errorf("decrypting device token for %s: %w", d.ID, err)
	}
	d.Token = plainToken
	d.Status = DeviceStatus(status)
	if mode, ok := ParseDeviceLocalDNSMode(strings.ToLower(strings.TrimSpace(rawLocalMode))); ok && !(mode == LocalDNSOff && allowLocalDNS != 0) {
		d.LocalDNSMode = mode
	} else if allowLocalDNS != 0 {
		d.LocalDNSMode = LocalDNSAlways
	} else {
		d.LocalDNSMode = LocalDNSOff
	}
	d.AllowLocalDNS = d.LocalDNSMode != LocalDNSOff
	d.LastSeenAt = parseNullTime(lastSeen)
	d.DiscordMsgID = discMsg.String
	d.DiscordChanID = discChan.String
	d.CreatedAt = parseTime(createdAt)
	d.UpdatedAt = parseTime(updatedAt)
	d.ApprovedAt = parseNullTime(approvedAt)
	d.ApprovedBy = approvedBy.String
	return &d, nil
}

func (s *Store) GetDeviceByID(ctx context.Context, id string) (*Device, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT `+deviceSelectCols+`
		FROM devices d JOIN users u ON u.id = d.user_id
		WHERE d.id = ?`, id)
	return s.scanDevice(row)
}

func (s *Store) GetDeviceByToken(ctx context.Context, token string) (*Device, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT `+deviceSelectCols+`
		FROM devices d JOIN users u ON u.id = d.user_id
		WHERE d.token_hash = ?`, hashDeviceToken(token))
	return s.scanDevice(row)
}

func (s *Store) ListDevices(ctx context.Context) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+deviceSelectCols+`
		FROM devices d JOIN users u ON u.id = d.user_id
		ORDER BY d.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		d, err := s.scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

func (s *Store) ListDevicesByUser(ctx context.Context, userID string) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+deviceSelectCols+`
		FROM devices d JOIN users u ON u.id = d.user_id
		WHERE d.user_id = ?
		ORDER BY d.created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		d, err := s.scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

func (s *Store) ListActiveDevices(ctx context.Context) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+deviceSelectCols+`
		FROM devices d JOIN users u ON u.id = d.user_id
		WHERE d.status = ? AND u.status = ?
		ORDER BY d.created_at ASC`, string(DeviceStatusActive), string(UserStatusApproved))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		d, err := s.scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

func (s *Store) CountPendingDevices(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE status = ?`, string(DeviceStatusPending)).Scan(&n)
	return n, err
}

func (s *Store) UpdateDeviceStatus(ctx context.Context, id string, status DeviceStatus, approvedBy string) error {
	now := time.Now().UTC()
	var approvedAt sql.NullString
	if status == DeviceStatusActive {
		approvedAt = nullTime(&now)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE devices SET status = ?, updated_at = ?,
			approved_at = CASE WHEN ? = 'active' AND approved_at IS NULL THEN ? ELSE approved_at END,
			approved_by = CASE WHEN ? = 'active' AND (approved_by IS NULL OR approved_by = '') THEN ? ELSE approved_by END
		WHERE id = ?`,
		string(status), formatTime(now), string(status), approvedAt, string(status), nullStr(approvedBy), id,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateDeviceLocalDNSMode sets a device's Local DNS bypass mode ('off', 'lan', or 'always').
func (s *Store) UpdateDeviceLocalDNSMode(ctx context.Context, id string, mode DeviceLocalDNSMode) error {
	norm, ok := ParseDeviceLocalDNSMode(strings.ToLower(strings.TrimSpace(string(mode))))
	if !ok {
		return fmt.Errorf("invalid local DNS mode %q", mode)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE devices SET local_dns_mode = ?, allow_local_dns = ?, updated_at = ? WHERE id = ?`,
		string(norm), boolToInt(norm != LocalDNSOff), formatTime(time.Now().UTC()), id,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateDeviceAllowLocalDNS sets whether a device is permitted to bypass the Local DNS Shield.
func (s *Store) UpdateDeviceAllowLocalDNS(ctx context.Context, id string, allow bool) error {
	if allow {
		return s.UpdateDeviceLocalDNSMode(ctx, id, LocalDNSAlways)
	}
	return s.UpdateDeviceLocalDNSMode(ctx, id, LocalDNSOff)
}

// RotateDeviceToken replaces a device's DNS token and updates its Pi-hole hostname atomically.
func (s *Store) RotateDeviceToken(ctx context.Context, id, newToken, newHostname string) (oldToken string, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	var rawOldToken string
	if err := tx.QueryRowContext(ctx, `SELECT token FROM devices WHERE id = ?`, id).Scan(&rawOldToken); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}
	oldToken, err = s.decryptDeviceToken(rawOldToken)
	if err != nil {
		return "", fmt.Errorf("decrypting existing device token: %w", err)
	}

	newToken = strings.ToLower(strings.TrimSpace(newToken))
	encNewToken, err := s.encryptDeviceToken(newToken)
	if err != nil {
		return "", err
	}
	newTokenHash := hashDeviceToken(newToken)

	_, err = tx.ExecContext(ctx, `
		UPDATE devices SET token = ?, token_hash = ?, pihole_hostname = ?, updated_at = ? WHERE id = ?`,
		encNewToken, newTokenHash, newHostname, formatTime(time.Now().UTC()), id)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return "", ErrConflict
		}
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return oldToken, nil
}

func (s *Store) SetDeviceDiscordMessage(ctx context.Context, id, chanID, msgID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE devices SET discord_chan_id = ?, discord_msg_id = ?, updated_at = ? WHERE id = ?`,
		nullStr(chanID), nullStr(msgID), formatTime(time.Now().UTC()), id)
	return err
}

func (s *Store) DeleteDevice(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// FlushDeviceStats updates query counts and last-seen timestamps in a single transaction.
func (s *Store) FlushDeviceStats(ctx context.Context, deltas []DeviceQueryDelta) error {
	if len(deltas) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		UPDATE devices
		SET query_count = query_count + ?,
		    last_seen_at = CASE
		        WHEN last_seen_at IS NULL OR last_seen_at < ? THEN ?
		        ELSE last_seen_at
		    END
		WHERE token_hash = ?`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, d := range deltas {
		ts := formatTime(d.LastSeen)
		if _, err := stmt.ExecContext(ctx, d.CountDelta, ts, ts, hashDeviceToken(d.Token)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---- WebAuthn Credentials ----

func (s *Store) SaveWebAuthnCredential(ctx context.Context, c *WebAuthnCredential, rawJSON []byte) error {
	if c.ID == "" {
		c.ID = uuid.NewString()
	}
	enc, err := s.cipher.Encrypt(rawJSON)
	if err != nil {
		return err
	}
	c.CredentialJSONEnc = enc
	c.CreatedAt = time.Now().UTC()
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO webauthn_credentials (id, user_id, name, credential_id, credential_json_enc, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		c.ID, c.UserID, c.Name, c.CredentialID, c.CredentialJSONEnc, formatTime(c.CreatedAt),
	)
	if isUniqueConstraintErr(err) {
		return ErrConflict
	}
	return err
}

func (s *Store) UpdateWebAuthnCredentialJSON(ctx context.Context, credentialID string, rawJSON []byte) error {
	enc, err := s.cipher.Encrypt(rawJSON)
	if err != nil {
		return err
	}
	now := formatTime(time.Now().UTC())
	_, err = s.db.ExecContext(ctx, `
		UPDATE webauthn_credentials SET credential_json_enc = ?, last_used_at = ? WHERE credential_id = ?`,
		enc, now, credentialID)
	return err
}

// WebAuthnCredentialRecord pairs metadata with decrypted credential JSON bytes.
type WebAuthnCredentialRecord struct {
	Meta    WebAuthnCredential
	RawJSON []byte
}

func (s *Store) ListWebAuthnCredentials(ctx context.Context, userID string) ([]WebAuthnCredentialRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, name, credential_id, credential_json_enc, created_at, last_used_at
		FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebAuthnCredentialRecord
	for rows.Next() {
		var c WebAuthnCredential
		var createdAt string
		var lastUsed sql.NullString
		if err := rows.Scan(&c.ID, &c.UserID, &c.Name, &c.CredentialID, &c.CredentialJSONEnc, &createdAt, &lastUsed); err != nil {
			return nil, err
		}
		c.CreatedAt = parseTime(createdAt)
		c.LastUsedAt = parseNullTime(lastUsed)
		raw, err := s.cipher.Decrypt(c.CredentialJSONEnc)
		if err != nil {
			return nil, fmt.Errorf("decrypting webauthn credential %s: %w", c.ID, err)
		}
		out = append(out, WebAuthnCredentialRecord{Meta: c, RawJSON: raw})
	}
	return out, rows.Err()
}

func (s *Store) DeleteWebAuthnCredential(ctx context.Context, userID, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- Recovery Codes ----

func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID string, codeHashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	now := formatTime(time.Now().UTC())
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO recovery_codes (id, user_id, code_hash, created_at) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, h := range codeHashes {
		if _, err := stmt.ExecContext(ctx, uuid.NewString(), userID, h, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ConsumeRecoveryCode marks a matching unused recovery code as used in a single transaction.
func (s *Store) ConsumeRecoveryCode(ctx context.Context, userID, codeHash string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `
		SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL`, userID)
	if err != nil {
		return false, err
	}
	defer rows.Close()

	var matchedID string
	for rows.Next() {
		var id, storedHash string
		if err := rows.Scan(&id, &storedHash); err != nil {
			return false, err
		}
		if crypto.ConstantTimeEqual(storedHash, codeHash) && matchedID == "" {
			matchedID = id
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	if matchedID == "" {
		return false, nil
	}

	if _, err := tx.ExecContext(ctx, `UPDATE recovery_codes SET used_at = ? WHERE id = ?`, formatTime(time.Now().UTC()), matchedID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) CountUnusedRecoveryCodes(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL`, userID).Scan(&n)
	return n, err
}

// ---- Sessions ----

func (s *Store) CreateSession(ctx context.Context, sess *Session) error {
	if sess.ID == "" {
		sess.ID = uuid.NewString()
	}
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sessions (id, user_id, token_hash, csrf_token, mfa_pending, mfa_verified, ip_address, user_agent, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.UserID, sess.TokenHash, sess.CSRFToken,
		boolToInt(sess.MFAPending), boolToInt(sess.MFAVerified),
		nullStr(sess.IPAddress), nullStr(sess.UserAgent),
		formatTime(sess.CreatedAt), formatTime(sess.ExpiresAt),
	)
	return err
}

func (s *Store) GetSessionByTokenHash(ctx context.Context, tokenHash string) (*Session, error) {
	var sess Session
	var mfaPending, mfaVerified int
	var ip, ua sql.NullString
	var createdAt, expiresAt string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, token_hash, csrf_token, mfa_pending, mfa_verified, ip_address, user_agent, created_at, expires_at
		FROM sessions WHERE token_hash = ?`, tokenHash).Scan(
		&sess.ID, &sess.UserID, &sess.TokenHash, &sess.CSRFToken,
		&mfaPending, &mfaVerified, &ip, &ua, &createdAt, &expiresAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	sess.MFAPending = mfaPending != 0
	sess.MFAVerified = mfaVerified != 0
	sess.IPAddress = ip.String
	sess.UserAgent = ua.String
	sess.CreatedAt = parseTime(createdAt)
	sess.ExpiresAt = parseTime(expiresAt)
	if time.Now().UTC().After(sess.ExpiresAt) {
		_ = s.DeleteSessionByID(ctx, sess.ID)
		return nil, ErrNotFound
	}
	return &sess, nil
}

func (s *Store) DeleteSessionByID(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	return err
}

func (s *Store) DeleteSessionByTokenHash(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

func (s *Store) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

func (s *Store) CleanupExpiredSessions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, formatTime(time.Now().UTC()))
	return err
}

// ---- Filter Rules ----

func (s *Store) CreateFilterRule(ctx context.Context, r *FilterRule) error {
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	r.Value = strings.ToLower(strings.TrimSpace(r.Value))
	now := time.Now().UTC()
	r.CreatedAt = now
	r.UpdatedAt = now
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO filter_rules (id, rule_type, value, comment, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		r.ID, string(r.RuleType), r.Value, nullStr(r.Comment), boolToInt(r.Enabled),
		formatTime(r.CreatedAt), formatTime(r.UpdatedAt),
	)
	if isUniqueConstraintErr(err) {
		return ErrConflict
	}
	return err
}

func (s *Store) ListFilterRules(ctx context.Context) ([]FilterRule, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, rule_type, value, comment, enabled, created_at, updated_at
		FROM filter_rules ORDER BY rule_type ASC, value ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FilterRule
	for rows.Next() {
		var r FilterRule
		var rt, createdAt, updatedAt string
		var comment sql.NullString
		var enabled int
		if err := rows.Scan(&r.ID, &rt, &r.Value, &comment, &enabled, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		r.RuleType = FilterRuleType(rt)
		r.Comment = comment.String
		r.Enabled = enabled != 0
		r.CreatedAt = parseTime(createdAt)
		r.UpdatedAt = parseTime(updatedAt)
		out = append(out, *r_ptr(&r))
	}
	return out, rows.Err()
}

func r_ptr(r *FilterRule) *FilterRule { return r }

func (s *Store) DeleteFilterRule(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM filter_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- Audit Logs ----

func (s *Store) AppendAuditLog(ctx context.Context, entry AuditLog) error {
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_logs (actor_id, actor_email, action, target_type, target_id, ip_address, details, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		nullStr(entry.ActorID), nullStr(entry.ActorEmail), entry.Action,
		nullStr(entry.TargetType), nullStr(entry.TargetID), nullStr(entry.IPAddress),
		nullStr(entry.Details), formatTime(entry.CreatedAt),
	)
	return err
}

func (s *Store) ListAuditLogs(ctx context.Context, limit, offset int) ([]AuditLog, int, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, actor_id, actor_email, action, target_type, target_id, ip_address, details, created_at
		FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []AuditLog
	for rows.Next() {
		var l AuditLog
		var actorID, actorEmail, targetType, targetID, ip, details sql.NullString
		var createdAt string
		if err := rows.Scan(&l.ID, &actorID, &actorEmail, &l.Action, &targetType, &targetID, &ip, &details, &createdAt); err != nil {
			return nil, 0, err
		}
		l.ActorID = actorID.String
		l.ActorEmail = actorEmail.String
		l.TargetType = targetType.String
		l.TargetID = targetID.String
		l.IPAddress = ip.String
		l.Details = details.String
		l.CreatedAt = parseTime(createdAt)
		out = append(out, l)
	}
	return out, total, rows.Err()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---- Blocked Probes ----

const maxStoredBlockedProbes = 50000

func sanitizeProbeText(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= maxLen {
			break
		}
	}
	out := b.String()
	if len(out) > maxLen {
		return out[:maxLen]
	}
	return out
}

// InsertBlockedProbes persists a batch of blocked DoT/DoH probe events inside a single transaction.
func (s *Store) InsertBlockedProbes(ctx context.Context, probes []BlockedProbeRecord) error {
	if len(probes) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO blocked_probes (timestamp, ip, protocol, sni, reason)
		VALUES (?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	now := time.Now().UTC()
	for _, p := range probes {
		ts := p.Timestamp
		if ts.IsZero() {
			ts = now
		}
		ip := sanitizeProbeText(p.IP, 64)
		proto := sanitizeProbeText(p.Protocol, 16)
		if proto == "" {
			proto = "DoT"
		}
		sni := sanitizeProbeText(p.SNI, 128)
		reason := sanitizeProbeText(p.Reason, 64)
		if _, err := stmt.ExecContext(ctx, formatTime(ts), ip, proto, sni, reason); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListBlockedProbes returns persisted blocked probes within the retention window ordered newest-first.
func (s *Store) ListBlockedProbes(ctx context.Context, limit, offset, retentionDays int) ([]BlockedProbeRecord, int, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	if retentionDays <= 0 {
		retentionDays = 30
	}
	cutoff := formatTime(time.Now().UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour))

	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM blocked_probes WHERE timestamp >= ?`, cutoff).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, timestamp, ip, protocol, sni, reason
		FROM blocked_probes
		WHERE timestamp >= ?
		ORDER BY timestamp DESC, id DESC
		LIMIT ? OFFSET ?`, cutoff, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]BlockedProbeRecord, 0, min(limit, total))
	for rows.Next() {
		var p BlockedProbeRecord
		var ts string
		if err := rows.Scan(&p.ID, &ts, &p.IP, &p.Protocol, &p.SNI, &p.Reason); err != nil {
			return nil, 0, err
		}
		p.Timestamp = parseTime(ts)
		out = append(out, p)
	}
	return out, total, rows.Err()
}

// ListBlockedProbesFiltered returns persisted blocked probes within the retention window ordered
// newest-first, optionally filtering by keepIP (nil keeps all rows). It returns the requested
// page, the total number of matching rows, and the number of rows excluded by keepIP.
func (s *Store) ListBlockedProbesFiltered(
	ctx context.Context,
	limit, offset, retentionDays int,
	keepIP func(ip string) bool,
) ([]BlockedProbeRecord, int, int, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	if retentionDays <= 0 {
		retentionDays = 30
	}
	if keepIP == nil {
		recs, total, err := s.ListBlockedProbes(ctx, limit, offset, retentionDays)
		return recs, total, 0, err
	}

	cutoff := formatTime(time.Now().UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour))
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, timestamp, ip, protocol, sni, reason
		FROM blocked_probes
		WHERE timestamp >= ?
		ORDER BY timestamp DESC, id DESC`, cutoff)
	if err != nil {
		return nil, 0, 0, err
	}
	defer rows.Close()

	ipCache := make(map[string]bool)
	out := make([]BlockedProbeRecord, 0, limit)
	matched := 0
	skipped := 0
	for rows.Next() {
		var p BlockedProbeRecord
		var ts string
		if err := rows.Scan(&p.ID, &ts, &p.IP, &p.Protocol, &p.SNI, &p.Reason); err != nil {
			return nil, 0, 0, err
		}
		keep, cached := ipCache[p.IP]
		if !cached {
			keep = keepIP(p.IP)
			ipCache[p.IP] = keep
		}
		if !keep {
			skipped++
			continue
		}
		if matched >= offset && len(out) < limit {
			p.Timestamp = parseTime(ts)
			out = append(out, p)
		}
		matched++
	}
	return out, matched, skipped, rows.Err()
}

// CountBlockedProbes returns the total count of persisted probes within the retention window.
func (s *Store) CountBlockedProbes(ctx context.Context, retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	cutoff := formatTime(time.Now().UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour))
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM blocked_probes WHERE timestamp >= ?`, cutoff).Scan(&total); err != nil {
		return 0, err
	}
	return total, nil
}

// CleanupBlockedProbes deletes probe entries older than retentionDays and enforces a hard row cap
// to prevent unbounded disk growth under scan floods.
func (s *Store) CleanupBlockedProbes(ctx context.Context, retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	cutoff := formatTime(time.Now().UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour))
	res, err := s.db.ExecContext(ctx, `DELETE FROM blocked_probes WHERE timestamp < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	deleted, _ := res.RowsAffected()

	// Enforce hard row cap (keep newest maxStoredBlockedProbes rows).
	resCap, err := s.db.ExecContext(ctx, `
		DELETE FROM blocked_probes
		WHERE id NOT IN (
			SELECT id FROM blocked_probes ORDER BY timestamp DESC, id DESC LIMIT ?
		)`, maxStoredBlockedProbes)
	if err != nil {
		return deleted, err
	}
	if n, _ := resCap.RowsAffected(); n > 0 {
		deleted += n
	}
	return deleted, nil
}

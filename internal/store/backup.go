package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// BackupSetting represents a single decrypted app_settings row in a portable backup.
type BackupSetting struct {
	Key       string    `json:"key"`
	Value     string    `json:"value"`
	Encrypted bool      `json:"encrypted"`
	UpdatedAt time.Time `json:"updatedAt,omitempty"`
	UpdatedBy string    `json:"updatedBy,omitempty"`
}

// BackupUser represents a user row with its TOTP secret decrypted for safe re-encryption on restore.
type BackupUser struct {
	ID            string     `json:"id"`
	Email         string     `json:"email"`
	DisplayName   string     `json:"displayName"`
	Role          UserRole   `json:"role"`
	Status        UserStatus `json:"status"`
	GoogleSub     string     `json:"googleSub,omitempty"`
	GoogleEmail   string     `json:"googleEmail,omitempty"`
	PasswordHash  string     `json:"passwordHash,omitempty"`
	TOTPSecret    string     `json:"totpSecret,omitempty"`
	TOTPEnabled   bool       `json:"totpEnabled"`
	DiscordMsgID  string     `json:"discordMsgId,omitempty"`
	DiscordChanID string     `json:"discordChanId,omitempty"`
	CreatedAt     time.Time  `json:"createdAt"`
	UpdatedAt     time.Time  `json:"updatedAt"`
	ApprovedAt    *time.Time `json:"approvedAt,omitempty"`
	ApprovedBy    string     `json:"approvedBy,omitempty"`
	LastLoginAt   *time.Time `json:"lastLoginAt,omitempty"`
}

// BackupWebAuthnCredential holds a decrypted WebAuthn credential for re-encryption on restore.
type BackupWebAuthnCredential struct {
	ID           string     `json:"id"`
	UserID       string     `json:"userId"`
	Name         string     `json:"name"`
	CredentialID string     `json:"credentialId"`
	RawJSON      []byte     `json:"rawJson"`
	CreatedAt    time.Time  `json:"createdAt"`
	LastUsedAt   *time.Time `json:"lastUsedAt,omitempty"`
}

// BackupRecoveryCode represents a hashed single-use recovery code row.
type BackupRecoveryCode struct {
	ID        string     `json:"id"`
	UserID    string     `json:"userId"`
	CodeHash  string     `json:"codeHash"`
	UsedAt    *time.Time `json:"usedAt,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
}

// BackupDevice represents a device row with its token decrypted for re-encryption and re-hashing on restore.
type BackupDevice struct {
	ID             string             `json:"id"`
	UserID         string             `json:"userId"`
	Name           string             `json:"name"`
	Platform       string             `json:"platform"`
	Token          string             `json:"token"`
	VirtualIP      string             `json:"virtualIp"`
	PiholeHostname string             `json:"piholeHostname"`
	Status         DeviceStatus       `json:"status"`
	AllowLocalDNS  bool               `json:"allowLocalDns"`
	LocalDNSMode   DeviceLocalDNSMode `json:"localDnsMode"`
	QueryCount     int64              `json:"queryCount"`
	LastSeenAt     *time.Time         `json:"lastSeenAt,omitempty"`
	DiscordMsgID   string             `json:"discordMsgId,omitempty"`
	DiscordChanID  string             `json:"discordChanId,omitempty"`
	CreatedAt      time.Time          `json:"createdAt"`
	UpdatedAt      time.Time          `json:"updatedAt"`
	ApprovedAt     *time.Time         `json:"approvedAt,omitempty"`
	ApprovedBy     string             `json:"approvedBy,omitempty"`
}

// BackupData contains the portable decrypted database snapshot for config or config+data backups.
type BackupData struct {
	Settings            []BackupSetting            `json:"settings"`
	FilterRules         []FilterRule               `json:"filterRules"`
	Users               []BackupUser               `json:"users,omitempty"`
	WebAuthnCredentials []BackupWebAuthnCredential `json:"webauthnCredentials,omitempty"`
	RecoveryCodes       []BackupRecoveryCode       `json:"recoveryCodes,omitempty"`
	Devices             []BackupDevice             `json:"devices,omitempty"`
	AuditLogs           []AuditLog                 `json:"auditLogs,omitempty"`
	BlockedProbes       []BlockedProbeRecord       `json:"blockedProbes,omitempty"`
}

// BackupCounts summarizes current row counts across backed-up tables.
type BackupCounts struct {
	Settings      int `json:"settings"`
	FilterRules   int `json:"filterRules"`
	Users         int `json:"users"`
	Passkeys      int `json:"passkeys"`
	Devices       int `json:"devices"`
	AuditLogs     int `json:"auditLogs"`
	BlockedProbes int `json:"blockedProbes"`
}

// GetBackupCounts returns row counts for all tables included in config and configdata backups.
func (s *Store) GetBackupCounts(ctx context.Context) (BackupCounts, error) {
	var c BackupCounts
	queries := []struct {
		sql string
		dst *int
	}{
		{`SELECT COUNT(*) FROM app_settings WHERE key NOT LIKE 'backup_last_%'`, &c.Settings},
		{`SELECT COUNT(*) FROM filter_rules`, &c.FilterRules},
		{`SELECT COUNT(*) FROM users`, &c.Users},
		{`SELECT COUNT(*) FROM webauthn_credentials`, &c.Passkeys},
		{`SELECT COUNT(*) FROM devices`, &c.Devices},
		{`SELECT COUNT(*) FROM audit_logs`, &c.AuditLogs},
		{`SELECT COUNT(*) FROM blocked_probes`, &c.BlockedProbes},
	}
	for _, q := range queries {
		if err := s.db.QueryRowContext(ctx, q.sql).Scan(q.dst); err != nil {
			return c, err
		}
	}
	return c, nil
}

// ExportBackupData captures a consistent point-in-time snapshot of settings and filter rules,
// and when includeData is true also exports users, MFA credentials, recovery codes, devices,
// audit logs, and blocked probes. All encrypted fields are decrypted using s.cipher so the
// backup envelope owns the outer encryption and can be re-encrypted on a target host with a
// different Master Key.
func (s *Store) ExportBackupData(ctx context.Context, includeData bool) (*BackupData, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	data := &BackupData{
		Settings:    make([]BackupSetting, 0),
		FilterRules: make([]FilterRule, 0),
	}

	// app_settings
	rows, err := tx.QueryContext(ctx, `
		SELECT key, value, encrypted, updated_at, COALESCE(updated_by, '')
		FROM app_settings
		ORDER BY key ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("exporting app_settings: %w", err)
	}
	for rows.Next() {
		var (
			st      BackupSetting
			encInt  int
			updated string
		)
		if err := rows.Scan(&st.Key, &st.Value, &encInt, &updated, &st.UpdatedBy); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scanning app_settings: %w", err)
		}
		st.Encrypted = encInt != 0
		st.UpdatedAt = parseTime(updated)
		if st.Encrypted && st.Value != "" {
			plain, err := s.cipher.DecryptString(st.Value)
			if err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("decrypting setting %q: %w", st.Key, err)
			}
			st.Value = plain
		}
		data.Settings = append(data.Settings, st)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	// filter_rules
	rows, err = tx.QueryContext(ctx, `
		SELECT id, rule_type, value, COALESCE(comment, ''), enabled, created_at, updated_at
		FROM filter_rules
		ORDER BY rule_type ASC, value ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("exporting filter_rules: %w", err)
	}
	for rows.Next() {
		var (
			r                  FilterRule
			rt                 string
			enabled            int
			createdAt, updated string
		)
		if err := rows.Scan(&r.ID, &rt, &r.Value, &r.Comment, &enabled, &createdAt, &updated); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scanning filter_rules: %w", err)
		}
		r.RuleType = FilterRuleType(rt)
		r.Enabled = enabled != 0
		r.CreatedAt = parseTime(createdAt)
		r.UpdatedAt = parseTime(updated)
		data.FilterRules = append(data.FilterRules, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	if !includeData {
		return data, nil
	}

	// users
	data.Users = make([]BackupUser, 0)
	rows, err = tx.QueryContext(ctx, `
		SELECT id, email, display_name, role, status,
			google_sub, google_email, password_hash, totp_secret_enc, totp_enabled,
			discord_msg_id, discord_chan_id, created_at, updated_at,
			approved_at, approved_by, last_login_at
		FROM users
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("exporting users: %w", err)
	}
	for rows.Next() {
		var (
			u                                            BackupUser
			role, status, createdAt, updatedAt           string
			totpEnabled                                  int
			googleSub, googleEmail, pwHash, totpEnc      sql.NullString
			discMsg, discChan, approvedAt, approvedBy    sql.NullString
			lastLoginAt                                  sql.NullString
		)
		if err := rows.Scan(
			&u.ID, &u.Email, &u.DisplayName, &role, &status,
			&googleSub, &googleEmail, &pwHash, &totpEnc, &totpEnabled,
			&discMsg, &discChan, &createdAt, &updatedAt,
			&approvedAt, &approvedBy, &lastLoginAt,
		); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scanning users: %w", err)
		}
		u.Role = UserRole(role)
		u.Status = UserStatus(status)
		u.GoogleSub = googleSub.String
		u.GoogleEmail = googleEmail.String
		u.PasswordHash = pwHash.String
		u.TOTPEnabled = totpEnabled != 0
		if totpEnc.Valid && totpEnc.String != "" {
			plain, err := s.cipher.DecryptString(totpEnc.String)
			if err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("decrypting TOTP secret for user %s: %w", u.ID, err)
			}
			u.TOTPSecret = plain
		}
		u.DiscordMsgID = discMsg.String
		u.DiscordChanID = discChan.String
		u.CreatedAt = parseTime(createdAt)
		u.UpdatedAt = parseTime(updatedAt)
		u.ApprovedAt = parseNullTime(approvedAt)
		u.ApprovedBy = approvedBy.String
		u.LastLoginAt = parseNullTime(lastLoginAt)
		data.Users = append(data.Users, u)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	// webauthn_credentials
	data.WebAuthnCredentials = make([]BackupWebAuthnCredential, 0)
	rows, err = tx.QueryContext(ctx, `
		SELECT id, user_id, name, credential_id, credential_json_enc, created_at, last_used_at
		FROM webauthn_credentials
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("exporting webauthn_credentials: %w", err)
	}
	for rows.Next() {
		var (
			wc        BackupWebAuthnCredential
			encJSON   string
			createdAt string
			lastUsed  sql.NullString
		)
		if err := rows.Scan(&wc.ID, &wc.UserID, &wc.Name, &wc.CredentialID, &encJSON, &createdAt, &lastUsed); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scanning webauthn_credentials: %w", err)
		}
		raw, err := s.cipher.Decrypt(encJSON)
		if err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("decrypting webauthn credential %s: %w", wc.ID, err)
		}
		wc.RawJSON = raw
		wc.CreatedAt = parseTime(createdAt)
		wc.LastUsedAt = parseNullTime(lastUsed)
		data.WebAuthnCredentials = append(data.WebAuthnCredentials, wc)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	// recovery_codes
	data.RecoveryCodes = make([]BackupRecoveryCode, 0)
	rows, err = tx.QueryContext(ctx, `
		SELECT id, user_id, code_hash, used_at, created_at
		FROM recovery_codes
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("exporting recovery_codes: %w", err)
	}
	for rows.Next() {
		var (
			rc        BackupRecoveryCode
			usedAt    sql.NullString
			createdAt string
		)
		if err := rows.Scan(&rc.ID, &rc.UserID, &rc.CodeHash, &usedAt, &createdAt); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scanning recovery_codes: %w", err)
		}
		rc.UsedAt = parseNullTime(usedAt)
		rc.CreatedAt = parseTime(createdAt)
		data.RecoveryCodes = append(data.RecoveryCodes, rc)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	// devices
	data.Devices = make([]BackupDevice, 0)
	rows, err = tx.QueryContext(ctx, `
		SELECT id, user_id, name, platform, token, virtual_ip, pihole_hostname,
			status, allow_local_dns, COALESCE(local_dns_mode, ''), query_count,
			last_seen_at, discord_msg_id, discord_chan_id, created_at, updated_at,
			approved_at, approved_by
		FROM devices
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("exporting devices: %w", err)
	}
	for rows.Next() {
		var (
			d                                          BackupDevice
			rawToken, status, rawLocalMode             string
			allowLocalDNS                              int
			createdAt, updatedAt                       string
			lastSeen, discMsg, discChan, approvedAt    sql.NullString
			approvedBy                                 sql.NullString
		)
		if err := rows.Scan(
			&d.ID, &d.UserID, &d.Name, &d.Platform, &rawToken, &d.VirtualIP, &d.PiholeHostname,
			&status, &allowLocalDNS, &rawLocalMode, &d.QueryCount,
			&lastSeen, &discMsg, &discChan, &createdAt, &updatedAt,
			&approvedAt, &approvedBy,
		); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scanning devices: %w", err)
		}
		plainToken, err := s.decryptDeviceToken(rawToken)
		if err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("decrypting device token for %s: %w", d.ID, err)
		}
		d.Token = strings.ToLower(strings.TrimSpace(plainToken))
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
		data.Devices = append(data.Devices, d)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	// audit_logs
	data.AuditLogs = make([]AuditLog, 0)
	rows, err = tx.QueryContext(ctx, `
		SELECT id, actor_id, actor_email, action, target_type, target_id, ip_address, details, created_at
		FROM audit_logs
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("exporting audit_logs: %w", err)
	}
	for rows.Next() {
		var (
			l                                                AuditLog
			actorID, actorEmail, targetType, targetID, ip    sql.NullString
			details                                          sql.NullString
			createdAt                                        string
		)
		if err := rows.Scan(&l.ID, &actorID, &actorEmail, &l.Action, &targetType, &targetID, &ip, &details, &createdAt); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scanning audit_logs: %w", err)
		}
		l.ActorID = actorID.String
		l.ActorEmail = actorEmail.String
		l.TargetType = targetType.String
		l.TargetID = targetID.String
		l.IPAddress = ip.String
		l.Details = details.String
		l.CreatedAt = parseTime(createdAt)
		data.AuditLogs = append(data.AuditLogs, l)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	// blocked_probes
	data.BlockedProbes = make([]BlockedProbeRecord, 0)
	rows, err = tx.QueryContext(ctx, `
		SELECT id, timestamp, ip, protocol, sni, reason
		FROM blocked_probes
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("exporting blocked_probes: %w", err)
	}
	for rows.Next() {
		var (
			p  BlockedProbeRecord
			ts string
		)
		if err := rows.Scan(&p.ID, &ts, &p.IP, &p.Protocol, &p.SNI, &p.Reason); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scanning blocked_probes: %w", err)
		}
		p.Timestamp = parseTime(ts)
		data.BlockedProbes = append(data.BlockedProbes, p)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	return data, nil
}

// RestoreBackupData atomically replaces settings and filter rules (and when includeData is true,
// all user/device/MFA/audit/probe tables while clearing sessions). Every sensitive field is
// re-encrypted under this store's active cipher and device token hashes are recomputed.
// When requireUnbootstrapped is true, the transaction aborts with ErrConflict if any admin user
// already exists.
func (s *Store) RestoreBackupData(ctx context.Context, data *BackupData, includeData bool, requireUnbootstrapped bool) error {
	if data == nil {
		return fmt.Errorf("backup data is nil")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if requireUnbootstrapped {
		var adminCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = ?`, string(RoleAdmin)).Scan(&adminCount); err != nil {
			return err
		}
		if adminCount > 0 {
			return ErrConflict
		}
	}

	// Replace app_settings and filter_rules.
	if _, err := tx.ExecContext(ctx, `DELETE FROM filter_rules`); err != nil {
		return fmt.Errorf("clearing filter_rules: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM app_settings`); err != nil {
		return fmt.Errorf("clearing app_settings: %w", err)
	}

	now := time.Now().UTC()
	settingStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO app_settings (key, value, encrypted, updated_at, updated_by)
		VALUES (?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	for _, st := range data.Settings {
		if strings.TrimSpace(st.Key) == "" {
			continue
		}
		storedVal := st.Value
		encInt := 0
		if st.Encrypted && storedVal != "" {
			enc, err := s.cipher.EncryptString(storedVal)
			if err != nil {
				_ = settingStmt.Close()
				return fmt.Errorf("re-encrypting setting %q: %w", st.Key, err)
			}
			storedVal = enc
			encInt = 1
		}
		updatedAt := st.UpdatedAt
		if updatedAt.IsZero() {
			updatedAt = now
		}
		if _, err := settingStmt.ExecContext(ctx, st.Key, storedVal, encInt, formatTime(updatedAt), nullStr(st.UpdatedBy)); err != nil {
			_ = settingStmt.Close()
			return fmt.Errorf("restoring setting %q: %w", st.Key, err)
		}
	}
	if err := settingStmt.Close(); err != nil {
		return err
	}

	ruleStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO filter_rules (id, rule_type, value, comment, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	for _, r := range data.FilterRules {
		createdAt := r.CreatedAt
		if createdAt.IsZero() {
			createdAt = now
		}
		updatedAt := r.UpdatedAt
		if updatedAt.IsZero() {
			updatedAt = createdAt
		}
		val := strings.ToLower(strings.TrimSpace(r.Value))
		if _, err := ruleStmt.ExecContext(ctx, r.ID, string(r.RuleType), val, nullStr(r.Comment), boolToInt(r.Enabled), formatTime(createdAt), formatTime(updatedAt)); err != nil {
			_ = ruleStmt.Close()
			return fmt.Errorf("restoring filter rule %q: %w", r.Value, err)
		}
	}
	if err := ruleStmt.Close(); err != nil {
		return err
	}

	if !includeData {
		return tx.Commit()
	}

	// Clear data tables in FK-safe child-first order (sessions are never carried over).
	clearTables := []string{
		"sessions",
		"recovery_codes",
		"webauthn_credentials",
		"devices",
		"users",
		"audit_logs",
		"blocked_probes",
	}
	for _, tbl := range clearTables {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+tbl); err != nil {
			return fmt.Errorf("clearing %s: %w", tbl, err)
		}
	}

	// 1. users
	userStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO users (
			id, email, display_name, role, status, google_sub, google_email, password_hash,
			totp_secret_enc, totp_enabled, discord_msg_id, discord_chan_id,
			created_at, updated_at, approved_at, approved_by, last_login_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	for _, u := range data.Users {
		var totpEnc sql.NullString
		if u.TOTPSecret != "" {
			enc, err := s.cipher.EncryptString(u.TOTPSecret)
			if err != nil {
				_ = userStmt.Close()
				return fmt.Errorf("re-encrypting TOTP secret for user %s: %w", u.ID, err)
			}
			totpEnc = sql.NullString{String: enc, Valid: true}
		}
		createdAt := u.CreatedAt
		if createdAt.IsZero() {
			createdAt = now
		}
		updatedAt := u.UpdatedAt
		if updatedAt.IsZero() {
			updatedAt = createdAt
		}
		if _, err := userStmt.ExecContext(ctx,
			u.ID, strings.ToLower(strings.TrimSpace(u.Email)), u.DisplayName, string(u.Role), string(u.Status),
			nullStr(u.GoogleSub), nullStr(u.GoogleEmail), nullStr(u.PasswordHash),
			totpEnc, boolToInt(u.TOTPEnabled), nullStr(u.DiscordMsgID), nullStr(u.DiscordChanID),
			formatTime(createdAt), formatTime(updatedAt), nullTime(u.ApprovedAt),
			nullStr(u.ApprovedBy), nullTime(u.LastLoginAt),
		); err != nil {
			_ = userStmt.Close()
			return fmt.Errorf("restoring user %q: %w", u.Email, err)
		}
	}
	if err := userStmt.Close(); err != nil {
		return err
	}

	// 2. webauthn_credentials
	waStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO webauthn_credentials (id, user_id, name, credential_id, credential_json_enc, created_at, last_used_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	for _, wc := range data.WebAuthnCredentials {
		enc, err := s.cipher.Encrypt(wc.RawJSON)
		if err != nil {
			_ = waStmt.Close()
			return fmt.Errorf("re-encrypting webauthn credential %s: %w", wc.ID, err)
		}
		createdAt := wc.CreatedAt
		if createdAt.IsZero() {
			createdAt = now
		}
		if _, err := waStmt.ExecContext(ctx,
			wc.ID, wc.UserID, wc.Name, wc.CredentialID, enc,
			formatTime(createdAt), nullTime(wc.LastUsedAt),
		); err != nil {
			_ = waStmt.Close()
			return fmt.Errorf("restoring webauthn credential %s: %w", wc.ID, err)
		}
	}
	if err := waStmt.Close(); err != nil {
		return err
	}

	// 3. recovery_codes
	rcStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO recovery_codes (id, user_id, code_hash, used_at, created_at)
		VALUES (?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	for _, rc := range data.RecoveryCodes {
		createdAt := rc.CreatedAt
		if createdAt.IsZero() {
			createdAt = now
		}
		if _, err := rcStmt.ExecContext(ctx,
			rc.ID, rc.UserID, rc.CodeHash, nullTime(rc.UsedAt), formatTime(createdAt),
		); err != nil {
			_ = rcStmt.Close()
			return fmt.Errorf("restoring recovery code %s: %w", rc.ID, err)
		}
	}
	if err := rcStmt.Close(); err != nil {
		return err
	}

	// 4. devices
	devStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO devices (
			id, user_id, name, platform, token, token_hash, virtual_ip, pihole_hostname,
			status, allow_local_dns, local_dns_mode, query_count, last_seen_at,
			discord_msg_id, discord_chan_id, created_at, updated_at, approved_at, approved_by
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	for _, d := range data.Devices {
		plainToken := strings.ToLower(strings.TrimSpace(d.Token))
		encToken, err := s.encryptDeviceToken(plainToken)
		if err != nil {
			_ = devStmt.Close()
			return fmt.Errorf("re-encrypting device token for %s: %w", d.ID, err)
		}
		tokenHash := hashDeviceToken(plainToken)
		mode, ok := ParseDeviceLocalDNSMode(strings.ToLower(strings.TrimSpace(string(d.LocalDNSMode))))
		if !ok {
			if d.AllowLocalDNS {
				mode = LocalDNSAlways
			} else {
				mode = LocalDNSOff
			}
		}
		allowLocal := mode != LocalDNSOff
		createdAt := d.CreatedAt
		if createdAt.IsZero() {
			createdAt = now
		}
		updatedAt := d.UpdatedAt
		if updatedAt.IsZero() {
			updatedAt = createdAt
		}
		if _, err := devStmt.ExecContext(ctx,
			d.ID, d.UserID, d.Name, d.Platform, encToken, tokenHash, d.VirtualIP, d.PiholeHostname,
			string(d.Status), boolToInt(allowLocal), string(mode), d.QueryCount, nullTime(d.LastSeenAt),
			nullStr(d.DiscordMsgID), nullStr(d.DiscordChanID), formatTime(createdAt), formatTime(updatedAt),
			nullTime(d.ApprovedAt), nullStr(d.ApprovedBy),
		); err != nil {
			_ = devStmt.Close()
			return fmt.Errorf("restoring device %s: %w", d.ID, err)
		}
	}
	if err := devStmt.Close(); err != nil {
		return err
	}

	// 5. audit_logs (preserve original IDs and timestamps)
	auditStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO audit_logs (id, actor_id, actor_email, action, target_type, target_id, ip_address, details, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	for _, l := range data.AuditLogs {
		createdAt := l.CreatedAt
		if createdAt.IsZero() {
			createdAt = now
		}
		if _, err := auditStmt.ExecContext(ctx,
			l.ID, nullStr(l.ActorID), nullStr(l.ActorEmail), l.Action,
			nullStr(l.TargetType), nullStr(l.TargetID), nullStr(l.IPAddress),
			nullStr(l.Details), formatTime(createdAt),
		); err != nil {
			_ = auditStmt.Close()
			return fmt.Errorf("restoring audit log %d: %w", l.ID, err)
		}
	}
	if err := auditStmt.Close(); err != nil {
		return err
	}

	// 6. blocked_probes (preserve original IDs and timestamps)
	probeStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO blocked_probes (id, timestamp, ip, protocol, sni, reason)
		VALUES (?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	for _, p := range data.BlockedProbes {
		ts := p.Timestamp
		if ts.IsZero() {
			ts = now
		}
		if _, err := probeStmt.ExecContext(ctx,
			p.ID, formatTime(ts), sanitizeProbeText(p.IP, 64),
			sanitizeProbeText(p.Protocol, 16), sanitizeProbeText(p.SNI, 128),
			sanitizeProbeText(p.Reason, 64),
		); err != nil {
			_ = probeStmt.Close()
			return fmt.Errorf("restoring blocked probe %d: %w", p.ID, err)
		}
	}
	if err := probeStmt.Close(); err != nil {
		return err
	}

	return tx.Commit()
}

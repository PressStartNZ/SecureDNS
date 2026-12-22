package store

import (
	"context"
	"fmt"
	"net/netip"
	"time"
)

// SettingEntry represents a persisted application setting loaded from app_settings.
// Value is already decrypted when Encrypted is true.
type SettingEntry struct {
	Key       string
	Value     string
	Encrypted bool
	UpdatedAt time.Time
	UpdatedBy string
}

// SettingUpdate describes a single upsert or deletion in SetSettings.
type SettingUpdate struct {
	Value     string
	Encrypted bool
	Delete    bool
}

// GetSubnetPrefix returns the active virtual IPv4 subnet prefix used for new device allocations.
func (s *Store) GetSubnetPrefix() netip.Prefix {
	s.subnetMu.RLock()
	defer s.subnetMu.RUnlock()
	return s.subnetPrefix
}

// SetSubnetPrefix validates and updates the virtual IPv4 subnet prefix used for new device allocations.
func (s *Store) SetSubnetPrefix(prefix netip.Prefix) error {
	if _, _, err := virtualIPRange(prefix); err != nil {
		return err
	}
	s.subnetMu.Lock()
	s.subnetPrefix = prefix
	s.subnetMu.Unlock()
	return nil
}

// GetAllSettings loads all rows from app_settings, decrypting encrypted values.
func (s *Store) GetAllSettings(ctx context.Context) (map[string]SettingEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT key, value, encrypted, updated_at, COALESCE(updated_by, '')
		FROM app_settings
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]SettingEntry)
	for rows.Next() {
		var (
			e       SettingEntry
			encInt  int
			updated string
		)
		if err := rows.Scan(&e.Key, &e.Value, &encInt, &updated, &e.UpdatedBy); err != nil {
			return nil, err
		}
		e.Encrypted = encInt != 0
		e.UpdatedAt = parseTime(updated)
		if e.Encrypted && e.Value != "" {
			plain, err := s.cipher.DecryptString(e.Value)
			if err != nil {
				return nil, fmt.Errorf("decrypting setting %q: %w", e.Key, err)
			}
			e.Value = plain
		}
		out[e.Key] = e
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// SetSettings applies a batch of setting upserts/deletes inside a single SQLite transaction.
func (s *Store) SetSettings(ctx context.Context, updates map[string]SettingUpdate, actor string) error {
	if len(updates) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := formatTime(time.Now())
	for key, upd := range updates {
		if key == "" {
			continue
		}
		if upd.Delete {
			if _, err := tx.ExecContext(ctx, `DELETE FROM app_settings WHERE key = ?`, key); err != nil {
				return err
			}
			continue
		}
		storedVal := upd.Value
		encInt := 0
		if upd.Encrypted && storedVal != "" {
			enc, err := s.cipher.EncryptString(storedVal)
			if err != nil {
				return fmt.Errorf("encrypting setting %q: %w", key, err)
			}
			storedVal = enc
			encInt = 1
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO app_settings (key, value, encrypted, updated_at, updated_by)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET
				value = excluded.value,
				encrypted = excluded.encrypted,
				updated_at = excluded.updated_at,
				updated_by = excluded.updated_by
		`, key, storedVal, encInt, now, nullStr(actor)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

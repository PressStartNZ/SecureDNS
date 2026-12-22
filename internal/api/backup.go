package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"securedns/internal/auth"
	"securedns/internal/backup"
	"securedns/internal/config"
	"securedns/internal/notify"
	"securedns/internal/store"
	"securedns/internal/version"
)

func (s *Server) handleAdminBackupStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	entries, err := s.store.GetAllSettings(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load backup metadata")
		return
	}
	getMeta := func(key string) string {
		if e, ok := entries[key]; ok {
			return e.Value
		}
		return ""
	}
	counts, err := s.store.GetBackupCounts(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to query backup counts")
		return
	}

	masterKeySource := "file"
	if s.cfg.MasterKeyFromEnv() {
		masterKeySource = "env"
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"lastBackupAt":           getMeta(config.KeyBackupLastAt),
		"lastBackupType":         getMeta(config.KeyBackupLastType),
		"lastBackupBy":           getMeta(config.KeyBackupLastBy),
		"lastBackupFilename":     getMeta(config.KeyBackupLastFilename),
		"lastConfigBackupAt":     getMeta(config.KeyBackupLastConfigAt),
		"lastConfigDataBackupAt": getMeta(config.KeyBackupLastConfigDataAt),
		"lastRestoredAt":         getMeta(config.KeyBackupLastRestoredAt),
		"lastRestoredType":       getMeta(config.KeyBackupLastRestoredType),
		"masterKeySource":        masterKeySource,
		"dataDir":                s.cfg.DataDir,
		"tz":                     s.cfg.TZ,
		"counts": map[string]int{
			"settings":      counts.Settings,
			"filterRules":   counts.FilterRules,
			"certFiles":     backup.CountCertFiles(s.cfg.DataDir),
			"users":         counts.Users,
			"passkeys":      counts.Passkeys,
			"devices":       counts.Devices,
			"auditLogs":     counts.AuditLogs,
			"blockedProbes": counts.BlockedProbes,
		},
	})
}

func (s *Server) handleAdminBackupExport(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	var body struct {
		Type string `json:"type"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	kind, ok := backup.ParseType(body.Type)
	if !ok {
		writeError(w, http.StatusBadRequest, "backup type must be 'config' or 'configdata'")
		return
	}
	if len(s.cfg.MasterKey) != 32 {
		writeError(w, http.StatusInternalServerError, "active Master Key is unavailable")
		return
	}

	ctx := r.Context()
	includeData := kind == backup.TypeConfigData

	// Flush pending DNS stats and probe logs so full backups reflect the latest counters.
	if includeData && s.relay != nil {
		flushCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := s.relay.FlushStats(flushCtx); err != nil {
			slog.Warn("backup export: flushing pending DNS stats failed", "err", err)
		}
		if err := s.relay.FlushProbes(flushCtx); err != nil {
			slog.Warn("backup export: flushing pending probes failed", "err", err)
		}
		cancel()
	}

	data, err := s.store.ExportBackupData(ctx, includeData)
	if err != nil {
		slog.Error("backup export failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to export database snapshot")
		return
	}

	// Merge effective runtime config values so env-sourced settings survive restoring into a fresh zero-env install.
	presentKeys := make(map[string]struct{}, len(data.Settings))
	for _, st := range data.Settings {
		presentKeys[st.Key] = struct{}{}
	}
	now := time.Now().UTC()
	effective := s.cfg.EffectiveSettingsEntries()
	for k, v := range effective {
		if _, exists := presentKeys[k]; exists {
			continue
		}
		data.Settings = append(data.Settings, store.BackupSetting{
			Key:       k,
			Value:     v,
			Encrypted: config.IsSecretKey(k),
			UpdatedAt: now,
			UpdatedBy: "backup-export",
		})
	}

	filename := backup.BuildFilename(kind, now, s.cfg.TZ)
	nowRFC3339 := now.Format(time.RFC3339)

	// Record backup metadata inside the exported snapshot as well as in the live DB.
	metaUpdates := map[string]string{
		config.KeyBackupLastAt:       nowRFC3339,
		config.KeyBackupLastType:     string(kind),
		config.KeyBackupLastBy:       admin.Email,
		config.KeyBackupLastFilename: filename,
	}
	if kind == backup.TypeConfig {
		metaUpdates[config.KeyBackupLastConfigAt] = nowRFC3339
	} else {
		metaUpdates[config.KeyBackupLastConfigDataAt] = nowRFC3339
	}

	settingsIdx := make(map[string]int, len(data.Settings))
	for i, st := range data.Settings {
		settingsIdx[st.Key] = i
	}
	for k, v := range metaUpdates {
		entry := store.BackupSetting{
			Key:       k,
			Value:     v,
			Encrypted: false,
			UpdatedAt: now,
			UpdatedBy: admin.Email,
		}
		if idx, ok := settingsIdx[k]; ok {
			data.Settings[idx] = entry
		} else {
			data.Settings = append(data.Settings, entry)
		}
	}

	certFiles, err := backup.ReadCertFiles(s.cfg.DataDir)
	if err != nil {
		slog.Error("backup export: reading cert files failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to read TLS certificate files")
		return
	}

	snap := s.cfg.RuntimeSnapshot()
	payload := &backup.Payload{
		FormatVersion: backup.FormatVersion,
		Type:          kind,
		AppVersion:    version.Version,
		CreatedAt:     now,
		Timezone:      s.cfg.TZ,
		PortalURL:     snap.PortalURL,
		DNSBaseDomain: snap.DNSBaseDomain,
		Data:          *data,
		CertFiles:     certFiles,
	}

	sealed, err := backup.Seal(payload, s.cfg.MasterKey)
	if err != nil {
		slog.Error("backup export: encryption failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to encrypt backup archive")
		return
	}

	storeMeta := make(map[string]store.SettingUpdate, len(metaUpdates))
	for k, v := range metaUpdates {
		storeMeta[k] = store.SettingUpdate{Value: v, Encrypted: false}
	}
	if err := s.store.SetSettings(ctx, storeMeta, admin.Email); err != nil {
		slog.Warn("backup export: failed to persist backup timestamp metadata", "err", err)
	}

	_ = s.store.AppendAuditLog(ctx, store.AuditLog{
		ActorID:    admin.ID,
		ActorEmail: admin.Email,
		Action:     "backup.exported",
		TargetType: "backup",
		TargetID:   string(kind),
		IPAddress:  s.auth.ClientIP(r),
		Details:    filename,
	})

	safeFilename := sanitizeHeaderFilename(filename)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, safeFilename))
	w.Header().Set("X-Backup-Filename", safeFilename)
	w.Header().Set("X-Backup-Type", string(kind))
	w.Header().Set("X-Backup-Created-At", nowRFC3339)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(sealed)
}

func (s *Server) readBackupUpload(w http.ResponseWriter, r *http.Request) (*backup.Payload, int, string) {
	ip := s.auth.ClientIP(r)
	if !s.auth.AllowRestoreAttempt(ip) {
		return nil, http.StatusTooManyRequests, "too many failed backup decryption attempts; please try again later"
	}

	r.Body = http.MaxBytesReader(w, r.Body, backup.MaxBackupFileBytes+(1<<20))
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return nil, http.StatusRequestEntityTooLarge, "backup file exceeds the 32 MiB limit"
		}
		return nil, http.StatusBadRequest, "invalid multipart upload"
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()

	rawKey := strings.TrimSpace(r.FormValue("masterKey"))
	if rawKey == "" {
		return nil, http.StatusBadRequest, "previous Master Key is required"
	}

	file, _, err := r.FormFile("file")
	if err != nil {
		return nil, http.StatusBadRequest, "backup file is required"
	}
	defer func() { _ = file.Close() }()

	blob, err := io.ReadAll(io.LimitReader(file, backup.MaxBackupFileBytes+1))
	if err != nil {
		return nil, http.StatusBadRequest, "failed to read uploaded backup file"
	}
	if len(blob) == 0 {
		return nil, http.StatusBadRequest, "uploaded backup file is empty"
	}
	if len(blob) > backup.MaxBackupFileBytes {
		return nil, http.StatusRequestEntityTooLarge, "backup file exceeds the 32 MiB limit"
	}

	keyBytes, err := config.DecodeMasterKey(rawKey)
	if err != nil {
		s.auth.RecordRestoreFailure(ip)
		return nil, http.StatusBadRequest, "Invalid previous Master Key or corrupted backup file."
	}
	defer clear(keyBytes)

	payload, err := backup.Open(blob, keyBytes)
	if err != nil {
		if errors.Is(err, backup.ErrDecryptFailed) {
			s.auth.RecordRestoreFailure(ip)
			return nil, http.StatusBadRequest, "Invalid previous Master Key or corrupted backup file."
		}
		return nil, http.StatusBadRequest, err.Error()
	}

	s.auth.ResetRestoreFailures(ip)
	return payload, 0, ""
}

func backupSettingsMap(settings []store.BackupSetting) map[string]string {
	m := make(map[string]string, len(settings))
	for _, st := range settings {
		m[st.Key] = st.Value
	}
	return m
}

func (s *Server) handleBootstrapBackupInspect(w http.ResponseWriter, r *http.Request) {
	adminCount, err := s.store.CountAdmins(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	if adminCount > 0 {
		writeError(w, http.StatusConflict, "instance has already been bootstrapped")
		return
	}
	payload, status, msg := s.readBackupUpload(w, r)
	if status != 0 {
		writeError(w, status, msg)
		return
	}
	if err := s.cfg.ValidateDBSettings(backupSettingsMap(payload.Data.Settings)); err != nil {
		writeError(w, http.StatusBadRequest, "backup contains invalid configuration: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"summary": payload.Summarize()})
}

func (s *Server) handleBootstrapBackupRestore(w http.ResponseWriter, r *http.Request) {
	adminCount, err := s.store.CountAdmins(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	if adminCount > 0 {
		writeError(w, http.StatusConflict, "instance has already been bootstrapped")
		return
	}
	s.executeBackupRestore(w, r, true, nil)
}

func (s *Server) handleAdminBackupInspect(w http.ResponseWriter, r *http.Request) {
	payload, status, msg := s.readBackupUpload(w, r)
	if status != 0 {
		writeError(w, status, msg)
		return
	}
	if err := s.cfg.ValidateDBSettings(backupSettingsMap(payload.Data.Settings)); err != nil {
		writeError(w, http.StatusBadRequest, "backup contains invalid configuration: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"summary": payload.Summarize()})
}

func (s *Server) handleAdminBackupRestore(w http.ResponseWriter, r *http.Request) {
	admin := auth.UserFromContext(r.Context())
	s.executeBackupRestore(w, r, false, admin)
}

func (s *Server) executeBackupRestore(w http.ResponseWriter, r *http.Request, requireUnbootstrapped bool, actor *store.User) {
	payload, status, msg := s.readBackupUpload(w, r)
	if status != 0 {
		writeError(w, status, msg)
		return
	}

	ctx := r.Context()
	if err := s.cfg.ValidateDBSettings(backupSettingsMap(payload.Data.Settings)); err != nil {
		writeError(w, http.StatusBadRequest, "backup contains invalid configuration: "+err.Error())
		return
	}

	includeData := payload.Type == backup.TypeConfigData
	if err := s.store.RestoreBackupData(ctx, &payload.Data, includeData, requireUnbootstrapped); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "instance has already been bootstrapped")
			return
		}
		slog.Error("backup restore failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to restore backup into database")
		return
	}

	nowRFC3339 := time.Now().UTC().Format(time.RFC3339)
	actorEmail := "bootstrap-restore"
	actorID := ""
	if actor != nil {
		actorEmail = actor.Email
		actorID = actor.ID
	}
	_ = s.store.SetSettings(ctx, map[string]store.SettingUpdate{
		config.KeyBackupLastRestoredAt:   {Value: nowRFC3339, Encrypted: false},
		config.KeyBackupLastRestoredType: {Value: string(payload.Type), Encrypted: false},
	}, actorEmail)

	warnings := make([]string, 0)
	if len(payload.CertFiles) > 0 {
		if err := backup.WriteCertFiles(s.cfg.DataDir, payload.CertFiles); err != nil {
			warnings = append(warnings, "Certificate file restore warning: "+err.Error())
		}
	}

	// Reload runtime config and hot-reload all subsystems.
	dbMap, err := s.loadDBSettingsMap(ctx)
	if err != nil {
		warnings = append(warnings, "Settings reload warning: "+err.Error())
	} else if err := s.cfg.ApplyDBSettings(dbMap); err != nil {
		warnings = append(warnings, "Settings apply warning: "+err.Error())
	}

	snap := s.cfg.RuntimeSnapshot()

	if err := s.store.SetSubnetPrefix(snap.DeviceSubnetPrefix); err != nil {
		warnings = append(warnings, "Subnet update warning: "+err.Error())
	}

	if s.pihole != nil {
		s.pihole.Reconfigure(snap.PiholeAPIURL, snap.PiholeAPIPassword)
	}

	var activeDevices []store.Device
	if includeData {
		activeDevices, err = s.store.ListActiveDevices(ctx)
		if err != nil {
			warnings = append(warnings, "Active device list warning: "+err.Error())
		}
	}

	if s.relay != nil {
		rules, rErr := s.store.ListFilterRules(ctx)
		if rErr != nil {
			warnings = append(warnings, "Relay filter reload warning: "+rErr.Error())
		} else {
			s.relay.Reconfigure(snap.DNSBaseDomain, snap.TrustProxy, snap.PiholeDNSAddr, snap.UpstreamFallbackDNS, snap.LocalBlockedSuffix, snap.LocalBlockedCIDRs, snap.TrustedLANCIDRs, rules)
		}
		if includeData {
			s.relay.ReplaceDevices(activeDevices)
		}
	}

	if s.auth != nil {
		if err := s.auth.Reconfigure(ctx, snap.PortalURL, snap.TrustProxy, snap.GoogleClientID, snap.GoogleClientSecret); err != nil {
			warnings = append(warnings, "Google OAuth warning: "+err.Error())
		}
	}

	if s.notifier != nil {
		if err := s.notifier.Reconfigure(ctx, notify.DiscordConfig{
			BotToken:     snap.DiscordBotToken,
			ChannelID:    snap.DiscordChannelID,
			AllowedUsers: snap.DiscordAllowedSet(),
			WebhookURL:   snap.DiscordWebhookURL,
			PortalURL:    snap.PortalURL,
		}); err != nil {
			warnings = append(warnings, "Discord gateway warning: "+err.Error())
		}
	}

	if s.certs != nil {
		if snap.TLSMode == "acme" && len(payload.CertFiles) == 0 {
			warnings = append(warnings, "ACME certificate files were not in the backup; requesting a new certificate in the background.")
			snapCopy := snap
			go func() {
				bgCtx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
				defer cancel()
				if err := s.certs.Reconfigure(bgCtx, snapCopy); err != nil {
					slog.Warn("background ACME reconfigure after backup restore failed", "err", err)
				}
			}()
		} else {
			certCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			if err := s.certs.Reconfigure(certCtx, snap); err != nil {
				warnings = append(warnings, "TLS certificate warning: "+err.Error())
			}
			cancel()
		}
	}

	if includeData && s.pihole != nil && snap.PiholeAPIURL != "" && len(activeDevices) > 0 {
		phCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if err := s.pihole.SyncAll(phCtx, activeDevices); err != nil {
			warnings = append(warnings, "Pi-hole sync warning: "+err.Error())
		}
		cancel()
	}

	summary := payload.Summarize()
	action := "backup.restored"
	if requireUnbootstrapped {
		action = "backup.restored_bootstrap"
	}
	_ = s.store.AppendAuditLog(ctx, store.AuditLog{
		ActorID:    actorID,
		ActorEmail: actorEmail,
		Action:     action,
		TargetType: "backup",
		TargetID:   string(payload.Type),
		IPAddress:  s.auth.ClientIP(r),
		Details: fmt.Sprintf("type=%s settings=%d rules=%d users=%d devices=%d certs=%d",
			payload.Type, summary.SettingsCount, summary.FilterRulesCount,
			summary.UsersCount, summary.DevicesCount, summary.CertFilesCount),
	})

	if includeData {
		s.auth.ClearSessionCookie(w)
	}

	needsBootstrap := false
	if adminCount, err := s.store.CountAdmins(ctx); err == nil {
		needsBootstrap = adminCount == 0
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"type":            payload.Type,
		"summary":         summary,
		"requiresRelogin": includeData,
		"needsBootstrap":  needsBootstrap,
		"warnings":        warnings,
	})
}

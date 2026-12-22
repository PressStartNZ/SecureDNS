package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"securedns/internal/api"
	"securedns/internal/auth"
	"securedns/internal/certmgr"
	"securedns/internal/config"
	"securedns/internal/crypto"
	"securedns/internal/dnsrelay"
	"securedns/internal/ipinfo"
	"securedns/internal/notify"
	"securedns/internal/pihole"
	"securedns/internal/store"
	"securedns/internal/updatecheck"
	"securedns/internal/version"
	"securedns/internal/web"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	if err := run(); err != nil {
		slog.Error("securedns exited with error", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}

	rootCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	cipher, err := crypto.NewCipher(cfg.MasterKey, "securedns-field-encryption")
	if err != nil {
		return err
	}

	dbPath := filepath.Join(cfg.DataDir, "securedns.db")
	st, err := store.Open(dbPath, cipher, cfg.DeviceSubnetPrefix)
	if err != nil {
		return err
	}
	defer func() {
		if err := st.Close(); err != nil {
			slog.Warn("closing SQLite store failed", "err", err)
		}
	}()

	// Load persisted Admin Console settings and apply DB > Env > Default precedence before initializing subsystems.
	if dbEntries, err := st.GetAllSettings(rootCtx); err != nil {
		slog.Warn("loading persisted settings from SQLite failed; continuing with env/default config", "err", err)
	} else if len(dbEntries) > 0 {
		dbMap := make(map[string]string, len(dbEntries))
		for k, e := range dbEntries {
			dbMap[k] = e.Value
		}
		if err := cfg.ApplyDBSettings(dbMap); err != nil {
			slog.Warn("applying persisted settings failed; falling back to env/default config", "err", err)
		} else if err := st.SetSubnetPrefix(cfg.DeviceSubnetPrefix); err != nil {
			slog.Warn("applying persisted device subnet prefix failed", "err", err)
		} else {
			slog.Info("loaded persisted Admin Console settings", "count", len(dbEntries))
		}
	}

	snap := cfg.RuntimeSnapshot()

	certMgr, err := certmgr.New(rootCtx, cfg)
	if err != nil {
		return err
	}
	defer certMgr.Close()

	phClient := pihole.NewClient(snap.PiholeAPIURL, snap.PiholeAPIPassword)
	ipInfoSvc := ipinfo.NewService()
	updateChecker := updatecheck.New(updatecheck.Options{
		Enabled: cfg.UpdateCheckEnabled,
		Repo:    cfg.UpdateCheckRepo,
	})

	initialRules, err := st.ListFilterRules(rootCtx)
	if err != nil {
		return err
	}
	activeDevices, err := st.ListActiveDevices(rootCtx)
	if err != nil {
		return err
	}

	relay := dnsrelay.NewRelay(cfg, certMgr, st.FlushDeviceStats, initialRules)
	relay.SetProbeFlusher(st.InsertBlockedProbes)
	for i := range activeDevices {
		relay.SyncDevice(&activeDevices[i])
	}

	if deleted, err := st.CleanupBlockedProbes(rootCtx, snap.ProbeRetentionDays); err != nil {
		slog.Warn("initial blocked probes retention cleanup failed", "err", err)
	} else if deleted > 0 {
		slog.Info("pruned expired blocked probe logs", "deleted", deleted, "retention_days", snap.ProbeRetentionDays)
	}

	var apiSrv *api.Server
	notifier := notify.NewDiscordManager(notify.DiscordConfig{
		BotToken:     snap.DiscordBotToken,
		ChannelID:    snap.DiscordChannelID,
		AllowedUsers: snap.DiscordAllowedSet(),
		WebhookURL:   snap.DiscordWebhookURL,
		PortalURL:    snap.PortalURL,
		Store:        st,
		OnDecision: func(ctx context.Context, act notify.DecisionAction) (string, error) {
			if apiSrv == nil {
				return "", errors.New("API server not initialized")
			}
			return apiSrv.HandleDiscordDecision(ctx, act)
		},
		OnUnauth: func(ctx context.Context, discordUserID, discordName, customID string) {
			_ = st.AppendAuditLog(ctx, store.AuditLog{
				ActorID:    discordUserID,
				ActorEmail: discordName,
				Action:     "discord.unauthorized_click",
				TargetType: "discord_button",
				TargetID:   customID,
				Details:    "User outside DISCORD_ALLOWED_USER_IDS attempted button action",
			})
		},
	})

	authSvc := auth.NewService(cfg, st, notifier)

	webFS, err := web.FS()
	if err != nil {
		return err
	}

	apiSrv = api.NewServer(api.ServerConfig{
		Config:   cfg,
		Store:    st,
		Auth:     authSvc,
		Notifier: notifier,
		Relay:    relay,
		Certs:    certMgr,
		Pihole:   phClient,
		IPInfo:        ipInfoSvc,
		UpdateChecker: updateChecker,
		WebFS:         webFS,
	})

	relay.SetBanNotifier(func(ev dnsrelay.BanEvent) {
		st := notifier.Status()
		if !st.BotConfigured && !st.WebhookConfigured {
			return
		}
		alert := notify.IPBanAlert{
			IP:        ev.IP,
			Protocol:  ev.Protocol,
			SNI:       ev.SNI,
			Reason:    ev.Reason,
			Strikes:   ev.Strikes,
			BannedAt:  ev.BannedAt,
			ExpiresAt: ev.ExpiresAt,
		}
		nCtx, cancel := context.WithTimeout(rootCtx, 12*time.Second)
		defer cancel()

		trustedLAN := cfg.RuntimeSnapshot().TrustedLANCIDRs
		if addr, err := ipinfo.ParseIP(ev.IP); err == nil && ipinfo.IsInternal(addr, trustedLAN) {
			alert.IsLocal = true
			alert.CountryCode = "LAN"
			alert.CountryName = "LAN"
		} else if whois, err := ipInfoSvc.LookupWHOIS(nCtx, ev.IP, trustedLAN); err == nil {
			alert.CountryCode = whois.CountryCode
			alert.CountryName = whois.CountryName
			alert.Organization = whois.Organization
			alert.ASN = whois.ASN
			alert.ASName = whois.ASName
			alert.NetworkName = whois.NetworkName
			if len(whois.PTR) > 0 {
				alert.PTR = whois.PTR[0]
			}
			if len(whois.AbuseEmails) > 0 {
				alert.AbuseEmail = whois.AbuseEmails[0]
			}
			alert.RDAPURL = whois.RDAPURL
		}

		if err := notifier.NotifyIPBanned(nCtx, alert); err != nil {
			slog.Warn("Discord IP ban notification failed", "ip", ev.IP, "err", err)
		}
	})

	if err := notifier.Start(rootCtx); err != nil {
		slog.Warn("Discord bot failed to start; continuing without live bot gateway", "err", err)
	}
	defer func() {
		if err := notifier.Close(); err != nil {
			slog.Warn("closing Discord manager failed", "err", err)
		}
	}()

	var wg sync.WaitGroup

	// Initial active device sync to Pi-hole in background so portal/DoT start even if Pi-hole is warming up.
	if snap.PiholeAPIURL != "" && len(activeDevices) > 0 {
		devsCopy := append([]store.Device(nil), activeDevices...)
		wg.Add(1)
		go func() {
			defer wg.Done()
			syncCtx, cancel := context.WithTimeout(rootCtx, 30*time.Second)
			defer cancel()
			if err := phClient.SyncAll(syncCtx, devsCopy); err != nil {
				slog.Warn("initial Pi-hole device sync failed", "err", err)
			}
		}()
	}

	// Background batched DNS query stats flusher (every 30s + final flush on shutdown).
	wg.Add(1)
	go func() {
		defer wg.Done()
		relay.StartFlusher(rootCtx)
	}()

	// Background Discord gateway health monitor & auto-reconnect loop.
	wg.Add(1)
	go func() {
		defer wg.Done()
		notifier.StartMonitor(rootCtx)
	}()

	// Background GitHub Releases update checker (admin-only notification).
	wg.Add(1)
	go func() {
		defer wg.Done()
		updateChecker.Start(rootCtx)
	}()

	// Periodic cleanup of expired browser sessions and aged-out blocked probe logs.
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-rootCtx.Done():
				return
			case <-ticker.C:
				if err := st.CleanupExpiredSessions(rootCtx); err != nil {
					slog.Warn("cleaning up expired sessions failed", "err", err)
				}
				retention := cfg.RuntimeSnapshot().ProbeRetentionDays
				if _, err := st.CleanupBlockedProbes(rootCtx, retention); err != nil {
					slog.Warn("cleaning up expired blocked probes failed", "err", err)
				}
			}
		}
	}()

	errCh := make(chan error, 2)

	// Stealth DNS-over-TLS listener.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := relay.ListenAndServeDoT(rootCtx); err != nil {
			errCh <- err
		}
	}()

	httpSrv := &http.Server{
		Addr:              cfg.HTTPListen,
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	// HTTP API + DoH + embedded SPA listener.
	go func() {
		slog.Info("HTTP portal and DoH listener started",
			"addr", cfg.HTTPListen,
			"portal_url", snap.PortalURL,
			"base_domain", snap.DNSBaseDomain,
			"tls_mode", snap.TLSMode,
			"active_devices", len(activeDevices),
			"version", version.Display(),
		)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	var runErr error
	select {
	case <-rootCtx.Done():
		slog.Info("shutdown signal received; stopping SecureDNS gracefully")
	case err := <-errCh:
		runErr = err
		stopSignals()
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		slog.Warn("HTTP server shutdown error", "err", err)
	}

	wg.Wait()
	slog.Info("SecureDNS stopped cleanly")
	return runErr
}

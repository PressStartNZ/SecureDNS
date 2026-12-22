package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bwmarrin/discordgo"

	"securedns/internal/store"
)

// DiscordStatus describes Discord bot/webhook notification state.
type DiscordStatus struct {
	BotConfigured     bool   `json:"botConfigured"`
	BotConnected      bool   `json:"botConnected"`
	WebhookConfigured bool   `json:"webhookConfigured"`
	ChannelID         string `json:"channelId,omitempty"`
	AllowedUsersCount int    `json:"allowedUsersCount"`
	LastError         string `json:"lastError,omitempty"`
}

const (
	colorPending  = 0xF59E0B // amber
	colorApproved = 0x10B981 // emerald
	colorDenied   = 0xEF4444 // red
	colorInfo     = 0x06B6D4 // cyan
)

// DecisionAction represents a 1-click Discord button decision.
type DecisionAction struct {
	Kind        string // "user", "device", or "ip"
	Decision    string // "approve", "deny", or "unban"
	TargetID    string
	DiscordUser string
	DiscordName string
	ChannelID   string
	MessageID   string
}

// IPBanAlert describes an auto-banned IP notification sent to Discord with optional WHOIS details.
type IPBanAlert struct {
	IP           string
	Protocol     string
	SNI          string
	Reason       string
	Strikes      int
	BannedAt     time.Time
	ExpiresAt    time.Time
	IsLocal      bool
	CountryCode  string
	CountryName  string
	Organization string
	ASN          string
	ASName       string
	NetworkName  string
	PTR          string
	AbuseEmail   string
	RDAPURL      string
}

// DecisionCallback processes an authorized Discord button click.
// It returns a short status message shown to the Discord user.
type DecisionCallback func(ctx context.Context, act DecisionAction) (summary string, err error)

// UnauthorizedCallback is called when a user outside DISCORD_ALLOWED_USER_IDS clicks a button.
type UnauthorizedCallback func(ctx context.Context, discordUserID, discordName, customID string)

// Notifier defines the notification interface used by auth and API handlers.
type Notifier interface {
	NotifyUserRequest(ctx context.Context, u *store.User) error
	NotifyDeviceRequest(ctx context.Context, d *store.Device, owner *store.User) error
	NotifyIPBanned(ctx context.Context, alert IPBanAlert) error
	UpdateDecisionMessage(ctx context.Context, channelID, messageID, title, description string, approved bool, actor string) error
	Status() DiscordStatus
	SendTest(ctx context.Context) error
	Reconfigure(ctx context.Context, cfg DiscordConfig) error
	Reconnect(ctx context.Context) error
	Start(ctx context.Context) error
	Close() error
}

// DiscordConfig configures the Discord bot and optional webhook fallback.
type DiscordConfig struct {
	BotToken     string
	ChannelID    string
	AllowedUsers map[string]struct{}
	WebhookURL   string
	PortalURL    string
	Store        *store.Store
	OnDecision   DecisionCallback
	OnUnauth     UnauthorizedCallback
}

// DiscordManager manages Discord Bot interactive approvals and webhook notifications.
type DiscordManager struct {
	cfg        DiscordConfig
	httpClient *http.Client

	connectMu sync.Mutex

	mu                sync.RWMutex
	session           *discordgo.Session
	connected         bool
	lastError         string
	disconnectedAt    time.Time
	nextReconnectAt   time.Time
	reconnectAttempts int
	closed            bool

	stopCh               chan struct{}
	stopOnce             sync.Once
	monitorInterval      time.Duration
	reconnectGrace       time.Duration
	heartbeatStaleAfter  time.Duration
	baseReconnectBackoff time.Duration
	maxReconnectBackoff  time.Duration
	openSessionFn        func(token string) (*discordgo.Session, error)
}

// NewDiscordManager creates a DiscordManager. Bot and webhook are both optional.
func NewDiscordManager(cfg DiscordConfig) *DiscordManager {
	if cfg.AllowedUsers == nil {
		cfg.AllowedUsers = make(map[string]struct{})
	}
	cfg.PortalURL = strings.TrimRight(cfg.PortalURL, "/")
	return &DiscordManager{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
		stopCh:               make(chan struct{}),
		monitorInterval:      30 * time.Second,
		reconnectGrace:       60 * time.Second,
		heartbeatStaleAfter:  3 * time.Minute,
		baseReconnectBackoff: 15 * time.Second,
		maxReconnectBackoff:  5 * time.Minute,
	}
}

func (m *DiscordManager) getConfig() DiscordConfig {
	m.mu.RLock()
	cfg := m.cfg
	allowed := make(map[string]struct{}, len(cfg.AllowedUsers))
	for k, v := range cfg.AllowedUsers {
		allowed[k] = v
	}
	cfg.AllowedUsers = allowed
	m.mu.RUnlock()
	return cfg
}

func (m *DiscordManager) isClosed() bool {
	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()
	return closed
}

// closeSessionLocked tears down the active gateway session while disabling discordgo auto-reconnect
// so abandoned sessions cannot keep reconnecting in the background. Caller must hold m.connectMu.
func (m *DiscordManager) closeSessionLocked() error {
	m.mu.Lock()
	sess := m.session
	m.session = nil
	m.connected = false
	m.mu.Unlock()
	if sess != nil {
		sess.Lock()
		sess.ShouldReconnectOnError = false
		sess.Unlock()
		return sess.Close()
	}
	return nil
}

func (m *DiscordManager) recordConnectFailure(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	m.connected = false
	if err != nil {
		m.lastError = err.Error()
	}
	if m.disconnectedAt.IsZero() {
		m.disconnectedAt = now
	}
	m.reconnectAttempts++
	shift := m.reconnectAttempts - 1
	if shift > 6 {
		shift = 6
	}
	backoff := m.baseReconnectBackoff << shift
	if m.maxReconnectBackoff > 0 && backoff > m.maxReconnectBackoff {
		backoff = m.maxReconnectBackoff
	}
	m.nextReconnectAt = now.Add(backoff)
}

// connectLocked closes any existing session and opens a fresh Discord gateway session.
// Caller must hold m.connectMu.
func (m *DiscordManager) connectLocked(_ context.Context) error {
	cfg := m.getConfig()
	if m.isClosed() || strings.TrimSpace(cfg.BotToken) == "" {
		return m.closeSessionLocked()
	}
	_ = m.closeSessionLocked()

	if m.openSessionFn != nil {
		dg, err := m.openSessionFn(cfg.BotToken)
		if err != nil {
			m.recordConnectFailure(err)
			return err
		}
		m.mu.Lock()
		m.session = dg
		m.connected = true
		m.lastError = ""
		m.disconnectedAt = time.Time{}
		m.nextReconnectAt = time.Time{}
		m.reconnectAttempts = 0
		m.mu.Unlock()
		slog.Info("Discord bot connected", "channelConfigured", cfg.ChannelID != "", "allowedUsers", len(cfg.AllowedUsers))
		return nil
	}

	dg, err := discordgo.New("Bot " + cfg.BotToken)
	if err != nil {
		wrapped := fmt.Errorf("creating discord session: %w", err)
		m.recordConnectFailure(wrapped)
		return err
	}
	dg.ShouldReconnectOnError = true
	dg.Identify.Intents = discordgo.IntentsGuilds
	dg.AddHandler(m.handleReady)
	dg.AddHandler(m.handleConnect)
	dg.AddHandler(m.handleResumed)
	dg.AddHandler(m.handleDisconnect)
	dg.AddHandler(m.handleInteraction)

	// Store m.session before Open so lifecycle events fired during Open match m.session == s.
	m.mu.Lock()
	m.session = dg
	m.mu.Unlock()

	if err := dg.Open(); err != nil {
		dg.Lock()
		dg.ShouldReconnectOnError = false
		dg.Unlock()
		_ = dg.Close()
		m.mu.Lock()
		if m.session == dg {
			m.session = nil
		}
		m.mu.Unlock()
		wrapped := fmt.Errorf("opening discord gateway: %w", err)
		m.recordConnectFailure(wrapped)
		return err
	}

	m.mu.Lock()
	m.session = dg
	m.connected = true
	m.lastError = ""
	m.disconnectedAt = time.Time{}
	m.nextReconnectAt = time.Time{}
	m.reconnectAttempts = 0
	m.mu.Unlock()
	slog.Info("Discord bot connected", "channelConfigured", cfg.ChannelID != "", "allowedUsers", len(cfg.AllowedUsers))
	return nil
}

// Reconfigure cleanly closes any active bot gateway session, updates config (preserving Store/callbacks when nil),
// and starts a fresh Discord bot connection if a bot token is configured.
func (m *DiscordManager) Reconfigure(ctx context.Context, cfg DiscordConfig) error {
	m.connectMu.Lock()
	defer m.connectMu.Unlock()

	_ = m.closeSessionLocked()

	m.mu.Lock()
	if cfg.Store == nil {
		cfg.Store = m.cfg.Store
	}
	if cfg.OnDecision == nil {
		cfg.OnDecision = m.cfg.OnDecision
	}
	if cfg.OnUnauth == nil {
		cfg.OnUnauth = m.cfg.OnUnauth
	}
	if cfg.AllowedUsers == nil {
		cfg.AllowedUsers = make(map[string]struct{})
	}
	cfg.PortalURL = strings.TrimRight(strings.TrimSpace(cfg.PortalURL), "/")
	cfg.ChannelID = strings.TrimSpace(cfg.ChannelID)
	m.cfg = cfg
	m.lastError = ""
	m.disconnectedAt = time.Time{}
	m.nextReconnectAt = time.Time{}
	m.reconnectAttempts = 0
	m.mu.Unlock()

	return m.connectLocked(ctx)
}

// Reconnect immediately tears down and re-establishes the Discord bot gateway session, resetting backoff.
func (m *DiscordManager) Reconnect(ctx context.Context) error {
	if strings.TrimSpace(m.getConfig().BotToken) == "" {
		return errors.New("Discord bot token is not configured")
	}
	m.mu.Lock()
	m.reconnectAttempts = 0
	m.nextReconnectAt = time.Time{}
	m.mu.Unlock()

	m.connectMu.Lock()
	defer m.connectMu.Unlock()
	return m.connectLocked(ctx)
}

// Start connects the Discord bot gateway if a bot token is configured.
func (m *DiscordManager) Start(ctx context.Context) error {
	m.connectMu.Lock()
	defer m.connectMu.Unlock()
	return m.connectLocked(ctx)
}

// Close permanently shuts down the Discord monitor and disconnects the bot session cleanly.
func (m *DiscordManager) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.stopOnce.Do(func() {
		close(m.stopCh)
	})
	m.connectMu.Lock()
	defer m.connectMu.Unlock()
	return m.closeSessionLocked()
}

// StartMonitor periodically checks the Discord bot gateway health, reconciles missed resume events,
// and reconnects failed or stale sessions with capped exponential backoff.
func (m *DiscordManager) StartMonitor(ctx context.Context) {
	interval := m.monitorInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.checkHealth(ctx)
		}
	}
}

func (m *DiscordManager) checkHealth(ctx context.Context) {
	m.mu.RLock()
	closed := m.closed
	botToken := strings.TrimSpace(m.cfg.BotToken)
	sess := m.session
	connected := m.connected
	disconnectedAt := m.disconnectedAt
	nextReconnectAt := m.nextReconnectAt
	m.mu.RUnlock()

	if closed || botToken == "" {
		return
	}

	now := time.Now().UTC()

	// Case 1: No active session (e.g. startup connection failed).
	if sess == nil {
		if !nextReconnectAt.IsZero() && now.Before(nextReconnectAt) {
			return
		}
		slog.Info("Discord bot monitor attempting reconnect", "reason", "no_active_session")
		m.connectMu.Lock()
		if !m.isClosed() {
			if err := m.connectLocked(ctx); err != nil {
				slog.Warn("Discord bot reconnect failed", "reason", "no_active_session", "err", err)
			}
		}
		m.connectMu.Unlock()
		return
	}

	// Case 2: Session exists, but manager thinks it is disconnected.
	if !connected {
		sess.RLock()
		dataReady := sess.DataReady
		lastAck := sess.LastHeartbeatAck
		sess.RUnlock()

		if dataReady && !lastAck.IsZero() && now.Sub(lastAck) < m.heartbeatStaleAfter {
			m.markSessionConnected(sess, "heartbeat_sync")
			return
		}
		if !disconnectedAt.IsZero() && now.Sub(disconnectedAt) < m.reconnectGrace {
			return
		}
		if !nextReconnectAt.IsZero() && now.Before(nextReconnectAt) {
			return
		}
		slog.Warn("Discord bot disconnected past grace window; rebuilding gateway session", "disconnectedFor", now.Sub(disconnectedAt).Round(time.Second))
		m.connectMu.Lock()
		if !m.isClosed() {
			if err := m.connectLocked(ctx); err != nil {
				slog.Warn("Discord bot reconnect failed", "reason", "disconnected_past_grace", "err", err)
			}
		}
		m.connectMu.Unlock()
		return
	}

	// Case 3: Connected, check for zombie/stale heartbeat ACK.
	sess.RLock()
	lastAck := sess.LastHeartbeatAck
	sess.RUnlock()
	if !lastAck.IsZero() && now.Sub(lastAck) > m.heartbeatStaleAfter {
		if !nextReconnectAt.IsZero() && now.Before(nextReconnectAt) {
			return
		}
		slog.Warn("Discord bot heartbeat ACK stale; reconnecting", "sinceLastAck", now.Sub(lastAck).Round(time.Second))
		m.connectMu.Lock()
		if !m.isClosed() {
			if err := m.connectLocked(ctx); err != nil {
				slog.Warn("Discord bot reconnect failed", "reason", "stale_heartbeat", "err", err)
			}
		}
		m.connectMu.Unlock()
	}
}

// Status returns the current Discord integration status without exposing secrets.
func (m *DiscordManager) Status() DiscordStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return DiscordStatus{
		BotConfigured:     strings.TrimSpace(m.cfg.BotToken) != "",
		BotConnected:      m.connected,
		WebhookConfigured: strings.TrimSpace(m.cfg.WebhookURL) != "",
		ChannelID:         m.cfg.ChannelID,
		AllowedUsersCount: len(m.cfg.AllowedUsers),
		LastError:         m.lastError,
	}
}

func (m *DiscordManager) setError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.lastError = err.Error()
	} else {
		m.lastError = ""
	}
}

func (m *DiscordManager) markSessionConnected(s *discordgo.Session, event string) {
	m.mu.Lock()
	if s == nil || m.session != s {
		m.mu.Unlock()
		return
	}
	wasConnected := m.connected
	m.connected = true
	m.lastError = ""
	m.disconnectedAt = time.Time{}
	m.nextReconnectAt = time.Time{}
	m.reconnectAttempts = 0
	m.mu.Unlock()
	if !wasConnected {
		slog.Info("Discord bot gateway connected", "event", event)
	}
}

func (m *DiscordManager) handleReady(s *discordgo.Session, _ *discordgo.Ready) {
	m.markSessionConnected(s, "ready")
}

func (m *DiscordManager) handleConnect(s *discordgo.Session, _ *discordgo.Connect) {
	m.markSessionConnected(s, "connect")
}

func (m *DiscordManager) handleResumed(s *discordgo.Session, _ *discordgo.Resumed) {
	m.markSessionConnected(s, "resumed")
}

func (m *DiscordManager) handleDisconnect(s *discordgo.Session, _ *discordgo.Disconnect) {
	m.mu.Lock()
	if s == nil || m.session != s {
		m.mu.Unlock()
		return
	}
	wasConnected := m.connected
	m.connected = false
	if m.disconnectedAt.IsZero() {
		m.disconnectedAt = time.Now().UTC()
	}
	m.mu.Unlock()
	if wasConnected {
		slog.Warn("Discord bot gateway disconnected; monitoring for resume/reconnect")
	}
}

// NotifyUserRequest sends an interactive approval card for a new pending user.
func (m *DiscordManager) NotifyUserRequest(ctx context.Context, u *store.User) error {
	cfg := m.getConfig()
	title := "New User Access Request"
	desc := fmt.Sprintf("**%s** (`%s`) signed in with Google and is awaiting approval.", u.DisplayName, u.Email)
	fields := []*discordgo.MessageEmbedField{
		{Name: "Name", Value: u.DisplayName, Inline: true},
		{Name: "Email", Value: u.Email, Inline: true},
		{Name: "Status", Value: "Pending Approval", Inline: true},
	}
	if cfg.PortalURL != "" {
		fields = append(fields, &discordgo.MessageEmbedField{
			Name:  "Admin Portal",
			Value: fmt.Sprintf("[Review in SecureDNS](%s/admin)", cfg.PortalURL),
		})
	}
	embed := &discordgo.MessageEmbed{
		Title:       title,
		Description: desc,
		Color:       colorPending,
		Fields:      fields,
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
	}
	buttons := []discordgo.MessageComponent{
		discordgo.ActionsRow{
			Components: []discordgo.MessageComponent{
				discordgo.Button{
					Label:    "Approve User",
					Style:    discordgo.SuccessButton,
					CustomID: "approve_user:" + u.ID,
				},
				discordgo.Button{
					Label:    "Deny",
					Style:    discordgo.DangerButton,
					CustomID: "deny_user:" + u.ID,
				},
			},
		},
	}

	chanID, msgID, err := m.sendBotMessage(embed, buttons)
	if err == nil {
		if cfg.Store != nil {
			_ = cfg.Store.SetUserDiscordMessage(ctx, u.ID, chanID, msgID)
		}
		return nil
	}
	if strings.TrimSpace(cfg.WebhookURL) != "" {
		return m.sendWebhook(ctx, embed)
	}
	return err
}

// NotifyDeviceRequest sends an interactive approval card for a new pending device.
func (m *DiscordManager) NotifyDeviceRequest(ctx context.Context, d *store.Device, owner *store.User) error {
	cfg := m.getConfig()
	ownerLabel := d.OwnerEmail
	if owner != nil {
		ownerLabel = fmt.Sprintf("%s (%s)", owner.DisplayName, owner.Email)
	}
	title := "New Device Registration Request"
	desc := fmt.Sprintf("Device **%s** requested DNS relay access.", d.Name)
	fields := []*discordgo.MessageEmbedField{
		{Name: "Owner", Value: ownerLabel, Inline: false},
		{Name: "Device", Value: d.Name, Inline: true},
		{Name: "Platform", Value: d.Platform, Inline: true},
		{Name: "Virtual IP", Value: "`" + d.VirtualIP + "`", Inline: true},
	}
	if cfg.PortalURL != "" {
		fields = append(fields, &discordgo.MessageEmbedField{
			Name:  "Admin Portal",
			Value: fmt.Sprintf("[Review in SecureDNS](%s/admin)", cfg.PortalURL),
		})
	}
	embed := &discordgo.MessageEmbed{
		Title:       title,
		Description: desc,
		Color:       colorPending,
		Fields:      fields,
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
	}
	buttons := []discordgo.MessageComponent{
		discordgo.ActionsRow{
			Components: []discordgo.MessageComponent{
				discordgo.Button{
					Label:    "Approve Device",
					Style:    discordgo.SuccessButton,
					CustomID: "approve_device:" + d.ID,
				},
				discordgo.Button{
					Label:    "Deny",
					Style:    discordgo.DangerButton,
					CustomID: "deny_device:" + d.ID,
				},
			},
		},
	}

	chanID, msgID, err := m.sendBotMessage(embed, buttons)
	if err == nil {
		if cfg.Store != nil {
			_ = cfg.Store.SetDeviceDiscordMessage(ctx, d.ID, chanID, msgID)
		}
		return nil
	}
	if strings.TrimSpace(cfg.WebhookURL) != "" {
		return m.sendWebhook(ctx, embed)
	}
	return err
}

func formatProbeReason(reason string) string {
	switch reason {
	case "not_tls_or_no_sni":
		return "No SNI / Non-TLS"
	case "invalid_domain":
		return "Invalid Domain"
	case "unknown_or_inactive_token":
		return "Unknown Token"
	case "doh_missing_token":
		return "Missing DoH Token"
	case "doh_invalid_token":
		return "Invalid DoH Token"
	case "banned_ip":
		return "Banned IP"
	default:
		if strings.TrimSpace(reason) == "" {
			return "Invalid Probe"
		}
		return reason
	}
}

// NotifyIPBanned sends an alert embed with WHOIS/origin details and a 1-click Unban IP button.
func (m *DiscordManager) NotifyIPBanned(ctx context.Context, alert IPBanAlert) error {
	cfg := m.getConfig()
	ip := strings.TrimSpace(alert.IP)
	if ip == "" {
		return errors.New("IP is required for ban notification")
	}
	proto := strings.TrimSpace(alert.Protocol)
	if proto == "" {
		proto = "DoT"
	}
	bannedAt := alert.BannedAt
	if bannedAt.IsZero() {
		bannedAt = time.Now().UTC()
	}
	expiresAt := alert.ExpiresAt
	if expiresAt.IsZero() {
		expiresAt = bannedAt.Add(15 * time.Minute)
	}

	title := "IP Auto-Banned — " + ip
	origin := "Unknown"
	if alert.IsLocal {
		title = "LAN IP Auto-Banned — " + ip
		origin = "LAN (Internal)"
	} else if alert.CountryCode != "" {
		if alert.CountryName != "" && alert.CountryName != alert.CountryCode {
			origin = fmt.Sprintf("%s (%s)", alert.CountryName, alert.CountryCode)
		} else {
			origin = alert.CountryCode
		}
	}

	desc := fmt.Sprintf(
		"IP `%s` triggered **%d invalid %s probes** and is auto-banned until <t:%d:T> (<t:%d:R>).",
		ip, alert.Strikes, proto, expiresAt.Unix(), expiresAt.Unix(),
	)

	fields := []*discordgo.MessageEmbedField{
		{Name: "Origin", Value: origin, Inline: true},
		{Name: "Protocol", Value: proto, Inline: true},
		{Name: "Reason", Value: formatProbeReason(alert.Reason), Inline: true},
	}
	if sni := strings.TrimSpace(alert.SNI); sni != "" {
		fields = append(fields, &discordgo.MessageEmbedField{Name: "Last SNI / Host", Value: "`" + sni + "`", Inline: true})
	}
	if org := strings.TrimSpace(alert.Organization); org != "" {
		fields = append(fields, &discordgo.MessageEmbedField{Name: "Organization", Value: org, Inline: true})
	}
	asnVal := strings.TrimSpace(strings.Trim(strings.TrimSpace(alert.ASN)+" · "+strings.TrimSpace(alert.ASName), " ·"))
	if strings.TrimSpace(alert.ASN) == "" {
		asnVal = strings.TrimSpace(alert.ASName)
	} else if strings.TrimSpace(alert.ASName) == "" {
		asnVal = strings.TrimSpace(alert.ASN)
	}
	if asnVal != "" {
		fields = append(fields, &discordgo.MessageEmbedField{Name: "ASN", Value: asnVal, Inline: true})
	}
	if netName := strings.TrimSpace(alert.NetworkName); netName != "" {
		fields = append(fields, &discordgo.MessageEmbedField{Name: "Network", Value: netName, Inline: true})
	}
	if ptr := strings.TrimSpace(alert.PTR); ptr != "" {
		fields = append(fields, &discordgo.MessageEmbedField{Name: "Reverse DNS (PTR)", Value: "`" + ptr + "`", Inline: false})
	}
	if abuse := strings.TrimSpace(alert.AbuseEmail); abuse != "" {
		fields = append(fields, &discordgo.MessageEmbedField{Name: "Abuse Contact", Value: "`" + abuse + "`", Inline: true})
	}

	var links []string
	if cfg.PortalURL != "" {
		links = append(links, fmt.Sprintf("[Stealth & Probes](%s/admin)", cfg.PortalURL))
	}
	if !alert.IsLocal {
		escaped := url.PathEscape(ip)
		links = append(links, fmt.Sprintf("[AbuseIPDB](https://www.abuseipdb.com/check/%s)", escaped))
		links = append(links, fmt.Sprintf("[BGP.he.net](https://bgp.he.net/ip/%s)", escaped))
		if rdap := strings.TrimSpace(alert.RDAPURL); rdap != "" {
			links = append(links, fmt.Sprintf("[RDAP](%s)", rdap))
		}
	}
	if len(links) > 0 {
		fields = append(fields, &discordgo.MessageEmbedField{Name: "Links", Value: strings.Join(links, " · "), Inline: false})
	}

	embed := &discordgo.MessageEmbed{
		Title:       title,
		Description: desc,
		Color:       colorDenied,
		Fields:      fields,
		Timestamp:   bannedAt.UTC().Format(time.RFC3339),
	}
	buttons := []discordgo.MessageComponent{
		discordgo.ActionsRow{
			Components: []discordgo.MessageComponent{
				discordgo.Button{
					Label:    "Unban IP",
					Style:    discordgo.SuccessButton,
					CustomID: "unban_ip:" + ip,
				},
			},
		},
	}

	chanID, msgID, err := m.sendBotMessage(embed, buttons)
	if err == nil {
		_ = chanID
		_ = msgID
		return nil
	}
	if strings.TrimSpace(cfg.WebhookURL) != "" {
		return m.sendWebhook(ctx, embed)
	}
	return err
}

// UpdateDecisionMessage edits an existing Discord approval card to remove buttons and record the decision.
func (m *DiscordManager) UpdateDecisionMessage(_ context.Context, channelID, messageID, title, description string, approved bool, actor string) error {
	if channelID == "" || messageID == "" {
		return nil
	}
	m.mu.RLock()
	sess := m.session
	m.mu.RUnlock()
	if sess == nil {
		return nil
	}
	color := colorDenied
	outcome := "Denied"
	if approved {
		color = colorApproved
		outcome = "Approved"
	}
	embed := &discordgo.MessageEmbed{
		Title:       fmt.Sprintf("%s — %s", title, outcome),
		Description: description,
		Color:       color,
		Footer: &discordgo.MessageEmbedFooter{
			Text: fmt.Sprintf("%s by %s", outcome, actor),
		},
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	emptyComponents := []discordgo.MessageComponent{}
	embeds := []*discordgo.MessageEmbed{embed}
	_, err := sess.ChannelMessageEditComplex(&discordgo.MessageEdit{
		Channel:    channelID,
		ID:         messageID,
		Embeds:     &embeds,
		Components: &emptyComponents,
	})
	if err != nil {
		m.setError(err)
	}
	return err
}

// SendTest sends a test notification via Bot or Webhook.
func (m *DiscordManager) SendTest(ctx context.Context) error {
	cfg := m.getConfig()
	embed := &discordgo.MessageEmbed{
		Title:       "SecureDNS Test Notification",
		Description: "Discord notifications are configured and working properly.",
		Color:       colorInfo,
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
	}
	if cfg.PortalURL != "" {
		embed.Fields = []*discordgo.MessageEmbedField{
			{Name: "Portal", Value: fmt.Sprintf("[Open SecureDNS](%s)", cfg.PortalURL)},
		}
	}

	var botErr error
	if m.hasBotReady() && cfg.ChannelID != "" {
		_, _, botErr = m.sendBotMessage(embed, nil)
		if botErr == nil {
			m.setError(nil)
			return nil
		}
	}
	if strings.TrimSpace(cfg.WebhookURL) != "" {
		if err := m.sendWebhook(ctx, embed); err != nil {
			m.setError(err)
			return err
		}
		m.setError(nil)
		return nil
	}
	if botErr != nil {
		return botErr
	}
	return errors.New("no Discord bot channel or webhook URL configured")
}

func (m *DiscordManager) hasBotReady() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.session != nil && m.connected
}

func (m *DiscordManager) sendBotMessage(embed *discordgo.MessageEmbed, components []discordgo.MessageComponent) (chanID, msgID string, err error) {
	m.mu.RLock()
	sess := m.session
	channelID := m.cfg.ChannelID
	m.mu.RUnlock()
	if sess == nil {
		return "", "", errors.New("discord bot not connected")
	}
	if channelID == "" {
		return "", "", errors.New("Discord channel ID is not configured")
	}
	msg, err := sess.ChannelMessageSendComplex(channelID, &discordgo.MessageSend{
		Embeds:     []*discordgo.MessageEmbed{embed},
		Components: components,
	})
	if err != nil {
		m.setError(err)
		return "", "", err
	}
	m.setError(nil)
	return msg.ChannelID, msg.ID, nil
}

func (m *DiscordManager) sendWebhook(ctx context.Context, embed *discordgo.MessageEmbed) error {
	cfg := m.getConfig()
	payload := map[string]any{
		"username": "SecureDNS",
		"embeds":   []*discordgo.MessageEmbed{embed},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		m.setError(err)
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err := fmt.Errorf("discord webhook returned HTTP %d", resp.StatusCode)
		m.setError(err)
		return err
	}
	m.setError(nil)
	return nil
}

// ParseButtonCustomID parses "approve_user:<id>", "deny_user:<id>", "approve_device:<id>", "deny_device:<id>", or "unban_ip:<ip>".
func ParseButtonCustomID(customID string) (decision, kind, targetID string, ok bool) {
	parts := strings.SplitN(customID, ":", 2)
	if len(parts) != 2 || parts[1] == "" {
		return "", "", "", false
	}
	switch parts[0] {
	case "approve_user":
		return "approve", "user", parts[1], true
	case "deny_user":
		return "deny", "user", parts[1], true
	case "approve_device":
		return "approve", "device", parts[1], true
	case "deny_device":
		return "deny", "device", parts[1], true
	case "unban_ip":
		return "unban", "ip", parts[1], true
	default:
		return "", "", "", false
	}
}

// IsUserAuthorized checks whether a Discord user ID is explicitly permitted in DISCORD_ALLOWED_USER_IDS.
func (m *DiscordManager) IsUserAuthorized(discordUserID string) bool {
	cfg := m.getConfig()
	if discordUserID == "" || len(cfg.AllowedUsers) == 0 {
		return false
	}
	_, ok := cfg.AllowedUsers[discordUserID]
	return ok
}

func (m *DiscordManager) handleInteraction(s *discordgo.Session, i *discordgo.InteractionCreate) {
	cfg := m.getConfig()
	if i.Type != discordgo.InteractionMessageComponent {
		return
	}
	customID := i.MessageComponentData().CustomID
	decision, kind, targetID, ok := ParseButtonCustomID(customID)
	if !ok {
		return
	}

	var actorID, actorName string
	if i.Member != nil && i.Member.User != nil {
		actorID = i.Member.User.ID
		actorName = i.Member.User.Username
	} else if i.User != nil {
		actorID = i.User.ID
		actorName = i.User.Username
	}

	// Strictly enforce DISCORD_ALLOWED_USER_IDS.
	if !m.IsUserAuthorized(actorID) {
		slog.Warn("Unauthorized Discord button click blocked", "discordUserId", actorID, "action", customID)
		if cfg.OnUnauth != nil {
			cfg.OnUnauth(context.Background(), actorID, actorName, customID)
		}
		_ = s.InteractionRespond(i.Interaction, &discordgo.InteractionResponse{
			Type: discordgo.InteractionResponseChannelMessageWithSource,
			Data: &discordgo.InteractionResponseData{
				Content: "You are not authorized to approve or deny SecureDNS requests.",
				Flags:   discordgo.MessageFlagsEphemeral,
			},
		})
		return
	}

	if cfg.OnDecision == nil {
		_ = s.InteractionRespond(i.Interaction, &discordgo.InteractionResponse{
			Type: discordgo.InteractionResponseChannelMessageWithSource,
			Data: &discordgo.InteractionResponseData{
				Content: "Decision handler is not configured.",
				Flags:   discordgo.MessageFlagsEphemeral,
			},
		})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var chanID, msgID string
	if i.Message != nil {
		chanID = i.Message.ChannelID
		msgID = i.Message.ID
	}
	summary, err := cfg.OnDecision(ctx, DecisionAction{
		Kind:        kind,
		Decision:    decision,
		TargetID:    targetID,
		DiscordUser: actorID,
		DiscordName: actorName,
		ChannelID:   chanID,
		MessageID:   msgID,
	})
	if err != nil {
		_ = s.InteractionRespond(i.Interaction, &discordgo.InteractionResponse{
			Type: discordgo.InteractionResponseChannelMessageWithSource,
			Data: &discordgo.InteractionResponseData{
				Content: fmt.Sprintf("Action failed: %s", err.Error()),
				Flags:   discordgo.MessageFlagsEphemeral,
			},
		})
		return
	}

	approved := decision == "approve"
	color := colorDenied
	outcome := "Denied"
	if decision == "unban" && kind == "ip" {
		color = colorApproved
		outcome = "Unbanned"
	} else if approved {
		color = colorApproved
		outcome = "Approved"
	}
	title := "Access Request"
	if kind == "user" {
		title = "User Access Request"
	} else if kind == "device" {
		title = "Device Registration Request"
	} else if kind == "ip" {
		title = "IP Ban"
	}
	embed := &discordgo.MessageEmbed{
		Title:       fmt.Sprintf("%s — %s", title, outcome),
		Description: summary,
		Color:       color,
		Footer: &discordgo.MessageEmbedFooter{
			Text: fmt.Sprintf("%s by %s (Discord)", outcome, actorName),
		},
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	_ = s.InteractionRespond(i.Interaction, &discordgo.InteractionResponse{
		Type: discordgo.InteractionResponseUpdateMessage,
		Data: &discordgo.InteractionResponseData{
			Embeds:     []*discordgo.MessageEmbed{embed},
			Components: []discordgo.MessageComponent{},
		},
	})
}

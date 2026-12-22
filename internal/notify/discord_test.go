package notify

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bwmarrin/discordgo"

	"securedns/internal/store"
)

func TestParseButtonCustomID(t *testing.T) {
	dec, kind, id, ok := ParseButtonCustomID("approve_device:dev-123")
	if !ok || dec != "approve" || kind != "device" || id != "dev-123" {
		t.Fatalf("unexpected parse result: %v %v %v %v", dec, kind, id, ok)
	}
	dec, kind, id, ok = ParseButtonCustomID("deny_user:u-456")
	if !ok || dec != "deny" || kind != "user" || id != "u-456" {
		t.Fatalf("unexpected parse result: %v %v %v %v", dec, kind, id, ok)
	}
	if _, _, _, ok := ParseButtonCustomID("unknown:123"); ok {
		t.Fatal("expected unknown action to fail parsing")
	}
	if _, _, _, ok := ParseButtonCustomID("approve_user:"); ok {
		t.Fatal("expected empty target ID to fail parsing")
	}
	dec, kind, id, ok = ParseButtonCustomID("unban_ip:122.63.116.103")
	if !ok || dec != "unban" || kind != "ip" || id != "122.63.116.103" {
		t.Fatalf("unexpected IPv4 unban parse result: %v %v %v %v", dec, kind, id, ok)
	}
	dec, kind, id, ok = ParseButtonCustomID("unban_ip:2001:4860:4860::8888")
	if !ok || dec != "unban" || kind != "ip" || id != "2001:4860:4860::8888" {
		t.Fatalf("unexpected IPv6 unban parse result: %v %v %v %v", dec, kind, id, ok)
	}
}

func TestDiscordAuthorizationCheck(t *testing.T) {
	mgr := NewDiscordManager(DiscordConfig{
		AllowedUsers: map[string]struct{}{"111222333": {}},
	})
	if !mgr.IsUserAuthorized("111222333") {
		t.Fatal("expected allowlisted user to be authorized")
	}
	if mgr.IsUserAuthorized("999888777") {
		t.Fatal("expected non-allowlisted user to be denied")
	}
	if mgr.IsUserAuthorized("") {
		t.Fatal("expected empty user ID to be denied")
	}

	// Empty allowlist must fail closed.
	empty := NewDiscordManager(DiscordConfig{})
	if empty.IsUserAuthorized("111222333") {
		t.Fatal("expected empty allowlist to fail closed")
	}
}

func TestDiscordWebhookFallback(t *testing.T) {
	var called bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	mgr := NewDiscordManager(DiscordConfig{
		WebhookURL: srv.URL,
		PortalURL:  "https://portal.example.com",
	})
	err := mgr.NotifyUserRequest(context.Background(), &store.User{
		ID:          "u1",
		DisplayName: "Alice",
		Email:       "alice@example.com",
	})
	if err != nil {
		t.Fatalf("NotifyUserRequest failed: %v", err)
	}
	if !called {
		t.Fatal("expected webhook server to be called")
	}
}

func TestDiscordNotifyIPBannedWebhook(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	mgr := NewDiscordManager(DiscordConfig{
		WebhookURL: srv.URL,
		PortalURL:  "https://portal.example.com",
	})
	now := time.Now().UTC()
	err := mgr.NotifyIPBanned(context.Background(), IPBanAlert{
		IP:           "122.63.116.103",
		Protocol:     "DoT",
		SNI:          "bad.example.com",
		Reason:       "unknown_or_inactive_token",
		Strikes:      10,
		BannedAt:     now,
		ExpiresAt:    now.Add(15 * time.Minute),
		CountryCode:  "NZ",
		CountryName:  "New Zealand",
		Organization: "Spark New Zealand Trading Limited",
		ASN:          "AS4771",
		ASName:       "SPARKNZ, NZ",
		NetworkName:  "SPARKNZ",
		PTR:          "host.spark.co.nz",
		AbuseEmail:   "abuse@xtra.co.nz",
		RDAPURL:      "https://rdap.apnic.net/ip/122.63.116.103",
	})
	if err != nil {
		t.Fatalf("NotifyIPBanned (external) failed: %v", err)
	}
	err = mgr.NotifyIPBanned(context.Background(), IPBanAlert{
		IP:        "10.1.1.50",
		Protocol:  "DoT",
		Reason:    "not_tls_or_no_sni",
		Strikes:   10,
		BannedAt:  now,
		ExpiresAt: now.Add(15 * time.Minute),
		IsLocal:   true,
	})
	if err != nil {
		t.Fatalf("NotifyIPBanned (LAN) failed: %v", err)
	}
	if len(bodies) != 2 {
		t.Fatalf("expected 2 webhook calls, got %d", len(bodies))
	}
	for _, want := range []string{"122.63.116.103", "Spark New Zealand Trading Limited", "AS4771", "New Zealand (NZ)", "host.spark.co.nz", "abuse@xtra.co.nz"} {
		if !strings.Contains(bodies[0], want) {
			t.Errorf("external ban payload missing %q: %s", want, bodies[0])
		}
	}
	for _, want := range []string{"LAN IP Auto-Banned", "10.1.1.50", "LAN (Internal)"} {
		if !strings.Contains(bodies[1], want) {
			t.Errorf("LAN ban payload missing %q: %s", want, bodies[1])
		}
	}
}

func TestDiscordGatewayResumeAndStaleDisconnect(t *testing.T) {
	activeSess := &discordgo.Session{}
	staleSess := &discordgo.Session{}

	mgr := NewDiscordManager(DiscordConfig{BotToken: "test-token"})
	mgr.openSessionFn = func(string) (*discordgo.Session, error) {
		return activeSess, nil
	}
	if err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if !mgr.Status().BotConnected {
		t.Fatal("expected BotConnected=true after Start")
	}

	// Disconnect from a stale/replaced session must be ignored.
	mgr.handleDisconnect(staleSess, &discordgo.Disconnect{})
	if !mgr.Status().BotConnected {
		t.Fatal("stale session disconnect should not mark active session disconnected")
	}

	// Disconnect -> Resumed must restore BotConnected=true and clear LastError.
	mgr.handleDisconnect(activeSess, &discordgo.Disconnect{})
	if mgr.Status().BotConnected {
		t.Fatal("expected BotConnected=false after active disconnect")
	}
	mgr.setError(errors.New("transient gateway error"))
	mgr.handleResumed(activeSess, &discordgo.Resumed{})
	st := mgr.Status()
	if !st.BotConnected {
		t.Fatal("expected BotConnected=true after Resumed")
	}
	if st.LastError != "" {
		t.Fatalf("expected LastError cleared after Resumed, got %q", st.LastError)
	}

	// Disconnect -> Connect must also restore BotConnected=true.
	mgr.handleDisconnect(activeSess, &discordgo.Disconnect{})
	if mgr.Status().BotConnected {
		t.Fatal("expected BotConnected=false after second disconnect")
	}
	mgr.handleConnect(activeSess, &discordgo.Connect{})
	if !mgr.Status().BotConnected {
		t.Fatal("expected BotConnected=true after Connect")
	}
}

func TestDiscordMonitorAutoReconnect(t *testing.T) {
	t.Run("nil_session_startup_retry", func(t *testing.T) {
		calls := 0
		mgr := NewDiscordManager(DiscordConfig{BotToken: "test-token"})
		mgr.baseReconnectBackoff = 5 * time.Second
		mgr.openSessionFn = func(string) (*discordgo.Session, error) {
			calls++
			if calls == 1 {
				return nil, errors.New("network unreachable")
			}
			return &discordgo.Session{}, nil
		}

		if err := mgr.Start(context.Background()); err == nil {
			t.Fatal("expected initial Start failure")
		}
		if mgr.Status().BotConnected {
			t.Fatal("expected BotConnected=false after failed Start")
		}

		// Backoff not elapsed yet -> must not retry.
		mgr.checkHealth(context.Background())
		if calls != 1 {
			t.Fatalf("expected no retry before backoff, got %d calls", calls)
		}

		// Expire backoff -> monitor should reconnect successfully.
		mgr.mu.Lock()
		mgr.nextReconnectAt = time.Now().UTC().Add(-time.Second)
		mgr.mu.Unlock()
		mgr.checkHealth(context.Background())
		if calls != 2 {
			t.Fatalf("expected 2 connect attempts after backoff, got %d", calls)
		}
		if !mgr.Status().BotConnected {
			t.Fatal("expected BotConnected=true after monitor reconnect")
		}
	})

	t.Run("disconnected_past_grace_rebuilds", func(t *testing.T) {
		calls := 0
		first := &discordgo.Session{}
		second := &discordgo.Session{}
		mgr := NewDiscordManager(DiscordConfig{BotToken: "test-token"})
		mgr.reconnectGrace = 10 * time.Second
		mgr.openSessionFn = func(string) (*discordgo.Session, error) {
			calls++
			if calls == 1 {
				return first, nil
			}
			return second, nil
		}

		if err := mgr.Start(context.Background()); err != nil {
			t.Fatalf("Start failed: %v", err)
		}
		mgr.handleDisconnect(first, &discordgo.Disconnect{})

		// Within grace window -> do not rebuild yet.
		mgr.checkHealth(context.Background())
		if calls != 1 {
			t.Fatalf("expected no rebuild within grace window, got %d calls", calls)
		}

		// Past grace window -> rebuild session.
		mgr.mu.Lock()
		mgr.disconnectedAt = time.Now().UTC().Add(-15 * time.Second)
		mgr.mu.Unlock()
		mgr.checkHealth(context.Background())
		if calls != 2 {
			t.Fatalf("expected rebuild past grace window, got %d calls", calls)
		}
		if !mgr.Status().BotConnected {
			t.Fatal("expected BotConnected=true after rebuild")
		}
	})

	t.Run("stale_heartbeat_rebuilds", func(t *testing.T) {
		calls := 0
		first := &discordgo.Session{
			DataReady:        true,
			LastHeartbeatAck: time.Now().UTC().Add(-10 * time.Minute),
		}
		second := &discordgo.Session{
			DataReady:        true,
			LastHeartbeatAck: time.Now().UTC(),
		}
		mgr := NewDiscordManager(DiscordConfig{BotToken: "test-token"})
		mgr.heartbeatStaleAfter = 3 * time.Minute
		mgr.openSessionFn = func(string) (*discordgo.Session, error) {
			calls++
			if calls == 1 {
				return first, nil
			}
			return second, nil
		}

		if err := mgr.Start(context.Background()); err != nil {
			t.Fatalf("Start failed: %v", err)
		}
		mgr.checkHealth(context.Background())
		if calls != 2 {
			t.Fatalf("expected stale heartbeat to trigger rebuild, got %d calls", calls)
		}
		if !mgr.Status().BotConnected {
			t.Fatal("expected BotConnected=true after stale heartbeat rebuild")
		}
	})

	t.Run("heartbeat_sync_recovers_flag", func(t *testing.T) {
		calls := 0
		sess := &discordgo.Session{
			DataReady:        true,
			LastHeartbeatAck: time.Now().UTC(),
		}
		mgr := NewDiscordManager(DiscordConfig{BotToken: "test-token"})
		mgr.heartbeatStaleAfter = 3 * time.Minute
		mgr.openSessionFn = func(string) (*discordgo.Session, error) {
			calls++
			return sess, nil
		}

		if err := mgr.Start(context.Background()); err != nil {
			t.Fatalf("Start failed: %v", err)
		}
		// Simulate manager flag stuck false while session itself is healthy and receiving heartbeats.
		mgr.handleDisconnect(sess, &discordgo.Disconnect{})
		if mgr.Status().BotConnected {
			t.Fatal("expected BotConnected=false after simulated disconnect")
		}

		mgr.checkHealth(context.Background())
		if calls != 1 {
			t.Fatalf("expected heartbeat sync to recover without rebuilding session, got %d calls", calls)
		}
		if !mgr.Status().BotConnected {
			t.Fatal("expected BotConnected=true after heartbeat sync recovery")
		}
	})
}

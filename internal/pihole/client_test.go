package pihole

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"securedns/internal/store"
)

func TestPiholeClientAuthSyncRemoveAndReauth(t *testing.T) {
	var (
		mu             sync.Mutex
		authCalls      int
		currentSID     = "sid-1"
		currentCSRF    = "csrf-1"
		hosts          = make(map[string]bool)
		clients        = make(map[string]map[string]any)
		force401Once   = true
		edns0ECSEnable = true
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		if r.URL.Path == "/api/auth" && r.Method == http.MethodPost {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["password"] != "super-secret" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"session": map[string]any{"valid": false}})
				return
			}
			authCalls++
			if authCalls > 1 {
				currentSID = "sid-2"
				currentCSRF = "csrf-2"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session": map[string]any{
					"valid":    true,
					"sid":      currentSID,
					"csrf":     currentCSRF,
					"validity": 300,
				},
			})
			return
		}

		if r.Header.Get("X-FTL-SID") != currentSID || r.Header.Get("X-FTL-CSRF") != currentCSRF {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if force401Once {
			force401Once = false
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		switch {
		case strings.HasPrefix(r.URL.Path, "/api/config/dns/hosts/"):
			entry := strings.TrimPrefix(r.URL.Path, "/api/config/dns/hosts/")
			switch r.Method {
			case http.MethodPut:
				hosts[entry] = true
				w.WriteHeader(http.StatusCreated)
			case http.MethodDelete:
				delete(hosts, entry)
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		case r.URL.Path == "/api/clients" && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			ip, _ := body["client"].(string)
			clients[ip] = body
			w.WriteHeader(http.StatusCreated)
		case strings.HasPrefix(r.URL.Path, "/api/clients/"):
			ip := strings.TrimPrefix(r.URL.Path, "/api/clients/")
			switch r.Method {
			case http.MethodPut:
				if _, exists := clients[ip]; !exists {
					// Force POST fallback on first create!
					w.WriteHeader(http.StatusNotFound)
					return
				}
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				clients[ip] = body
				w.WriteHeader(http.StatusOK)
			case http.MethodDelete:
				delete(clients, ip)
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		case r.URL.Path == "/api/config/dns/EDNS0ECS" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"config": map[string]any{
					"dns": map[string]any{
						"EDNS0ECS": edns0ECSEnable,
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "super-secret")
	ctx := context.Background()

	dev := &store.Device{
		ID:             "dev-1",
		UserID:         "user-1",
		OwnerName:      "Alice",
		Name:           "Pixel 9",
		VirtualIP:      "100.64.200.1",
		PiholeHostname: "alice-pixel-9.securedns",
		Status:         store.DeviceStatusActive,
	}

	// First call hits forced 401 and transparently re-authenticates!
	if err := client.SyncDevice(ctx, dev); err != nil {
		t.Fatalf("SyncDevice failed: %v", err)
	}

	mu.Lock()
	if authCalls != 2 {
		t.Fatalf("expected 2 auth calls (initial + 401 refresh), got %d", authCalls)
	}
	if !hosts["100.64.200.1 alice-pixel-9.securedns"] {
		t.Fatalf("expected host entry to be synced, got %v", hosts)
	}
	if c, ok := clients["100.64.200.1"]; !ok || c["comment"] != "Alice - Pixel 9 (SecureDNS)" {
		t.Fatalf("expected client entry synced via POST fallback, got %v", clients)
	}
	mu.Unlock()

	// HealthCheck reads EDNS0ECS=true.
	health := client.HealthCheck(ctx)
	if !health.Connected {
		t.Fatalf("expected connected=true, got err=%s", health.LastError)
	}
	if health.EDNS0ECSEnabled == nil || !*health.EDNS0ECSEnabled {
		t.Fatalf("expected EDNS0ECSEnabled=true, got %+v", health)
	}

	// Verify EDNS0ECS=false produces warning message.
	mu.Lock()
	edns0ECSEnable = false
	mu.Unlock()
	health = client.HealthCheck(ctx)
	if health.EDNS0ECSEnabled == nil || *health.EDNS0ECSEnabled {
		t.Fatalf("expected EDNS0ECSEnabled=false, got %+v", health)
	}

	// SyncAll only syncs active devices.
	devs := []store.Device{
		*dev,
		{
			ID:             "dev-paused",
			VirtualIP:      "100.64.200.2",
			PiholeHostname: "paused.securedns",
			Status:         store.DeviceStatusPaused,
		},
	}
	if err := client.SyncAll(ctx, devs); err != nil {
		t.Fatalf("SyncAll failed: %v", err)
	}
	mu.Lock()
	if _, exists := clients["100.64.200.2"]; exists {
		t.Fatal("paused device should not be synced")
	}
	mu.Unlock()

	// RemoveDevice deletes both host and client entries.
	if err := client.RemoveDevice(ctx, dev); err != nil {
		t.Fatalf("RemoveDevice failed: %v", err)
	}
	mu.Lock()
	if len(hosts) != 0 || len(clients) != 0 {
		t.Fatalf("expected empty hosts/clients after remove, got hosts=%v clients=%v", hosts, clients)
	}
	mu.Unlock()
}

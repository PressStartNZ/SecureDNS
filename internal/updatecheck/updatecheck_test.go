package updatecheck

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestCompareSemver(t *testing.T) {
	tests := []struct {
		current string
		latest  string
		wantCmp int
		wantOK  bool
	}{
		{"v2.1.0", "v2.2.0", -1, true},
		{"v2.1.65", "v2.2.0", -1, true},
		{"v2.1.65", "v2.1.0", 1, true},
		{"v2.2.0", "v2.2.0", 0, true},
		{"v2.2.0-rc.1", "v2.2.0", -1, true},
		{"v2.2.0", "v2.2.0-rc.1", 1, true},
		{"v2.2.0-rc.1", "v2.2.0-rc.2", -1, true},
		{"v10.0.0", "v2.9.9", 1, true},
		{"2.1.0", "v2.1.1", -1, true},
		{"v2.1.0+build.1", "v2.1.0+build.2", 0, true},
		{"dev", "v2.2.0", 0, false},
		{"v2.2.0", "not-a-version", 0, false},
	}
	for _, tc := range tests {
		cmp, ok := CompareSemver(tc.current, tc.latest)
		if ok != tc.wantOK || cmp != tc.wantCmp {
			t.Errorf("CompareSemver(%q, %q) = (%d, %v), want (%d, %v)",
				tc.current, tc.latest, cmp, ok, tc.wantCmp, tc.wantOK)
		}
	}
}

func TestCheckerNewerSameAndOlderRelease(t *testing.T) {
	var payload githubRelease
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/PressStartNZ/SecureDNS/releases/latest" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload)
	}))
	defer srv.Close()

	// Newer release
	payload = githubRelease{
		TagName:     "v2.5.0",
		Name:        "SecureDNS v2.5.0",
		HTMLURL:     "https://github.com/PressStartNZ/SecureDNS/releases/tag/v2.5.0",
		PublishedAt: "2026-12-22T00:00:00Z",
	}
	chk := New(Options{
		Enabled:          true,
		APIBaseURL:       srv.URL,
		CurrentVersion:   func() string { return "v2.1.0" },
		CacheTTL:         time.Hour,
		MinForceInterval: time.Nanosecond,
	})
	st := chk.CheckNow(context.Background(), true)
	if !st.UpdateAvailable {
		t.Fatalf("expected UpdateAvailable=true, got %+v", st)
	}
	if st.LatestVersion != "v2.5.0" || st.ReleaseURL != payload.HTMLURL || st.ReleaseName != payload.Name {
		t.Fatalf("unexpected status: %+v", st)
	}

	// Same release
	payload.TagName = "v2.1.0"
	st = chk.CheckNow(context.Background(), true)
	if st.UpdateAvailable {
		t.Fatalf("expected UpdateAvailable=false for same version, got %+v", st)
	}

	// Older release
	payload.TagName = "v2.0.9"
	st = chk.CheckNow(context.Background(), true)
	if st.UpdateAvailable {
		t.Fatalf("expected UpdateAvailable=false for older version, got %+v", st)
	}
}

func TestCheckerHandles404Gracefully(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	chk := New(Options{
		Enabled:        true,
		APIBaseURL:     srv.URL,
		CurrentVersion: func() string { return "v2.1.0" },
	})
	st := chk.CheckNow(context.Background(), true)
	if st.UpdateAvailable {
		t.Fatalf("expected UpdateAvailable=false on 404, got %+v", st)
	}
	if st.Error != "" {
		t.Fatalf("expected empty Error on 404, got %q", st.Error)
	}
	if st.CheckedAt == "" {
		t.Fatalf("expected CheckedAt set on 404, got %+v", st)
	}
}

func TestCheckerSanitizesMaliciousReleaseURL(t *testing.T) {
	fallback := "https://github.com/PressStartNZ/SecureDNS/releases"
	badURLs := []string{
		"javascript:alert(1)",
		"https://evil.example/releases/tag/v9.9.9",
		"http://github.com/PressStartNZ/SecureDNS/releases/tag/v9.9.9",
	}
	for _, bad := range badURLs {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v9.9.9",
				HTMLURL: bad,
			})
		}))
		chk := New(Options{
			Enabled:        true,
			APIBaseURL:     srv.URL,
			CurrentVersion: func() string { return "v2.1.0" },
		})
		st := chk.CheckNow(context.Background(), true)
		srv.Close()
		if st.ReleaseURL != fallback {
			t.Errorf("url %q: got ReleaseURL=%q, want %q", bad, st.ReleaseURL, fallback)
		}
	}
}

func TestCheckerDisabledMakesNoRequests(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	chk := New(Options{
		Enabled:        false,
		APIBaseURL:     srv.URL,
		CurrentVersion: func() string { return "v2.1.0" },
	})
	st := chk.CheckNow(context.Background(), true)
	if st.Enabled {
		t.Fatalf("expected Enabled=false, got %+v", st)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP requests when disabled, got %d", hits.Load())
	}
}

func TestCheckerCacheAndForceCooldown(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(githubRelease{
			TagName: "v2.3.0",
			HTMLURL: "https://github.com/PressStartNZ/SecureDNS/releases/tag/v2.3.0",
		})
	}))
	defer srv.Close()

	chk := New(Options{
		Enabled:          true,
		APIBaseURL:       srv.URL,
		CurrentVersion:   func() string { return "v2.1.0" },
		CacheTTL:         time.Hour,
		MinForceInterval: time.Minute,
	})
	_ = chk.CheckNow(context.Background(), false)
	_ = chk.CheckNow(context.Background(), false)
	_ = chk.CheckNow(context.Background(), true)
	if hits.Load() != 1 {
		t.Fatalf("expected 1 HTTP request due to cache/cooldown, got %d", hits.Load())
	}
}

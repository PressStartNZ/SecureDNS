package updatecheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"securedns/internal/version"
)

const (
	// DefaultRepo is the default GitHub repository checked for releases.
	DefaultRepo = "PressStartNZ/SecureDNS"
	// DefaultAPIBaseURL is the default GitHub REST API base URL.
	DefaultAPIBaseURL = "https://api.github.com"
	// DefaultCacheTTL is the default interval between automatic release checks.
	DefaultCacheTTL = 6 * time.Hour
	// DefaultMinForceInterval is the cooldown protecting GitHub API rate limits on manual checks.
	DefaultMinForceInterval = 1 * time.Minute

	initialCheckDelay = 15 * time.Second
	maxResponseBytes  = 256 * 1024
)

var repoPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)

// Options configures a Checker instance.
type Options struct {
	Enabled          bool
	Repo             string
	APIBaseURL       string
	CurrentVersion   func() string
	HTTPClient       *http.Client
	CacheTTL         time.Duration
	MinForceInterval time.Duration
}

// Status is the JSON representation returned to admins about available updates.
type Status struct {
	Enabled         bool   `json:"enabled"`
	CurrentVersion  string `json:"currentVersion"`
	LatestVersion   string `json:"latestVersion,omitempty"`
	UpdateAvailable bool   `json:"updateAvailable"`
	ReleaseURL      string `json:"releaseUrl,omitempty"`
	ReleaseName     string `json:"releaseName,omitempty"`
	PublishedAt     string `json:"publishedAt,omitempty"`
	CheckedAt       string `json:"checkedAt,omitempty"`
	Error           string `json:"error,omitempty"`
}

// Checker polls GitHub Releases in the background and caches the latest status.
type Checker struct {
	enabled          bool
	repo             string
	apiBaseURL       string
	currentVersion   func() string
	httpClient       *http.Client
	cacheTTL         time.Duration
	minForceInterval time.Duration

	checkMu     sync.Mutex
	mu          sync.RWMutex
	status      Status
	lastChecked time.Time
}

// New constructs a new update Checker with safe defaults.
func New(opts Options) *Checker {
	repo := strings.TrimSpace(opts.Repo)
	if !repoPattern.MatchString(repo) {
		repo = DefaultRepo
	}
	baseURL := strings.TrimRight(strings.TrimSpace(opts.APIBaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultAPIBaseURL
	}
	curFn := opts.CurrentVersion
	if curFn == nil {
		curFn = func() string { return version.Version }
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	ttl := opts.CacheTTL
	if ttl <= 0 {
		ttl = DefaultCacheTTL
	}
	minForce := opts.MinForceInterval
	if minForce <= 0 {
		minForce = DefaultMinForceInterval
	}

	c := &Checker{
		enabled:          opts.Enabled,
		repo:             repo,
		apiBaseURL:       baseURL,
		currentVersion:   curFn,
		httpClient:       client,
		cacheTTL:         ttl,
		minForceInterval: minForce,
	}
	c.status = Status{
		Enabled:        c.enabled,
		CurrentVersion: strings.TrimSpace(c.currentVersion()),
	}
	return c
}

// Status returns the current cached update status.
func (c *Checker) Status() Status {
	c.mu.RLock()
	st := c.status
	c.mu.RUnlock()
	st.Enabled = c.enabled
	st.CurrentVersion = strings.TrimSpace(c.currentVersion())
	return st
}

// Start runs an initial delayed check and then checks periodically until ctx is cancelled.
func (c *Checker) Start(ctx context.Context) {
	if !c.enabled {
		return
	}
	timer := time.NewTimer(initialCheckDelay)
	select {
	case <-ctx.Done():
		timer.Stop()
		return
	case <-timer.C:
	}

	c.CheckNow(ctx, false)

	ticker := time.NewTicker(c.cacheTTL)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.CheckNow(ctx, false)
		}
	}
}

type githubRelease struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	HTMLURL     string `json:"html_url"`
	PublishedAt string `json:"published_at"`
	Draft       bool   `json:"draft"`
	Prerelease  bool   `json:"prerelease"`
}

// CheckNow fetches the latest GitHub release if enabled and allowed by cache/cooldown.
func (c *Checker) CheckNow(ctx context.Context, force bool) Status {
	if !c.enabled {
		return c.Status()
	}

	c.checkMu.Lock()
	defer c.checkMu.Unlock()

	cur := strings.TrimSpace(c.currentVersion())
	now := time.Now().UTC()

	c.mu.RLock()
	prev := c.status
	lastChecked := c.lastChecked
	c.mu.RUnlock()

	if !lastChecked.IsZero() {
		age := now.Sub(lastChecked)
		if !force && age < c.cacheTTL {
			prev.Enabled = c.enabled
			prev.CurrentVersion = cur
			return prev
		}
		if force && prev.Error == "" && age < c.minForceInterval {
			prev.Enabled = c.enabled
			prev.CurrentVersion = cur
			return prev
		}
	}

	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", c.apiBaseURL, c.repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return c.recordError(prev, cur, now, "Failed to build update check request.")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	uaVer := cur
	if uaVer == "" {
		uaVer = "dev"
	}
	req.Header.Set("User-Agent", "SecureDNS/"+uaVer)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return c.recordError(prev, cur, now, "Could not reach GitHub Releases.")
	}
	defer resp.Body.Close()

	// Treat 404 gracefully (e.g. private repo or no published release yet).
	if resp.StatusCode == http.StatusNotFound {
		next := Status{
			Enabled:         true,
			CurrentVersion:  cur,
			UpdateAvailable: false,
			CheckedAt:       now.Format(time.RFC3339),
		}
		c.setStatus(next, now)
		return next
	}

	if resp.StatusCode != http.StatusOK {
		return c.recordError(prev, cur, now, fmt.Sprintf("GitHub API returned HTTP %d.", resp.StatusCode))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return c.recordError(prev, cur, now, "Failed to read GitHub Releases response.")
	}

	var rel githubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return c.recordError(prev, cur, now, "Invalid JSON received from GitHub Releases.")
	}

	if rel.Draft || rel.Prerelease || strings.TrimSpace(rel.TagName) == "" {
		next := Status{
			Enabled:         true,
			CurrentVersion:  cur,
			UpdateAvailable: false,
			CheckedAt:       now.Format(time.RFC3339),
		}
		c.setStatus(next, now)
		return next
	}

	tag := strings.TrimSpace(rel.TagName)
	fallbackURL := fmt.Sprintf("https://github.com/%s/releases", c.repo)
	releaseURL := sanitizeReleaseURL(rel.HTMLURL, fallbackURL)

	cmp, ok := CompareSemver(cur, tag)
	next := Status{
		Enabled:         true,
		CurrentVersion:  cur,
		LatestVersion:   tag,
		UpdateAvailable: ok && cmp < 0,
		ReleaseURL:      releaseURL,
		ReleaseName:     strings.TrimSpace(rel.Name),
		PublishedAt:     strings.TrimSpace(rel.PublishedAt),
		CheckedAt:       now.Format(time.RFC3339),
	}
	c.setStatus(next, now)
	return next
}

func (c *Checker) recordError(prev Status, cur string, now time.Time, msg string) Status {
	next := prev
	next.Enabled = true
	next.CurrentVersion = cur
	next.CheckedAt = now.Format(time.RFC3339)
	next.Error = msg
	c.setStatus(next, now)
	return next
}

func (c *Checker) setStatus(next Status, checkedAt time.Time) {
	c.mu.Lock()
	c.status = next
	c.lastChecked = checkedAt
	c.mu.Unlock()
}

func sanitizeReleaseURL(raw, fallback string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fallback
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fallback
	}
	if !strings.EqualFold(u.Hostname(), "github.com") {
		return fallback
	}
	return u.String()
}

type semver struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(raw string) (semver, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return semver{}, false
	}
	if s[0] == 'v' || s[0] == 'V' {
		s = s[1:]
	}
	// Strip build metadata (+...).
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
		if pre == "" {
			return semver{}, false
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil || maj < 0 {
		return semver{}, false
	}
	min, err := strconv.Atoi(parts[1])
	if err != nil || min < 0 {
		return semver{}, false
	}
	pat, err := strconv.Atoi(parts[2])
	if err != nil || pat < 0 {
		return semver{}, false
	}
	return semver{major: maj, minor: min, patch: pat, pre: pre}, true
}

// CompareSemver compares two semantic version strings (optional leading "v").
// Returns (-1, true) if current < latest, (0, true) if equal, (1, true) if current > latest,
// or (0, false) if either version cannot be parsed.
func CompareSemver(current, latest string) (int, bool) {
	a, ok := parseSemver(current)
	if !ok {
		return 0, false
	}
	b, ok := parseSemver(latest)
	if !ok {
		return 0, false
	}
	if a.major != b.major {
		if a.major < b.major {
			return -1, true
		}
		return 1, true
	}
	if a.minor != b.minor {
		if a.minor < b.minor {
			return -1, true
		}
		return 1, true
	}
	if a.patch != b.patch {
		if a.patch < b.patch {
			return -1, true
		}
		return 1, true
	}
	if a.pre == b.pre {
		return 0, true
	}
	// Stable release is newer than a prerelease of the same version.
	if a.pre == "" {
		return 1, true
	}
	if b.pre == "" {
		return -1, true
	}
	return comparePrerelease(a.pre, b.pre), true
}

func comparePrerelease(a, b string) int {
	ap := strings.Split(a, ".")
	bp := strings.Split(b, ".")
	n := len(ap)
	if len(bp) < n {
		n = len(bp)
	}
	for i := 0; i < n; i++ {
		if ap[i] == bp[i] {
			continue
		}
		ai, aErr := strconv.Atoi(ap[i])
		bi, bErr := strconv.Atoi(bp[i])
		switch {
		case aErr == nil && bErr == nil:
			if ai < bi {
				return -1
			}
			return 1
		case aErr == nil && bErr != nil:
			return -1
		case aErr != nil && bErr == nil:
			return 1
		default:
			if ap[i] < bp[i] {
				return -1
			}
			return 1
		}
	}
	if len(ap) < len(bp) {
		return -1
	}
	if len(ap) > len(bp) {
		return 1
	}
	return 0
}

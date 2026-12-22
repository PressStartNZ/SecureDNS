package certmgr

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"securedns/internal/api"
	"securedns/internal/config"
)

// TLSConfig is a snapshot of TLS settings used by Manager during startup and live reload.
type TLSConfig struct {
	Mode                     string
	DNSBaseDomain            string
	DataDir                  string
	NPMLetsEncryptDir        string
	CertFile                 string
	KeyFile                  string
	ACMEEmail                string
	ACMEDNSProvider          string
	ACMEStaging              bool
	ACMEDisableCNAME         bool
	ACMEPropagationResolvers []string
	ACMEDNSCredentials       map[string]string
}

func tlsConfigFromApp(cfg *config.Config) TLSConfig {
	snap := cfg.RuntimeSnapshot()
	return tlsConfigFromRuntime(cfg.DataDir, snap)
}

func tlsConfigFromRuntime(dataDir string, snap config.RuntimeConfig) TLSConfig {
	creds := make(map[string]string, len(snap.ACMEDNSCredentials))
	for k, v := range snap.ACMEDNSCredentials {
		creds[k] = v
	}
	return TLSConfig{
		Mode:                     strings.ToLower(strings.TrimSpace(snap.TLSMode)),
		DNSBaseDomain:            snap.DNSBaseDomain,
		DataDir:                  dataDir,
		NPMLetsEncryptDir:        snap.TLSNPMLetsEncrypt,
		CertFile:                 snap.TLSCertFile,
		KeyFile:                  snap.TLSKeyFile,
		ACMEEmail:                snap.ACMEEmail,
		ACMEDNSProvider:          snap.ACMEDNSProvider,
		ACMEStaging:              snap.ACMEStaging,
		ACMEDisableCNAME:         snap.ACMEDisableCNAME,
		ACMEPropagationResolvers: append([]string(nil), snap.ACMEPropagationResolvers...),
		ACMEDNSCredentials:       creds,
	}
}

// Manager holds the active wildcard TLS certificate for DoT and handles hot-reload/renewal.
type Manager struct {
	dataDir string

	reconfigMu sync.Mutex
	tlsCfg     TLSConfig

	current     atomic.Pointer[tls.Certificate]
	fingerprint atomic.Value // string

	mu     sync.RWMutex
	status api.CertStatus

	cancel context.CancelFunc
	wg     sync.WaitGroup

	// reloadInterval allows tests to override the 5-minute NPM poll interval.
	reloadInterval time.Duration
	// acmeRenewInterval allows tests to override the 6-hour ACME check interval.
	acmeRenewInterval time.Duration
}

// New creates a Manager, loads or obtains the initial TLS certificate, and starts background maintenance.
// If initial npm or acme setup fails, it falls back gracefully to a self-signed certificate while recording
// the error in Status() so the Admin Portal remains reachable for fixing settings.
func New(ctx context.Context, cfg *config.Config) (*Manager, error) {
	tc := tlsConfigFromApp(cfg)
	m := &Manager{
		dataDir:           cfg.DataDir,
		tlsCfg:            tc,
		reloadInterval:    5 * time.Minute,
		acmeRenewInterval: 6 * time.Hour,
		status: api.CertStatus{
			Mode: tc.Mode,
		},
	}

	if err := m.applyMode(ctx, tc); err != nil {
		slog.Warn("initial TLS mode failed; falling back to self-signed certificate so Admin Portal remains reachable",
			"mode", tc.Mode, "err", err)
		fallback := tc
		fallback.Mode = "selfsigned"
		if ssErr := m.initSelfSignedFor(fallback); ssErr != nil {
			return nil, fmt.Errorf("TLS init failed (%w) and self-signed fallback failed: %w", err, ssErr)
		}
		m.mu.Lock()
		m.status.Mode = tc.Mode
		m.status.LastError = err.Error()
		m.mu.Unlock()
	}

	return m, nil
}

// Reconfigure applies updated TLS settings live. On failure it preserves the currently serving certificate
// and records the error in Status().
func (m *Manager) Reconfigure(ctx context.Context, runtimeCfg config.RuntimeConfig) error {
	tc := tlsConfigFromRuntime(m.dataDir, runtimeCfg)
	m.reconfigMu.Lock()
	defer m.reconfigMu.Unlock()

	if err := m.applyMode(ctx, tc); err != nil {
		m.setLastError(err)
		return err
	}
	m.tlsCfg = tc
	return nil
}

// Reload forces a refresh/renewal attempt using the current TLS configuration.
func (m *Manager) Reload(ctx context.Context) error {
	m.reconfigMu.Lock()
	defer m.reconfigMu.Unlock()

	tc := m.tlsCfg
	if tc.Mode == "npm" {
		if err := m.reloadNPMFor(tc); err != nil {
			m.setLastError(err)
			return err
		}
		m.clearLastError()
		return nil
	}
	if err := m.applyMode(ctx, tc); err != nil {
		m.setLastError(err)
		return err
	}
	return nil
}

func (m *Manager) applyMode(ctx context.Context, tc TLSConfig) error {
	// Test candidate mode before stopping the existing maintenance loop only for pure checks;
	// stop the old loop cleanly once we commit to switching.
	prevCancel := m.cancel
	runCtx, cancel := context.WithCancel(context.Background())

	var err error
	switch strings.ToLower(tc.Mode) {
	case "npm":
		err = m.initNPMFor(runCtx, tc)
	case "acme":
		err = m.initACMEFor(ctx, runCtx, tc)
	case "selfsigned":
		err = m.initSelfSignedFor(tc)
	default:
		err = fmt.Errorf("unsupported TLS_MODE %q", tc.Mode)
	}
	if err != nil {
		cancel()
		return err
	}

	// Stop previous background goroutine (if any) after new cert is active.
	if prevCancel != nil {
		prevCancel()
	}
	m.cancel = cancel
	m.tlsCfg = tc
	m.clearLastError()
	return nil
}

func (m *Manager) clearLastError() {
	m.mu.Lock()
	m.status.LastError = ""
	m.mu.Unlock()
}

func (m *Manager) getTLSConfig() TLSConfig {
	m.reconfigMu.Lock()
	tc := m.tlsCfg
	m.reconfigMu.Unlock()
	return tc
}

// GetCertificate implements tls.Config.GetCertificate with a lock-free atomic read.
func (m *Manager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert := m.current.Load()
	if cert == nil {
		return nil, fmt.Errorf("no TLS certificate loaded")
	}
	return cert, nil
}

// CurrentCertificate returns the active TLS certificate and reports whether it is trusted (not self-signed).
func (m *Manager) CurrentCertificate() (*tls.Certificate, bool) {
	cert := m.current.Load()
	if cert == nil {
		return nil, false
	}
	m.mu.RLock()
	trusted := !m.status.SelfSigned
	m.mu.RUnlock()
	return cert, trusted
}

// Status returns a thread-safe snapshot of the active certificate status.
func (m *Manager) Status() api.CertStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := m.status
	if m.status.SANs != nil {
		cp.SANs = append([]string(nil), m.status.SANs...)
	}
	if !cp.ExpiresAt.IsZero() {
		cp.DaysLeft = computeDaysLeft(cp.ExpiresAt)
	}
	return cp
}

// Close stops background certificate reload/renewal goroutines.
func (m *Manager) Close() {
	if m.cancel != nil {
		m.cancel()
	}
	m.wg.Wait()
}

func (m *Manager) setCertificateFor(mode string, cert *tls.Certificate, fp, sourcePath string, selfSigned bool) {
	m.current.Store(cert)
	if fp != "" {
		m.fingerprint.Store(fp)
	}
	st := buildCertStatus(mode, cert, sourcePath, selfSigned)
	m.mu.Lock()
	m.status = st
	m.mu.Unlock()
}

func (m *Manager) setLastError(err error) {
	if err == nil {
		return
	}
	m.mu.Lock()
	m.status.LastError = err.Error()
	m.mu.Unlock()
}

func (m *Manager) currentFingerprint() string {
	v := m.fingerprint.Load()
	if v == nil {
		return ""
	}
	return v.(string)
}

func buildCertStatus(mode string, cert *tls.Certificate, sourcePath string, selfSigned bool) api.CertStatus {
	st := api.CertStatus{
		Mode:       mode,
		SourcePath: sourcePath,
		SelfSigned: selfSigned,
	}
	if cert == nil {
		return st
	}
	leaf := parseLeaf(cert)
	if leaf == nil {
		return st
	}
	st.Subject = leaf.Subject.CommonName
	if st.Subject == "" && len(leaf.DNSNames) > 0 {
		st.Subject = leaf.DNSNames[0]
	}
	st.SANs = append([]string(nil), leaf.DNSNames...)
	st.Issuer = leaf.Issuer.CommonName
	if st.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
		st.Issuer = leaf.Issuer.Organization[0]
	}
	st.ExpiresAt = leaf.NotAfter
	st.DaysLeft = computeDaysLeft(leaf.NotAfter)
	return st
}

func computeDaysLeft(expiresAt time.Time) int {
	rem := time.Until(expiresAt)
	if rem <= 0 {
		return 0
	}
	return int(math.Floor(rem.Hours() / 24))
}

func parseLeaf(cert *tls.Certificate) *x509.Certificate {
	if cert.Leaf != nil {
		return cert.Leaf
	}
	if len(cert.Certificate) == 0 {
		return nil
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil
	}
	cert.Leaf = leaf
	return leaf
}

// matchesWildcardBase reports whether leaf covers wildcard subdomains of baseDomain (e.g. *.dns.example.com).
func matchesWildcardBase(leaf *x509.Certificate, baseDomain string) bool {
	if leaf == nil {
		return false
	}
	base := strings.Trim(strings.ToLower(baseDomain), ".")
	if base == "" {
		return false
	}
	probeHost := "check." + base
	if err := leaf.VerifyHostname(probeHost); err == nil {
		return true
	}
	wantWildcard := "*." + base
	for _, san := range leaf.DNSNames {
		if strings.EqualFold(strings.TrimSpace(san), wantWildcard) {
			return true
		}
	}
	return false
}

// loadCertPair reads cert and key files (resolving symlinks), parses the tls.Certificate,
// and returns a SHA-256 fingerprint over both raw contents for change detection.
func loadCertPair(certFile, keyFile string) (*tls.Certificate, string, string, error) {
	resolvedCert, err := filepath.EvalSymlinks(certFile)
	if err != nil {
		return nil, "", "", fmt.Errorf("resolving cert symlink %s: %w", certFile, err)
	}
	resolvedKey, err := filepath.EvalSymlinks(keyFile)
	if err != nil {
		return nil, "", "", fmt.Errorf("resolving key symlink %s: %w", keyFile, err)
	}

	certPEM, err := os.ReadFile(resolvedCert)
	if err != nil {
		return nil, "", "", fmt.Errorf("reading cert %s: %w", resolvedCert, err)
	}
	keyPEM, err := os.ReadFile(resolvedKey)
	if err != nil {
		return nil, "", "", fmt.Errorf("reading key %s: %w", resolvedKey, err)
	}

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, "", "", fmt.Errorf("parsing key pair %s: %w", resolvedCert, err)
	}
	if len(tlsCert.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(tlsCert.Certificate[0]); err == nil {
			tlsCert.Leaf = leaf
		}
	}

	h := sha256.New()
	h.Write(certPEM)
	h.Write([]byte{0})
	h.Write(keyPEM)
	fp := hex.EncodeToString(h.Sum(nil))
	return &tlsCert, fp, resolvedCert, nil
}

func logCertLoaded(st api.CertStatus) {
	slog.Info("TLS certificate loaded",
		"mode", st.Mode,
		"subject", st.Subject,
		"sans", st.SANs,
		"expires_at", st.ExpiresAt.Format(time.RFC3339),
		"days_left", st.DaysLeft,
		"source", st.SourcePath,
		"self_signed", st.SelfSigned,
	)
}

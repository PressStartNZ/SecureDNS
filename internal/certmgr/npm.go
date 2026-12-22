package certmgr

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (m *Manager) initNPMFor(runCtx context.Context, tc TLSConfig) error {
	if err := m.reloadNPMFor(tc); err != nil {
		return err
	}

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		interval := m.reloadInterval
		if interval <= 0 {
			interval = 5 * time.Minute
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				if err := m.reloadNPMFor(tc); err != nil {
					slog.Warn("TLS NPM certificate reload failed; keeping active cert", "err", err)
					m.setLastError(err)
				}
			}
		}
	}()
	return nil
}

func (m *Manager) reloadNPM() error {
	return m.reloadNPMFor(m.getTLSConfig())
}

func (m *Manager) reloadNPMFor(tc TLSConfig) error {
	var (
		certFile string
		keyFile  string
		err      error
	)

	if tc.CertFile != "" || tc.KeyFile != "" {
		if tc.CertFile == "" || tc.KeyFile == "" {
			return fmt.Errorf("both certificate file and key file must be set when using explicit certificate files")
		}
		certFile, keyFile = tc.CertFile, tc.KeyFile
	} else {
		certFile, keyFile, err = discoverNPMCert(tc.NPMLetsEncryptDir, tc.DNSBaseDomain)
		if err != nil {
			return err
		}
	}

	tlsCert, fp, resolvedPath, err := loadCertPair(certFile, keyFile)
	if err != nil {
		return err
	}
	if tlsCert.Leaf != nil {
		now := time.Now()
		if now.After(tlsCert.Leaf.NotAfter) {
			return fmt.Errorf("certificate %s expired at %s", resolvedPath, tlsCert.Leaf.NotAfter.Format(time.RFC3339))
		}
		if tc.CertFile == "" && !matchesWildcardBase(tlsCert.Leaf, tc.DNSBaseDomain) {
			return fmt.Errorf("certificate %s does not match *.%s", resolvedPath, tc.DNSBaseDomain)
		}
	}

	if fp == m.currentFingerprint() {
		return nil
	}

	m.setCertificateFor("npm", tlsCert, fp, certFile, false)
	logCertLoaded(m.Status())
	return nil
}

// discoverNPMCert scans <leDir>/live/npm-* for the best valid certificate matching *.<baseDomain>.
func discoverNPMCert(leDir, baseDomain string) (string, string, error) {
	liveDir := filepath.Join(leDir, "live")
	entries, err := os.ReadDir(liveDir)
	if err != nil {
		return "", "", fmt.Errorf("reading NPM letsencrypt live directory %s: %w", liveDir, err)
	}

	now := time.Now()
	var (
		bestCert   string
		bestKey    string
		bestExpiry time.Time
	)

	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "npm-") {
			continue
		}
		// Resolve entry path as well in case live/npm-X is a directory or symlink.
		dirPath := filepath.Join(liveDir, entry.Name())
		info, err := os.Stat(dirPath)
		if err != nil || !info.IsDir() {
			continue
		}
		certPath := filepath.Join(dirPath, "fullchain.pem")
		keyPath := filepath.Join(dirPath, "privkey.pem")
		tlsCert, _, _, err := loadCertPair(certPath, keyPath)
		if err != nil || tlsCert.Leaf == nil {
			continue
		}
		leaf := tlsCert.Leaf
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			continue
		}
		if !matchesWildcardBase(leaf, baseDomain) {
			continue
		}
		if bestCert == "" || leaf.NotAfter.After(bestExpiry) {
			bestCert = certPath
			bestKey = keyPath
			bestExpiry = leaf.NotAfter
		}
	}

	if bestCert == "" {
		return "", "", fmt.Errorf("no valid NPM certificate matching *.%s found under %s/npm-*", baseDomain, liveDir)
	}
	return bestCert, bestKey, nil
}

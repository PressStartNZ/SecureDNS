package certmgr

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"securedns/internal/config"
)

func writeTestCert(t *testing.T, certPath, keyPath string, dnsNames []string, notBefore, notAfter time.Time) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	cn := ""
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
}

func TestSelfSignedCertManager(t *testing.T) {
	cfg := &config.Config{
		TLSMode:       "selfsigned",
		DNSBaseDomain: "dns.example.com",
	}
	mgr, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New selfsigned failed: %v", err)
	}
	defer mgr.Close()

	cert, err := mgr.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}
	if cert.Leaf == nil {
		t.Fatal("expected parsed leaf cert")
	}
	if !matchesWildcardBase(cert.Leaf, "dns.example.com") {
		t.Fatalf("expected cert to match *.dns.example.com, SANs=%v", cert.Leaf.DNSNames)
	}
	st := mgr.Status()
	if !st.SelfSigned {
		t.Fatal("expected SelfSigned=true")
	}
	if st.Mode != "selfsigned" {
		t.Fatalf("unexpected mode %q", st.Mode)
	}
	if st.DaysLeft < 360 {
		t.Fatalf("expected ~365 days left, got %d", st.DaysLeft)
	}
}

func TestNPMAutoDiscoveryAndHotReload(t *testing.T) {
	leDir := t.TempDir()
	now := time.Now()

	// npm-1: wrong domain
	writeTestCert(t,
		filepath.Join(leDir, "live", "npm-1", "fullchain.pem"),
		filepath.Join(leDir, "live", "npm-1", "privkey.pem"),
		[]string{"*.other.org"},
		now.Add(-time.Hour),
		now.Add(90*24*time.Hour),
	)

	// npm-2: expired wildcard cert
	writeTestCert(t,
		filepath.Join(leDir, "live", "npm-2", "fullchain.pem"),
		filepath.Join(leDir, "live", "npm-2", "privkey.pem"),
		[]string{"*.dns.example.com"},
		now.Add(-100*24*time.Hour),
		now.Add(-24*time.Hour),
	)

	// npm-3: valid shorter-lived cert (30d)
	writeTestCert(t,
		filepath.Join(leDir, "live", "npm-3", "fullchain.pem"),
		filepath.Join(leDir, "live", "npm-3", "privkey.pem"),
		[]string{"*.dns.example.com", "dns.example.com"},
		now.Add(-time.Hour),
		now.Add(30*24*time.Hour),
	)

	// npm-4: valid longer-lived cert (80d) referenced via symlink if supported (like certbot archive/live),
	// otherwise written directly so auto-discovery & hot-reload are still verified on Windows.
	archiveDir := filepath.Join(leDir, "archive", "npm-4")
	live4Dir := filepath.Join(leDir, "live", "npm-4")
	archiveCert := filepath.Join(archiveDir, "fullchain1.pem")
	archiveKey := filepath.Join(archiveDir, "privkey1.pem")
	live4Cert := filepath.Join(live4Dir, "fullchain.pem")
	live4Key := filepath.Join(live4Dir, "privkey.pem")
	writeTestCert(t, archiveCert, archiveKey, []string{"*.dns.example.com", "dns.example.com"}, now.Add(-time.Hour), now.Add(80*24*time.Hour))
	if err := os.MkdirAll(live4Dir, 0o755); err != nil {
		t.Fatalf("mkdir live4: %v", err)
	}
	useSymlinks := os.Symlink(archiveCert, live4Cert) == nil && os.Symlink(archiveKey, live4Key) == nil
	if !useSymlinks {
		_ = os.Remove(live4Cert)
		_ = os.Remove(live4Key)
		writeTestCert(t, live4Cert, live4Key, []string{"*.dns.example.com", "dns.example.com"}, now.Add(-time.Hour), now.Add(80*24*time.Hour))
	}

	cfg := &config.Config{
		TLSMode:           "npm",
		DNSBaseDomain:     "dns.example.com",
		TLSNPMLetsEncrypt: leDir,
	}
	mgr, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New npm failed: %v", err)
	}
	defer mgr.Close()

	st := mgr.Status()
	if st.SelfSigned {
		t.Fatal("expected SelfSigned=false")
	}
	if st.DaysLeft < 75 {
		t.Fatalf("expected npm-4 (~80 days) to be picked, got %d days (source=%s)", st.DaysLeft, st.SourcePath)
	}

	// Simulate renewal replacing npm-4 with a 90-day cert and trigger hot reload.
	oldFP := mgr.currentFingerprint()
	if useSymlinks {
		writeTestCert(t,
			filepath.Join(archiveDir, "fullchain2.pem"),
			filepath.Join(archiveDir, "privkey2.pem"),
			[]string{"*.dns.example.com", "dns.example.com"},
			now.Add(-time.Hour),
			now.Add(90*24*time.Hour),
		)
		_ = os.Remove(live4Cert)
		_ = os.Remove(live4Key)
		if err := os.Symlink(filepath.Join(archiveDir, "fullchain2.pem"), live4Cert); err != nil {
			t.Fatalf("symlink cert2: %v", err)
		}
		if err := os.Symlink(filepath.Join(archiveDir, "privkey2.pem"), live4Key); err != nil {
			t.Fatalf("symlink key2: %v", err)
		}
	} else {
		writeTestCert(t, live4Cert, live4Key, []string{"*.dns.example.com", "dns.example.com"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	}

	if err := mgr.reloadNPM(); err != nil {
		t.Fatalf("reloadNPM failed: %v", err)
	}
	if mgr.currentFingerprint() == oldFP {
		t.Fatal("expected fingerprint to change after hot-reload")
	}
	if got := mgr.Status().DaysLeft; got < 85 {
		t.Fatalf("expected renewed cert ~90 days left, got %d", got)
	}
}

func TestNPMExplicitFiles(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	now := time.Now()
	writeTestCert(t, certFile, keyFile, []string{"*.dns.example.com"}, now.Add(-time.Hour), now.Add(60*24*time.Hour))

	cfg := &config.Config{
		TLSMode:       "npm",
		DNSBaseDomain: "dns.example.com",
		TLSCertFile:   certFile,
		TLSKeyFile:    keyFile,
	}
	mgr, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New explicit npm failed: %v", err)
	}
	defer mgr.Close()

	if st := mgr.Status(); st.DaysLeft < 55 {
		t.Fatalf("expected ~60 days left, got %d", st.DaysLeft)
	}
}

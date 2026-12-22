package certmgr

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/desec"
	"github.com/go-acme/lego/v4/providers/dns/digitalocean"
	"github.com/go-acme/lego/v4/providers/dns/duckdns"
	"github.com/go-acme/lego/v4/providers/dns/godaddy"
	"github.com/go-acme/lego/v4/providers/dns/hetzner"
	"github.com/go-acme/lego/v4/providers/dns/namecheap"
	"github.com/go-acme/lego/v4/providers/dns/porkbun"
	"github.com/go-acme/lego/v4/providers/dns/rfc2136"
	"github.com/go-acme/lego/v4/registration"
)

const acmeRenewBefore = 30 * 24 * time.Hour

type acmeAccount struct {
	Email        string                 `json:"email"`
	Registration *registration.Resource `json:"registration"`
	key          crypto.PrivateKey
}

func (a *acmeAccount) GetEmail() string                        { return a.Email }
func (a *acmeAccount) GetRegistration() *registration.Resource { return a.Registration }
func (a *acmeAccount) GetPrivateKey() crypto.PrivateKey        { return a.key }

func (m *Manager) initACMEFor(ctx, runCtx context.Context, tc TLSConfig) error {
	if strings.TrimSpace(tc.ACMEEmail) == "" {
		return fmt.Errorf("ACME email is required when TLS mode is acme")
	}
	if strings.TrimSpace(tc.ACMEDNSProvider) == "" {
		return fmt.Errorf("ACME DNS provider is required when TLS mode is acme")
	}

	certDir := filepath.Join(tc.DataDir, "certs")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		return fmt.Errorf("creating ACME cert dir %s: %w", certDir, err)
	}

	certPath := filepath.Join(certDir, "fullchain.pem")
	keyPath := filepath.Join(certDir, "privkey.pem")

	needObtain := true
	if tlsCert, fp, _, err := loadCertPair(certPath, keyPath); err == nil && tlsCert.Leaf != nil {
		if matchesWildcardBase(tlsCert.Leaf, tc.DNSBaseDomain) && time.Now().Before(tlsCert.Leaf.NotAfter) {
			m.setCertificateFor("acme", tlsCert, fp, certPath, false)
			logCertLoaded(m.Status())
			if time.Until(tlsCert.Leaf.NotAfter) >= acmeRenewBefore {
				needObtain = false
			} else {
				slog.Info("ACME certificate expires in less than 30 days; renewing now",
					"days_left", computeDaysLeft(tlsCert.Leaf.NotAfter))
			}
		}
	}

	if needObtain {
		if err := m.obtainACMECertFor(ctx, certDir, tc); err != nil {
			// If we already loaded a still-valid cert (e.g. <30d remaining), keep serving it and retry in background.
			if m.current.Load() == nil || m.Status().SelfSigned {
				return err
			}
			slog.Warn("ACME renewal failed; continuing with existing valid certificate", "err", err)
			m.setLastError(err)
		}
	}

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		interval := m.acmeRenewInterval
		if interval <= 0 {
			interval = 6 * time.Hour
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				st := m.Status()
				if !st.ExpiresAt.IsZero() && time.Until(st.ExpiresAt) >= acmeRenewBefore {
					continue
				}
				slog.Info("ACME certificate due for renewal", "days_left", st.DaysLeft)
				if err := m.obtainACMECertFor(runCtx, certDir, tc); err != nil {
					slog.Warn("ACME background renewal failed", "err", err)
					m.setLastError(err)
				}
			}
		}
	}()

	return nil
}

func (m *Manager) obtainACMECertFor(_ context.Context, certDir string, tc TLSConfig) error {
	account, err := loadOrCreateACMEAccount(certDir, tc.ACMEEmail)
	if err != nil {
		return err
	}

	// lego reads LEGO_DISABLE_CNAME_SUPPORT at challenge time; set it from our config snapshot.
	if tc.ACMEDisableCNAME {
		_ = os.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	} else {
		_ = os.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "false")
	}

	legoCfg := lego.NewConfig(account)
	if tc.ACMEStaging {
		legoCfg.CADirURL = lego.LEDirectoryStaging
	} else {
		legoCfg.CADirURL = lego.LEDirectoryProduction
	}
	legoCfg.Certificate.KeyType = certcrypto.EC256

	client, err := lego.NewClient(legoCfg)
	if err != nil {
		return fmt.Errorf("creating ACME client: %w", err)
	}

	provider, err := newDNSChallengeProvider(tc.ACMEDNSProvider, tc.ACMEDNSCredentials)
	if err != nil {
		return fmt.Errorf("initializing ACME DNS provider %q: %w", tc.ACMEDNSProvider, err)
	}
	var dnsOpts []dns01.ChallengeOption
	if len(tc.ACMEPropagationResolvers) > 0 {
		dnsOpts = append(dnsOpts, dns01.AddRecursiveNameservers(tc.ACMEPropagationResolvers))
	}
	if err := client.Challenge.SetDNS01Provider(provider, dnsOpts...); err != nil {
		return fmt.Errorf("configuring DNS-01 challenge provider: %w", err)
	}

	if account.Registration == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return fmt.Errorf("registering ACME account: %w", err)
		}
		account.Registration = reg
		if err := saveACMEAccount(certDir, account); err != nil {
			return err
		}
	}

	base := strings.Trim(strings.ToLower(tc.DNSBaseDomain), ".")
	req := certificate.ObtainRequest{
		Domains: []string{"*." + base, base},
		Bundle:  true,
	}
	res, err := client.Certificate.Obtain(req)
	if err != nil {
		return fmt.Errorf("obtaining ACME wildcard cert for *.%s: %w", base, err)
	}

	certPath := filepath.Join(certDir, "fullchain.pem")
	keyPath := filepath.Join(certDir, "privkey.pem")
	if err := atomicWriteFile(certPath, res.Certificate, 0o644); err != nil {
		return fmt.Errorf("saving ACME certificate: %w", err)
	}
	if err := atomicWriteFile(keyPath, res.PrivateKey, 0o600); err != nil {
		return fmt.Errorf("saving ACME private key: %w", err)
	}

	tlsCert, fp, _, err := loadCertPair(certPath, keyPath)
	if err != nil {
		return err
	}
	m.setCertificateFor("acme", tlsCert, fp, certPath, false)
	logCertLoaded(m.Status())
	return nil
}

func loadOrCreateACMEAccount(certDir, email string) (*acmeAccount, error) {
	keyPath := filepath.Join(certDir, "account.key")
	metaPath := filepath.Join(certDir, "account.json")

	acc := &acmeAccount{Email: email}

	if keyBytes, err := os.ReadFile(keyPath); err == nil {
		block, _ := pem.Decode(keyBytes)
		if block == nil {
			return nil, fmt.Errorf("invalid PEM in %s", keyPath)
		}
		priv, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing ACME account key %s: %w", keyPath, err)
		}
		acc.key = priv
	} else if os.IsNotExist(err) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generating ACME account key: %w", err)
		}
		der, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			return nil, fmt.Errorf("marshaling ACME account key: %w", err)
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		if err := atomicWriteFile(keyPath, pemBytes, 0o600); err != nil {
			return nil, fmt.Errorf("writing ACME account key: %w", err)
		}
		acc.key = priv
	} else {
		return nil, fmt.Errorf("reading ACME account key: %w", err)
	}

	if metaBytes, err := os.ReadFile(metaPath); err == nil {
		var saved acmeAccount
		if err := json.Unmarshal(metaBytes, &saved); err == nil && saved.Registration != nil && saved.Email == email {
			acc.Registration = saved.Registration
		}
	}

	return acc, nil
}

func saveACMEAccount(certDir string, acc *acmeAccount) error {
	metaPath := filepath.Join(certDir, "account.json")
	b, err := json.MarshalIndent(acc, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling ACME account metadata: %w", err)
	}
	return atomicWriteFile(metaPath, b, 0o600)
}

func newDNSChallengeProvider(name string, creds map[string]string) (challenge.Provider, error) {
	get := func(k string) string {
		if creds == nil {
			return ""
		}
		return strings.TrimSpace(creds[k])
	}
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "cloudflare":
		if tok := get("CF_DNS_API_TOKEN"); tok != "" || get("CF_ZONE_API_TOKEN") != "" {
			c := cloudflare.NewDefaultConfig()
			if tok != "" {
				c.AuthToken = tok
			}
			if zt := get("CF_ZONE_API_TOKEN"); zt != "" {
				c.ZoneToken = zt
			}
			return cloudflare.NewDNSProviderConfig(c)
		}
		return cloudflare.NewDNSProvider()
	case "duckdns":
		if tok := get("DUCKDNS_TOKEN"); tok != "" {
			c := duckdns.NewDefaultConfig()
			c.Token = tok
			return duckdns.NewDNSProviderConfig(c)
		}
		return duckdns.NewDNSProvider()
	case "porkbun":
		if k, s := get("PORKBUN_API_KEY"), get("PORKBUN_SECRET_API_KEY"); k != "" || s != "" {
			c := porkbun.NewDefaultConfig()
			c.APIKey = k
			c.SecretAPIKey = s
			return porkbun.NewDNSProviderConfig(c)
		}
		return porkbun.NewDNSProvider()
	case "desec":
		if tok := get("DESEC_TOKEN"); tok != "" {
			c := desec.NewDefaultConfig()
			c.Token = tok
			return desec.NewDNSProviderConfig(c)
		}
		return desec.NewDNSProvider()
	case "namecheap":
		if u, k := get("NAMECHEAP_API_USER"), get("NAMECHEAP_API_KEY"); u != "" || k != "" {
			c := namecheap.NewDefaultConfig()
			c.APIUser = u
			c.APIKey = k
			if ip := get("NAMECHEAP_CLIENT_IP"); ip != "" {
				c.ClientIP = ip
			}
			return namecheap.NewDNSProviderConfig(c)
		}
		return namecheap.NewDNSProvider()
	case "hetzner":
		tok := get("HETZNER_API_TOKEN")
		if tok == "" {
			tok = get("HETZNER_API_KEY")
		}
		if tok != "" {
			c := hetzner.NewDefaultConfig()
			c.APIToken = tok
			return hetzner.NewDNSProviderConfig(c)
		}
		return hetzner.NewDNSProvider()
	case "digitalocean":
		if tok := get("DO_AUTH_TOKEN"); tok != "" {
			c := digitalocean.NewDefaultConfig()
			c.AuthToken = tok
			return digitalocean.NewDNSProviderConfig(c)
		}
		return digitalocean.NewDNSProvider()
	case "godaddy":
		if k, s := get("GODADDY_API_KEY"), get("GODADDY_API_SECRET"); k != "" || s != "" {
			c := godaddy.NewDefaultConfig()
			c.APIKey = k
			c.APISecret = s
			return godaddy.NewDNSProviderConfig(c)
		}
		return godaddy.NewDNSProvider()
	case "rfc2136":
		if ns, k, s := get("RFC2136_NAMESERVER"), get("RFC2136_TSIG_KEY"), get("RFC2136_TSIG_SECRET"); ns != "" || k != "" || s != "" {
			c := rfc2136.NewDefaultConfig()
			if ns != "" {
				c.Nameserver = ns
			}
			if k != "" {
				c.TSIGKey = k
			}
			if s != "" {
				c.TSIGSecret = s
			}
			if alg := get("RFC2136_TSIG_ALGORITHM"); alg != "" {
				c.TSIGAlgorithm = alg
			}
			return rfc2136.NewDNSProviderConfig(c)
		}
		return rfc2136.NewDNSProvider()
	default:
		return nil, fmt.Errorf("unsupported ACME DNS provider %q (supported: cloudflare, duckdns, porkbun, desec, namecheap, hetzner, digitalocean, godaddy, rfc2136)", name)
	}
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

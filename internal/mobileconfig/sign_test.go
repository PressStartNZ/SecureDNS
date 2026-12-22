package mobileconfig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
)

func buildTestChain(t *testing.T, keyType string) (cert *tls.Certificate, rootPool *x509.CertPool, fullChainPEM, privKeyPEM string) {
	t.Helper()
	genKey := func() crypto.Signer {
		t.Helper()
		switch keyType {
		case "rsa":
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatalf("rsa.GenerateKey: %v", err)
			}
			return k
		case "ecdsa":
			k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("ecdsa.GenerateKey: %v", err)
			}
			return k
		default:
			t.Fatalf("unsupported keyType %q", keyType)
			return nil
		}
	}

	now := time.Now().UTC().Add(-time.Hour)
	rootKey := genKey()
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now,
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatalf("create root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse root cert: %v", err)
	}

	intKey := genKey()
	intTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             now,
		NotAfter:              now.Add(36 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	intDER, err := x509.CreateCertificate(rand.Reader, intTmpl, rootCert, intKey.Public(), rootKey)
	if err != nil {
		t.Fatalf("create intermediate cert: %v", err)
	}
	intCert, err := x509.ParseCertificate(intDER)
	if err != nil {
		t.Fatalf("parse intermediate cert: %v", err)
	}

	leafKey := genKey()
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "*.dns.example.com"},
		DNSNames:     []string{"*.dns.example.com", "dns.example.com"},
		NotBefore:    now,
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, intCert, leafKey.Public(), intKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	var chainBuf bytes.Buffer
	_ = pem.Encode(&chainBuf, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	_ = pem.Encode(&chainBuf, &pem.Block{Type: "CERTIFICATE", Bytes: intDER})

	var keyBuf bytes.Buffer
	_ = pem.Encode(&keyBuf, &pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	rootPool = x509.NewCertPool()
	rootPool.AddCert(rootCert)

	cert = &tls.Certificate{
		Certificate: [][]byte{leafDER, intDER},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}
	return cert, rootPool, chainBuf.String(), keyBuf.String()
}

func TestSignMobileConfigChains(t *testing.T) {
	xmlData, _, err := Generate(Options{
		DeviceName:    "iPhone 16",
		Token:         "abcdefghijklmnop2345",
		DNSBaseDomain: "dns.example.com",
		PortalURL:     "https://securedns.example.com",
		Protocol:      "dot",
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	for _, keyType := range []string{"rsa", "ecdsa"} {
		t.Run(keyType, func(t *testing.T) {
			cert, rootPool, chainPEM, keyPEM := buildTestChain(t, keyType)

			signed, err := Sign(xmlData, cert)
			if err != nil {
				t.Fatalf("Sign(%s): %v", keyType, err)
			}

			p7, err := pkcs7.Parse(signed)
			if err != nil {
				t.Fatalf("pkcs7.Parse(%s): %v", keyType, err)
			}
			if err := p7.VerifyWithChain(rootPool); err != nil {
				t.Fatalf("VerifyWithChain(%s): %v", keyType, err)
			}
			if !bytes.Equal(p7.Content, xmlData) {
				t.Fatalf("embedded content mismatch for %s", keyType)
			}
			if len(p7.Certificates) < 2 {
				t.Fatalf("expected leaf + intermediate certs embedded, got %d", len(p7.Certificates))
			}

			// Tampering with embedded content must fail verification.
			p7.Content = append([]byte(nil), p7.Content...)
			p7.Content[0] ^= 0xFF
			if err := p7.VerifyWithChain(rootPool); err == nil {
				t.Fatalf("expected tampered PKCS#7 payload to fail verification (%s)", keyType)
			}

			// Verify InspectCertPEM and ParseSigningKeyPair.
			subj, issuer, exp, n, err := InspectCertPEM(chainPEM)
			if err != nil {
				t.Fatalf("InspectCertPEM(%s): %v", keyType, err)
			}
			if subj != "*.dns.example.com" || issuer != "Test Intermediate CA" || n != 2 || exp.IsZero() {
				t.Fatalf("unexpected InspectCertPEM metadata: subj=%q issuer=%q n=%d exp=%v", subj, issuer, n, exp)
			}
			parsedCert, leaf, err := ParseSigningKeyPair(chainPEM, keyPEM)
			if err != nil || parsedCert == nil || leaf.Subject.CommonName != "*.dns.example.com" {
				t.Fatalf("ParseSigningKeyPair(%s) failed: err=%v", keyType, err)
			}
		})
	}
}

func TestParseSigningKeyPairRejectsInvalidAndMismatched(t *testing.T) {
	_, _, chainA, keyA := buildTestChain(t, "ecdsa")
	_, _, _, keyB := buildTestChain(t, "ecdsa")

	if _, _, err := ParseSigningKeyPair("", keyA); err == nil {
		t.Fatal("expected error for empty cert PEM")
	}
	if _, _, err := ParseSigningKeyPair("not-pem", keyA); err == nil {
		t.Fatal("expected error for invalid cert PEM")
	}
	if _, _, err := ParseSigningKeyPair(chainA, keyB); err == nil {
		t.Fatal("expected error for mismatched cert/key pair")
	}
	if _, _, _, _, err := InspectCertPEM("not-a-cert"); err == nil {
		t.Fatal("expected error for invalid InspectCertPEM")
	}
}

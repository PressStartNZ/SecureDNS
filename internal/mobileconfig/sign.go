package mobileconfig

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/smallstep/pkcs7"
)

// Sign wraps a .mobileconfig XML payload in a DER-encoded, non-detached PKCS#7/CMS SignedData
// envelope using SHA-256 and bundling any intermediate certificates present in cert.Certificate.
func Sign(content []byte, cert *tls.Certificate) ([]byte, error) {
	if len(content) == 0 {
		return nil, errors.New("profile content is empty")
	}
	if cert == nil || len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return nil, errors.New("signing certificate and private key are required")
	}

	certs := make([]*x509.Certificate, 0, len(cert.Certificate))
	for i, der := range cert.Certificate {
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("parsing certificate #%d: %w", i, err)
		}
		certs = append(certs, parsed)
	}
	leaf := certs[0]
	parents := certs[1:]

	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		return nil, fmt.Errorf("initializing PKCS#7 signed data: %w", err)
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)

	if len(parents) > 0 {
		if err := sd.AddSignerChain(leaf, cert.PrivateKey, parents, pkcs7.SignerInfoConfig{}); err != nil {
			return nil, fmt.Errorf("adding signer chain: %w", err)
		}
	} else {
		if err := sd.AddSigner(leaf, cert.PrivateKey, pkcs7.SignerInfoConfig{}); err != nil {
			return nil, fmt.Errorf("adding signer: %w", err)
		}
	}

	signed, err := sd.Finish()
	if err != nil {
		return nil, fmt.Errorf("finalizing PKCS#7 signature: %w", err)
	}
	return signed, nil
}

// ParseSigningKeyPair validates and parses a PEM certificate chain and matching private key.
func ParseSigningKeyPair(certPEM, keyPEM string) (*tls.Certificate, *x509.Certificate, error) {
	certPEM = strings.TrimSpace(certPEM)
	keyPEM = strings.TrimSpace(keyPEM)
	if certPEM == "" || keyPEM == "" {
		return nil, nil, errors.New("both signing certificate PEM and private key PEM are required")
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, nil, fmt.Errorf("invalid signing certificate/key pair: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return nil, nil, errors.New("signing certificate PEM contains no certificates")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("parsing signing leaf certificate: %w", err)
	}
	cert.Leaf = leaf
	return &cert, leaf, nil
}

// InspectCertPEM parses one or more PEM-encoded X.509 certificates and returns leaf metadata.
func InspectCertPEM(certPEM string) (subject, issuer string, expiresAt time.Time, chainLen int, err error) {
	rest := []byte(strings.TrimSpace(certPEM))
	if len(rest) == 0 {
		return "", "", time.Time{}, 0, errors.New("certificate PEM is empty")
	}

	var leaf *x509.Certificate
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", "", time.Time{}, 0, fmt.Errorf("parsing certificate #%d: %w", chainLen, err)
		}
		if leaf == nil {
			leaf = parsed
		}
		chainLen++
	}
	if leaf == nil {
		return "", "", time.Time{}, 0, errors.New("no CERTIFICATE PEM blocks found")
	}

	subject = leaf.Subject.CommonName
	if subject == "" {
		subject = leaf.Subject.String()
	}
	issuer = leaf.Issuer.CommonName
	if issuer == "" {
		issuer = leaf.Issuer.String()
	}
	return subject, issuer, leaf.NotAfter.UTC(), chainLen, nil
}

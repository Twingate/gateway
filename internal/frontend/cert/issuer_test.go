// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package cert

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func generateCA(t *testing.T) tls.Certificate {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "acme.int CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)

	return tls.Certificate{Certificate: [][]byte{derBytes}, PrivateKey: privateKey}
}

func generateKey(t *testing.T) crypto.Signer {
	t.Helper()

	key, err := keyConfig{typ: keyTypeECDSA, bits: 256}.generate()
	require.NoError(t, err)

	return key
}

func caPool(t *testing.T, ca tls.Certificate) *x509.CertPool {
	t.Helper()

	caCert, err := x509.ParseCertificate(ca.Certificate[0])
	require.NoError(t, err)

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	return pool
}

// failingSigner presents a valid public key but refuses to sign.
type failingSigner struct {
	pub crypto.PublicKey
}

func (s failingSigner) Public() crypto.PublicKey { return s.pub }

func (s failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("sign failed")
}

func signTestCSR(t *testing.T, ca tls.Certificate, csrPEM string) string {
	t.Helper()

	block, _ := pem.Decode([]byte(csrPEM))
	require.NotNil(t, block, "request payload should carry a PEM CSR")

	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)

	caCert, err := x509.ParseCertificate(ca.Certificate[0])
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      csr.Subject,
		DNSNames:     csr.DNSNames,
		IPAddresses:  csr.IPAddresses,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, caCert, csr.PublicKey, ca.PrivateKey)
	require.NoError(t, err)

	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func csrPEM(csr []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))
}

func caPEM(ca tls.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate[0]}))
}

func TestVerifyIssuedCertificate(t *testing.T) {
	key, otherKey := generateKey(t), generateKey(t)
	req := &certificateRequest{
		key:         key,
		dnsNames:    []string{"foo.acme.int", "bar.acme.int"},
		ipAddresses: []net.IP{net.ParseIP("10.0.0.5")},
		ttl:         defaultTTL,
	}

	tests := []struct {
		name    string
		leaf    *x509.Certificate
		wantErr bool
	}{
		{
			name: "certificate covers requested",
			leaf: &x509.Certificate{
				PublicKey:   key.Public(),
				DNSNames:    []string{"foo.acme.int", "bar.acme.int"},
				IPAddresses: []net.IP{net.ParseIP("10.0.0.5")},
				NotAfter:    time.Now().Add(defaultTTL),
			},
		},
		{
			name: "dns name order and casing does not matter",
			leaf: &x509.Certificate{
				PublicKey:   key.Public(),
				DNSNames:    []string{"BAR.ACME.INT", "foo.acme.int"},
				IPAddresses: []net.IP{net.ParseIP("10.0.0.5")},
				NotAfter:    time.Now().Add(defaultTTL),
			},
		},
		{
			name: "extra granted name",
			leaf: &x509.Certificate{
				PublicKey:   key.Public(),
				DNSNames:    []string{"foo.acme.int", "bar.acme.int", "extra.acme.int"},
				IPAddresses: []net.IP{net.ParseIP("10.0.0.5")},
				NotAfter:    time.Now().Add(defaultTTL),
			},
			wantErr: true,
		},
		{
			name: "extra granted IP",
			leaf: &x509.Certificate{
				PublicKey:   key.Public(),
				DNSNames:    []string{"foo.acme.int", "bar.acme.int"},
				IPAddresses: []net.IP{net.ParseIP("10.0.0.5"), net.ParseIP("10.0.0.6")},
				NotAfter:    time.Now().Add(defaultTTL),
			},
			wantErr: true,
		},
		{
			name: "missing requested dns names",
			leaf: &x509.Certificate{
				PublicKey:   key.Public(),
				IPAddresses: []net.IP{net.ParseIP("10.0.0.5")},
				NotAfter:    time.Now().Add(defaultTTL),
			},
			wantErr: true,
		},
		{
			name: "wrong public key",
			leaf: &x509.Certificate{
				PublicKey:   otherKey.Public(),
				DNSNames:    []string{"foo.acme.int", "bar.acme.int"},
				IPAddresses: []net.IP{net.ParseIP("10.0.0.5")},
				NotAfter:    time.Now().Add(defaultTTL),
			},
			wantErr: true,
		},
		{
			name: "validity exceeds requested ttl",
			leaf: &x509.Certificate{
				PublicKey:   key.Public(),
				DNSNames:    []string{"foo.acme.int", "bar.acme.int"},
				IPAddresses: []net.IP{net.ParseIP("10.0.0.5")},
				NotAfter:    time.Now().Add(2 * defaultTTL),
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := verifyIssuedCertificate(tt.leaf, req)
			if !tt.wantErr {
				assert.NoError(t, err)

				return
			}

			assert.ErrorIs(t, err, errIssuedCertMismatch)
		})
	}
}

func TestParseCertificateChain(t *testing.T) {
	ca := generateCA(t)

	der, err := newCertificateRequest(generateKey(t), "app.acme.int", "test.acme.int", defaultTTL).csr()
	require.NoError(t, err)

	tests := []struct {
		name    string
		pems    []string
		wantLen int
		wantErr error
	}{
		{
			name:    "multiple entries, each holding one or more certificate",
			pems:    []string{signTestCSR(t, ca, csrPEM(der)) + "\n\n" + caPEM(ca), caPEM(ca) + "\n\n"},
			wantLen: 3,
		},
		{
			name:    "not PEM at all",
			pems:    []string{"garbage"},
			wantErr: errCertChainNotPEM,
		},
		{
			name:    "PEM block is not a certificate",
			pems:    []string{csrPEM(der)},
			wantErr: errCertChainNotPEM,
		},
		{
			name:    "whitespace only",
			pems:    []string{" \n "},
			wantErr: errCertChainNotPEM,
		},
		{
			name:    "no entries",
			pems:    nil,
			wantErr: errCertChainNotPEM,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chain, err := parseCertificateChain(tt.pems)
			if tt.wantErr != nil {
				assert.ErrorIs(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)
			assert.Len(t, chain, tt.wantLen)
		})
	}
}

func TestParseCertificateChain_UnparseableCertificate(t *testing.T) {
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a certificate")})

	_, err := parseCertificateChain([]string{string(certPEM)})
	require.ErrorContains(t, err, "failed to parse issued certificate")
}

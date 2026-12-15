// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package cert

import (
	"crypto/ecdsa"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"gateway/internal/config"
)

func TestLocalIssuer_load_SignalsOnlyOnCAChange(t *testing.T) {
	ca := generateCA(t)
	file := createKeyPair(t, ca)

	issuer, err := newLocalIssuer(
		&config.TLSLocalIssuerConfig{CertificateFile: file.CertificateFile, PrivateKeyFile: file.PrivateKeyFile},
		zap.NewNop(),
	)
	require.NoError(t, err)

	// The reloader loads again when it starts watching, which is not a rotation.
	require.NoError(t, issuer.load())
	assert.Empty(t, issuer.rotated(), "reloading the same CA should not signal a rotation")

	replaceKeyPair(t, file, generateCA(t))
	require.NoError(t, issuer.load())
	assert.Len(t, issuer.rotated(), 1, "a different CA should signal a rotation")

	// A second rotation while the first is unread stays a single notification.
	replaceKeyPair(t, file, generateCA(t))
	require.NoError(t, issuer.load())
	assert.Len(t, issuer.rotated(), 1)
}

func TestValidateCACertificate(t *testing.T) {
	tests := []struct {
		name    string
		caCert  *x509.Certificate
		wantErr error
	}{
		{
			name: "CA with keyCertSign",
			caCert: &x509.Certificate{
				Version:               3,
				BasicConstraintsValid: true,
				IsCA:                  true,
				KeyUsage:              x509.KeyUsageCertSign,
			},
		},
		{
			name:   "CA without a keyUsage extension",
			caCert: &x509.Certificate{Version: 3, BasicConstraintsValid: true, IsCA: true},
		},
		{
			name:   "pre-v3 CA without basicConstraints",
			caCert: &x509.Certificate{Version: 1, KeyUsage: x509.KeyUsageCertSign},
		},
		{
			name:    "basicConstraints CA:FALSE",
			caCert:  &x509.Certificate{Version: 3, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign},
			wantErr: errNotCACertificate,
		},
		{
			name:    "v3 without basicConstraints",
			caCert:  &x509.Certificate{Version: 3, KeyUsage: x509.KeyUsageCertSign},
			wantErr: errNotCACertificate,
		},
		{
			name: "keyUsage without keyCertSign",
			caCert: &x509.Certificate{
				Version:               3,
				BasicConstraintsValid: true,
				IsCA:                  true,
				KeyUsage:              x509.KeyUsageDigitalSignature,
			},
			wantErr: errCACannotSignCerts,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateCACertificate(tt.caCert, "ca.crt")

			if tt.wantErr == nil {
				assert.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, tt.wantErr)
			assert.Contains(t, err.Error(), `"ca.crt"`)
		})
	}
}

func TestLocalIssuer_load_Errors(t *testing.T) {
	valid := createKeyPair(t, generateCA(t))
	other := createKeyPair(t, generateCA(t))
	nonCA := createKeyPair(t, generateCert(t))

	corruptCert := filepath.Join(t.TempDir(), "corrupt.crt")
	require.NoError(t, os.WriteFile(corruptCert, []byte("not a certificate"), 0o600))

	tests := []struct {
		name        string
		cfg         config.TLSLocalIssuerConfig
		wantErr     error
		errContains string
	}{
		{
			name:        "missing files",
			cfg:         config.TLSLocalIssuerConfig{CertificateFile: "missing.crt", PrivateKeyFile: "missing.key"},
			errContains: "failed to load CA key pair",
		},
		{
			name: "unparseable certificate",
			cfg: config.TLSLocalIssuerConfig{
				CertificateFile: corruptCert,
				PrivateKeyFile:  valid.PrivateKeyFile,
			},
			errContains: "failed to load CA key pair",
		},
		{
			name: "mismatched certificate and key",
			cfg: config.TLSLocalIssuerConfig{
				CertificateFile: valid.CertificateFile,
				PrivateKeyFile:  other.PrivateKeyFile,
			},
			errContains: "failed to load CA key pair",
		},
		{
			name:        "certificate is not a CA",
			cfg:         config.TLSLocalIssuerConfig(nonCA),
			wantErr:     errNotCACertificate,
			errContains: nonCA.CertificateFile,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newLocalIssuer(&tt.cfg, zap.NewNop())
			require.Error(t, err)

			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			}

			if tt.errContains != "" {
				assert.Contains(t, err.Error(), tt.errContains)
			}
		})
	}
}

func TestLocalIssuer_sign(t *testing.T) {
	ca := generateCA(t)
	file := createKeyPair(t, ca)

	issuer, err := newLocalIssuer(
		&config.TLSLocalIssuerConfig{CertificateFile: file.CertificateFile, PrivateKeyFile: file.PrivateKeyFile},
		zap.NewNop(),
	)
	require.NoError(t, err)

	key := generateKey(t)

	req := newCertificateRequest(key, "app.acme.int", "", defaultTTL)

	leaf, caChain, err := issuer.sign(t.Context(), req)
	require.NoError(t, err)

	assert.Empty(t, leaf.Subject.CommonName)
	assert.Equal(t, []string{"app.acme.int"}, leaf.DNSNames)
	assert.Empty(t, leaf.IPAddresses)

	requested, ok := key.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, requested.Equal(leaf.PublicKey), "the leaf should carry the requested public key")
	assert.WithinDuration(t, time.Now().Add(defaultTTL), leaf.NotAfter, time.Minute)
	assert.True(t, leaf.NotBefore.Before(time.Now()), "the leaf should already be valid, to absorb clock skew")

	require.Len(t, caChain, 1)
	assert.Equal(t, ca.Certificate[0], caChain[0].Raw)
}

func TestLocalIssuer_sign_CAKeyFails(t *testing.T) {
	ca := generateCA(t)

	caCert, err := x509.ParseCertificate(ca.Certificate[0])
	require.NoError(t, err)

	issuer := &localIssuer{caCert: caCert, caKey: failingSigner{pub: caCert.PublicKey}}

	req := newCertificateRequest(generateKey(t), "app.acme.int", "", defaultTTL)

	_, _, err = issuer.sign(t.Context(), req)
	require.ErrorContains(t, err, "failed to sign leaf certificate")
}

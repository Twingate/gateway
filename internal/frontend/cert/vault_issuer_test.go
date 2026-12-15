// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package cert

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	vaultapi "github.com/hashicorp/vault/api"

	"gateway/internal/vault"
)

// decodeVaultSignPayload returns the CSR from the request payload and the remaining payload.
func decodeVaultSignPayload(t *testing.T, r *http.Request) (csr string, payload map[string]any) {
	t.Helper()

	require.NoError(t, json.NewDecoder(r.Body).Decode(&payload))

	csr, ok := payload["csr"].(string)
	require.True(t, ok && csr != "", "request payload should carry a CSR")
	delete(payload, "csr")

	return csr, payload
}

// newTestVaultIssuer returns a vaultIssuer whose client talks to a test server
// running handler.
func newTestVaultIssuer(t *testing.T, handler http.HandlerFunc) *vaultIssuer {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	apiConfig := vaultapi.DefaultConfig()
	apiConfig.Address = server.URL
	apiConfig.MaxRetries = 0 // Fail fast on error responses instead of retrying with backoff.

	client, err := vaultapi.NewClient(apiConfig)
	require.NoError(t, err)
	client.SetToken("test-token")

	return &vaultIssuer{
		vault: &vault.Vault{Client: client, Logger: zap.NewNop()},
		mount: "pki",
		role:  "test-role",
	}
}

type mockAuthMethod struct {
	secret *vaultapi.Secret
	err    error
}

func (m *mockAuthMethod) Login(ctx context.Context, _ *vaultapi.Client) (*vaultapi.Secret, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if m.err != nil {
		return nil, m.err
	}

	return m.secret, nil
}

func newTestVault(t *testing.T, authMethod vaultapi.AuthMethod) *vault.Vault {
	t.Helper()

	client, err := vaultapi.NewClient(vaultapi.DefaultConfig())
	require.NoError(t, err)

	client.SetToken("initial-token")

	return &vault.Vault{
		Client:     client,
		AuthMethod: authMethod,
		Logger:     zap.NewNop(),
	}
}

func vaultAuthSecret(clientToken string, leaseDuration int) *vaultapi.Secret {
	return &vaultapi.Secret{
		Auth: &vaultapi.SecretAuth{
			ClientToken:   clientToken,
			LeaseDuration: leaseDuration,
			Renewable:     false, // To avoid calling the Vault renew API during tests
		},
	}
}

func TestVaultIssuer_sign(t *testing.T) {
	ca := generateCA(t)

	issuer := newTestVaultIssuer(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/pki/sign/test-role", r.URL.Path)

		csr, payload := decodeVaultSignPayload(t, r)
		assert.Equal(t, map[string]any{"ttl": "24h0m0s", "format": "pem_bundle", "exclude_cn_from_sans": true}, payload)

		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"certificate": signTestCSR(t, ca, csr) + caPEM(ca),
		}})
	})

	leaf, caChain, err := issuer.sign(
		t.Context(),
		newCertificateRequest(generateKey(t), "app.acme.int", "", defaultTTL),
	)
	require.NoError(t, err)
	assert.Empty(t, leaf.Subject.CommonName)
	assert.Equal(t, []string{"app.acme.int"}, leaf.DNSNames)
	assert.Len(t, caChain, 1)
}

func TestVaultIssuer_sign_LeafOnlyBundle(t *testing.T) {
	ca := generateCA(t)

	issuer := newTestVaultIssuer(t, func(w http.ResponseWriter, r *http.Request) {
		csr, _ := decodeVaultSignPayload(t, r)

		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"certificate": signTestCSR(t, ca, csr),
		}})
	})

	leaf, caChain, err := issuer.sign(
		t.Context(),
		newCertificateRequest(generateKey(t), "app.acme.int", "", defaultTTL),
	)
	require.NoError(t, err)
	assert.Equal(t, []string{"app.acme.int"}, leaf.DNSNames)
	assert.Empty(t, caChain)
}

func TestVaultIssuer_sign_Error(t *testing.T) {
	ca := generateCA(t)

	tests := []struct {
		name         string
		responseData map[string]any // nil sends no response body
		wantErr      error
	}{
		{
			name:         "no response body",
			responseData: nil,
			wantErr:      errVaultIssueFailed,
		},
		{
			name:         "missing certificate",
			responseData: map[string]any{"expiration": 1},
			wantErr:      errVaultIssueFailed,
		},
		{
			name:         "empty certificate",
			responseData: map[string]any{"certificate": ""},
			wantErr:      errVaultIssueFailed,
		},
		{
			name:         "unparseable certificate",
			responseData: map[string]any{"certificate": "garbage"},
			wantErr:      errCertChainNotPEM,
		},
		{
			name:         "blank certificate",
			responseData: map[string]any{"certificate": " \n "},
			wantErr:      errCertChainNotPEM,
		},
		{
			name:         "certificate does not match the request",
			responseData: map[string]any{"certificate": caPEM(ca)},
			wantErr:      errIssuedCertMismatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issuer := newTestVaultIssuer(t, func(w http.ResponseWriter, _ *http.Request) {
				if tt.responseData == nil {
					w.WriteHeader(http.StatusNoContent)

					return
				}

				_ = json.NewEncoder(w).Encode(map[string]any{"data": tt.responseData})
			})

			_, _, err := issuer.sign(t.Context(), newCertificateRequest(generateKey(t), "app.acme.int", "", defaultTTL))
			require.Error(t, err)
			assert.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestVaultIssuer_sign_RequestFails(t *testing.T) {
	issuer := newTestVaultIssuer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	_, _, err := issuer.sign(t.Context(), newCertificateRequest(generateKey(t), "app.acme.int", "", defaultTTL))
	require.Error(t, err)
	assert.NotErrorIs(t, err, errVaultIssueFailed)
}

func TestVaultIssuer_run_Login(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		secret := vaultAuthSecret("login-token", 60)
		issuer := &vaultIssuer{vault: newTestVault(t, &mockAuthMethod{secret: secret})}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		err := issuer.run(ctx)
		require.NoError(t, err)
		synctest.Wait()

		assert.Equal(t, "login-token", issuer.vault.Client.Token())
	})
}

func TestVaultIssuer_run_NoAuthMethod(t *testing.T) {
	issuer := &vaultIssuer{vault: newTestVault(t, nil)}

	require.NoError(t, issuer.run(t.Context()))

	assert.Equal(t, "initial-token", issuer.vault.Client.Token())
}

func TestVaultIssuer_run_LoginError(t *testing.T) {
	issuer := &vaultIssuer{vault: newTestVault(t, &mockAuthMethod{err: errors.New("permission denied")})}

	err := issuer.run(t.Context())
	require.Error(t, err)
	assert.ErrorContains(t, err, "failed to login to Vault")
}

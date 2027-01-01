// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package frontend

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gateway/internal/token"
)

type client struct {
	privateKey *ecdsa.PrivateKey
}

func (c client) getPublicKey() token.PublicKey {
	return token.PublicKey{PublicKey: c.privateKey.PublicKey}
}

func (c client) sign(t string) string {
	hash := sha256.Sum256([]byte(t))
	signature, _ := ecdsa.SignASN1(rand.Reader, c.privateKey, hash[:])

	return base64.StdEncoding.EncodeToString(signature)
}

func newClient() client {
	privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	return client{privateKey}
}

func newGATTokenClaims(clientPublicKey token.PublicKey) token.GATClaims {
	return token.GATClaims{
		Issuer:          "twingate",
		Audience:        jwt.ClaimStrings{"acme"},
		ExpiresAt:       jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt:        jwt.NewNumericDate(time.Now()),
		Type:            "GAT",
		Version:         "1",
		RenewAt:         jwt.NewNumericDate(time.Now().Add(time.Minute)),
		ClientPublicKey: clientPublicKey,
		User: token.User{
			ID:       "user-1",
			Username: "user@acme.com",
			Groups:   []string{"Everyone", "Engineering"},
		},
		Device: token.Device{
			ID: "device-1",
		},
		Resource: token.Resource{
			ID:      "resource-1",
			Address: "example.com",
			GatewayMetadata: token.GatewayMetadata{
				Downstream: token.Downstream{Port: 443},
				Upstream:   token.Upstream{Port: 443},
			},
		},
	}
}

func createParserAndGATToken(t *testing.T, claims token.GATClaims) (*token.Parser, string) {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	parser, err := token.NewParser(t.Context(), token.ParserConfig{
		Issuer:   "twingate",
		Audience: "acme",
		Keyfunc: func(_token *jwt.Token) (any, error) {
			return &privateKey.PublicKey, nil
		},
	})
	require.NoError(t, err)

	gatToken := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tokenStr, err := gatToken.SignedString(privateKey)
	require.NoError(t, err)

	return parser, tokenStr
}

func TestConnectValidator_ParseConnect(t *testing.T) {
	c := newClient()
	gatClaims := newGATTokenClaims(c.getPublicKey())
	parser, signedToken := createParserAndGATToken(t, gatClaims)

	sigData := "test-signature"

	t.Run("Successful authentication", func(t *testing.T) {
		validator := &MessageValidator{TokenParser: parser}

		signature := c.sign(sigData)
		// create request
		req := httptest.NewRequest(http.MethodConnect, "Example.com:443", nil)
		req.Header.Set(AuthHeaderKey, "Bearer "+signedToken)
		req.Header.Set(AuthSignatureHeaderKey, signature)
		req.Header.Set(ConnIDHeaderKey, "conn-id")

		connectInfo, err := validator.ParseConnect(req, []byte(sigData))

		require.NoError(t, err)
		assert.Equal(t, "Example.com", connectInfo.RequestedHost)
		assert.Equal(t, 443, connectInfo.RequestedPort)
		assert.Equal(t, "Example.com", connectInfo.UpstreamHost)
		assert.Equal(t, *connectInfo.Claims, gatClaims)
		assert.Equal(t, "conn-id", connectInfo.ConnID)
		assert.Equal(t, signedToken, connectInfo.Token)
	})

	t.Run("Alias resolves to the resource address", func(t *testing.T) {
		claims := newGATTokenClaims(c.getPublicKey())
		claims.Resource.Aliases = []string{"app.internal"}
		parser, signedToken := createParserAndGATToken(t, claims)
		validator := &MessageValidator{TokenParser: parser}

		req := httptest.NewRequest(http.MethodConnect, "app.internal:443", nil)
		req.Header.Set(AuthHeaderKey, "Bearer "+signedToken)

		signature := c.sign(sigData)
		req.Header.Set(AuthSignatureHeaderKey, signature)
		req.Header.Set(ConnIDHeaderKey, "conn-id")

		connectInfo, err := validator.ParseConnect(req, []byte(sigData))

		require.NoError(t, err)
		assert.Equal(t, "app.internal", connectInfo.RequestedHost)
		assert.Equal(t, 443, connectInfo.RequestedPort)
		assert.Equal(t, "example.com", connectInfo.UpstreamHost)
		assert.Equal(t, "conn-id", connectInfo.ConnID)
	})

	t.Run("Non-CONNECT method", func(t *testing.T) {
		validator := &MessageValidator{TokenParser: parser}

		// create request with GET method instead of CONNECT
		req := httptest.NewRequest(http.MethodGet, "https://example.com", nil)

		connectInfo, err := validator.ParseConnect(req, []byte(sigData))

		var httpErr *HTTPError

		require.ErrorAs(t, err, &httpErr)
		assert.Equal(t, http.StatusMethodNotAllowed, httpErr.Code)
		assert.Contains(t, httpErr.Error(), "expected CONNECT request")
		assert.Nil(t, connectInfo.Claims)
		assert.Empty(t, connectInfo.ConnID)
		assert.Empty(t, connectInfo.Token)
	})

	t.Run("Missing auth header", func(t *testing.T) {
		validator := &MessageValidator{TokenParser: parser}

		// create request without auth header
		req := httptest.NewRequest(http.MethodConnect, "example.com:443", nil)
		req.Header.Set(ConnIDHeaderKey, "conn-id")

		connectInfo, err := validator.ParseConnect(req, []byte(sigData))

		var httpErr *HTTPError

		require.ErrorAs(t, err, &httpErr)
		assert.Equal(t, http.StatusProxyAuthRequired, httpErr.Code)
		assert.Contains(t, httpErr.Error(), "missing identity header")
		assert.Nil(t, connectInfo.Claims)
		assert.Equal(t, "conn-id", connectInfo.ConnID)
	})

	t.Run("Invalid token", func(t *testing.T) {
		parser, invalidToken := createParserAndGATToken(
			t,
			token.GATClaims{
				ExpiresAt:       jwt.NewNumericDate(time.Now().Add(-time.Minute)),
				ClientPublicKey: c.getPublicKey(),
			},
		)
		validator := &MessageValidator{TokenParser: parser}

		// create request with invalid token
		req := httptest.NewRequest(http.MethodConnect, "example.com:443", nil)
		req.Header.Set(AuthHeaderKey, "Bearer "+invalidToken)
		req.Header.Set(ConnIDHeaderKey, "conn-id")

		connectInfo, err := validator.ParseConnect(req, []byte(sigData))

		var httpErr *HTTPError

		require.ErrorAs(t, err, &httpErr)
		require.Error(t, httpErr.Err)
		assert.Equal(t, http.StatusUnauthorized, httpErr.Code)
		assert.Contains(t, httpErr.Error(), "failed to parse token")
		assert.Nil(t, connectInfo.Claims)
		assert.Equal(t, "conn-id", connectInfo.ConnID)
	})

	t.Run("Invalid signature format", func(t *testing.T) {
		validator := &MessageValidator{TokenParser: parser}

		// create request with invalid signature in header
		req := httptest.NewRequest(http.MethodConnect, "example.com:443", nil)
		req.Header.Set(AuthHeaderKey, "Bearer "+signedToken)
		req.Header.Set(AuthSignatureHeaderKey, "invalid-signature")
		req.Header.Set(ConnIDHeaderKey, "conn-id")

		connectInfo, err := validator.ParseConnect(req, []byte(sigData))

		var httpErr *HTTPError

		require.ErrorAs(t, err, &httpErr)
		require.Error(t, httpErr.Err)
		assert.Equal(t, http.StatusUnauthorized, httpErr.Code)
		assert.Contains(t, httpErr.Error(), "failed to decode client signature")
		assert.Equal(t, *connectInfo.Claims, gatClaims)
		assert.Equal(t, "conn-id", connectInfo.ConnID)
	})

	t.Run("Missing signature header", func(t *testing.T) {
		validator := &MessageValidator{TokenParser: parser}

		// create request without signature header
		req := httptest.NewRequest(http.MethodConnect, "example.com:443", nil)
		req.Header.Set(AuthHeaderKey, "Bearer "+signedToken)
		req.Header.Set(ConnIDHeaderKey, "conn-id")

		connectInfo, err := validator.ParseConnect(req, []byte(sigData))

		var httpErr *HTTPError

		require.ErrorAs(t, err, &httpErr)
		require.NoError(t, httpErr.Err)
		assert.Equal(t, http.StatusUnauthorized, httpErr.Code)
		assert.Contains(t, httpErr.Error(), "failed to verify signature")
		assert.Equal(t, *connectInfo.Claims, gatClaims)
		assert.Equal(t, "conn-id", connectInfo.ConnID)
	})

	t.Run("Invalid ASN.1 format", func(t *testing.T) {
		validator := &MessageValidator{TokenParser: parser}

		// create request with signature with valid base64 but invalid ASN.1
		invalidSignature := base64.StdEncoding.EncodeToString([]byte("not valid ASN.1 format"))
		req := httptest.NewRequest(http.MethodConnect, "example.com:443", nil)
		req.Header.Set(AuthHeaderKey, "Bearer "+signedToken)
		req.Header.Set(AuthSignatureHeaderKey, invalidSignature)
		req.Header.Set(ConnIDHeaderKey, "conn-id")

		connectInfo, err := validator.ParseConnect(req, []byte(sigData))

		var httpErr *HTTPError

		require.ErrorAs(t, err, &httpErr)
		require.NoError(t, httpErr.Err)
		assert.Equal(t, http.StatusUnauthorized, httpErr.Code)
		assert.Contains(t, httpErr.Error(), "failed to verify signature")
		assert.Equal(t, *connectInfo.Claims, gatClaims)
		assert.Equal(t, "conn-id", connectInfo.ConnID)
	})

	t.Run("Signature verification failure", func(t *testing.T) {
		validator := &MessageValidator{TokenParser: parser}

		// create request with mismatched signature
		req := httptest.NewRequest(http.MethodConnect, "example.com:443", nil)
		req.Header.Set(AuthHeaderKey, "Bearer "+signedToken)

		signature := c.sign("different-token")
		req.Header.Set(AuthSignatureHeaderKey, signature)

		req.Header.Set(ConnIDHeaderKey, "conn-id")

		connectInfo, err := validator.ParseConnect(req, []byte(sigData))

		var httpErr *HTTPError

		require.ErrorAs(t, err, &httpErr)
		require.NoError(t, httpErr.Err)
		assert.Equal(t, http.StatusUnauthorized, httpErr.Code)
		assert.Contains(t, httpErr.Error(), "failed to verify signature")
		assert.Equal(t, *connectInfo.Claims, gatClaims)
		assert.Equal(t, "conn-id", connectInfo.ConnID)
	})

	t.Run("Invalid target (not in token)", func(t *testing.T) {
		validator := &MessageValidator{TokenParser: parser}

		// create request
		req := httptest.NewRequest(http.MethodConnect, "website.com:443", nil)
		req.Header.Set(AuthHeaderKey, "Bearer "+signedToken)

		signature := c.sign(sigData)
		req.Header.Set(AuthSignatureHeaderKey, signature)

		req.Header.Set(ConnIDHeaderKey, "conn-id")

		connectInfo, err := validator.ParseConnect(req, []byte(sigData))

		var httpErr *HTTPError

		require.ErrorAs(t, err, &httpErr)
		require.NoError(t, httpErr.Err)
		assert.Equal(t, http.StatusBadRequest, httpErr.Code)
		assert.Contains(
			t,
			httpErr.Error(),
			"CONNECT host website.com does not match resource address example.com or aliases []",
		)
		assert.Equal(t, *connectInfo.Claims, gatClaims)
		assert.Equal(t, "conn-id", connectInfo.ConnID)
	})

	t.Run("Invalid target, missing", func(t *testing.T) {
		validator := &MessageValidator{TokenParser: parser}

		// create request
		req := httptest.NewRequest(http.MethodConnect, "", nil)
		req.Header.Set(AuthHeaderKey, "Bearer "+signedToken)

		signature := c.sign(sigData)
		req.Header.Set(AuthSignatureHeaderKey, signature)

		req.Header.Set(ConnIDHeaderKey, "conn-id")

		connectInfo, err := validator.ParseConnect(req, []byte(sigData))

		var httpErr *HTTPError

		require.ErrorAs(t, err, &httpErr)
		require.Error(t, httpErr.Err)
		assert.Equal(t, http.StatusBadRequest, httpErr.Code)
		assert.Contains(t, httpErr.Error(), "failed to parse CONNECT target")
		assert.Equal(t, *connectInfo.Claims, gatClaims)
		assert.Equal(t, "conn-id", connectInfo.ConnID)
	})
}

func TestHTTPError_Error(t *testing.T) {
	tests := []struct {
		name    string
		code    int
		message string
		want    string
	}{
		{
			name:    "Not Found",
			code:    404,
			message: "Not Found",
			want:    "404: Not Found",
		},
		{
			name:    "Internal Server Error",
			code:    500,
			message: "Internal Server Error",
			want:    "500: Internal Server Error",
		},
		{
			name:    "Bad Request",
			code:    400,
			message: "Bad Request",
			want:    "400: Bad Request",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &HTTPError{
				Code:    tt.code,
				Message: tt.message,
			}
			assert.Equal(t, tt.want, e.Error())
		})
	}
}

func TestParseTarget(t *testing.T) {
	tests := []struct {
		name        string
		target      string
		wantHost    string
		wantPort    int
		wantMessage string
	}{
		{
			name:     "host and port",
			target:   "example.com:443",
			wantHost: "example.com",
			wantPort: 443,
		},
		{
			name:        "no port",
			target:      "example.com",
			wantMessage: "failed to parse CONNECT target: ",
		},
		{
			name:        "non-numeric port",
			target:      "example.com:abc",
			wantMessage: "failed to parse CONNECT target port: ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, port, httpErr := parseTarget(tt.target)

			assert.Equal(t, tt.wantHost, host)
			assert.Equal(t, tt.wantPort, port)

			if tt.wantMessage != "" {
				require.NotNil(t, httpErr)
				assert.Equal(t, http.StatusBadRequest, httpErr.Code)
				assert.Contains(t, httpErr.Message, tt.wantMessage)

				return
			}

			assert.Nil(t, httpErr)
		})
	}
}

func TestResolveUpstream(t *testing.T) {
	metadata := token.GatewayMetadata{
		Downstream: token.Downstream{Port: 443},
		Upstream:   token.Upstream{Port: 8443},
	}

	tests := []struct {
		name             string
		host             string
		port             int
		resource         token.Resource
		wantUpstreamHost string
		wantCode         int
		wantMessage      string
	}{
		{
			name:             "host matches the resource address",
			host:             "example.com",
			port:             443,
			resource:         token.Resource{Address: "example.com", GatewayMetadata: metadata},
			wantUpstreamHost: "example.com",
		},
		{
			name: "alias maps to upstream resource address",
			host: "second.internal",
			port: 443,
			resource: token.Resource{
				Address:         "10.0.0.5",
				Aliases:         []string{"first.internal", "second.internal"},
				GatewayMetadata: metadata,
			},
			wantUpstreamHost: "10.0.0.5",
		},
		{
			name: "host matches neither address nor alias",
			host: "other.com",
			port: 443,
			resource: token.Resource{
				Address:         "example.com",
				Aliases:         []string{"app.internal"},
				GatewayMetadata: metadata,
			},
			wantCode:    http.StatusBadRequest,
			wantMessage: "CONNECT host other.com does not match resource address example.com or aliases [app.internal]",
		},
		{
			name: "rejects wildcard upstream resource address",
			host: "app.internal",
			port: 443,
			resource: token.Resource{
				Address:         "*.example.com",
				Aliases:         []string{"app.internal"},
				GatewayMetadata: metadata,
			},
			wantCode:    http.StatusBadRequest,
			wantMessage: "CONNECT host resolves to an invalid host: *.example.com",
		},
		{
			name:        "wildcard address as literal host rejected",
			host:        "*.example.com",
			port:        443,
			resource:    token.Resource{Address: "*.example.com", GatewayMetadata: metadata},
			wantCode:    http.StatusBadRequest,
			wantMessage: "CONNECT host resolves to an invalid host: *.example.com",
		},
		{
			name:        "port mismatch with downstream port",
			host:        "example.com",
			port:        8443,
			resource:    token.Resource{Address: "example.com", GatewayMetadata: metadata},
			wantCode:    http.StatusBadRequest,
			wantMessage: "CONNECT port 8443 does not match token downstream port 443",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			upstreamHost, httpErr := resolveUpstream(tt.host, tt.port, tt.resource)

			if tt.wantCode != 0 {
				require.NotNil(t, httpErr)
				assert.Equal(t, tt.wantCode, httpErr.Code)
				assert.Contains(t, httpErr.Message, tt.wantMessage)
				assert.Empty(t, upstreamHost)

				return
			}

			require.Nil(t, httpErr)
			assert.Equal(t, tt.wantUpstreamHost, upstreamHost)
		})
	}
}

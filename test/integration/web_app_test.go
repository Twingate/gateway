// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package integration

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/websocket"

	gatewayconfig "gateway/internal/config"
	"gateway/internal/logging"
	"gateway/internal/proxy"
	"gateway/internal/token"
	"gateway/test/data"
	"gateway/test/fake"
	"gateway/test/integration/testutil"
)

func TestWebApp(t *testing.T) {
	t.Parallel()

	echoServer := testutil.SetupHTTPEchoServer(t)
	upstreamAddress := echoServer.Listener.Addr().String()

	config := gatewayconfig.Config{
		Twingate: gatewayconfig.TwingateConfig{
			Network: network,
			Host:    host,
		},
		MetricsPort: 0,
		TLS: gatewayconfig.TLSConfig{
			Certificates: &gatewayconfig.TLSCertificateSources{
				Files: []gatewayconfig.TLSCertificateFileKeyPair{
					{
						CertificateFile: "../data/proxy/tls.crt",
						PrivateKeyFile:  "../data/proxy/tls.key",
					},
				},
			},
		},
		WebApp: &gatewayconfig.WebAppConfig{
			RequestHeaders: map[string]string{
				"Authorization":                 "Bearer {{jwt}}",
				"X-Twingate-Groups":             "{{groups}}",
				"X-Twingate-Client-Geo-LatLong": "{{clientGeoLatLong}}",
				"X-Twingate-Client-Geo-City":    "{{clientGeoCity}}",
				"X-Twingate-Client-Geo-Region":  "{{clientGeoRegion}}",
				"X-Twingate-Client-Geo-Country": "{{clientGeoCountry}}",
			},
		},
	}

	logger, logs := logging.NewObserved()

	p, err := proxy.NewProxy(&config, prometheus.NewRegistry(), logger)
	require.NoError(t, err, "failed to create proxy")

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "failed to listen")

	go func() {
		err := p.Start(listener)
		t.Logf("Failed to start Gateway: %v", err)
	}()

	gatewayAddress := listener.Addr().String()
	testutil.GatewayHealthCheck(t, gatewayAddress)

	user := testutil.NewWebAppUser(
		&token.User{
			ID:       "user-webapp-1",
			Username: "alex@acme.com",
			Groups:   []string{"OnCall", "Engineering"},
		},
		token.GeoIPLocation{
			Lat:     37.5,
			Lon:     -122.4,
			Country: "US",
			Region:  "CA",
			City:    "San Mateo",
		},
		gatewayAddress,
		upstreamAddress,
		controllerURL,
		map[string]string{
			"X-Twingate-Username": "{{username}}",
		},
	)
	defer user.Close()

	client := &http.Client{Timeout: 5 * time.Second}

	resp, err := client.Get(user.URL)
	require.NoError(t, err, "failed to make HTTP request")

	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err, "failed to read response body")

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var echoResp testutil.EchoResponse

	err = json.Unmarshal(body, &echoResp)
	require.NoError(t, err, "failed to parse echo response")

	expectedHeaders := map[string]string{
		// From Gateway config
		"X-Twingate-Groups":             "OnCall,Engineering",
		"X-Twingate-Client-Geo-LatLong": "37.5,-122.4",
		"X-Twingate-Client-Geo-City":    "San Mateo",
		"X-Twingate-Client-Geo-Region":  "CA",
		"X-Twingate-Client-Geo-Country": "US",
		// From GAT Token
		"X-Twingate-Username": "alex@acme.com",
		// Downstream scheme
		"X-Forwarded-Proto": "http",
	}

	for header, expected := range expectedHeaders {
		assert.Equal(t, expected, echoResp.Headers.Get(header), "header %s mismatch", header)
	}

	var claims token.GATClaims

	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	_, _, err = parser.ParseUnverified(strings.TrimPrefix(echoResp.Headers.Get("Authorization"), "Bearer "), &claims)
	require.NoError(t, err, "failed to parse JWT claims")

	assert.Equal(t, user.ID, claims.User.ID)
	assert.Equal(t, user.Username, claims.User.Username)
	assert.Equal(t, user.Groups, claims.User.Groups)

	expectedUser := map[string]any{
		"id":       "user-webapp-1",
		"username": "alex@acme.com",
		"groups":   []any{"OnCall", "Engineering"},
	}

	upstreamHost, _, err := net.SplitHostPort(upstreamAddress)
	require.NoError(t, err, "failed to split upstream address")

	expectedResource := map[string]any{
		"id":      "resource-1",
		"type":    "WEB_APP",
		"address": upstreamHost,
	}
	testutil.AssertLogsForREST(t, logs, "/", "", expectedUser, expectedResource, http.StatusOK)
}

func TestWebApp_HTTP2(t *testing.T) { //nolint:tparallel // subtests share a transport and context closed by the parent
	t.Parallel()

	echoServer := testutil.SetupHTTPEchoServer(t)

	config := gatewayconfig.Config{
		Twingate: gatewayconfig.TwingateConfig{
			Network: network,
			Host:    host,
		},
		MetricsPort: 0,
		TLS: gatewayconfig.TLSConfig{
			Certificates: &gatewayconfig.TLSCertificateSources{
				Files: []gatewayconfig.TLSCertificateFileKeyPair{
					{
						CertificateFile: "../data/proxy/tls.crt",
						PrivateKeyFile:  "../data/proxy/tls.key",
					},
				},
			},
		},
		WebApp: &gatewayconfig.WebAppConfig{},
	}

	logger, _ := logging.NewObserved()

	p, err := proxy.NewProxy(&config, prometheus.NewRegistry(), logger)
	require.NoError(t, err, "failed to create proxy")

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "failed to listen")

	go func() {
		err := p.Start(listener)
		t.Logf("Failed to start Gateway: %v", err)
	}()

	gatewayAddress := listener.Addr().String()
	testutil.GatewayHealthCheck(t, gatewayAddress)

	user := testutil.NewWebAppUser(
		&token.User{
			ID:       "user-webapp-1",
			Username: "alex@acme.com",
			Groups:   []string{"Engineering"},
		},
		token.GeoIPLocation{},
		gatewayAddress,
		echoServer.Listener.Addr().String(),
		controllerURL,
		nil,
		fake.WithDownstreamTLS(),
	)
	defer user.Close()

	userURL, err := url.Parse(user.URL)
	require.NoError(t, err)

	caCertPool := x509.NewCertPool()
	caCertPool.AppendCertsFromPEM(data.ProxyCert)

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    caCertPool,
	}

	transport := &http.Transport{
		TLSClientConfig:   tlsConfig,
		ForceAttemptHTTP2: true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	t.Run("Negotiates HTTP/2", func(t *testing.T) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+userURL.Host+"/", nil)
		require.NoError(t, err)

		resp, err := client.Do(req)
		require.NoError(t, err)

		defer resp.Body.Close()

		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, 2, resp.ProtoMajor)
	})

	t.Run("Serves a request on the connection of open event streams", func(t *testing.T) {
		conns := map[net.Conn]struct{}{}
		traceCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				conns[info.Conn] = struct{}{}
			},
		})

		for _, path := range []string{"/events", "/events", "/events", "/"} {
			req, err := http.NewRequestWithContext(traceCtx, http.MethodGet, "https://"+userURL.Host+path, nil)
			require.NoError(t, err)

			resp, err := client.Do(req)
			require.NoError(t, err)

			defer resp.Body.Close()

			assert.Equal(t, http.StatusOK, resp.StatusCode)
		}

		assert.Len(t, conns, 1)
	})

	// A browser opens a WebSocket on an HTTP/2 connection only when the server advertises
	// extended CONNECT (RFC 8441), which the reverse proxy cannot forward. Without it, the
	// browser opens a separate HTTP/1.1 connection.
	t.Run("Does not offer WebSocket over HTTP/2", func(t *testing.T) {
		h2TLSConfig := tlsConfig.Clone()
		h2TLSConfig.NextProtos = []string{"h2"}

		conn, err := (&tls.Dialer{Config: h2TLSConfig}).DialContext(ctx, "tcp", userURL.Host)
		require.NoError(t, err)

		defer conn.Close()

		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

		_, err = io.WriteString(conn, http2.ClientPreface)
		require.NoError(t, err)

		framer := http2.NewFramer(conn, conn)
		require.NoError(t, framer.WriteSettings())

		frame, err := framer.ReadFrame()
		require.NoError(t, err)
		require.IsType(t, &http2.SettingsFrame{}, frame)

		enableConnectProtocol, _ := frame.(*http2.SettingsFrame).Value(http2.SettingEnableConnectProtocol)
		assert.Zero(t, enableConnectProtocol)
	})

	t.Run("Proxies a WebSocket over HTTP/1.1", func(t *testing.T) {
		wsConfig, err := websocket.NewConfig("wss://"+userURL.Host+"/ws", "https://"+userURL.Host)
		require.NoError(t, err)

		wsConfig.TlsConfig = tlsConfig.Clone()
		wsConfig.TlsConfig.NextProtos = []string{"http/1.1"}

		conn, err := wsConfig.DialContext(ctx)
		require.NoError(t, err, "failed to open WebSocket")

		defer conn.Close()

		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		require.NoError(t, websocket.Message.Send(conn, "ping"))

		var message string

		require.NoError(t, websocket.Message.Receive(conn, &message))
		assert.Equal(t, "ping", message)
	})
}

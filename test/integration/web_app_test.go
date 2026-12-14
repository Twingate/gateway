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
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/net/http2"
	"golang.org/x/net/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	testpb "google.golang.org/grpc/interop/grpc_testing"

	gatewayconfig "gateway/internal/config"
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

	logger, logs := testutil.NewObservedLogger()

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
	testutil.AssertLogsForREST(t, logs, "/", expectedUser, expectedResource, http.StatusOK)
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

	logger, _ := testutil.NewObservedLogger()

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

func TestWebApp_GRPC(t *testing.T) { //nolint:tparallel // subtests share one connection and assert on log order
	t.Parallel()

	upstream := testutil.SetupGRPCServer(t)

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

	logger, logs := testutil.NewObservedLogger()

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
		&token.User{ID: "user-grpc", Username: "grpc@acme.com"},
		token.GeoIPLocation{},
		gatewayAddress,
		upstream,
		controllerURL,
		nil,
	)
	defer user.Close()

	conn, err := grpc.NewClient(
		strings.TrimPrefix(user.URL, "http://"),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)

	defer conn.Close()

	client := testpb.NewTestServiceClient(conn)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	t.Run("Unary", func(t *testing.T) {
		resp, err := client.UnaryCall(ctx, &testpb.SimpleRequest{ResponseSize: 8})
		require.NoError(t, err)

		assert.Len(t, resp.GetPayload().GetBody(), 8)

		response := awaitHTTPResponseLog(t, logs, "/grpc.testing.TestService/UnaryCall", 1)
		assert.Equal(t, int64(http.StatusOK), response["status_code"])
		assert.Equal(t, []string{"0"}, auditHeader(response, "trailers", "Grpc-Status"))
	})

	t.Run("Unary failing with a status", func(t *testing.T) {
		_, err := client.UnaryCall(ctx, &testpb.SimpleRequest{
			ResponseStatus: &testpb.EchoStatus{Code: int32(codes.NotFound), Message: "not found"},
		})
		assert.Equal(t, codes.NotFound, status.Code(err))
		assert.Equal(t, "not found", status.Convert(err).Message())

		// A call that fails before any message has its status in the headers (Trailers-Only).
		response := awaitHTTPResponseLog(t, logs, "/grpc.testing.TestService/UnaryCall", 2)
		assert.Equal(t, []string{"5"}, auditHeader(response, "headers", "Grpc-Status"))
		assert.Equal(t, []string{"not found"}, auditHeader(response, "headers", "Grpc-Message"))
	})

	t.Run("Server streaming", func(t *testing.T) {
		stream, err := client.StreamingOutputCall(ctx, &testpb.StreamingOutputCallRequest{
			ResponseParameters: []*testpb.ResponseParameters{{Size: 1}, {Size: 2}, {Size: 3}},
			ResponseStatus:     &testpb.EchoStatus{Code: int32(codes.Aborted), Message: "aborted"},
		})
		require.NoError(t, err)

		for range 3 {
			_, err := stream.Recv()
			require.NoError(t, err)
		}

		_, err = stream.Recv()
		assert.Equal(t, codes.Aborted, status.Code(err))

		response := awaitHTTPResponseLog(t, logs, "/grpc.testing.TestService/StreamingOutputCall", 1)
		assert.Equal(t, []string{"10"}, auditHeader(response, "trailers", "Grpc-Status"))
		assert.Equal(t, []string{"aborted"}, auditHeader(response, "trailers", "Grpc-Message"))
	})

	t.Run("Client streaming", func(t *testing.T) {
		stream, err := client.StreamingInputCall(ctx)
		require.NoError(t, err)

		for _, size := range []int{1, 2, 3} {
			require.NoError(t, stream.Send(&testpb.StreamingInputCallRequest{
				Payload: &testpb.Payload{Body: make([]byte, size)},
			}))
		}

		resp, err := stream.CloseAndRecv()
		require.NoError(t, err)

		assert.Equal(t, int32(6), resp.GetAggregatedPayloadSize())

		response := awaitHTTPResponseLog(t, logs, "/grpc.testing.TestService/StreamingInputCall", 1)
		assert.Equal(t, []string{"0"}, auditHeader(response, "trailers", "Grpc-Status"))
	})

	t.Run("Bidirectional streaming", func(t *testing.T) {
		stream, err := client.FullDuplexCall(ctx)
		require.NoError(t, err)

		for _, size := range []int32{1, 2, 3} {
			require.NoError(t, stream.Send(&testpb.StreamingOutputCallRequest{
				ResponseParameters: []*testpb.ResponseParameters{{Size: size}},
			}))

			resp, err := stream.Recv()
			require.NoError(t, err)

			assert.Len(t, resp.GetPayload().GetBody(), int(size))
		}

		require.NoError(t, stream.CloseSend())

		_, err = stream.Recv()
		require.ErrorIs(t, err, io.EOF)

		response := awaitHTTPResponseLog(t, logs, "/grpc.testing.TestService/FullDuplexCall", 1)
		assert.Equal(t, []string{"0"}, auditHeader(response, "trailers", "Grpc-Status"))
	})

	t.Run("Canceled stream", func(t *testing.T) {
		streamCtx, cancelStream := context.WithCancel(ctx)
		defer cancelStream()

		stream, err := client.FullDuplexCall(streamCtx)
		require.NoError(t, err)

		require.NoError(t, stream.Send(&testpb.StreamingOutputCallRequest{
			ResponseParameters: []*testpb.ResponseParameters{{Size: 1}},
		}))

		_, err = stream.Recv()
		require.NoError(t, err)

		cancelStream()

		response := awaitHTTPResponseLog(t, logs, "/grpc.testing.TestService/FullDuplexCall", 2)
		assert.NotContains(t, response, "trailers")
	})
}

// awaitHTTPResponseLog waits for the nth http.response audit line for requestURL, and returns its
// http object.
func awaitHTTPResponseLog(t *testing.T, logs *observer.ObservedLogs, requestURL string, n int) map[string]any {
	t.Helper()

	var response map[string]any

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		entries := logs.FilterMessage("http.response").Filter(func(entry observer.LoggedEntry) bool {
			httpObject, _ := entry.ContextMap()["http"].(map[string]any)

			return httpObject["url"] == requestURL
		}).All()

		require.GreaterOrEqual(c, len(entries), n)

		response, _ = entries[n-1].ContextMap()["http"].(map[string]any)
	}, 5*time.Second, 10*time.Millisecond)

	return response
}

func auditHeader(response map[string]any, field, name string) []string {
	headers, _ := response[field].(http.Header)

	return headers[name]
}

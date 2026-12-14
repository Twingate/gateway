// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package webapp

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.uber.org/zap"

	"gateway/internal/backend/httpproxy"
	backendtls "gateway/internal/backend/tls"
	"gateway/internal/backend/webapp/template"
	"gateway/internal/frontend"
	"gateway/internal/metrics"
	"gateway/internal/token"
)

var errUnsupportedTLSMode = errors.New("unsupported upstream TLS mode")

type Handler struct {
	proxy http.Handler
}

func NewHandler(cfg Config) *Handler {
	proxy := httpproxy.NewReverseProxy(
		func(r *httputil.ProxyRequest) {
			conn := httpproxy.ProxyConnFromContext(r.In.Context())
			logger := httpproxy.LoggerFromContext(r.In.Context())

			if err := rewrite(r, conn, cfg.requestHeaders, logger.System); err != nil {
				panic(err)
			}
		},
		metrics.InstrumentRoundTripper(
			cfg.roundTripperMetrics,
			metrics.ResourceTypeWebApp,
			createUpstreamRoundTripper(cfg.caPool),
		),
		cfg.logger.System,
	)

	return &Handler{proxy: proxy}
}

// createUpstreamRoundTripper sends each request through a transport dedicated to the upstream TLS
// mode in the connection's GAT, so pooled upstream connections are never reused across modes.
func createUpstreamRoundTripper(caPool *x509.CertPool) promhttp.RoundTripperFunc {
	transports := make(map[token.TLSClientMode]*http.Transport, len(token.TLSClientModes))
	for _, mode := range token.TLSClientModes {
		transports[mode] = createTransport(backendtls.NewUpstreamTLSConfig(mode, caPool))
	}

	h2cTransport := createH2CTransport()

	return func(r *http.Request) (*http.Response, error) {
		mode := httpproxy.ProxyConnFromContext(r.Context()).GATClaims().Resource.GatewayMetadata.Upstream.TLSMode

		// A plaintext upstream has no ALPN to negotiate HTTP/2, so only a request the protocol client
		// sent over h2c keeps HTTP/2 (prior knowledge); any other request uses HTTP/1.1.
		if mode == token.TLSClientModeNone && r.ProtoMajor == 2 && r.TLS == nil {
			return h2cTransport.RoundTrip(r)
		}

		transport, ok := transports[mode]
		if !ok {
			return nil, fmt.Errorf("%w %q", errUnsupportedTLSMode, mode)
		}

		return transport.RoundTrip(r)
	}
}

// createTransport clones http.DefaultTransport to preserve its proxy, timeout,
// and HTTP/2 defaults and applies the given upstream TLS config.
func createTransport(tlsConfig *tls.Config) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig

	return transport
}

// createH2CTransport clones http.DefaultTransport and speaks only unencrypted HTTP/2 with prior
// knowledge.
func createH2CTransport() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetUnencryptedHTTP2(true)

	return transport
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.proxy.ServeHTTP(w, r)
}

func buildVariables(conn *frontend.ProxyConn) map[string]string {
	claims := conn.GATClaims()
	clientLocation := claims.Device.Location

	latLong := ""
	if clientLocation.Lat != 0 || clientLocation.Lon != 0 {
		latLong = fmt.Sprintf("%v,%v", clientLocation.Lat, clientLocation.Lon)
	}

	return map[string]string{
		template.JWT:              conn.GetToken(),
		template.Username:         claims.User.Username,
		template.Groups:           strings.Join(claims.User.Groups, ","),
		template.ClientGeoLatLong: latLong,
		template.ClientGeoCity:    clientLocation.City,
		template.ClientGeoRegion:  clientLocation.Region,
		template.ClientGeoCountry: clientLocation.Country,
	}
}

// clientIdentityHeaders are stripped from the upstream request so a client cannot spoof its
// identity. The stdlib reverse proxy already strips the standard Forwarded/X-Forwarded-* set;
// these are the identity headers it leaves in place.
var clientIdentityHeaders = []string{"X-Real-IP", "X-Forwarded-Port", "X-Forwarded-Server"}

// downstreamScheme reports the scheme the protocol client used to reach the Gateway.
func downstreamScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}

	return "http"
}

func rewrite(
	r *httputil.ProxyRequest,
	conn *frontend.ProxyConn,
	headers map[string]*template.Template,
	logger *zap.Logger,
) error {
	scheme := "https"
	if conn.GATClaims().Resource.GatewayMetadata.Upstream.TLSMode == token.TLSClientModeNone {
		scheme = "http"
	}

	targetURL := &url.URL{
		Scheme: scheme,
		Host:   conn.GetUpstreamAddress(),
	}
	r.SetURL(targetURL)
	r.Out.Host = r.In.Host // preserve the client's Host

	for _, headerName := range clientIdentityHeaders {
		r.Out.Header.Del(headerName)
	}

	r.Out.Header.Set("X-Forwarded-Proto", downstreamScheme(r.In))

	variables := buildVariables(conn)

	for headerName, tmpl := range headers {
		headerValue, err := tmpl.Evaluate(variables)
		if err != nil {
			return fmt.Errorf("header %q: %w", headerName, err)
		}

		setHeader(r, headerName, headerValue)
	}

	// Per-resource request header rewrites from the GAT are applied last, so they override
	// any config headers with the same name. A rewrite whose template fails to parse or
	// evaluate is skipped rather than failing the request.
	for headerName, value := range conn.GATClaims().Resource.GatewayMetadata.RequestHeaderRewrites {
		tmpl, err := template.New(value)
		if err != nil {
			logger.Warn("skipping GAT request header rewrite", zap.String("header", headerName), zap.Error(err))

			continue
		}

		headerValue, err := tmpl.Evaluate(variables)
		if err != nil {
			logger.Warn("skipping GAT request header rewrite", zap.String("header", headerName), zap.Error(err))

			continue
		}

		setHeader(r, headerName, headerValue)
	}

	return nil
}

func setHeader(r *httputil.ProxyRequest, name, value string) {
	switch http.CanonicalHeaderKey(name) {
	case "Host":
		r.Out.Host = value
	default:
		r.Out.Header.Set(name, value)
	}
}

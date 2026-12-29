// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package frontend

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"go.uber.org/zap"

	"gateway/internal/logging"
	"gateway/internal/token"
)

const healthCheckPath = "/healthz"

const (
	keyingMaterialLabel  = "EXPERIMENTAL_twingate_gat"
	keyingMaterialLength = 32
)

const defaultTimeout = 10 * time.Second

var errHealthCheck = errors.New("connection is a health check")

func httpResponseString(httpCode int) string {
	return fmt.Sprintf("HTTP/1.1 %d %s\r\n\r\n", httpCode, http.StatusText(httpCode))
}

// Conn is a custom connection that wraps the underlying TCP net.Conn, handling downstream
// proxy (Twingate Client)'s authentication via the initial CONNECT message.
type Conn interface {
	net.Conn
	GATClaims() *token.GATClaims
	GetID() string
	// GetRequestedHost returns the host from the CONNECT target.
	GetRequestedHost() string
	GetUpstreamAddress() string
	GetToken() string
	GetLogger() logging.Logger
	Authenticate() error

	Close() error
}

type ProxyConn struct {
	net.Conn

	TLSConfig        *tls.Config
	ConnectValidator Validator
	logger           logging.Logger

	ID            string
	RequestedHost string
	UpstreamHost  string
	Claims        *token.GATClaims
	Token         string

	Timer *time.Timer
	Mu    sync.Mutex

	tracker *ProxyConnMetricsTracker
	once    sync.Once
}

func NewProxyConn(
	conn net.Conn,
	tlsConfig *tls.Config,
	validator Validator,
	logger logging.Logger,
	metrics *ProxyConnMetrics,
) *ProxyConn {
	return &ProxyConn{
		Conn:             conn,
		TLSConfig:        tlsConfig,
		ConnectValidator: validator,
		logger:           logger,
		tracker:          NewProxyConnMetricsTracker(ConnCategoryUnknown, metrics),
	}
}

func (p *ProxyConn) Close() error {
	p.Mu.Lock()
	defer p.Mu.Unlock()

	defer p.once.Do(func() {
		p.tracker.RecordConnMetrics()
	})

	if p.Timer != nil {
		p.Timer.Stop()
	}

	return p.Conn.Close()
}

func (p *ProxyConn) GATClaims() *token.GATClaims {
	return p.Claims
}

func (p *ProxyConn) GetID() string {
	return p.ID
}

func (p *ProxyConn) GetRequestedHost() string {
	return p.RequestedHost
}

func (p *ProxyConn) GetUpstreamAddress() string {
	upstreamPort := p.Claims.Resource.GatewayMetadata.Upstream.Port

	return net.JoinHostPort(p.UpstreamHost, strconv.Itoa(upstreamPort))
}

func (p *ProxyConn) GetToken() string {
	return p.Token
}

func (p *ProxyConn) GetLogger() logging.Logger {
	return p.logger
}

// Authenticate sets up TLS and processes the CONNECT message for authentication.
// It returns errHealthCheck after responding to a health check request.
func (p *ProxyConn) Authenticate() error {
	_ = p.SetDeadline(time.Now().Add(defaultTimeout))

	defer func() {
		_ = p.SetDeadline(time.Time{})
	}()

	// Establish TLS connection with the downstream proxy
	tlsConnectConn := tls.Server(p.Conn, p.TLSConfig)

	if err := tlsConnectConn.Handshake(); err != nil {
		return fmt.Errorf("failed to perform TLS handshake: %w", err)
	}

	// Replace the underlying connection with the downstream proxy TLS connection
	p.Conn = tlsConnectConn

	// parse HTTP request
	bufReader := bufio.NewReader(tlsConnectConn)

	req, err := http.ReadRequest(bufReader)
	if err != nil {
		err = fmt.Errorf("failed to parse HTTP request: %w", err)

		responseStr := "HTTP/1.1 400 Bad Request\r\n\r\n"

		_, writeErr := tlsConnectConn.Write([]byte(responseStr))
		if writeErr != nil {
			return errors.Join(err, fmt.Errorf("failed to write response: %w", writeErr))
		}

		return err
	}

	// Health check request
	if isHealthCheckRequest(req) {
		p.tracker.ConnCategory = ConnCategoryHealth

		responseStr := "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

		_, writeErr := tlsConnectConn.Write([]byte(responseStr))
		if writeErr != nil {
			return fmt.Errorf("failed to write health check response: %w", writeErr)
		}

		return errHealthCheck
	}

	p.tracker.ConnCategory = ConnCategoryProxy

	// get the keying material for the TLS session
	ekm, err := ExportKeyingMaterial(tlsConnectConn)
	if err != nil {
		return fmt.Errorf("failed to get keying material: %w", err)
	}

	// Parse and validate HTTP request, expecting CONNECT with
	// valid token and signature
	httpCode := http.StatusOK

	connectInfo, err := p.ConnectValidator.ParseConnect(req, ekm)
	if err != nil {
		err = fmt.Errorf("failed to validate CONNECT request: %w", err)

		if httpErr, ok := errors.AsType[*HTTPError](err); ok {
			httpCode = httpErr.Code
		} else {
			httpCode = http.StatusBadRequest
		}
	}

	if connectInfo.Claims != nil {
		p.logger = p.logger.WithConn(connectInfo.ConnID, connectInfo.Claims)
	} else {
		p.logger.System = p.logger.System.With(zap.String("conn_id", connectInfo.ConnID))
	}

	response := httpResponseString(httpCode)

	_, writeErr := tlsConnectConn.Write([]byte(response))
	if writeErr != nil {
		return errors.Join(err, fmt.Errorf("failed to write CONNECT response: %w", writeErr))
	}

	if err != nil {
		return err
	}

	p.tracker.RecordConnectMetrics(httpCode)

	p.setConnectInfo(connectInfo)
	p.logger.System.Info("Authenticated connection")

	return nil
}

func (p *ProxyConn) setConnectInfo(connectInfo Info) {
	p.ID = connectInfo.ConnID
	p.RequestedHost = connectInfo.RequestedHost
	p.UpstreamHost = connectInfo.UpstreamHost
	p.Claims = connectInfo.Claims
	p.Token = connectInfo.Token
	p.Timer = time.AfterFunc(time.Until(connectInfo.Claims.ExpiresAt.Time), func() {
		_ = p.Close()
	})
}

func ExportKeyingMaterial(conn *tls.Conn) ([]byte, error) {
	cs := conn.ConnectionState()

	return cs.ExportKeyingMaterial(keyingMaterialLabel, nil, keyingMaterialLength)
}

func isHealthCheckRequest(r *http.Request) bool {
	return r.Method == http.MethodGet && r.URL.Path == healthCheckPath
}

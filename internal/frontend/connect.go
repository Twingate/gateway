// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package frontend

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strconv"

	"gateway/internal/config"
	"gateway/internal/token"
)

// AuthHeaderKey is the header that contains the auth token.
const AuthHeaderKey string = "Proxy-Authorization"

// AuthSignatureHeaderKey is the header that contains the signature of the token for Proof-of-Possession.
const AuthSignatureHeaderKey string = "X-Token-Signature"

// ConnIDHeaderKey is the header that contains the Connection ID.
const ConnIDHeaderKey string = "X-Connection-Id"

type Info struct {
	RequestedHost string
	RequestedPort int
	UpstreamHost  string
	Claims        *token.GATClaims
	ConnID        string
	Token         string
}

type HTTPError struct {
	Err     error
	Code    int // HTTP status code
	Message string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("%d: %s", e.Code, e.Message)
}

func (e *HTTPError) Unwrap() error {
	return e.Err
}

type Validator interface {
	ParseConnect(req *http.Request, ekm []byte) (connectInfo Info, err error)
}

type MessageValidator struct {
	TokenParser *token.Parser
}

func (v *MessageValidator) ParseConnect(req *http.Request, ekm []byte) (connectInfo Info, err error) {
	if req.Method != http.MethodConnect {
		// did not receive CONNECT, return 405 Method Not Allowed
		return Info{
			Claims: nil,
			ConnID: "",
		}, &HTTPError{
			Code:    http.StatusMethodNotAllowed,
			Message: "expected CONNECT request got " + req.Method,
			Err:     nil,
		}
	}

	connID := req.Header.Get(ConnIDHeaderKey)

	authHeader := req.Header.Get(AuthHeaderKey)

	bearerToken, tokenErr := token.ParseBearerToken(authHeader)
	if tokenErr != nil {
		// did not receive identity header in CONNECT, return 407 Proxy Authentication Required
		return Info{
			Claims: nil,
			ConnID: connID,
		}, &HTTPError{
			Code:    http.StatusProxyAuthRequired,
			Message: fmt.Sprintf("missing identity header in CONNECT %v", tokenErr),
			Err:     tokenErr,
		}
	}

	gatClaims := &token.GATClaims{}

	_, tokenErr = v.TokenParser.ParseWithClaims(bearerToken, gatClaims)
	if tokenErr != nil {
		return Info{
			Claims: nil,
			ConnID: connID,
		}, &HTTPError{
			Code:    http.StatusUnauthorized,
			Message: fmt.Sprintf("failed to parse token with error %v", tokenErr),
			Err:     tokenErr,
		}
	}

	// parse signature header for Proof-of-Possession
	signatureB64 := req.Header.Get(AuthSignatureHeaderKey)

	clientSig, tokenErr := base64.StdEncoding.DecodeString(signatureB64)
	if tokenErr != nil {
		return Info{
			Claims: gatClaims,
			ConnID: connID,
		}, &HTTPError{
			Code:    http.StatusUnauthorized,
			Message: fmt.Sprintf("failed to decode client signature with error %v", tokenErr),
			Err:     tokenErr,
		}
	}

	// verify signature
	hashed := sha256.Sum256(ekm)

	ok := ecdsa.VerifyASN1(&gatClaims.ClientPublicKey.PublicKey, hashed[:], clientSig)
	if !ok {
		return Info{
			Claims: gatClaims,
			ConnID: connID,
		}, &HTTPError{
			Code:    http.StatusUnauthorized,
			Message: "failed to verify signature",
			Err:     nil,
		}
	}

	requestedHost, requestedPort, httpErr := parseTarget(req.RequestURI)
	if httpErr != nil {
		return Info{
			Claims: gatClaims,
			ConnID: connID,
		}, httpErr
	}

	// verify the CONNECT target against the GAT token and resolve the upstream host
	upstreamHost, httpErr := resolveUpstream(requestedHost, requestedPort, gatClaims.Resource)
	if httpErr != nil {
		return Info{
			Claims: gatClaims,
			ConnID: connID,
		}, httpErr
	}

	return Info{
		RequestedHost: requestedHost,
		RequestedPort: requestedPort,
		UpstreamHost:  upstreamHost,
		Claims:        gatClaims,
		ConnID:        connID,
		Token:         bearerToken,
	}, nil
}

// parseTarget returns the host and port of a CONNECT target.
func parseTarget(target string) (string, int, *HTTPError) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, &HTTPError{
			Code:    http.StatusBadRequest,
			Message: fmt.Sprintf("failed to parse CONNECT target: %v", err),
			Err:     err,
		}
	}

	portNumber, err := strconv.Atoi(port)
	if err != nil {
		return "", 0, &HTTPError{
			Code:    http.StatusBadRequest,
			Message: fmt.Sprintf("failed to parse CONNECT target port: %v", err),
			Err:     err,
		}
	}

	return host, portNumber, nil
}

// resolveUpstream verifies the host and port of a CONNECT target against the GAT resource, returning
// the host the Gateway forwards to.
func resolveUpstream(host string, port int, resource token.Resource) (string, *HTTPError) {
	upstreamHost, ok := resource.ResolveUpstreamHost(host)
	if !ok {
		return "", &HTTPError{
			Code: http.StatusBadRequest,
			Message: fmt.Sprintf(
				"CONNECT host %s does not match resource address %s or aliases %v",
				host,
				resource.Address,
				resource.Aliases,
			),
			Err: nil,
		}
	}

	if !config.HostnameRegexp.MatchString(upstreamHost) {
		return "", &HTTPError{
			Code:    http.StatusBadRequest,
			Message: "CONNECT host resolves to an invalid host: " + upstreamHost,
			Err:     nil,
		}
	}

	if downstreamPort := resource.GatewayMetadata.Downstream.Port; port != downstreamPort {
		return "", &HTTPError{
			Code: http.StatusBadRequest,
			Message: fmt.Sprintf(
				"CONNECT port %d does not match token downstream port %d",
				port,
				downstreamPort,
			),
			Err: nil,
		}
	}

	return upstreamHost, nil
}

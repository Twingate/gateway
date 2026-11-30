// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package token

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"go.uber.org/zap/zapcore"
)

const gatTokenType = "GAT"

const supportedVersion = "1"

const (
	minPort = 1
	maxPort = 65535

	// serviceAccountSuffix the GCP service account's email suffix.
	serviceAccountSuffix = ".gserviceaccount.com"
)

var (
	errInvalidPublicKey      = errors.New("not a valid public key")
	errInvalidTokenType      = errors.New("token type is invalid")
	errUnsupportedVersion    = errors.New("unsupported version")
	errInvalidPort           = errors.New("invalid port")
	errInvalidTLSMode        = errors.New("invalid TLS mode")
	errInvalidAuthType       = errors.New("invalid auth type")
	errUnverifiedIAMUpstream = errors.New("IAM auth requires upstream TLS mode VERIFY_FULL or VERIFY_CA")
	errInvalidServiceAccount = errors.New("invalid GCP service account")
	errUnsupportedTLS        = errors.New("downstream TLS is not supported")
)

type GATClaims struct {
	jwt.RegisteredClaims

	Type            string           `json:"typ"`
	Version         string           `json:"ver"`
	RenewAt         *jwt.NumericDate `json:"rnw"`
	ClientPublicKey PublicKey        `json:"cpk"`
	User            User             `json:"user"`
	Device          Device           `json:"device"`
	Resource        Resource         `json:"resource"`
}

func (p GATClaims) Validate() error {
	validations := []struct {
		condition bool
		fieldName string
	}{
		{p.Type == "", "typ"},
		{p.Version == "", "ver"},
		{p.RenewAt == nil, "rnw"},
		{p.ClientPublicKey == (PublicKey{}), "cpk"},
		{p.User.ID == "", "user.id"},
		{p.User.Username == "", "user.username"},
		{p.Resource.ID == "", "resource.id"},
		{p.Resource.Address == "", "resource.address"},
	}

	for _, v := range validations {
		if v.condition {
			return fmt.Errorf("%w \"%s\"", jwt.ErrTokenRequiredClaimMissing, v.fieldName)
		}
	}

	if p.Type != gatTokenType {
		return fmt.Errorf("%w: %w %q", jwt.ErrTokenInvalidClaims, errInvalidTokenType, p.Type)
	}

	if p.Version != supportedVersion {
		return fmt.Errorf("%w: %w %q", jwt.ErrTokenInvalidClaims, errUnsupportedVersion, p.Version)
	}

	if err := validatePort(p.Resource.GatewayMetadata.Downstream.Port, "resource.gateway_metadata.downstream.port"); err != nil {
		return err
	}

	if err := validatePort(p.Resource.GatewayMetadata.Upstream.Port, "resource.gateway_metadata.upstream.port"); err != nil {
		return err
	}

	// The Controller sends TLS modes only for Web App and PostgreSQL resources. Kubernetes always
	// uses TLS and SSH never does, so their GATs carry no tls_mode.
	if p.Resource.Type != ResourceTypeWebApp && p.Resource.Type != ResourceTypePostgreSQL {
		return nil
	}

	if err := validateTLSMode(p.Resource.GatewayMetadata.Downstream.TLSMode, TLSServerModes, "resource.gateway_metadata.downstream.tls_mode"); err != nil {
		return err
	}

	if err := validateTLSMode(p.Resource.GatewayMetadata.Upstream.TLSMode, TLSClientModes, "resource.gateway_metadata.upstream.tls_mode"); err != nil {
		return err
	}

	if p.Resource.Type == ResourceTypePostgreSQL {
		if err := rejectDownstreamTLSMode(p.Resource.GatewayMetadata.Downstream.TLSMode); err != nil {
			return err
		}

		return p.Resource.GatewayMetadata.validateAuths()
	}

	return nil
}

// validatePort ensures a GAT-provided port is within the valid TCP range. A missing port (zero)
// is treated as invalid.
func validatePort(port int, fieldName string) error {
	if port < minPort || port > maxPort {
		return fmt.Errorf("%w: %w %q: %d", jwt.ErrTokenInvalidClaims, errInvalidPort, fieldName, port)
	}

	return nil
}

// validateTLSMode ensures a GAT-provided TLS mode is one of validModes. A missing mode (empty)
// is treated as invalid.
func validateTLSMode[T ~string](mode T, validModes []T, fieldName string) error {
	if !slices.Contains(validModes, mode) {
		return fmt.Errorf("%w: %w %q: %q", jwt.ErrTokenInvalidClaims, errInvalidTLSMode, fieldName, mode)
	}

	return nil
}

func rejectDownstreamTLSMode(mode TLSServerMode) error {
	if mode != TLSServerModeNone {
		return fmt.Errorf("%w: %w %q: %q", jwt.ErrTokenInvalidClaims, errUnsupportedTLS, "resource.gateway_metadata.downstream.tls_mode", mode)
	}

	return nil
}

func (p GATClaims) ShouldUpgradeTLS() bool {
	switch p.Resource.Type {
	case ResourceTypeKubernetes:
		return true
	case ResourceTypeWebApp:
		return p.Resource.GatewayMetadata.Downstream.TLSMode == TLSServerModeTLS13
	case ResourceTypeSSH, ResourceTypePostgreSQL:
		return false
	}

	return false
}

type User struct {
	ID       string   `json:"id"`
	Username string   `json:"username"`
	Groups   []string `json:"groups"`
}

func (u User) MarshalLogObject(enc zapcore.ObjectEncoder) error {
	enc.AddString("id", u.ID)
	enc.AddString("username", u.Username)
	err := enc.AddArray("groups", zapcore.ArrayMarshalerFunc(func(arrayEnc zapcore.ArrayEncoder) error {
		for _, group := range u.Groups {
			arrayEnc.AppendString(group)
		}

		return nil
	}))

	return err
}

type GeoIPLocation struct {
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	Country string  `json:"country,omitempty"`
	Region  string  `json:"region,omitempty"`
	City    string  `json:"city,omitempty"`
}

type Device struct {
	ID       string        `json:"id"`
	Location GeoIPLocation `json:"location,omitzero"`
}

type ResourceType string

const (
	ResourceTypeKubernetes ResourceType = "KUBERNETES"
	ResourceTypeSSH        ResourceType = "SSH"
	ResourceTypeWebApp     ResourceType = "WEB_APP"
	ResourceTypePostgreSQL ResourceType = "POSTGRESQL"
)

type Resource struct {
	ID              string          `json:"id"`
	Type            ResourceType    `json:"type"`
	Address         string          `json:"address"`
	Aliases         []string        `json:"aliases,omitempty"`
	GatewayMetadata GatewayMetadata `json:"gateway_metadata"` //nolint:tagliatelle // GAT wire format from the controller uses snake_case
}

// ResolveUpstreamHost returns the host the Gateway forwards to for a request to host, and false
// when host is neither the resource address nor one of its aliases.
func (r Resource) ResolveUpstreamHost(host string) (string, bool) {
	switch {
	case matchResourceAddress(r.Address, host):
		return host, true
	case matchResourceAliases(r.Aliases, host):
		return r.Address, true
	default:
		return "", false
	}
}

var validDNSLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$`)

// matchResourceAddress checks whether host matches the resource address pattern.
// Supports exact match and RFC 6125 wildcard matching: *.example.com matches
// api.example.com but not example.com or foo.bar.example.com.
func matchResourceAddress(pattern, host string) bool {
	if strings.EqualFold(pattern, host) {
		return true
	}

	if !strings.HasPrefix(pattern, "*.") {
		return false
	}

	suffix := pattern[1:]
	if len(host) <= len(suffix) || !strings.HasSuffix(strings.ToLower(host), strings.ToLower(suffix)) {
		return false
	}

	label := host[:len(host)-len(suffix)]

	return validDNSLabel.MatchString(label)
}

// matchResourceAliases reports whether host matches any of the resource aliases.
func matchResourceAliases(aliases []string, host string) bool {
	for _, alias := range aliases {
		if alias != "" && strings.EqualFold(alias, host) {
			return true
		}
	}

	return false
}

type GatewayMetadata struct {
	Downstream            Downstream        `json:"downstream"`
	Upstream              Upstream          `json:"upstream"`
	RequestHeaderRewrites map[string]string `json:"request_header_rewrites,omitempty"` //nolint:tagliatelle // GAT wire format from the controller uses snake_case
	Auths                 []Auth            `json:"auths,omitempty"`
}

// Downstream describes the connection between the protocol client and the Gateway.
type Downstream struct {
	// Port is the port that the protocol client connects to.
	Port int `json:"port"`
	// TLSMode is how the Gateway, as the TLS server, secures the connection from the protocol client.
	TLSMode TLSServerMode `json:"tls_mode"` //nolint:tagliatelle // GAT wire format from the controller uses snake_case
}

type TLSServerMode string

const (
	// TLSServerModeTLS13 requires the protocol client to connect over TLS 1.3.
	TLSServerModeTLS13 TLSServerMode = "TLS13"
	// TLSServerModeNone accepts plaintext connections from the protocol client.
	TLSServerModeNone TLSServerMode = "NONE"
)

var TLSServerModes = []TLSServerMode{TLSServerModeTLS13, TLSServerModeNone}

// Upstream describes the connection between the Gateway and the upstream resource.
type Upstream struct {
	// Port is the port on the upstream resource that the Gateway forwards the connection to.
	Port int `json:"port"`
	// TLSMode is how the Gateway, as the TLS client, secures the connection to the upstream resource.
	TLSMode TLSClientMode `json:"tls_mode"` //nolint:tagliatelle // GAT wire format from the controller uses snake_case
}

type TLSClientMode string

const (
	// TLSClientModeVerifyFull verifies the upstream certificate chain and that it matches the upstream hostname.
	TLSClientModeVerifyFull TLSClientMode = "VERIFY_FULL"
	// TLSClientModeVerifyCA verifies the upstream certificate chain but not the hostname.
	TLSClientModeVerifyCA TLSClientMode = "VERIFY_CA"
	// TLSClientModeInsecure uses TLS without verifying the upstream certificate.
	TLSClientModeInsecure TLSClientMode = "INSECURE"
	// TLSClientModeNone connects to the upstream resource in plaintext.
	TLSClientModeNone TLSClientMode = "NONE"
)

var TLSClientModes = []TLSClientMode{TLSClientModeVerifyFull, TLSClientModeVerifyCA, TLSClientModeInsecure, TLSClientModeNone}

type AuthType string

const (
	// AuthTypePassword authenticates with the password of a credential configured on the Gateway.
	AuthTypePassword AuthType = "password"
	// AuthTypeAWSIAM authenticates with an AWS RDS IAM auth token.
	AuthTypeAWSIAM AuthType = "aws_iam"
	// AuthTypeGCPIAM authenticates with a Google Cloud SQL IAM access token.
	AuthTypeGCPIAM AuthType = "gcp_iam"
)

// validateAuths checks that the GAT carries at least one authentication method for the upstream
// database, and that each one is valid for the upstream TLS mode.
func (m GatewayMetadata) validateAuths() error {
	if len(m.Auths) == 0 {
		return fmt.Errorf("%w \"%s\"", jwt.ErrTokenRequiredClaimMissing, "resource.gateway_metadata.auths")
	}

	for i, auth := range m.Auths {
		if err := auth.Validate(m.Upstream.TLSMode); err != nil {
			return fmt.Errorf("resource.gateway_metadata.auths[%d]: %w", i, err)
		}
	}

	return nil
}

// Auth is the authentication method that the Gateway uses to connect to the upstream database as User.
type Auth struct {
	Type     AuthType      `json:"type"`
	User     string        `json:"user"`
	Password *PasswordAuth `json:"-"`
	AWSIAM   *AWSIAMAuth   `json:"-"`
	GCPIAM   *GCPIAMAuth   `json:"-"`
}

type PasswordAuth struct {
	// Credential is the name of the Gateway-configured credential that holds the password.
	Credential string `json:"credential"`
}

type AWSIAMAuth struct {
	// Region signs the RDS auth token.
	Region string `json:"region"`
	// AssumeRoleARN is the role the Gateway assumes before signing the RDS auth token.
	AssumeRoleARN string `json:"assume_role_arn,omitempty"` //nolint:tagliatelle // GAT wire format from the controller uses snake_case
}

type GCPIAMAuth struct {
	// ImpersonateServiceAccount is the service account the Gateway impersonates before fetching the
	// Cloud SQL token.
	ImpersonateServiceAccount string `json:"impersonate_service_account"` //nolint:tagliatelle // GAT wire format from the controller uses snake_case
	// ProjectID is the project name of the Cloud SQL instance.
	ProjectID string `json:"project_id,omitempty"` //nolint:tagliatelle // GAT wire format from the controller uses snake_case
	// InstanceID is the name of the Cloud SQL instance.
	InstanceID string `json:"instance_id"` //nolint:tagliatelle // GAT wire format from the controller uses snake_case
}

func (a Auth) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		*PasswordAuth
		*AWSIAMAuth
		*GCPIAMAuth

		Type AuthType `json:"type"`
		User string   `json:"user"`
	}{a.Password, a.AWSIAM, a.GCPIAM, a.Type, a.User})
}

func (a *Auth) UnmarshalJSON(data []byte) error {
	type auth Auth

	if err := json.Unmarshal(data, (*auth)(a)); err != nil {
		return err
	}

	switch a.Type {
	case AuthTypePassword:
		a.Password = &PasswordAuth{}

		return json.Unmarshal(data, a.Password)
	case AuthTypeAWSIAM:
		a.AWSIAM = &AWSIAMAuth{}

		return json.Unmarshal(data, a.AWSIAM)
	case AuthTypeGCPIAM:
		a.GCPIAM = &GCPIAMAuth{}

		return json.Unmarshal(data, a.GCPIAM)
	}

	return nil
}

func (a Auth) Validate(upstreamTLSMode TLSClientMode) error {
	if a.User == "" {
		return fmt.Errorf("%w \"user\"", jwt.ErrTokenRequiredClaimMissing)
	}

	switch a.Type {
	case AuthTypePassword:
		if a.Password.Credential == "" {
			return fmt.Errorf("%w \"credential\"", jwt.ErrTokenRequiredClaimMissing)
		}

		return nil
	case AuthTypeAWSIAM:
		if a.AWSIAM.Region == "" {
			return fmt.Errorf("%w \"region\"", jwt.ErrTokenRequiredClaimMissing)
		}

		return validateIAMUpstreamTLSMode(upstreamTLSMode)
	case AuthTypeGCPIAM:
		if a.GCPIAM.ImpersonateServiceAccount == "" {
			return fmt.Errorf("%w \"impersonate_service_account\"", jwt.ErrTokenRequiredClaimMissing)
		}

		if name, ok := strings.CutSuffix(a.GCPIAM.ImpersonateServiceAccount, serviceAccountSuffix); !ok || name == "" {
			return fmt.Errorf("%w: %w %q", jwt.ErrTokenInvalidClaims, errInvalidServiceAccount, a.GCPIAM.ImpersonateServiceAccount)
		}

		if a.GCPIAM.InstanceID == "" {
			return fmt.Errorf("%w \"instance_id\"", jwt.ErrTokenRequiredClaimMissing)
		}

		return validateIAMUpstreamTLSMode(upstreamTLSMode)
	}

	return fmt.Errorf("%w: %w %q", jwt.ErrTokenInvalidClaims, errInvalidAuthType, a.Type)
}

func validateIAMUpstreamTLSMode(mode TLSClientMode) error {
	if mode != TLSClientModeVerifyFull && mode != TLSClientModeVerifyCA {
		return fmt.Errorf("%w: %w %q: %q", jwt.ErrTokenInvalidClaims, errUnverifiedIAMUpstream, "resource.gateway_metadata.upstream.tls_mode", mode)
	}

	return nil
}

// PublicKey is a wrapper for ecdsa.PublicKey that adds support for JSON
// marshaling and unmarshaling. It uses PEM encoding followed by base64 encoding
// to safely transport the public key in JSON format.
type PublicKey struct {
	ecdsa.PublicKey
}

// MarshalJSON implements the json.Marshaler interface.
// It converts the ECDSA public key to PKIX form, PEM encodes it,
// and then base64 encodes the result for safe JSON transport.
func (key PublicKey) MarshalJSON() ([]byte, error) {
	derBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}

	pemBlock := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: derBytes,
	}
	pemBytes := pem.EncodeToMemory(pemBlock)

	base64Encoded := base64.StdEncoding.EncodeToString(pemBytes)

	return json.Marshal(base64Encoded)
}

// UnmarshalJSON implements the json.Unmarshaler interface.
// It processes the JSON string containing base64-encoded PEM data,
// decodes it, and reconstructs the original ECDSA public key.
func (key *PublicKey) UnmarshalJSON(data []byte) error {
	var base64String string
	if err := json.Unmarshal(data, &base64String); err != nil {
		return fmt.Errorf("%w: invalid JSON value %w", errInvalidPublicKey, err)
	}

	pemBytes, err := base64.StdEncoding.DecodeString(base64String)
	if err != nil {
		return fmt.Errorf("%w: failed to decode Base64 %w", errInvalidPublicKey, err)
	}

	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "PUBLIC KEY" {
		return fmt.Errorf("%w: failed to decode PEM block", errInvalidPublicKey)
	}

	publicKeyInterface, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("%w: failed to parse public key", errInvalidPublicKey)
	}

	publicKey, ok := publicKeyInterface.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: not an ECDSA public key", errInvalidPublicKey)
	}

	key.PublicKey = *publicKey

	return nil
}

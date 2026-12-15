// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package cert

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"time"

	"go.uber.org/zap"

	"gateway/internal/config"
)

const (
	clockSkewBuffer = 30 * time.Second

	pemTypeCertificateRequest = "CERTIFICATE REQUEST"
)

var (
	errCertChainNotPEM    = errors.New("certificate chain is not PEM encoded")
	errIssuedCertMismatch = errors.New("issued certificate does not match the request")
)

// issuer signs certificate requests with its CA and runs any background maintenance
// its backend needs.
type issuer interface {
	run(ctx context.Context) error
	sign(ctx context.Context, req *certificateRequest) (leaf *x509.Certificate, caChain []*x509.Certificate, err error)
}

// rotatableIssuer is an issuer whose CA can rotate during the process lifetime.
// The channel returned by rotated receives a value after each rotation.
type rotatableIssuer interface {
	rotated() <-chan struct{}
}

func newIssuer(cfg config.TLSIssuerConfig, logger *zap.Logger) (issuer, error) {
	switch {
	case cfg.Local != nil:
		return newLocalIssuer(cfg.Local, logger)
	case cfg.Vault != nil:
		return newVaultIssuer(cfg.Vault, logger)
	case cfg.GCPPrivateCA != nil:
		return newGCPPrivateIssuer(cfg.GCPPrivateCA), nil
	case cfg.AWSPrivateCA != nil:
		return newAWSPrivateIssuer(cfg.AWSPrivateCA), nil
	default:
		return nil, config.ErrMissingTLSIssuerConfig
	}
}

// verifyIssuedCertificate rejects a certificate if the public key, SANs, or validity do not match the request.
func verifyIssuedCertificate(leaf *x509.Certificate, req *certificateRequest) error {
	type publicKey interface {
		Equal(other crypto.PublicKey) bool
	}

	if pub, ok := req.key.Public().(publicKey); !ok || !pub.Equal(leaf.PublicKey) {
		return fmt.Errorf("%w: certificate public key does not match the Gateway's key", errIssuedCertMismatch)
	}

	granted := certificateSANs(leaf.DNSNames, leaf.IPAddresses)
	requested := certificateSANs(req.dnsNames, req.ipAddresses)

	if !maps.Equal(granted, requested) {
		return fmt.Errorf("%w: granted names %q do not match requested %q",
			errIssuedCertMismatch, slices.Sorted(maps.Keys(granted)), slices.Sorted(maps.Keys(requested)))
	}

	maxNotAfter := time.Now().Add(req.ttl).Add(clockSkewBuffer)
	if leaf.NotAfter.After(maxNotAfter) {
		return fmt.Errorf(
			"%w: validity %s exceeds requested TTL (max %s)",
			errIssuedCertMismatch,
			leaf.NotAfter,
			maxNotAfter,
		)
	}

	return nil
}

// certificateSANs returns the SANs as a set, lowercased and in canonical IP
// notation so both sides of a comparison match.
func certificateSANs(dnsNames []string, ips []net.IP) map[string]struct{} {
	names := make(map[string]struct{}, len(dnsNames)+len(ips))

	for _, name := range dnsNames {
		names[strings.ToLower(name)] = struct{}{}
	}

	for _, ip := range ips {
		names[ip.String()] = struct{}{}
	}

	return names
}

// parseCertificateChain parses a list of PEM certificates. An entry may
// hold a single certificate or a whole bundle, so each one is decoded to the end.
func parseCertificateChain(pems []string) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate

	for _, certPEM := range pems {
		// Trim the trailing whitespace of the last block
		for rest := []byte(certPEM); len(bytes.TrimSpace(rest)) > 0; {
			var block *pem.Block

			block, rest = pem.Decode(rest)
			if block == nil || block.Type != "CERTIFICATE" {
				return nil, errCertChainNotPEM
			}

			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse issued certificate: %w", err)
			}

			chain = append(chain, cert)
		}
	}

	if len(chain) == 0 {
		return nil, errCertChainNotPEM
	}

	return chain, nil
}

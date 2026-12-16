// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package cert

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"go.uber.org/zap"

	"gateway/internal/config"
	"gateway/internal/vault"
)

var errVaultIssueFailed = errors.New("failed to issue certificate with Vault")

// vaultIssuer issues leaf certificates through Vault's PKI secrets engine.
type vaultIssuer struct {
	vault *vault.Vault
	mount string
	role  string
}

func newVaultIssuer(cfg *config.TLSVaultIssuerConfig, logger *zap.Logger) (*vaultIssuer, error) {
	v, err := vault.New(cfg.VaultConfig, logger)
	if err != nil {
		return nil, fmt.Errorf("failed to create Vault client: %w", err)
	}

	return &vaultIssuer{vault: v, mount: cfg.GetMount(), role: cfg.Role}, nil
}

// run logs in to Vault and keeps the token renewed in the background.
func (v *vaultIssuer) run(ctx context.Context) error {
	if v.vault.AuthMethod == nil {
		return nil
	}

	secret, err := v.vault.Client.Auth().Login(ctx, v.vault.AuthMethod)
	if err != nil {
		return fmt.Errorf("failed to login to Vault: %w", err)
	}

	go v.vault.RunTokenRenewalLoop(ctx, secret)

	return nil
}

// sign has Vault sign the request through <mount>/sign/<role>.
// If the context is canceled, the request is aborted and the connection closed.
func (v *vaultIssuer) sign(
	ctx context.Context,
	req *certificateRequest,
) (*x509.Certificate, []*x509.Certificate, error) {
	csr, err := req.csr()
	if err != nil {
		return nil, nil, err
	}

	data := map[string]any{
		"csr": string(pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificateRequest, Bytes: csr})),
		"ttl": req.ttl.String(),
		// pem_bundle returns the CA chain concatenated onto the leaf
		"format":               "pem_bundle",
		"exclude_cn_from_sans": true,
	}

	secret, err := v.vault.Client.Logical().WriteWithContext(ctx, v.mount+"/sign/"+v.role, data)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to issue certificate: %w", err)
	}

	if secret == nil || secret.Data == nil {
		return nil, nil, fmt.Errorf("%w: empty response", errVaultIssueFailed)
	}

	certPEM, ok := secret.Data["certificate"].(string)
	if !ok || certPEM == "" {
		return nil, nil, fmt.Errorf("%w: no certificate in response", errVaultIssueFailed)
	}

	chain, err := parseCertificateChain([]string{certPEM})
	if err != nil {
		return nil, nil, err
	}

	leaf := chain[0]
	if err := verifyIssuedCertificate(leaf, req); err != nil {
		return nil, nil, err
	}

	return leaf, chain[1:], nil
}

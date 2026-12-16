// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package cert

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"cloud.google.com/go/security/privateca/apiv1/privatecapb"
	"github.com/google/uuid"
	"google.golang.org/api/option"
	"google.golang.org/protobuf/types/known/durationpb"

	privateca "cloud.google.com/go/security/privateca/apiv1"

	"gateway/internal/config"
)

// gcpPrivateIssuer issues leaf certificates through Google Cloud Certificate Authority Service.
type gcpPrivateIssuer struct {
	parent          string
	issuingCA       string
	credentialsFile string

	client *privateca.CertificateAuthorityClient
}

func newGCPPrivateIssuer(cfg *config.TLSGCPPrivateCAIssuerConfig) *gcpPrivateIssuer {
	return &gcpPrivateIssuer{
		parent:          fmt.Sprintf("projects/%s/locations/%s/caPools/%s", cfg.Project, cfg.Location, cfg.CAPoolID),
		issuingCA:       cfg.IssuingCertificateAuthorityID,
		credentialsFile: cfg.CredentialsFile,
	}
}

// run creates the certificate authority service client based on gRPC.
func (g *gcpPrivateIssuer) run(ctx context.Context) error {
	var opts []option.ClientOption
	if g.credentialsFile != "" {
		opts = append(opts, option.WithAuthCredentialsFile(option.ServiceAccount, g.credentialsFile))
	}

	client, err := privateca.NewCertificateAuthorityClient(ctx, opts...)
	if err != nil {
		return fmt.Errorf("failed to create GCP CA Service client: %w", err)
	}

	g.client = client

	go g.closeOnShutdown(ctx)

	return nil
}

func (g *gcpPrivateIssuer) closeOnShutdown(ctx context.Context) {
	<-ctx.Done()

	_ = g.client.Close()
}

// sign has the CA pool sign the request.
// If the context is canceled, the request is aborted.
func (g *gcpPrivateIssuer) sign(
	ctx context.Context,
	req *certificateRequest,
) (*x509.Certificate, []*x509.Certificate, error) {
	csr, err := req.csr()
	if err != nil {
		return nil, nil, err
	}

	issued, err := g.client.CreateCertificate(ctx, &privatecapb.CreateCertificateRequest{
		Parent:        g.parent,
		CertificateId: "twingate-gateway-" + uuid.NewString(),
		Certificate: &privatecapb.Certificate{
			CertificateConfig: &privatecapb.Certificate_PemCsr{
				PemCsr: string(pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificateRequest, Bytes: csr})),
			},
			Lifetime: durationpb.New(req.ttl),
		},
		RequestId:                     uuid.NewString(),
		IssuingCertificateAuthorityId: g.issuingCA,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to issue certificate: %w", err)
	}

	chain, err := parseCertificateChain(
		append([]string{issued.GetPemCertificate()}, issued.GetPemCertificateChain()...),
	)
	if err != nil {
		return nil, nil, err
	}

	leaf := chain[0]
	if err := verifyIssuedCertificate(leaf, req); err != nil {
		return nil, nil, err
	}

	return leaf, chain[1:], nil
}
